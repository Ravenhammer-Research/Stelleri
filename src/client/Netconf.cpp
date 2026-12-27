#include "client/Netconf.hpp"

#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>
#include <libyang/libyang.h>
#include <libyang/log.h>
#include <nc_client.h>
#include <pwd.h>
#include <unistd.h>

#include <cstdlib>
#include <exception>
#include <filesystem>
#include <optional>
#include <string_view>

namespace stelleri::client {
namespace {

Error wrap(std::string_view action, const std::exception& exception)
{
    return Error{std::string(action) + ": " + exception.what()};
}

std::string leaf(const libyang::DataNode& parent, std::string_view name,
    std::string_view module)
{
    return yang::value(parent, name, module).value_or("");
}

std::uint32_t number(const libyang::DataNode& parent, std::string_view name,
    std::string_view module)
{
    const auto text = leaf(parent, name, module);
    return text.empty() ? 0 : static_cast<std::uint32_t>(std::strtoul(text.c_str(), nullptr, 10));
}

std::uint64_t number64(const libyang::DataNode& parent, std::string_view name,
    std::string_view module)
{
    const auto text = leaf(parent, name, module);
    return text.empty() ? 0 : std::strtoull(text.c_str(), nullptr, 10);
}

// libyang-cpp does not bind metadata creation, so marking a node for
// deletion uses the C API here (see AGENTS.md).
Result<> markOperationDelete(libyang::Context& ctx, const libyang::DataNode& node)
{
    ly_ctx* rawCtx = retrieveContext(ctx);
    const lys_module* module = ly_ctx_get_module(rawCtx, "ietf-netconf", nullptr);
    if (!module) {
        module = ly_ctx_load_module(rawCtx, "ietf-netconf", nullptr, nullptr);
    }
    if (!module) {
        return fail("the ietf-netconf module is not loaded in the client context");
    }
    if (lyd_new_meta(rawCtx, getRawNode(node), module, "operation", "delete", 0, nullptr)
        != LY_SUCCESS) {
        return fail("cannot mark the edit node for deletion");
    }
    return {};
}

// The top-level node name (with module) of an absolute data path.
std::string topLevelOf(const std::string& path)
{
    const auto slash = path.find('/', 1);
    return path.substr(0, slash);
}

libyang::DataNode treeRoot(libyang::DataNode node)
{
    while (auto parent = node.parent()) {
        node = *parent;
    }
    return node;
}

// Builds one leaf of an edit forest. The forest keeps one data tree per
// top-level node; libyang serializes each tree at the NETCONF boundary.
Result<> setLeaf(libyang::Context& ctx, std::vector<libyang::DataNode>& trees,
    const std::string& path, const std::string& value, bool remove = false)
{
    try {
        const std::string top = topLevelOf(path);
        std::optional<libyang::DataNode> node;
        for (auto& tree : trees) {
            if (topLevelOf(tree.path()) == top) {
                node = tree.newPath(path, value, libyang::CreationOptions::Update);
                break;
            }
        }
        if (!node) {
            auto created = ctx.newPath(path, value);
            trees.push_back(treeRoot(created));
            node = created;
        }
        if (!node) {
            return fail("cannot build the edit for " + path);
        }
        if (remove) {
            // Context/DataNode::newPath returns the first created parent
            // (the tree root) for a fresh tree, so resolve the actual
            // target by path. Deleting a list key leaf must delete the
            // whole list entry, so climb to the entry node when marked.
            auto root = treeRoot(*node);
            auto target = root.findPath(path);
            if (!target) {
                return fail("cannot build the edit for " + path);
            }
            while (target->isTerm() && target->schema().asLeaf().isKey()) {
                if (auto parent = target->parent()) {
                    target = *parent;
                } else {
                    break;
                }
            }
            return markOperationDelete(ctx, *target);
        }
        return {};
    } catch (const std::exception& exception) {
        return fail(std::string("cannot build the edit for ") + path + ": " + exception.what());
    }
}

std::vector<std::string> leafList(const libyang::DataNode& parent, std::string_view name,
    std::string_view module)
{
    std::vector<std::string> result;
    for (auto node : yang::children(parent, name, module)) {
        if (node.isTerm()) {
            result.push_back(node.asTerm().valueStr());
        }
    }
    return result;
}

// Top-level data trees are siblings; find one by schema name.
std::optional<libyang::DataNode> findTopLevel(const libyang::DataNode& start,
    std::string_view name, std::string_view module)
{
    for (auto sibling : start.siblings()) {
        if (sibling.schema().name() == name && sibling.schema().module().name() == module) {
            return sibling;
        }
    }
    return std::nullopt;
}

// The client context needs the instance's modules: its default search
// paths do not exist on a system without installed YANG modules, and the
// NETCONF hello names every module the server implements.
Result<std::optional<libyang::Context>> makeClientContext(const std::string& yangDir)
{
    std::optional<libyang::Context> context;
    if (!yangDir.empty()) {
        const std::filesystem::path directory(yangDir);
        if (nc_client_set_schema_searchpath(directory.c_str()) != 0) {
            return fail("cannot set the NETCONF schema search path");
        }
        const auto libyangModules = directory / "libyang";
        context.emplace(
            std::filesystem::exists(libyangModules)
                ? std::make_optional(libyangModules)
                : std::nullopt,
            libyang::ContextOptions::DisableSearchCwd);
        for (const auto* subdirectory : {"ietf", "iana", "libnetconf2", "openconfig"}) {
            if (std::filesystem::exists(directory / subdirectory)) {
                context->setSearchDir(directory / subdirectory);
            }
        }
        context->setSearchDir(directory);
    }
    return context;
}

std::string currentUsername()
{
    passwd* pw = ::getpwuid(::geteuid());
    return pw != nullptr ? pw->pw_name : "";
}

} // namespace

NetconfSession::NetconfSession(std::unique_ptr<libnetconf::client::Session> session,
    std::optional<libyang::Context> context)
    : context_(std::move(context))
    , session_(std::move(session))
{
}

NetconfSession::~NetconfSession() = default;
NetconfSession::NetconfSession(NetconfSession&& other) noexcept = default;
NetconfSession& NetconfSession::operator=(NetconfSession&& other) noexcept = default;

Result<NetconfSession> NetconfSession::connectUnix(const std::string& path,
    const std::string& yangDir)
{
    try {
        // The unix client sends its user name to the server before the NETCONF
        // hello; the server waits for it (nc_accept_unix_read_username).
        passwd* pw = ::getpwuid(::geteuid());
        if (pw == nullptr) {
            return fail("cannot determine the user name");
        }
        if (nc_client_unix_set_username(pw->pw_name) != 0) {
            return fail("cannot set the NETCONF unix user name");
        }

        auto contextResult = makeClientContext(yangDir);
        if (!contextResult) {
            return std::unexpected(contextResult.error());
        }
        auto context = std::move(*contextResult);

        // A copy of the context is kept: the session holds a raw ly_ctx
        // pointer that must stay valid until the session is destroyed.
        //
        // libnetconf2 prints module-load warnings from the stored error
        // list after clearing its temporary LY_LOSTORE; with LY_LOSTORE set
        // globally (the Python bindings do that to keep stderr clean) each
        // printed warning is stored back into the list being iterated and
        // the loop never ends. Suppress logging while connecting and
        // restore the caller's options afterwards.
        const uint32_t previousLogOptions = ly_log_options(0);
        std::unique_ptr<libnetconf::client::Session> session;
        try {
            session = libnetconf::client::Session::connectSocket(path, context);
        } catch (...) {
            ly_log_options(previousLogOptions);
            throw;
        }
        ly_log_options(previousLogOptions);
        if (!session) {
            return fail("cannot connect to NETCONF socket '" + path + "'");
        }
        return NetconfSession(std::move(session), std::move(context));
    } catch (const std::exception& exception) {
        return std::unexpected(
            wrap("cannot connect to NETCONF socket '" + path + "'", exception));
    }
}

Result<std::pair<std::string, std::uint16_t>> NetconfSession::parseHostPort(const std::string& target)
{
    if (target.empty()) {
        return fail("missing host:port");
    }
    if (target.front() == '[') {
        const auto close = target.find(']');
        if (close == std::string::npos || close + 2 > target.size() || target[close + 1] != ':') {
            return fail("invalid IPv6 host:port '" + target + "'");
        }
        const auto host = target.substr(1, close - 1);
        const auto portText = target.substr(close + 2);
        try {
            const auto port = std::stoul(portText);
            if (port == 0 || port > 65535) {
                return fail("invalid port in '" + target + "'");
            }
            return std::pair{host, static_cast<std::uint16_t>(port)};
        } catch (...) {
            return fail("invalid port in '" + target + "'");
        }
    }

    const auto pos = target.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= target.size()) {
        return fail("invalid host:port '" + target + "'");
    }
    const auto host = target.substr(0, pos);
    const auto portText = target.substr(pos + 1);
    if (host.find(':') != std::string::npos) {
        return fail("IPv6 address must be bracketed as [addr]:port");
    }
    try {
        const auto port = std::stoul(portText);
        if (port == 0 || port > 65535) {
            return fail("invalid port in '" + target + "'");
        }
        return std::pair{host, static_cast<std::uint16_t>(port)};
    } catch (...) {
        return fail("invalid port in '" + target + "'");
    }
}

Result<NetconfSession> NetconfSession::connectSctpDtls(const std::string& host, std::uint16_t port,
    const std::string& certPath, const std::string& keyPath, const std::string& caPath,
    const std::string& yangDir, const std::string& username, const std::string& password)
{
    try {
        const std::string user = username.empty() ? currentUsername() : username;
        if (user.empty()) {
            return fail("cannot determine the user name");
        }
        auto contextResult = makeClientContext(yangDir);
        if (!contextResult) {
            return std::unexpected(contextResult.error());
        }
        auto context = std::move(*contextResult);

        const uint32_t previousLogOptions = ly_log_options(0);
        nc_session* raw = nc_connect_sctp_dtls(host.c_str(), port, certPath.c_str(), keyPath.c_str(),
            caPath.c_str(), user.c_str(), password.empty() ? nullptr : password.c_str(),
            context ? retrieveContext(*context) : nullptr);
        ly_log_options(previousLogOptions);
        if (!raw) {
            return fail("cannot connect over DTLS/SCTP to '" + host + "'");
        }
        auto session = std::make_unique<libnetconf::client::Session>(raw);
        return NetconfSession(std::move(session), std::move(context));
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot connect over DTLS/SCTP to '" + host + "'", exception));
    }
}

Result<std::vector<Interface>> NetconfSession::interfaces()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        std::vector<Interface> result;
        if (!data) {
            return result;
        }
        auto interfaces = findTopLevel(*data, "interfaces", "ietf-interfaces");
        if (!interfaces) {
            return result;
        }
        for (auto node : yang::children(*interfaces, "interface", "ietf-interfaces")) {
            Interface interface;
            interface.name = leaf(node, "name", "ietf-interfaces");
            interface.type = leaf(node, "type", "ietf-interfaces");
            interface.operStatus = leaf(node, "oper-status", "ietf-interfaces");
            interface.physAddress = leaf(node, "phys-address", "ietf-interfaces");
            interface.ifIndex = number(node, "if-index", "ietf-interfaces");
            interface.speed = std::strtoull(leaf(node, "speed", "ietf-interfaces").c_str(), nullptr, 10);
            interface.media = leaf(node, "media-state", "stelleri");
            interface.networkInstance = leaf(node, "bind-ni-name", "ietf-network-instance");
            if (auto mediaState = yang::child(node, "media-state", "stelleri")) {
                interface.media = yang::value(*mediaState, "current", "stelleri").value_or("");
                interface.mediaActive
                    = yang::value(*mediaState, "active", "stelleri").value_or("");
                interface.mediaSupported = leafList(*mediaState, "supported", "stelleri");
            }
            if (auto capabilityState = yang::child(node, "capability-state", "stelleri")) {
                interface.capabilitiesEnabled
                    = leafList(*capabilityState, "enabled", "stelleri");
                interface.capabilitiesSupported
                    = leafList(*capabilityState, "supported", "stelleri");
            }
            if (auto statistics = yang::child(node, "statistics", "ietf-interfaces")) {
                interface.inOctets = number64(*statistics, "in-octets", "ietf-interfaces");
                interface.outOctets = number64(*statistics, "out-octets", "ietf-interfaces");
                interface.inPackets
                    = number64(*statistics, "in-unicast-pkts", "ietf-interfaces");
                interface.outPackets
                    = number64(*statistics, "out-unicast-pkts", "ietf-interfaces");
                interface.inMulticast
                    = number64(*statistics, "in-multicast-pkts", "ietf-interfaces");
                interface.outMulticast
                    = number64(*statistics, "out-multicast-pkts", "ietf-interfaces");
                interface.inErrors = number64(*statistics, "in-errors", "ietf-interfaces");
                interface.outErrors = number64(*statistics, "out-errors", "ietf-interfaces");
                interface.inDrops = number64(*statistics, "in-discards", "ietf-interfaces");
                interface.outDrops = number64(*statistics, "out-discards", "ietf-interfaces");
            }
            const auto managed = yang::value(node, "managed", "stelleri");
            interface.managed = !managed || *managed != "false";
            for (const auto* family : {"ipv4", "ipv6"}) {
                auto addresses = yang::child(node, family, "ietf-ip");
                if (!addresses) {
                    continue;
                }
                for (auto address : yang::children(*addresses, "address", "ietf-ip")) {
                    auto ip = yang::value(address, "ip", "ietf-ip");
                    if (!ip) {
                        continue;
                    }
                    const auto prefix = yang::value(address, "prefix-length", "ietf-ip");
                    interface.addresses.push_back(
                        prefix ? *ip + "/" + *prefix : *ip);
                }
            }
            if (!interface.name.empty()) {
                result.push_back(std::move(interface));
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read interfaces", exception));
    }
}

Result<std::vector<Route>> NetconfSession::routes()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        std::vector<Route> result;
        if (!data) {
            return result;
        }
        auto routes = findTopLevel(*data, "kernel-routes", "stelleri");
        if (!routes) {
            return result;
        }
        for (auto node : yang::children(*routes, "route", "stelleri")) {
            Route route;
            route.fib = number(node, "fib", "stelleri");
            route.family = leaf(node, "family", "stelleri");
            route.destination = leaf(node, "destination", "stelleri");
            route.prefixLength = static_cast<std::uint8_t>(number(node, "prefix-length", "stelleri"));
            route.gateway = leaf(node, "gateway", "stelleri");
            route.interface = leaf(node, "interface", "stelleri");
            route.flags = number(node, "flags", "stelleri");
            result.push_back(std::move(route));
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read routes", exception));
    }
}

Result<std::vector<NetworkInstance>> NetconfSession::networkInstances()
{
    try {
        auto data = session_->get();
        std::vector<NetworkInstance> result;
        if (!data) {
            return result;
        }
        auto instances = findTopLevel(*data, "network-instances", "ietf-network-instance");
        if (!instances) {
            return result;
        }
        for (auto node : yang::children(*instances, "network-instance", "ietf-network-instance")) {
            NetworkInstance instance;
            instance.name = leaf(node, "name", "ietf-network-instance");
            instance.fib = number(node, "fib", "stelleri");
            if (!instance.name.empty()) {
                result.push_back(std::move(instance));
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read network instances", exception));
    }
}

Result<std::vector<Neighbor>> NetconfSession::neighbors()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        std::vector<Neighbor> result;
        if (!data) {
            return result;
        }
        auto ifaces = findTopLevel(*data, "interfaces", "ietf-interfaces");
        if (!ifaces) {
            return result;
        }
        for (auto iface : yang::children(*ifaces, "interface", "ietf-interfaces")) {
            const auto ifName = leaf(iface, "name", "ietf-interfaces");
            for (const auto* family : {"ipv4", "ipv6"}) {
                auto ip = yang::child(iface, family, "ietf-ip");
                if (!ip) continue;
                for (auto node : yang::children(*ip, "neighbor", "ietf-ip")) {
                    Neighbor n;
                    n.interface = ifName;
                    n.family = family;
                    n.ip = leaf(node, "ip", "ietf-ip");
                    n.linkLayerAddress = leaf(node, "link-layer-address", "ietf-ip");
                    if (!n.ip.empty()) {
                        result.push_back(std::move(n));
                    }
                }
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read neighbors", exception));
    }
}

Result<std::vector<Acl>> NetconfSession::acls()
{
    try {
        auto data = session_->get();
        std::vector<Acl> result;
        if (!data) {
            return result;
        }
        auto aclsNode = findTopLevel(*data, "acls", "ietf-access-control-list");
        if (!aclsNode) {
            return result;
        }
        for (auto node : yang::children(*aclsNode, "acl", "ietf-access-control-list")) {
            Acl acl;
            acl.name = leaf(node, "name", "ietf-access-control-list");
            acl.type = leaf(node, "type", "ietf-access-control-list");
            const auto setText = leaf(node, "ipfw-set", "stelleri");
            if (!setText.empty()) {
                acl.ipfwSet = static_cast<std::uint16_t>(std::strtoul(setText.c_str(), nullptr, 10));
            }
            if (auto aces = yang::child(node, "aces", "ietf-access-control-list")) {
                for (auto ace : yang::children(*aces, "ace", "ietf-access-control-list")) {
                    auto aceName = leaf(ace, "name", "ietf-access-control-list");
                    if (!aceName.empty()) {
                        acl.aces.push_back(std::move(aceName));
                    }
                }
            }
            if (!acl.name.empty()) {
                result.push_back(std::move(acl));
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read ACLs", exception));
    }
}

Result<LldpState> NetconfSession::lldpState()
{
    try {
        // The reply is a libyang data tree (parsed by libnetconf2-cpp from
        // the server's serialization); read leaves off the nodes. Never
        // build or parse XML text here.
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        LldpState result;
        if (!data) {
            return result;
        }
        auto lldp = findTopLevel(*data, "lldp", "openconfig-lldp");
        if (!lldp) {
            return result;
        }
        result.available = true;
        if (auto state = yang::child(*lldp, "state", "openconfig-lldp")) {
            if (auto enabled = yang::boolean(*state, "enabled", "openconfig-lldp")) {
                result.enabled = *enabled;
            }
            result.helloTimer = number(*state, "hello-timer", "openconfig-lldp");
            result.ttl = number(*state, "ttl", "openconfig-lldp");
            result.systemName = leaf(*state, "system-name", "openconfig-lldp");
            result.systemDescription = leaf(*state, "system-description", "openconfig-lldp");
        }
        if (auto interfaces = yang::child(*lldp, "interfaces", "openconfig-lldp")) {
            for (auto node : yang::children(*interfaces, "interface", "openconfig-lldp")) {
                LldpInterfaceState interface;
                interface.name = leaf(node, "name", "openconfig-lldp");
                if (auto state = yang::child(node, "state", "openconfig-lldp")) {
                    if (auto enabled = yang::boolean(*state, "enabled", "openconfig-lldp")) {
                        interface.enabled = *enabled;
                    }
                }
                if (!interface.name.empty()) {
                    result.interfaces.push_back(std::move(interface));
                }
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read LLDP state", exception));
    }
}

Result<std::vector<LldpNeighbor>> NetconfSession::lldpNeighbors()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        std::vector<LldpNeighbor> result;
        if (!data) {
            return result;
        }
        auto lldp = findTopLevel(*data, "lldp", "openconfig-lldp");
        if (!lldp) {
            return result;
        }
        auto interfaces = yang::child(*lldp, "interfaces", "openconfig-lldp");
        if (!interfaces) {
            return result;
        }
        for (auto iface : yang::children(*interfaces, "interface", "openconfig-lldp")) {
            const auto ifName = leaf(iface, "name", "openconfig-lldp");
            auto neighbors = yang::child(iface, "neighbors", "openconfig-lldp");
            if (!neighbors) {
                continue;
            }
            for (auto node : yang::children(*neighbors, "neighbor", "openconfig-lldp")) {
                LldpNeighbor n;
                n.interface = ifName;
                n.id = leaf(node, "id", "openconfig-lldp");
                if (auto state = yang::child(node, "state", "openconfig-lldp")) {
                    if (n.id.empty()) n.id = leaf(*state, "id", "openconfig-lldp");
                    n.portId = leaf(*state, "port-id", "openconfig-lldp");
                    n.portDescription = leaf(*state, "port-description", "openconfig-lldp");
                    n.chassisId = leaf(*state, "chassis-id", "openconfig-lldp");
                    n.systemName = leaf(*state, "system-name", "openconfig-lldp");
                    n.systemDescription = leaf(*state, "system-description", "openconfig-lldp");
                    n.ttl = number(*state, "ttl", "openconfig-lldp");
                    n.age = number(*state, "age", "openconfig-lldp");
                }
                if (!n.id.empty() || !n.systemName.empty()) {
                    result.push_back(std::move(n));
                }
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read LLDP neighbors", exception));
    }
}

Result<std::vector<ConfigEntry>> NetconfSession::runningConfig()
{
    try {
        auto data = session_->get();
        std::vector<ConfigEntry> result;
        if (!data) {
            return result;
        }
        // childrenDfs() walks one subtree only (it stops before following
        // top-level siblings), so iterate every top-level tree explicitly.
        for (auto top : data->siblings()) {
            for (auto node : top.childrenDfs()) {
                if (!node.isTerm()) {
                    continue;
                }
                result.push_back(ConfigEntry{node.path(), node.asTerm().valueStr()});
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read the running configuration", exception));
    }
}

Result<std::string> NetconfSession::runningConfigXml()
{
    try {
        auto data = session_->get();
        if (!data) {
            return std::string{};
        }
        return data->printStr(libyang::DataFormat::XML,
                   libyang::PrintFlags::Siblings | libyang::PrintFlags::WithDefaultsAll)
            .value_or(std::string{});
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read the running configuration", exception));
    }
}

Result<> NetconfSession::applyEditForest(const std::vector<libyang::DataNode>& trees)
{
    try {
        // libnetconf2 takes the edit as serialized data; libyang produces
        // the bytes from the trees built by the callers.
        std::string serialized;
        for (const auto& tree : trees) {
            // EmptyContainers: explicitly created empty containers (e.g. a
            // vrf-root mount point) must survive serialization to the edit.
            auto one = tree.printStr(libyang::DataFormat::XML,
                libyang::PrintFlags::Siblings | libyang::PrintFlags::EmptyContainers);
            if (!one) {
                return fail("cannot serialize the edit");
            }
            if (!serialized.empty()) {
                serialized += "\n";
            }
            serialized += *one;
        }
        session_->editConfig(libnetconf::Datastore::Candidate,
            libnetconf::EditDefaultOp::Merge, libnetconf::EditTestOpt::TestSet,
            libnetconf::EditErrorOpt::Stop, serialized);
        session_->commit();
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot apply the configuration", exception));
    }
}

Result<> NetconfSession::applyInterfaceEdits(const std::vector<InterfaceEdit>& edits)
{
    if (edits.empty()) {
        return {};
    }
    // The type leaf is mandatory, so the interfaces are looked up first.
    auto known = interfaces();
    if (!known) {
        return std::unexpected(known.error());
    }
    const auto typeOf = [&known](const std::string& name) -> std::string {
        for (const auto& interface : *known) {
            if (interface.name == name && !interface.type.empty()) {
                return interface.type;
            }
        }
        return "iana-if-type:ethernetCsmacd";
    };

    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    for (const auto& edit : edits) {
        const std::string base = "/ietf-interfaces:interfaces/interface[name='"
            + edit.name + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, base + "/name", edit.name, true); !res) {
                return res;
            }
            continue;
        }
        // Type precedence: explicit edit type, then the type matching an
        // explicit clone driver, then the existing interface's type.
        std::string desiredType;
        if (edit.type) {
            desiredType = edit.type->find(':') != std::string::npos
                ? *edit.type
                : "iana-if-type:" + *edit.type;
        } else if (edit.cloneType == "vlan") {
            desiredType = "iana-if-type:l2vlan";
        } else if (edit.cloneType == "bridge") {
            desiredType = "iana-if-type:bridge";
        } else if (edit.cloneType == "lagg") {
            desiredType = "iana-if-type:ieee8023adLag";
        } else {
            desiredType = typeOf(edit.name);
        }
        if (auto res = setLeaf(ctx, forest, base + "/type", desiredType); !res) {
            return res;
        }
        if (edit.description) {
            if (auto res = setLeaf(ctx, forest, base + "/description", *edit.description); !res) {
                return res;
            }
        }
        if (edit.enabled) {
            if (auto res = setLeaf(ctx, forest, base + "/enabled",
                    *edit.enabled ? "true" : "false");
                !res) {
                return res;
            }
        }
        if (edit.mtu) {
            // MTU is an ietf-ip leaf (ipv4 mtu is uint16), not ietf-interfaces.
            if (*edit.mtu > 65535) {
                return fail("mtu out of range for ietf-ip ipv4 (0..65535)");
            }
            if (auto res = setLeaf(ctx, forest, base + "/ietf-ip:ipv4/mtu",
                    std::to_string(*edit.mtu)); !res) {
                return res;
            }
        }
        if (edit.media) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri:media", *edit.media); !res) {
                return res;
            }
        }
        for (const auto& option : edit.mediaOptions) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri:media-options", option); !res) {
                return res;
            }
        }
        for (const auto& capability : edit.capabilities) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri:capabilities", capability); !res) {
                return res;
            }
        }
        if (edit.networkInstance) {
            if (auto res = setLeaf(ctx, forest, base + "/ietf-network-instance:bind-ni-name",
                    *edit.networkInstance); !res) {
                return res;
            }
        }
        if (edit.managed) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri:managed",
                    *edit.managed ? "true" : "false"); !res) {
                return res;
            }
        }
        if (edit.cloneType) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri:clone-type",
                    *edit.cloneType); !res) {
                return res;
            }
            if (*edit.cloneType == "vlan") {
                if (!edit.parentInterface || !edit.vlanId) {
                    return fail("vlan clone requires parent-interface and vlan-id");
                }
                if (*edit.vlanId < 1 || *edit.vlanId > 4094) {
                    return fail("vlan-id out of range (1..4094)");
                }
                if (auto res = setLeaf(ctx, forest, base + "/stelleri:parent-interface",
                        *edit.parentInterface); !res) {
                    return res;
                }
                if (auto res = setLeaf(ctx, forest, base + "/stelleri:vlan-id",
                        std::to_string(*edit.vlanId)); !res) {
                    return res;
                }
            }
        } else if (edit.parentInterface || edit.vlanId) {
            return fail("parent-interface/vlan-id require clone-type vlan");
        }
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest);
}

Result<> NetconfSession::applyAddressEdits(const std::vector<AddressEdit>& edits)
{
    if (edits.empty()) {
        return {};
    }
    // The interface type leaf is mandatory, so look it up first (as in
    // applyInterfaceEdits) when creating a new interface entry.
    auto known = interfaces();
    if (!known) {
        return std::unexpected(known.error());
    }
    const auto typeOf = [&known](const std::string& name) -> std::string {
        for (const auto& interface : *known) {
            if (interface.name == name && !interface.type.empty()) {
                return interface.type;
            }
        }
        return "iana-if-type:ethernetCsmacd";
    };

    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    for (const auto& edit : edits) {
        if (edit.interface.empty() || edit.ip.empty()
            || (edit.family != "ipv4" && edit.family != "ipv6")) {
            return fail("address edit requires interface, ip, and family ipv4/ipv6");
        }
        const std::string base = "/ietf-interfaces:interfaces/interface[name='"
            + edit.interface + "']";
        const std::string addrBase = base + "/ietf-ip:" + edit.family
            + "/address[ip='" + edit.ip + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, addrBase + "/ip", edit.ip, true); !res) {
                return res;
            }
            continue;
        }
        if (edit.family == "ipv4" && edit.prefixLength > 32) {
            return fail("ipv4 prefix-length out of range (0..32)");
        }
        if (edit.family == "ipv6" && edit.prefixLength > 128) {
            return fail("ipv6 prefix-length out of range (0..128)");
        }
        if (auto res = setLeaf(ctx, forest, base + "/type", typeOf(edit.interface)); !res) {
            return res;
        }
        if (auto res = setLeaf(ctx, forest, addrBase + "/ip", edit.ip); !res) {
            return res;
        }
        if (auto res = setLeaf(ctx, forest, addrBase + "/prefix-length",
                std::to_string(edit.prefixLength)); !res) {
            return res;
        }
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest);
}

Result<> NetconfSession::applyStaticRouteEdits(const std::vector<StaticRouteEdit>& edits)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    for (const auto& edit : edits) {
        if (edit.protocolName.empty() || edit.destinationPrefix.empty()
            || (edit.family != "ipv4" && edit.family != "ipv6")) {
            return fail("static route edit requires protocol name, destination-prefix, and family ipv4/ipv6");
        }
        const std::string familyModule = edit.family == "ipv4"
            ? "ietf-ipv4-unicast-routing"
            : "ietf-ipv6-unicast-routing";
        const std::string protoBase =
            "/ietf-routing:routing/control-plane-protocols/control-plane-protocol"
            "[type='ietf-routing:static'][name='" + edit.protocolName + "']";
        const std::string routeBase = protoBase + "/static-routes/"
            + familyModule + ":" + edit.family
            + "/route[destination-prefix='" + edit.destinationPrefix + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, routeBase + "/destination-prefix",
                    edit.destinationPrefix, true); !res) {
                return res;
            }
            continue;
        }
        if (auto res = setLeaf(ctx, forest, protoBase + "/type", "ietf-routing:static"); !res) {
            return res;
        }
        if (auto res = setLeaf(ctx, forest, protoBase + "/name", edit.protocolName); !res) {
            return res;
        }
        if (auto res = setLeaf(ctx, forest, routeBase + "/destination-prefix",
                edit.destinationPrefix); !res) {
            return res;
        }
        if (edit.specialNextHop) {
            if (*edit.specialNextHop != "blackhole" && *edit.specialNextHop != "unreachable"
                && *edit.specialNextHop != "prohibit") {
                return fail("unsupported special-next-hop '" + *edit.specialNextHop + "'");
            }
            if (auto res = setLeaf(ctx, forest, routeBase + "/next-hop/special-next-hop",
                    *edit.specialNextHop); !res) {
                return res;
            }
            continue;
        }
        if (!edit.gateway && !edit.outgoingInterface) {
            return fail("static route edit requires a next-hop or special-next-hop");
        }
        if (edit.gateway) {
            if (auto res = setLeaf(ctx, forest, routeBase + "/next-hop/next-hop-address",
                    *edit.gateway); !res) {
                return res;
            }
        }
        if (edit.outgoingInterface) {
            if (auto res = setLeaf(ctx, forest,
                    routeBase + "/next-hop/ietf-routing:outgoing-interface",
                    *edit.outgoingInterface); !res) {
                return res;
            }
        }
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest);
}

Result<> NetconfSession::applyNetworkInstanceEdits(const std::vector<NetworkInstanceEdit>& edits)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    for (const auto& edit : edits) {
        if (edit.name.empty()) {
            return fail("network-instance edit requires a name");
        }
        const std::string base = "/ietf-network-instance:network-instances/network-instance[name='"
            + edit.name + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, base + "/name", edit.name, true); !res) {
                return res;
            }
            continue;
        }
        std::string container;
        if (edit.rootType == "fib-root") {
            container = base + "/stelleri:fib-root";
        } else if (edit.rootType == "vrf-root" || edit.rootType == "vsi-root"
            || edit.rootType == "vv-root") {
            container = base + "/ietf-network-instance:" + edit.rootType;
        } else {
            return fail("unsupported network-instance root-type '" + edit.rootType + "'");
        }
        if (auto res = setLeaf(ctx, forest, base + "/name", edit.name); !res) {
            return res;
        }
        // The name leaf created the entry/tree; now create the (empty)
        // root-case presence container below it.
        bool created = false;
        for (auto& tree : forest) {
            if (topLevelOf(tree.path()) == topLevelOf(base + "/name")) {
                created = tree.newPath(container).has_value();
                break;
            }
        }
        if (!created) {
            return fail("cannot create root-type container for network instance " + edit.name);
        }
        if (edit.fib) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri:fib",
                    std::to_string(*edit.fib)); !res) {
                return res;
            }
        }
        if (edit.firewallSet) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri:firewall-set",
                    std::to_string(*edit.firewallSet)); !res) {
                return res;
            }
        }
        if (edit.enabled) {
            if (auto res = setLeaf(ctx, forest, base + "/enabled",
                    *edit.enabled ? "true" : "false"); !res) {
                return res;
            }
        }
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest);
}

Result<> NetconfSession::applyLldpEdits(const std::vector<LldpEdit>& edits)
{
    if (edits.empty()) {
        return {};
    }
    // Interface edits reference an openconfig-interfaces entry (the LLDP
    // interface name is a leafref into it), so the interfaces are looked up
    // for their types first, like in applyInterfaceEdits.
    std::vector<Interface> known;
    for (const auto& edit : edits) {
        if (edit.interfaceName) {
            auto interfaces = NetconfSession::interfaces();
            if (!interfaces) {
                return std::unexpected(interfaces.error());
            }
            known = std::move(*interfaces);
            break;
        }
    }
    const auto typeOf = [&known](const std::string& name) -> std::string {
        for (const auto& interface : known) {
            if (interface.name == name && !interface.type.empty()) {
                return interface.type;
            }
        }
        return "iana-if-type:ethernetCsmacd";
    };

    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    const std::string globalBase = "/openconfig-lldp:lldp/config";
    for (const auto& edit : edits) {
        if (edit.interfaceName) {
            const auto& name = *edit.interfaceName;
            const std::string base = "/openconfig-lldp:lldp/interfaces/interface[name='"
                + name + "']/config";
            if (auto res = setLeaf(ctx, forest, base + "/name", name); !res) {
                return res;
            }
            if (edit.interfaceEnabled) {
                if (auto res = setLeaf(ctx, forest, base + "/enabled",
                        *edit.interfaceEnabled ? "true" : "false", edit.remove);
                    !res) {
                    return res;
                }
            }
            const std::string ocBase = "/openconfig-interfaces:interfaces/interface[name='"
                + name + "']/config";
            if (auto res = setLeaf(ctx, forest, ocBase + "/name", name); !res) {
                return res;
            }
            if (auto res = setLeaf(ctx, forest, ocBase + "/type", typeOf(name)); !res) {
                return res;
            }
            continue;
        }
        if (edit.enabled) {
            if (auto res = setLeaf(ctx, forest, globalBase + "/enabled",
                    *edit.enabled ? "true" : "false", edit.remove);
                !res) {
                return res;
            }
        }
        if (edit.systemName) {
            if (auto res = setLeaf(ctx, forest, globalBase + "/system-name",
                    *edit.systemName, edit.remove);
                !res) {
                return res;
            }
        }
        if (edit.systemDescription) {
            if (auto res = setLeaf(ctx, forest, globalBase + "/system-description",
                    *edit.systemDescription, edit.remove);
                !res) {
                return res;
            }
        }
        if (edit.helloTimer) {
            if (auto res = setLeaf(ctx, forest, globalBase + "/hello-timer",
                    std::to_string(*edit.helloTimer), edit.remove);
                !res) {
                return res;
            }
        }
        if (edit.ttl) {
            if (auto res = setLeaf(ctx, forest, globalBase + "/ttl",
                    std::to_string(*edit.ttl), edit.remove);
                !res) {
                return res;
            }
        }
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest);
}

Result<> NetconfSession::applyNeighborEdits(const std::vector<NeighborEdit>& edits)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    for (const auto& edit : edits) {
        if (edit.interface.empty() || edit.ip.empty() || (edit.family != "ipv4" && edit.family != "ipv6")) {
            return fail("neighbor edit requires interface, ip, and family ipv4/ipv6");
        }
        const std::string base = "/ietf-interfaces:interfaces/interface[name='"
            + edit.interface + "']/ietf-ip:" + edit.family + "/neighbor[ip='" + edit.ip + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, base + "/ip", edit.ip, true); !res) {
                return res;
            }
            continue;
        }
        if (auto res = setLeaf(ctx, forest, base + "/ip", edit.ip); !res) {
            return res;
        }
        if (edit.linkLayerAddress) {
            if (auto res = setLeaf(ctx, forest, base + "/link-layer-address", *edit.linkLayerAddress); !res) {
                return res;
            }
        }
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest);
}

Result<> NetconfSession::applyAclEdits(const std::vector<AclEdit>& edits)
{
    if (edits.empty()) {
        return {};
    }
    auto qualified = [](const std::string& value, const char* module) {
        return value.find(':') != std::string::npos
            ? value
            : std::string(module) + ":" + value;
    };
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    for (const auto& edit : edits) {
        if (edit.name.empty()) {
            return fail("ACL edit requires a name");
        }
        const std::string base = "/ietf-access-control-list:acls/acl[name='"
            + edit.name + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, base + "/name", edit.name, true); !res) {
                return res;
            }
            continue;
        }
        if (auto res = setLeaf(ctx, forest, base + "/name", edit.name); !res) {
            return res;
        }
        if (edit.type) {
            if (auto res = setLeaf(ctx, forest, base + "/type",
                    qualified(*edit.type, "ietf-access-control-list")); !res) {
                return res;
            }
        }
        if (edit.ipfwSet) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri:ipfw-set",
                    std::to_string(*edit.ipfwSet)); !res) {
                return res;
            }
        }
        for (const auto& ace : edit.aces) {
            if (ace.name.empty() || (ace.family != "ipv4" && ace.family != "ipv6")) {
                return fail("ACE edit requires a name and family ipv4/ipv6");
            }
            const std::string aceBase = base + "/aces/ace[name='" + ace.name + "']";
            if (auto res = setLeaf(ctx, forest, aceBase + "/name", ace.name); !res) {
                return res;
            }
            const std::string matchBase = aceBase + "/matches/" + ace.family;
            if (ace.protocol) {
                if (auto res = setLeaf(ctx, forest, matchBase + "/protocol",
                        std::to_string(*ace.protocol)); !res) {
                    return res;
                }
            }
            if (ace.sourceNetwork) {
                if (auto res = setLeaf(ctx, forest,
                        matchBase + "/source-" + ace.family + "-network",
                        *ace.sourceNetwork); !res) {
                    return res;
                }
            }
            if (ace.destinationNetwork) {
                if (auto res = setLeaf(ctx, forest,
                        matchBase + "/destination-" + ace.family + "-network",
                        *ace.destinationNetwork); !res) {
                    return res;
                }
            }
            if (ace.forwarding) {
                if (*ace.forwarding != "accept" && *ace.forwarding != "drop"
                    && *ace.forwarding != "reject") {
                    return fail("unsupported forwarding action '" + *ace.forwarding + "'");
                }
                if (auto res = setLeaf(ctx, forest, aceBase + "/actions/forwarding",
                        qualified(*ace.forwarding, "ietf-access-control-list")); !res) {
                    return res;
                }
            }
        }
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest);
}

Result<> NetconfSession::copyConfig(const std::string& source, const std::string& target)
{
    const auto map = [](const std::string& name) -> std::optional<libnetconf::Datastore> {
        if (name == "running") {
            return libnetconf::Datastore::Running;
        }
        if (name == "candidate") {
            return libnetconf::Datastore::Candidate;
        }
        if (name == "startup") {
            return libnetconf::Datastore::Startup;
        }
        return std::nullopt;
    };
    const auto src = map(source);
    const auto dst = map(target);
    if (!src || !dst) {
        return fail("unknown datastore name");
    }
    try {
        session_->copyConfig(*src, *dst);
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot copy config", exception));
    }
}

Result<> NetconfSession::discard()
{
    try {
        session_->discard();
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot discard the candidate configuration", exception));
    }
}

} // namespace stelleri::client
