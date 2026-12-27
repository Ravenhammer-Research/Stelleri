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
        // Preload the modules the client builds RPC/edit trees for, with
        // the features it uses, before any data tree exists (implementing
        // a module afterwards invalidates schema pointers). Best-effort:
        // an older yang directory without a module still connects, and
        // the operation that needs the module reports it missing.
        const struct {
            const char* name;
            std::vector<std::string> features;
        } preload[] = {
            {"ietf-subscribed-notifications", {"encode-xml", "replay", "subtree", "xpath"}},
            {"ietf-yang-push", {"on-change"}},
            {"stelleri-interfaces", {}},
            {"stelleri-routing", {}},
            {"stelleri-network-instance", {}},
            {"stelleri-ipfw", {"ipfw-nat", "ipfw-dummynet"}},
            {"stelleri-if-type", {}},
            {"stelleri-sctp-server", {"sctp-listen"}},
        };
        for (const auto& module : preload) {
            try {
                context->loadModule(module.name, std::nullopt, module.features);
                if (auto loaded = context->getModuleLatest(module.name);
                    loaded && !loaded->implemented()) {
                    loaded->setImplemented();
                }
            } catch (const std::exception&) {
                // Reported by the operation that needs the module.
            }
        }
    }
    return context;
}

std::string currentUsername()
{
    passwd* pw = ::getpwuid(::geteuid());
    return pw != nullptr ? pw->pw_name : "";
}


std::string anyLeaf(const libyang::DataNode& parent, std::string_view name)
{
    return yang::value(parent, name).value_or("");
}

std::vector<ConfigEntry> flattenEntries(const libyang::DataNode& node)
{
    std::vector<ConfigEntry> entries;
    if (node.isTerm()) {
        entries.push_back(ConfigEntry{node.path(), node.asTerm().valueStr()});
    }
    for (auto child : node.childrenDfs()) {
        if (child.isTerm() && child.path() != node.path()) {
            entries.push_back(ConfigEntry{child.path(), child.asTerm().valueStr()});
        }
    }
    return entries;
}

std::string qualifyIdentity(const std::string& value, const char* module)
{
    return value.find(':') != std::string::npos ? value
                                                : std::string(module) + ":" + value;
}

} // namespace

std::vector<Route> parseRoutes(const libyang::DataNode& data)
{
    std::vector<Route> result;
    // Walk every top-level tree: RIBs live under the global
    // /ietf-routing:routing and, for mounted instances, below
    // /ietf-network-instance:network-instances/network-instance/<root>.
    for (auto top : data.siblings()) {
        for (auto node : top.childrenDfs()) {
            if (node.schema().name() != "rib"
                || node.schema().module().name() != "ietf-routing") {
                continue;
            }
            auto parent = node.parent();
            if (!parent || parent->schema().name() != "ribs") {
                continue;
            }
            std::string instanceName;
            std::uint32_t instanceFib = 0;
            for (auto ancestor = node.parent(); ancestor; ancestor = ancestor->parent()) {
                if (ancestor->schema().name() == "network-instance"
                    && ancestor->schema().module().name() == "ietf-network-instance") {
                    instanceName = leaf(*ancestor, "name", "ietf-network-instance");
                    instanceFib = number(*ancestor, "fib", "stelleri-network-instance");
                    break;
                }
            }
            const std::string ribName = leaf(node, "name", "ietf-routing");
            const std::string addressFamily = leaf(node, "address-family", "ietf-routing");
            const auto ribFib = yang::value(node, "fib", "stelleri-routing");
            auto routes = yang::child(node, "routes", "ietf-routing");
            if (!routes) {
                continue;
            }
            for (auto entry : yang::children(*routes, "route", "ietf-routing")) {
                Route route;
                route.rib = ribName;
                route.addressFamily = addressFamily;
                route.networkInstance = instanceName;
                route.fib = ribFib
                    ? static_cast<std::uint32_t>(std::strtoul(ribFib->c_str(), nullptr, 10))
                    : instanceFib;
                route.destinationPrefix = anyLeaf(entry, "destination-prefix");
                const auto slash = route.destinationPrefix.rfind('/');
                if (slash != std::string::npos) {
                    route.destination = route.destinationPrefix.substr(0, slash);
                    route.prefixLength = static_cast<std::uint8_t>(
                        std::strtoul(route.destinationPrefix.c_str() + slash + 1, nullptr, 10));
                } else {
                    route.destination = route.destinationPrefix;
                    route.prefixLength
                        = route.destination.find(':') != std::string::npos ? 128 : 32;
                    if (!route.destination.empty()) {
                        route.destinationPrefix = route.destination + "/"
                            + std::to_string(route.prefixLength);
                    }
                }
                if (addressFamily.find("ipv6") != std::string::npos
                    || route.destination.find(':') != std::string::npos) {
                    route.family = "ipv6";
                } else if (!route.destination.empty()) {
                    route.family = "ipv4";
                }
                route.sourceProtocol = leaf(entry, "source-protocol", "ietf-routing");
                if (auto preference = yang::value(entry, "route-preference", "ietf-routing")) {
                    route.routePreference = static_cast<std::uint32_t>(
                        std::strtoul(preference->c_str(), nullptr, 10));
                }
                route.flags = number(entry, "flags", "stelleri-routing");
                if (auto nextHop = yang::child(entry, "next-hop", "ietf-routing")) {
                    route.specialNextHop = leaf(*nextHop, "special-next-hop", "ietf-routing");
                    const std::string address = anyLeaf(*nextHop, "next-hop-address");
                    const std::string outgoing
                        = leaf(*nextHop, "outgoing-interface", "ietf-routing");
                    if (!address.empty()) {
                        route.gateway = address;
                        route.nextHops.push_back(address);
                    }
                    if (!outgoing.empty()) {
                        route.interface = outgoing;
                        route.nextHops.push_back(outgoing);
                    }
                    if (auto list = yang::child(*nextHop, "next-hop-list", "ietf-routing")) {
                        for (auto hop : yang::children(*list, "next-hop", "ietf-routing")) {
                            std::string hopAddress = anyLeaf(hop, "address");
                            if (hopAddress.empty()) {
                                hopAddress = anyLeaf(hop, "next-hop-address");
                            }
                            const std::string hopInterface
                                = leaf(hop, "outgoing-interface", "ietf-routing");
                            if (!hopAddress.empty()) {
                                if (route.gateway.empty()) {
                                    route.gateway = hopAddress;
                                }
                                route.nextHops.push_back(hopAddress);
                            }
                            if (!hopInterface.empty()) {
                                if (route.interface.empty()) {
                                    route.interface = hopInterface;
                                }
                                route.nextHops.push_back(hopInterface);
                            }
                        }
                    }
                }
                if (route.destination.empty()) {
                    continue;
                }
                bool duplicate = false;
                for (const auto& seen : result) {
                    if (seen.networkInstance == route.networkInstance
                        && seen.rib == route.rib
                        && seen.destinationPrefix == route.destinationPrefix
                        && seen.gateway == route.gateway
                        && seen.interface == route.interface
                        && seen.specialNextHop == route.specialNextHop) {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate) {
                    result.push_back(std::move(route));
                }
            }
        }
    }
    return result;
}

std::vector<NetworkInstance> parseNetworkInstances(const libyang::DataNode& data)
{
    std::vector<NetworkInstance> result;
    auto instances = findTopLevel(data, "network-instances", "ietf-network-instance");
    if (!instances) {
        return result;
    }
    for (auto node : yang::children(*instances, "network-instance", "ietf-network-instance")) {
        NetworkInstance instance;
        instance.name = leaf(node, "name", "ietf-network-instance");
        instance.fib = number(node, "fib", "stelleri-network-instance");
        instance.description = leaf(node, "description", "ietf-network-instance");
        if (auto enabled = yang::boolean(node, "enabled", "ietf-network-instance")) {
            instance.enabled = *enabled;
        }
        if (auto set = yang::value(node, "firewall-set", "stelleri-ipfw")) {
            instance.firewallSet
                = static_cast<std::uint16_t>(std::strtoul(set->c_str(), nullptr, 10));
        }
        for (const auto* root : {"fib-root", "vrf-root", "vsi-root", "vv-root"}) {
            for (auto child : node.immediateChildren()) {
                if (child.schema().name() == root) {
                    instance.rootType = root;
                }
            }
        }
        if (!instance.name.empty()) {
            result.push_back(std::move(instance));
        }
    }
    return result;
}

NetconfSession::NetconfSession(std::unique_ptr<libnetconf::client::Session> session,
    std::optional<libyang::Context> context, nc_session* rawSession)
    : context_(std::move(context))
    , session_(std::move(session))
    , rawSession_(rawSession)
{
}

NetconfSession::~NetconfSession() = default;

NetconfSession::NetconfSession(NetconfSession&& other) noexcept
    : context_(std::move(other.context_))
    , session_(std::move(other.session_))
    , rawSession_(other.rawSession_)
    , pendingNotifications_(std::move(other.pendingNotifications_))
{
    other.rawSession_ = nullptr;
}

NetconfSession& NetconfSession::operator=(NetconfSession&& other) noexcept
{
    if (this != &other) {
        session_ = std::move(other.session_);
        context_ = std::move(other.context_);
        rawSession_ = other.rawSession_;
        other.rawSession_ = nullptr;
        pendingNotifications_ = std::move(other.pendingNotifications_);
    }
    return *this;
}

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
        nc_session* raw = nc_connect_unix(path.c_str(),
            context ? retrieveContext(*context) : nullptr);
        ly_log_options(previousLogOptions);
        if (!raw) {
            return fail("cannot connect to NETCONF socket '" + path + "'");
        }
        auto session = std::make_unique<libnetconf::client::Session>(raw);
        return NetconfSession(std::move(session), std::move(context), raw);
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
        if (host.empty() || portText.empty()
            || portText.find_first_not_of("0123456789") != std::string::npos) {
            return fail("invalid port in '" + target + "'");
        }
        const auto port = std::stoul(portText);
        if (port == 0 || port > 65535) {
            return fail("invalid port in '" + target + "'");
        }
        return std::pair{host, static_cast<std::uint16_t>(port)};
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
    if (portText.find_first_not_of("0123456789") != std::string::npos) {
        return fail("invalid port in '" + target + "'");
    }
    const auto port = std::stoul(portText);
    if (port == 0 || port > 65535) {
        return fail("invalid port in '" + target + "'");
    }
    return std::pair{host, static_cast<std::uint16_t>(port)};
}

Result<NetconfSession> NetconfSession::connectSctpDtls(const DtlsSctpOptions& options)
{
    // Plain SCTP does not exist and SSH never will: refuse to connect
    // without DTLS certificate material instead of falling back.
    if (options.host.empty() || options.port == 0) {
        return fail("DTLS/SCTP connect requires a host and a nonzero port");
    }
    for (const auto& [label, path] : {std::pair{"certificate", options.certPath},
             std::pair{"key", options.keyPath}, std::pair{"CA", options.caPath}}) {
        if (path.empty()) {
            return fail(std::string("DTLS/SCTP connect requires a ") + label
                + " path (plain SCTP is not supported)");
        }
        if (!std::filesystem::exists(path)) {
            return fail(std::string("DTLS/SCTP ") + label + " file does not exist: " + path);
        }
    }
    if (options.host.find_first_of(" \t\r\n") != std::string::npos) {
        return fail("DTLS/SCTP host must be a hostname or IP address naming "
                    "the server certificate");
    }
    try {
        const std::string user = options.username.empty() ? currentUsername() : options.username;
        if (user.empty() || user.size() > 64
            || user.find_first_of("\r\n") != std::string::npos) {
            return fail("DTLS/SCTP username must be 1..64 characters on one line "
                        "(the client certificate must name it)");
        }
        if (options.password.find_first_of("\r\n") != std::string::npos) {
            return fail("DTLS/SCTP password must be a single line");
        }
        auto contextResult = makeClientContext(options.yangDir);
        if (!contextResult) {
            return std::unexpected(contextResult.error());
        }
        auto context = std::move(*contextResult);

        const uint32_t previousLogOptions = ly_log_options(0);
        nc_session* raw = nc_connect_sctp_dtls(options.host.c_str(), options.port,
            options.certPath.c_str(), options.keyPath.c_str(), options.caPath.c_str(),
            user.c_str(), options.password.empty() ? nullptr : options.password.c_str(),
            context ? retrieveContext(*context) : nullptr);
        ly_log_options(previousLogOptions);
        if (!raw) {
            return fail("cannot connect over DTLS/SCTP to '" + options.host + "'");
        }
        auto session = std::make_unique<libnetconf::client::Session>(raw);
        return NetconfSession(std::move(session), std::move(context), raw);
    } catch (const std::exception& exception) {
        return std::unexpected(
            wrap("cannot connect over DTLS/SCTP to '" + options.host + "'", exception));
    }
}

Result<NetconfSession> NetconfSession::connectSctpDtls(const std::string& host, std::uint16_t port,
    const std::string& certPath, const std::string& keyPath, const std::string& caPath,
    const std::string& yangDir, const std::string& username, const std::string& password)
{
    DtlsSctpOptions options;
    options.host = host;
    options.port = port;
    options.certPath = certPath;
    options.keyPath = keyPath;
    options.caPath = caPath;
    options.yangDir = yangDir;
    options.username = username;
    options.password = password;
    return connectSctpDtls(options);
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
            interface.media = leaf(node, "media-state", "stelleri-interfaces");
            interface.networkInstance = leaf(node, "bind-ni-name", "ietf-network-instance");
            if (auto mediaState = yang::child(node, "media-state", "stelleri-interfaces")) {
                interface.media = yang::value(*mediaState, "current", "stelleri-interfaces").value_or("");
                interface.mediaActive
                    = yang::value(*mediaState, "active", "stelleri-interfaces").value_or("");
                interface.mediaSupported = leafList(*mediaState, "supported", "stelleri-interfaces");
            }
            if (auto capabilityState = yang::child(node, "capability-state", "stelleri-interfaces")) {
                interface.capabilitiesEnabled
                    = leafList(*capabilityState, "enabled", "stelleri-interfaces");
                interface.capabilitiesSupported
                    = leafList(*capabilityState, "supported", "stelleri-interfaces");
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
            const auto managed = yang::value(node, "managed", "stelleri-interfaces");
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
        if (!data) {
            return std::vector<Route>{};
        }
        return parseRoutes(*data);
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read routes", exception));
    }
}

Result<std::vector<NetworkInstance>> NetconfSession::networkInstances()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        if (!data) {
            return std::vector<NetworkInstance>{};
        }
        return parseNetworkInstances(*data);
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
            const auto setText = leaf(node, "ipfw-set", "stelleri-ipfw");
            if (!setText.empty()) {
                acl.ipfwSet = static_cast<std::uint16_t>(std::strtoul(setText.c_str(), nullptr, 10));
            }
            if (auto aces = yang::child(node, "aces", "ietf-access-control-list")) {
                for (auto ace : yang::children(*aces, "ace", "ietf-access-control-list")) {
                    auto aceName = leaf(ace, "name", "ietf-access-control-list");
                    if (aceName.empty()) {
                        continue;
                    }
                    acl.aces.push_back(aceName);
                    std::string summary = aceName;
                    std::string family = "-";
                    std::string protocol = "-";
                    std::string source = "-";
                    std::string destination = "-";
                    if (auto matches = yang::child(ace, "matches", "ietf-access-control-list")) {
                        for (const auto* fam : {"ipv4", "ipv6"}) {
                            if (auto match = yang::child(*matches, fam,
                                    "ietf-access-control-list")) {
                                family = fam;
                                protocol = leaf(*match, "protocol",
                                    "ietf-access-control-list");
                                source = leaf(*match,
                                    std::string("source-") + fam + "-network",
                                    "ietf-access-control-list");
                                destination = leaf(*match,
                                    std::string("destination-") + fam + "-network",
                                    "ietf-access-control-list");
                            }
                        }
                    }
                    std::string forwarding = "-";
                    if (auto actions = yang::child(ace, "actions", "ietf-access-control-list")) {
                        forwarding = leaf(*actions, "forwarding", "ietf-access-control-list");
                        if (forwarding.empty()) {
                            for (const auto* action : {"nat-instance", "pipe", "queue"}) {
                                if (auto value = yang::value(*actions, action, "stelleri-ipfw")) {
                                    forwarding = std::string(action) + "=" + *value;
                                }
                            }
                        }
                    }
                    summary += " " + family + " " + (protocol.empty() ? "-" : protocol) + " "
                        + (source.empty() ? "-" : source) + " "
                        + (destination.empty() ? "-" : destination) + " "
                        + (forwarding.empty() ? "-" : forwarding);
                    acl.aceSummaries.push_back(std::move(summary));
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
        // Never leave the candidate dirty after a failed edit/commit:
        // the next apply would otherwise commit these changes too.
        try {
            session_->discard();
        } catch (const std::exception&) {
            // Best effort; the original error is the one reported.
        }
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
        } else if (edit.cloneType == "epair" || edit.cloneType == "tap"
            || edit.cloneType == "tun" || edit.cloneType == "gif") {
            // FreeBSD-only kinds have stelleri-if-type identities; the
            // standard ietf-interfaces:type leaf carries them.
            desiredType = "stelleri-if-type:" + *edit.cloneType;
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
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-interfaces:media", *edit.media); !res) {
                return res;
            }
        }
        for (const auto& option : edit.mediaOptions) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-interfaces:media-options", option); !res) {
                return res;
            }
        }
        for (const auto& capability : edit.capabilities) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-interfaces:capabilities", capability); !res) {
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
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-interfaces:managed",
                    *edit.managed ? "true" : "false"); !res) {
                return res;
            }
        }
        if (edit.cloneType) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-interfaces:clone-type",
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
                if (auto res = setLeaf(ctx, forest, base + "/stelleri-interfaces:parent-interface",
                        *edit.parentInterface); !res) {
                    return res;
                }
                if (auto res = setLeaf(ctx, forest, base + "/stelleri-interfaces:vlan-id",
                        std::to_string(*edit.vlanId)); !res) {
                    return res;
                }
            }
        } else if (edit.parentInterface || edit.vlanId) {
            return fail("parent-interface/vlan-id require clone-type vlan");
        }
        for (const auto& option : edit.removeMediaOptions) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-interfaces:media-options",
                    option, true);
                !res) {
                return res;
            }
        }
        for (const auto& capability : edit.removeCapabilities) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-interfaces:capabilities",
                    capability, true);
                !res) {
                return res;
            }
        }
        for (const auto& field : edit.removeFields) {
            // The placeholder value only has to parse; the delete
            // operation metadata is what the server acts on.
            const std::pair<std::string, std::string> targets[] = {
                {"description", base + "/description|"},
                {"enabled", base + "/enabled|false"},
                {"mtu", base + "/ietf-ip:ipv4/mtu|0"},
                {"media", base + "/stelleri-interfaces:media|autoselect"},
                {"network-instance", base + "/ietf-network-instance:bind-ni-name|default"},
                {"managed", base + "/stelleri-interfaces:managed|true"},
                {"clone-type", base + "/stelleri-interfaces:clone-type|vlan"},
                {"parent-interface", base + "/stelleri-interfaces:parent-interface|lo0"},
                {"vlan-id", base + "/stelleri-interfaces:vlan-id|1"},
            };
            bool known = false;
            for (const auto& [name, spec] : targets) {
                if (name != field) {
                    continue;
                }
                known = true;
                const auto bar = spec.rfind('|');
                if (auto res = setLeaf(ctx, forest, spec.substr(0, bar),
                        spec.substr(bar + 1), true);
                    !res) {
                    return res;
                }
            }
            if (!known) {
                return fail("unknown interface field to remove: " + field);
            }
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
        if (edit.networkInstance) {
            if (auto res = setLeaf(ctx, forest,
                    protoBase + "/stelleri-routing:network-instance", *edit.networkInstance);
                !res) {
                return res;
            }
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
            container = base + "/stelleri-network-instance:fib-root";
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
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-network-instance:fib",
                    std::to_string(*edit.fib)); !res) {
                return res;
            }
        }
        if (edit.firewallSet) {
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-ipfw:firewall-set",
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
        for (const auto& field : edit.removeFields) {
            const std::pair<std::string, std::string> targets[] = {
                {"fib", base + "/stelleri-network-instance:fib|0"},
                {"firewall-set", base + "/stelleri-ipfw:firewall-set|0"},
                {"enabled", base + "/enabled|true"},
            };
            bool known = false;
            for (const auto& [name, spec] : targets) {
                if (name != field) {
                    continue;
                }
                known = true;
                const auto bar = spec.rfind('|');
                if (auto res = setLeaf(ctx, forest, spec.substr(0, bar),
                        spec.substr(bar + 1), true);
                    !res) {
                    return res;
                }
            }
            if (!known) {
                return fail("unknown network-instance field to remove: " + field);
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
            if (auto res = setLeaf(ctx, forest, base + "/stelleri-ipfw:ipfw-set",
                    std::to_string(*edit.ipfwSet)); !res) {
                return res;
            }
        }
        for (const auto& ace : edit.aces) {
            if (ace.name.empty() || (ace.family != "ipv4" && ace.family != "ipv6")) {
                return fail("ACE edit requires a name and family ipv4/ipv6");
            }
            const std::string aceBase = base + "/aces/ace[name='" + ace.name + "']";
            if (ace.remove) {
                if (auto res = setLeaf(ctx, forest, aceBase + "/name", ace.name, true); !res) {
                    return res;
                }
                continue;
            }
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
            const int ipfwActions = (ace.natInstance ? 1 : 0) + (ace.pipe ? 1 : 0)
                + (ace.queue ? 1 : 0);
            if (ipfwActions > 1) {
                return fail("ACE edit sets more than one of nat-instance/pipe/queue");
            }
            if (ace.natInstance) {
                if (auto res = setLeaf(ctx, forest,
                        aceBase + "/actions/stelleri-ipfw:nat-instance",
                        std::to_string(*ace.natInstance)); !res) {
                    return res;
                }
            }
            if (ace.pipe) {
                if (auto res = setLeaf(ctx, forest, aceBase + "/actions/stelleri-ipfw:pipe",
                        std::to_string(*ace.pipe)); !res) {
                    return res;
                }
            }
            if (ace.queue) {
                if (auto res = setLeaf(ctx, forest, aceBase + "/actions/stelleri-ipfw:queue",
                        std::to_string(*ace.queue)); !res) {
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

Result<> validateSubscriptionRequest(const SubscriptionRequest& request, bool modify)
{
    if (request.stream.has_value() == request.datastore.has_value()) {
        return fail("subscription requires exactly one of a stream or datastore target");
    }
    if (request.stream) {
        if (request.stream->empty()) {
            return fail("subscription stream name must not be empty");
        }
        if (request.datastoreXpathFilter || request.selectionFilterRef
            || request.trigger.kind != YangPushTrigger::Kind::None) {
            return fail("datastore filters and yang-push triggers need a datastore target");
        }
        if (request.streamFilterName && request.streamXpathFilter) {
            return fail("stream-filter-name and stream-xpath-filter are alternatives");
        }
    }
    if (request.datastore) {
        if (request.datastore->empty()) {
            return fail("subscription datastore must not be empty");
        }
        if (request.replayStartTime || request.streamFilterName || request.streamXpathFilter) {
            return fail("stream filters and replay need a stream target");
        }
        if (request.selectionFilterRef && request.datastoreXpathFilter) {
            return fail("selection-filter-ref and datastore-xpath-filter are alternatives");
        }
        const auto& trigger = request.trigger;
        if (trigger.kind == YangPushTrigger::Kind::Periodic) {
            if (!trigger.periodCentiseconds || *trigger.periodCentiseconds == 0) {
                return fail("periodic yang-push requires a nonzero period (centiseconds)");
            }
            if (trigger.dampeningPeriodCentiseconds || trigger.syncOnStart
                || !trigger.excludedChanges.empty()) {
                return fail("dampening/sync/excluded-change are on-change parameters");
            }
        } else if (trigger.kind == YangPushTrigger::Kind::OnChange) {
            if (trigger.periodCentiseconds || trigger.anchorTime) {
                return fail("period/anchor-time are periodic parameters");
            }
            for (const auto& change : trigger.excludedChanges) {
                if (change != "create" && change != "delete" && change != "insert"
                    && change != "move" && change != "replace") {
                    return fail("unknown excluded-change '" + change + "'");
                }
            }
        } else if (trigger.periodCentiseconds || trigger.anchorTime
            || trigger.dampeningPeriodCentiseconds || trigger.syncOnStart
            || !trigger.excludedChanges.empty()) {
            return fail("yang-push trigger parameters require a periodic or on-change trigger");
        }
    }
    if (modify) {
        // modify-subscription carries neither encoding/qos nor the
        // establish-only on-change sync parameters in the schema.
        if (request.encoding || request.dscp || request.weighting || request.dependency
            || request.replayStartTime) {
            return fail("encoding/dscp/weighting/dependency/replay-start-time "
                        "cannot be modified; delete and re-establish instead");
        }
        if (request.trigger.syncOnStart || !request.trigger.excludedChanges.empty()) {
            return fail("sync-on-start/excluded-change cannot be modified; "
                        "delete and re-establish instead");
        }
    }
    return {};
}

Result<libyang::DataNode> buildSubscriptionRpc(libyang::Context& context,
    const std::string& rpcName, std::optional<std::uint32_t> id,
    const SubscriptionRequest& request)
{
    const bool modify = rpcName == "modify-subscription";
    const bool idOnly = rpcName == "delete-subscription" || rpcName == "resync-subscription";
    if (!idOnly && rpcName != "establish-subscription" && !modify) {
        return fail("unknown subscription RPC '" + rpcName + "'");
    }
    if ((modify || idOnly) && !id) {
        return fail(rpcName + " requires a subscription id");
    }
    if (!idOnly) {
        if (auto valid = validateSubscriptionRequest(request, modify); !valid) {
            return std::unexpected(valid.error());
        }
    }
    const char* module = rpcName == "resync-subscription" ? "ietf-yang-push"
                                                          : "ietf-subscribed-notifications";
    if (!context.getModuleLatest(module)) {
        return fail(std::string("the ") + module
            + " module is not loaded in the client context (check the yang directory)");
    }
    if (request.datastore && !context.getModuleLatest("ietf-yang-push")) {
        return fail("the ietf-yang-push module is not loaded in the client context "
                    "(check the yang directory)");
    }
    const std::string base = "/" + std::string(module) + ":" + rpcName;
    std::vector<std::pair<std::string, std::string>> leaves;
    if (id) {
        leaves.emplace_back(base + "/id", std::to_string(*id));
    }
    if (!idOnly) {
        if (request.stream) {
            leaves.emplace_back(base + "/stream", *request.stream);
            if (request.replayStartTime) {
                leaves.emplace_back(base + "/replay-start-time", *request.replayStartTime);
            }
            if (request.streamFilterName) {
                leaves.emplace_back(base + "/stream-filter-name", *request.streamFilterName);
            }
            if (request.streamXpathFilter) {
                leaves.emplace_back(base + "/stream-xpath-filter", *request.streamXpathFilter);
            }
        }
        if (request.datastore) {
            leaves.emplace_back(base + "/ietf-yang-push:datastore",
                qualifyIdentity(*request.datastore, "ietf-datastores"));
            if (request.selectionFilterRef) {
                leaves.emplace_back(base + "/ietf-yang-push:selection-filter-ref",
                    *request.selectionFilterRef);
            }
            if (request.datastoreXpathFilter) {
                leaves.emplace_back(base + "/ietf-yang-push:datastore-xpath-filter",
                    *request.datastoreXpathFilter);
            }
            const auto& trigger = request.trigger;
            if (trigger.kind == YangPushTrigger::Kind::Periodic) {
                leaves.emplace_back(base + "/ietf-yang-push:periodic/period",
                    std::to_string(*trigger.periodCentiseconds));
                if (trigger.anchorTime) {
                    leaves.emplace_back(base + "/ietf-yang-push:periodic/anchor-time",
                        *trigger.anchorTime);
                }
            } else if (trigger.kind == YangPushTrigger::Kind::OnChange) {
                // The on-change container must exist even when every
                // parameter is defaulted; dampening-period carries it.
                leaves.emplace_back(base + "/ietf-yang-push:on-change/dampening-period",
                    std::to_string(trigger.dampeningPeriodCentiseconds.value_or(0)));
                if (trigger.syncOnStart) {
                    leaves.emplace_back(base + "/ietf-yang-push:on-change/sync-on-start",
                        *trigger.syncOnStart ? "true" : "false");
                }
                for (const auto& change : trigger.excludedChanges) {
                    leaves.emplace_back(base + "/ietf-yang-push:on-change/excluded-change",
                        change);
                }
            }
        }
        if (request.stopTime) {
            leaves.emplace_back(base + "/stop-time", *request.stopTime);
        }
        if (!modify) {
            if (request.encoding) {
                leaves.emplace_back(base + "/encoding",
                    qualifyIdentity(*request.encoding, "ietf-subscribed-notifications"));
            }
            if (request.dscp) {
                leaves.emplace_back(base + "/dscp", std::to_string(*request.dscp));
            }
            if (request.weighting) {
                leaves.emplace_back(base + "/weighting", std::to_string(*request.weighting));
            }
            if (request.dependency) {
                leaves.emplace_back(base + "/dependency", std::to_string(*request.dependency));
            }
        }
    }
    try {
        std::optional<libyang::DataNode> root;
        for (const auto& [path, value] : leaves) {
            if (!root) {
                root = treeRoot(context.newPath(path, value));
            } else if (!root->newPath(path, value, libyang::CreationOptions::Update)) {
                return fail("cannot build the " + rpcName + " RPC input for " + path);
            }
        }
        if (!root) {
            return fail("cannot build the " + rpcName + " RPC input");
        }
        return *root;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot build the " + rpcName + " RPC input", exception));
    }
}

Notification parseNotification(const libyang::DataNode& data, const std::string& eventTime)
{
    Notification notification;
    notification.module = data.schema().module().name();
    notification.name = data.schema().name();
    notification.eventTime = eventTime;
    notification.entries = flattenEntries(data);
    if (auto id = yang::value(data, "id")) {
        notification.subscriptionId
            = static_cast<std::uint32_t>(std::strtoul(id->c_str(), nullptr, 10));
    }
    notification.reason = anyLeaf(data, "reason");
    notification.incompleteUpdate = yang::child(data, "incomplete-update").has_value();
    if (auto changes = yang::child(data, "datastore-changes", "ietf-yang-push")) {
        // datastore-changes uses the ietf-yang-patch grouping: an edit
        // list with edit-id/operation/target and a value anydata.
        for (auto edit : yang::children(*changes, "edit", "ietf-yang-patch")) {
            NotificationChange change;
            change.editId = leaf(edit, "edit-id", "ietf-yang-patch");
            change.operation = leaf(edit, "operation", "ietf-yang-patch");
            change.target = leaf(edit, "target", "ietf-yang-patch");
            if (auto value = yang::child(edit, "value", "ietf-yang-patch")) {
                change.entries = flattenEntries(*value);
            }
            notification.changes.push_back(std::move(change));
        }
    }
    return notification;
}

Result<std::optional<libyang::DataNode>> NetconfSession::sendRpc(const libyang::DataNode& rpc)
{
    if (!rawSession_) {
        return fail("the session has no raw NETCONF handle for generic RPCs");
    }
    // libnetconf2-cpp binds only the fixed NETCONF operations; generic
    // RPCs (establish/modify/delete-subscription, resync) go through the
    // C API here, isolated to this wrapper. The RPC input is a libyang
    // data tree built by the caller, never XML text.
    nc_rpc* rpcObject = nc_rpc_act_generic(getRawNode(rpc), NC_PARAMTYPE_DUP);
    if (!rpcObject) {
        return fail("cannot create the RPC object");
    }
    struct RpcGuard {
        nc_rpc* rpc;
        ~RpcGuard() { nc_rpc_free(rpc); }
    } guard{rpcObject};

    uint64_t messageId = 0;
    if (nc_send_rpc(rawSession_, rpcObject, 10000, &messageId) != NC_MSG_RPC) {
        return fail("cannot send the RPC");
    }
    for (;;) {
        lyd_node* envelope = nullptr;
        lyd_node* output = nullptr;
        const NC_MSG_TYPE type
            = nc_recv_reply(rawSession_, rpcObject, messageId, 10000, &envelope, &output);
        if (type == NC_MSG_REPLY) {
            std::optional<libyang::DataNode> result;
            if (output) {
                result = libyang::wrapRawNode(output);
            }
            if (envelope) {
                lyd_free_all(envelope);
            }
            return result;
        }
        if (type == NC_MSG_NOTIF && output) {
            // A notification arrived while waiting for the reply; queue
            // it for pollNotification() instead of dropping it.
            std::string eventTime;
            if (envelope) {
                auto envelopeNode = libyang::wrapRawNode(envelope);
                eventTime = anyLeaf(envelopeNode, "eventTime");
            }
            pendingNotifications_.push_back(
                parseNotification(libyang::wrapRawNode(output), eventTime));
            continue;
        }
        std::string detail;
        if (envelope) {
            auto envelopeNode = libyang::wrapRawNode(envelope);
            for (const auto& entry : flattenEntries(envelopeNode)) {
                if (entry.path.find("rpc-error") != std::string::npos) {
                    detail += (detail.empty() ? "" : "; ") + entry.path + "=" + entry.value;
                }
            }
        }
        if (output) {
            lyd_free_all(output);
        }
        return fail("the RPC failed" + (detail.empty() ? "" : ": " + detail));
    }
}

namespace {

std::string subscriptionError(const std::optional<libyang::DataNode>& output,
    const std::string& rpcName)
{
    if (!output) {
        return "";
    }
    for (auto child : output->immediateChildren()) {
        if (child.schema().name().find("error-info") != std::string::npos
            || child.schema().name().find("error") != std::string::npos) {
            std::string detail;
            for (const auto& entry : flattenEntries(child)) {
                detail += (detail.empty() ? "" : "; ") + entry.path + "=" + entry.value;
            }
            return rpcName + " rejected by the server"
                + (detail.empty() ? "" : ": " + detail);
        }
    }
    return "";
}

} // namespace

Result<SubscriptionEstablished> NetconfSession::establishSubscription(
    const SubscriptionRequest& request)
{
    auto context = session_->libyangContext();
    auto rpc = buildSubscriptionRpc(context, "establish-subscription", std::nullopt, request);
    if (!rpc) {
        return std::unexpected(rpc.error());
    }
    auto output = sendRpc(*rpc);
    if (!output) {
        return std::unexpected(output.error());
    }
    if (auto error = subscriptionError(*output, "establish-subscription"); !error.empty()) {
        return fail(error);
    }
    SubscriptionEstablished established;
    if (*output) {
        if (auto id = yang::value(**output, "id", "ietf-subscribed-notifications")) {
            established.id = static_cast<std::uint32_t>(std::strtoul(id->c_str(), nullptr, 10));
        }
        established.replayStartTimeRevision
            = leaf(**output, "replay-start-time-revision", "ietf-subscribed-notifications");
    }
    if (established.id == 0) {
        return fail("establish-subscription reply carried no subscription id");
    }
    return established;
}

Result<> NetconfSession::modifySubscription(std::uint32_t id,
    const SubscriptionRequest& request)
{
    auto context = session_->libyangContext();
    auto rpc = buildSubscriptionRpc(context, "modify-subscription", id, request);
    if (!rpc) {
        return std::unexpected(rpc.error());
    }
    auto output = sendRpc(*rpc);
    if (!output) {
        return std::unexpected(output.error());
    }
    if (auto error = subscriptionError(*output, "modify-subscription"); !error.empty()) {
        return fail(error);
    }
    return {};
}

Result<> NetconfSession::deleteSubscription(std::uint32_t id)
{
    auto context = session_->libyangContext();
    auto rpc = buildSubscriptionRpc(context, "delete-subscription", id, {});
    if (!rpc) {
        return std::unexpected(rpc.error());
    }
    auto output = sendRpc(*rpc);
    if (!output) {
        return std::unexpected(output.error());
    }
    if (auto error = subscriptionError(*output, "delete-subscription"); !error.empty()) {
        return fail(error);
    }
    return {};
}

Result<> NetconfSession::resyncSubscription(std::uint32_t id)
{
    auto context = session_->libyangContext();
    auto rpc = buildSubscriptionRpc(context, "resync-subscription", id, {});
    if (!rpc) {
        return std::unexpected(rpc.error());
    }
    auto output = sendRpc(*rpc);
    if (!output) {
        return std::unexpected(output.error());
    }
    if (auto error = subscriptionError(*output, "resync-subscription"); !error.empty()) {
        return fail(error);
    }
    return {};
}

Result<std::vector<SubscriptionInfo>> NetconfSession::subscriptions()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        std::vector<SubscriptionInfo> result;
        if (!data) {
            return result;
        }
        auto subscriptions
            = findTopLevel(*data, "subscriptions", "ietf-subscribed-notifications");
        if (!subscriptions) {
            return result;
        }
        for (auto node : yang::children(*subscriptions, "subscription",
                 "ietf-subscribed-notifications")) {
            SubscriptionInfo info;
            info.id = number(node, "id", "ietf-subscribed-notifications");
            info.stream = leaf(node, "stream", "ietf-subscribed-notifications");
            info.datastore = leaf(node, "datastore", "ietf-yang-push");
            info.streamXpathFilter
                = leaf(node, "stream-xpath-filter", "ietf-subscribed-notifications");
            info.datastoreXpathFilter = leaf(node, "datastore-xpath-filter", "ietf-yang-push");
            info.stopTime = leaf(node, "stop-time", "ietf-subscribed-notifications");
            info.encoding = leaf(node, "encoding", "ietf-subscribed-notifications");
            info.entries = flattenEntries(node);
            result.push_back(std::move(info));
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read subscriptions", exception));
    }
}

Result<std::optional<Notification>> NetconfSession::pollNotification(int timeoutMs)
{
    if (!pendingNotifications_.empty()) {
        auto notification = std::move(pendingNotifications_.front());
        pendingNotifications_.erase(pendingNotifications_.begin());
        return notification;
    }
    if (!rawSession_) {
        return fail("the session has no raw NETCONF handle for notifications");
    }
    lyd_node* notification = nullptr;
    lyd_node* envelope = nullptr;
    const NC_MSG_TYPE type = nc_recv_notif(rawSession_, timeoutMs, &notification, &envelope);
    if (type == NC_MSG_WOULDBLOCK) {
        return std::optional<Notification>{};
    }
    if (type != NC_MSG_NOTIF || !notification) {
        if (envelope) {
            lyd_free_all(envelope);
        }
        if (notification) {
            lyd_free_all(notification);
        }
        return fail("cannot receive a notification");
    }
    std::string eventTime;
    if (envelope) {
        auto envelopeNode = libyang::wrapRawNode(envelope);
        eventTime = anyLeaf(envelopeNode, "eventTime");
    }
    return parseNotification(libyang::wrapRawNode(notification), eventTime);
}

} // namespace stelleri::client
