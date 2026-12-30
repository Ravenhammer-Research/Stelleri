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

#include <algorithm>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <optional>
#include <string_view>
#include <tuple>

// libnetconf2 DTLS-over-SCTP delta client entry point (see
// docs/libnetconf2-sctp-delta.md); declared here because the
// subtree header may not carry it in this build.
extern "C" struct nc_session* nc_connect_sctp_dtls(const char* host,
    std::uint16_t port, const char* cert_path, const char* key_path,
    const char* ca_path, const char* username, const char* password,
    struct ly_ctx* ctx);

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
Result<> markOperation(libyang::Context& ctx, const libyang::DataNode& node,
    const std::string& operation)
{
    ly_ctx* rawCtx = retrieveContext(ctx);
    const lys_module* module = ly_ctx_get_module(rawCtx, "ietf-netconf", nullptr);
    if (!module) {
        module = ly_ctx_load_module(rawCtx, "ietf-netconf", nullptr, nullptr);
    }
    if (!module) {
        return fail("the ietf-netconf module is not loaded in the client context");
    }
    if (lyd_new_meta(rawCtx, getRawNode(node), module, "operation", operation.c_str(), 0,
            nullptr)
        != LY_SUCCESS) {
        return fail("cannot mark the edit node with operation " + operation);
    }
    return {};
}

Result<> markOperationDelete(libyang::Context& ctx, const libyang::DataNode& node)
{
    return markOperation(ctx, node, "delete");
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
        libyang::DataNode* existingTree = nullptr;
        for (auto& tree : trees) {
            if (topLevelOf(tree.path()) == top) {
                existingTree = &tree;
                node = tree.newPath(path, value, libyang::CreationOptions::Update);
                break;
            }
        }
        if (!existingTree) {
            auto created = ctx.newPath(path, value);
            trees.push_back(treeRoot(created));
            node = created;
        }
        // With Update, newPath() returns nullopt when the node already
        // exists with the same value (no change); that is not a missing
        // tree, so do not create a duplicate top-level tree.
        if (remove) {
            // Context/DataNode::newPath returns the first created parent
            // (the tree root) for a fresh tree, so resolve the actual
            // target by path. Deleting a list key leaf must delete the
            // whole list entry, so climb to the entry node when marked.
            auto root = existingTree ? treeRoot(*existingTree)
                                     : treeRoot(*node);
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

// Like setLeaf, but the value may be absent (create/delete the node
// itself: presence container, empty leaf, list entry) and the
// operation metadata may be any ietf-netconf operation. A delete or
// remove of a list key leaf deletes the whole entry.
Result<> setNode(libyang::Context& ctx, std::vector<libyang::DataNode>& trees,
    const std::string& path, const std::optional<std::string>& value,
    const std::string& operation = "merge")
{
    try {
        const std::string top = topLevelOf(path);
        std::optional<libyang::DataNode> node;
        libyang::DataNode* existingTree = nullptr;
        for (auto& tree : trees) {
            if (topLevelOf(tree.path()) == top) {
                existingTree = &tree;
                // A valueless node (selection filter leaf, presence
                // container, list entry) is created without validating an
                // empty value against the leaf type: Opaque falls back to
                // an opaque node when the last node's value is invalid.
                node = value ? tree.newPath(path, *value, libyang::CreationOptions::Update)
                             : tree.newPath(path, std::nullopt,
                                   libyang::CreationOptions::Opaque);
                break;
            }
        }
        if (!existingTree) {
            auto created = value ? ctx.newPath(path, *value)
                                 : ctx.newPath(path, std::nullopt,
                                       libyang::CreationOptions::Opaque);
            trees.push_back(treeRoot(created));
            node = created;
        }
        if (operation == "merge") {
            return {};
        }
        auto root = existingTree ? treeRoot(*existingTree) : treeRoot(*node);
        auto target = root.findPath(path);
        if (!target) {
            return fail("cannot build the edit for " + path);
        }
        if (operation == "delete" || operation == "remove") {
            while (target->isTerm() && target->schema().asLeaf().isKey()) {
                if (auto parent = target->parent()) {
                    target = *parent;
                } else {
                    break;
                }
            }
        }
        return markOperation(ctx, *target, operation);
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
            // Exactly the features SchemaContext advertises, plus the
            // server-configuration modules libnetconf2 loads, so edit
            // trees for every configurable leaf can be built here.
            {"ietf-netconf", {"candidate", "startup", "validate", "xpath", "confirmed-commit", "writable-running"}},
            {"ietf-netconf-nmda", {"origin", "with-defaults"}},
            {"ietf-netconf-with-defaults", {}},
            {"ietf-netconf-acm", {}},
            {"ietf-netconf-monitoring", {}},
            {"ietf-netconf-notifications", {}},
            {"ietf-interfaces", {"if-mib"}},
            {"ietf-ip", {}},
            {"ietf-routing", {"multiple-ribs"}},
            {"ietf-ipv4-unicast-routing", {}},
            {"ietf-ipv6-unicast-routing", {}},
            {"ietf-network-instance", {}},
            {"ietf-access-control-list",
                {"ipv4", "ipv6", "match-on-ipv4", "match-on-ipv6", "match-on-tcp",
                    "match-on-udp", "match-on-icmp", "match-on-eth", "eth",
                    "mixed-eth-ipv4", "mixed-eth-ipv6",
                    "mixed-eth-ipv4-ipv6", "acl-aggregate-stats",
                    "interface-attachment"}},
            {"ietf-system", {"timezone-name", "ntp"}},
            {"ietf-hardware", {}},
            {"iana-hardware", {}},
            {"openconfig-lldp", {}},
            {"ietf-subscribed-notifications", {"encode-xml", "replay", "subtree", "xpath"}},
            {"ietf-yang-push", {"on-change"}},
            {"stelleri-interfaces", {}},
            {"stelleri-routing", {}},
            {"stelleri-network-instance", {}},
            {"stelleri-ipfw", {"ipfw-nat", "ipfw-dummynet"}},
            {"stelleri-if-type", {}},
            {"stelleri-wireless", {}},
            // ZFS before jail/vm (dataset leafrefs), jail before
            // vnet (vnet-root augments the jail list).
            {"stelleri-zfs", {}},
            {"stelleri-jail", {}},
            {"stelleri-vm", {}},
            {"stelleri-vnet", {}},
            {"stelleri-netgraph", {}},
            // Keystore/truststore containers and every key/cert leaf
            // are if-feature gated; without these features the
            // client context has no /keystore or /truststore tree
            // to build edits for or parse replies into. The
            // ietf-crypto-types features gate the cleartext/hidden/
            // encrypted choice cases inside them.
            // Exactly SchemaContext's features: cleartext only
            // (hidden/encrypted keys are not advertised, so typed
            // hidden/encrypted edits fail here with a schema error
            // rather than at the server), truststore certificates
            // only (no public-key bags).
            {"ietf-crypto-types",
                {"cleartext-symmetric-keys", "cleartext-private-keys",
                    "one-asymmetric-key-format"}},
            {"ietf-keystore",
                {"central-keystore-supported",
                    "inline-definitions-supported", "asymmetric-keys",
                    "symmetric-keys"}},
            {"ietf-truststore",
                {"central-truststore-supported",
                    "inline-definitions-supported", "certificates"}},
            // DTLS-over-SCTP endpoint tree: stelleri-sctp-server
            // augments ietf-netconf-server and instantiates the
            // ietf-tls-server grouping, whose server-identity
            // certificate case and client-authentication container
            // exist only with these features (exactly the features
            // SchemaContext advertises; tls12 is the DTLS floor,
            // hello-params/raw-key/PSK/keepalives are not served).
            // These must preload before stelleri-sctp-server:
            // loading the augment first pulls the imports in
            // featureless, and the certificate/client-auth leaves
            // then cannot be built or parsed here at all.
            {"ietf-tls-common", {"tls12"}},
            {"ietf-tls-server",
                {"server-ident-x509-cert", "client-auth-supported",
                    "client-auth-x509-cert"}},
            {"ietf-netconf-server",
                {"central-netconf-server-supported"}},
            {"stelleri-sctp-server", {"sctp-listen"}},
            {"libnetconf2-netconf-server", {"unix-socket-path"}},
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
    // Envelope leaves (eventTime) live on opaque nodes; match by name
    // without requiring schema (yang::value throws on opaque children).
    for (auto child : parent.immediateChildren()) {
        const std::string childName = child.isOpaque()
            ? child.asOpaque().name().name
            : child.schema().name();
        if (childName != name) {
            continue;
        }
        if (child.isTerm()) {
            return child.asTerm().valueStr();
        }
        if (child.isOpaque()) {
            return child.asOpaque().value();
        }
    }
    return {};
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

SystemConfig parseSystemConfig(const libyang::DataNode& data)
{
    SystemConfig config;
    auto system = findTopLevel(data, "system", "ietf-system");
    if (!system) {
        return config;
    }
    for (const auto& entry : flattenEntries(*system)) {
        config.entries.emplace_back(entry.path, entry.value);
    }
    config.contact = leaf(*system, "contact", "ietf-system");
    config.hostname = leaf(*system, "hostname", "ietf-system");
    config.location = leaf(*system, "location", "ietf-system");
    if (auto clock = yang::child(*system, "clock", "ietf-system")) {
        config.timezoneName = leaf(*clock, "timezone-name", "ietf-system");
        if (auto offset = yang::value(*clock, "timezone-utc-offset", "ietf-system")) {
            config.timezoneUtcOffset
                = static_cast<std::int32_t>(std::strtol(offset->c_str(), nullptr, 10));
        }
    }
    if (auto ntp = yang::child(*system, "ntp", "ietf-system")) {
        config.ntpEnabled = yang::boolean(*ntp, "enabled", "ietf-system");
        for (auto node : yang::children(*ntp, "server", "ietf-system")) {
            SystemConfig::NtpServer server;
            server.name = leaf(node, "name", "ietf-system");
            if (auto udp = yang::child(node, "udp", "ietf-system")) {
                server.address = leaf(*udp, "address", "ietf-system");
            }
            server.associationType = leaf(node, "association-type", "ietf-system");
            server.iburst = yang::boolean(node, "iburst", "ietf-system");
            server.prefer = yang::boolean(node, "prefer", "ietf-system");
            if (!server.name.empty()) {
                config.ntpServers.push_back(std::move(server));
            }
        }
    }
    if (auto dns = yang::child(*system, "dns-resolver", "ietf-system")) {
        config.dnsSearch = leafList(*dns, "search", "ietf-system");
        for (auto node : yang::children(*dns, "server", "ietf-system")) {
            SystemConfig::DnsServer server;
            server.name = leaf(node, "name", "ietf-system");
            if (auto udpTcp = yang::child(node, "udp-and-tcp", "ietf-system")) {
                server.address = leaf(*udpTcp, "address", "ietf-system");
            }
            if (!server.name.empty()) {
                config.dnsServers.push_back(std::move(server));
            }
        }
        if (auto options = yang::child(*dns, "options", "ietf-system")) {
            config.dnsTimeout = yang::u32(*options, "timeout", "ietf-system");
            config.dnsAttempts = yang::u32(*options, "attempts", "ietf-system");
        }
    }
    if (auto gps = yang::child(*system, "gps", "stelleri-system")) {
        for (auto node : yang::children(*gps, "device", "stelleri-system")) {
            SystemConfig::GpsDevice device;
            device.name = leaf(node, "name", "stelleri-system");
            device.path = leaf(node, "path", "stelleri-system");
            if (!device.name.empty()) {
                config.gpsDevices.push_back(std::move(device));
            }
        }
    }
    return config;
}

SystemState parseSystemState(const libyang::DataNode& data)
{
    SystemState state;
    auto systemState = findTopLevel(data, "system-state", "ietf-system");
    if (!systemState) {
        return state;
    }
    state.available = true;
    for (const auto& entry : flattenEntries(*systemState)) {
        state.entries.emplace_back(entry.path, entry.value);
    }
    if (auto platform = yang::child(*systemState, "platform", "ietf-system")) {
        state.osName = leaf(*platform, "os-name", "ietf-system");
        state.osRelease = leaf(*platform, "os-release", "ietf-system");
        state.osVersion = leaf(*platform, "os-version", "ietf-system");
        state.machine = leaf(*platform, "machine", "ietf-system");
    }
    if (auto clock = yang::child(*systemState, "clock", "ietf-system")) {
        state.currentDatetime = leaf(*clock, "current-datetime", "ietf-system");
        state.bootDatetime = leaf(*clock, "boot-datetime", "ietf-system");
    }
    if (auto gps = yang::child(*systemState, "gps", "stelleri-system")) {
        SystemState::GpsFix fix;
        fix.fixMode = yang::u32(*gps, "fix-mode", "stelleri-system");
        fix.device = leaf(*gps, "device", "stelleri-system");
        fix.timestamp = leaf(*gps, "timestamp", "stelleri-system");
        fix.latitude = leaf(*gps, "latitude", "stelleri-system");
        fix.longitude = leaf(*gps, "longitude", "stelleri-system");
        fix.height = leaf(*gps, "height", "stelleri-system");
        fix.speed = leaf(*gps, "speed", "stelleri-system");
        fix.track = leaf(*gps, "track", "stelleri-system");
        state.gpsFix = std::move(fix);
    }
    return state;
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
            interface.description = leaf(node, "description", "ietf-interfaces");
            interface.adminStatus = leaf(node, "admin-status", "ietf-interfaces");
            interface.enabled = yang::boolean(node, "enabled", "ietf-interfaces")
                .value_or(interface.adminStatus != "down");
            interface.cloneType = leaf(node, "clone-type", "stelleri-interfaces");
            interface.parentInterface = leaf(node, "parent-interface", "stelleri-interfaces");
            if (auto vlan = yang::value(node, "vlan-id", "stelleri-interfaces")) {
                interface.vlanId = static_cast<std::uint32_t>(
                    std::strtoul(vlan->c_str(), nullptr, 10));
            }
            interface.memberInterfaces = leafList(node, "member-interfaces",
                "stelleri-interfaces");
            interface.laggProtocol = leaf(node, "lagg-protocol", "stelleri-interfaces");
            interface.tunnelSource = leaf(node, "tunnel-source", "stelleri-interfaces");
            interface.tunnelDestination = leaf(node, "tunnel-destination",
                "stelleri-interfaces");
            interface.tunnelNetworkInstance = leaf(node,
                "bind-tunnel-ni-name", "stelleri-interfaces");
            if (auto kernelState = yang::child(node, "kernel-state",
                    "stelleri-interfaces")) {
                if (auto fib = yang::value(*kernelState, "tunnel-fib",
                        "stelleri-interfaces")) {
                    interface.tunnelFib = static_cast<std::uint32_t>(
                        std::strtoul(fib->c_str(), nullptr, 10));
                }
            }
            interface.mediaOptions = leafList(node, "media-options", "stelleri-interfaces");
            interface.capabilities = leafList(node, "capabilities", "stelleri-interfaces");
            for (const auto& entry : flattenEntries(node)) {
                interface.entries.emplace_back(entry.path, entry.value);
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

std::vector<Acl> parseAcls(const libyang::DataNode& data)
{
    std::vector<Acl> result;
    auto aclsNode = findTopLevel(data, "acls", "ietf-access-control-list");
    if (!aclsNode) {
        return result;
    }
    // Grouping leaves (ietf-packet-fields header fields) are read by
    // name only: their schema module is the grouping's module, not
    // ietf-access-control-list, and name-only cannot miss either way.
    const auto any = [](const libyang::DataNode& parent, const char* name) {
        return yang::value(parent, name).value_or("");
    };
    for (auto node : yang::children(*aclsNode, "acl", "ietf-access-control-list")) {
        Acl acl;
        acl.name = leaf(node, "name", "ietf-access-control-list");
        acl.type = leaf(node, "type", "ietf-access-control-list");
        const auto setText = leaf(node, "ipfw-set", "stelleri-ipfw");
        if (!setText.empty()) {
            acl.ipfwSet = static_cast<std::uint16_t>(std::strtoul(setText.c_str(), nullptr, 10));
        }
        if (auto aces = yang::child(node, "aces", "ietf-access-control-list")) {
            for (auto aceNode : yang::children(*aces, "ace", "ietf-access-control-list")) {
                Ace ace;
                ace.name = leaf(aceNode, "name", "ietf-access-control-list");
                if (ace.name.empty()) {
                    continue;
                }
                acl.aces.push_back(ace.name);
                if (auto matches = yang::child(aceNode, "matches",
                        "ietf-access-control-list")) {
                    for (const auto* fam : {"ipv4", "ipv6"}) {
                        if (auto match = yang::child(*matches, fam,
                                "ietf-access-control-list")) {
                            ace.family = fam;
                            ace.protocol = any(*match, "protocol");
                            ace.sourceNetwork = any(*match,
                                (std::string("source-") + fam + "-network").c_str());
                            ace.destinationNetwork = any(*match,
                                (std::string("destination-") + fam + "-network").c_str());
                        }
                    }
                    if (auto eth = yang::child(*matches, "eth",
                            "ietf-access-control-list")) {
                        ace.ethSourceMac = any(*eth, "source-mac-address");
                        ace.ethSourceMacMask = any(*eth, "source-mac-address-mask");
                        ace.ethDestinationMac = any(*eth, "destination-mac-address");
                        ace.ethDestinationMacMask
                            = any(*eth, "destination-mac-address-mask");
                        ace.ethertype = any(*eth, "ethertype");
                        if (ace.family.empty()) {
                            ace.family = "eth";
                        }
                    }
                }
                if (auto actions = yang::child(aceNode, "actions",
                        "ietf-access-control-list")) {
                    ace.forwarding = leaf(*actions, "forwarding",
                        "ietf-access-control-list");
                    if (ace.forwarding.empty()) {
                        for (const auto* action : {"nat-instance", "pipe", "queue"}) {
                            if (auto value = yang::value(*actions, action,
                                    "stelleri-ipfw")) {
                                ace.forwarding = std::string(action) + "=" + *value;
                            }
                        }
                    }
                }
                const auto dash = [](const std::string& value) {
                    return value.empty() ? std::string("-") : value;
                };
                const auto withMask = [](const std::string& mac,
                                          const std::string& mask) {
                    if (mac.empty()) {
                        return std::string("-");
                    }
                    return mask.empty() ? mac : mac + "/" + mask;
                };
                std::string summary = ace.name + " " + dash(ace.family) + " "
                    + dash(ace.protocol) + " " + dash(ace.sourceNetwork) + " "
                    + dash(ace.destinationNetwork) + " " + dash(ace.forwarding);
                if (!ace.ethSourceMac.empty() || !ace.ethDestinationMac.empty()
                    || !ace.ethertype.empty()) {
                    summary += " eth "
                        + withMask(ace.ethSourceMac, ace.ethSourceMacMask) + " "
                        + withMask(ace.ethDestinationMac, ace.ethDestinationMacMask)
                        + " " + dash(ace.ethertype);
                }
                acl.aceSummaries.push_back(std::move(summary));
                acl.aceDetails.push_back(std::move(ace));
            }
        }
        if (!acl.name.empty()) {
            result.push_back(std::move(acl));
        }
    }
    return result;
}

Result<std::vector<Acl>> NetconfSession::acls()
{
    try {
        auto data = session_->get();
        if (!data) {
            return std::vector<Acl>{};
        }
        return parseAcls(*data);
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read ACLs", exception));
    }
}

namespace {

// Presence of a leaf by name only (grouping leaves: see parseAcls).
// The value itself is never read for secret/public-blob leaves.
bool hasLeaf(const libyang::DataNode& parent, const char* name)
{
    return yang::child(parent, name).has_value();
}

std::string anyLeafValue(const libyang::DataNode& parent, const char* name)
{
    return yang::value(parent, name).value_or("");
}

void parseEncryptedBy(const libyang::DataNode& encryptedContainer,
    std::string& valueFormat, std::string& symmetricRef, std::string& asymmetricRef)
{
    valueFormat = anyLeafValue(encryptedContainer, "encrypted-value-format");
    if (auto by = yang::child(encryptedContainer, "encrypted-by")) {
        symmetricRef = anyLeafValue(*by, "symmetric-key-ref");
        asymmetricRef = anyLeafValue(*by, "asymmetric-key-ref");
    }
}

} // namespace

Keystore parseKeystore(const libyang::DataNode& data)
{
    Keystore result;
    auto keystore = findTopLevel(data, "keystore", "ietf-keystore");
    if (!keystore) {
        return result;
    }
    if (auto symmetric = yang::child(*keystore, "symmetric-keys", "ietf-keystore")) {
        for (auto node : yang::children(*symmetric, "symmetric-key", "ietf-keystore")) {
            SymmetricKey key;
            key.name = leaf(node, "name", "ietf-keystore");
            if (key.name.empty()) {
                continue;
            }
            key.keyFormat = anyLeafValue(node, "key-format");
            if (hasLeaf(node, "cleartext-symmetric-key")) {
                key.keyType = "cleartext";
            } else if (hasLeaf(node, "hidden-symmetric-key")) {
                key.keyType = "hidden";
            } else if (auto encrypted = yang::child(node, "encrypted-symmetric-key")) {
                key.keyType = "encrypted";
                parseEncryptedBy(*encrypted, key.encryptedValueFormat,
                    key.encryptedBySymmetricKeyRef, key.encryptedByAsymmetricKeyRef);
            }
            result.symmetricKeys.push_back(std::move(key));
        }
    }
    if (auto asymmetric = yang::child(*keystore, "asymmetric-keys", "ietf-keystore")) {
        for (auto node : yang::children(*asymmetric, "asymmetric-key", "ietf-keystore")) {
            AsymmetricKey key;
            key.name = leaf(node, "name", "ietf-keystore");
            if (key.name.empty()) {
                continue;
            }
            key.publicKeyFormat = anyLeafValue(node, "public-key-format");
            key.hasPublicKey = hasLeaf(node, "public-key");
            key.privateKeyFormat = anyLeafValue(node, "private-key-format");
            if (hasLeaf(node, "cleartext-private-key")) {
                key.privateKeyType = "cleartext";
            } else if (hasLeaf(node, "hidden-private-key")) {
                key.privateKeyType = "hidden";
            } else if (auto encrypted = yang::child(node, "encrypted-private-key")) {
                key.privateKeyType = "encrypted";
                parseEncryptedBy(*encrypted, key.encryptedValueFormat,
                    key.encryptedBySymmetricKeyRef, key.encryptedByAsymmetricKeyRef);
            }
            if (auto certificates = yang::child(node, "certificates")) {
                for (auto cert : yang::children(*certificates, "certificate")) {
                    const std::string certName = anyLeafValue(cert, "name");
                    if (!certName.empty()) {
                        key.certificates.push_back(certName);
                    }
                }
            }
            result.asymmetricKeys.push_back(std::move(key));
        }
    }
    return result;
}

Truststore parseTruststore(const libyang::DataNode& data)
{
    Truststore result;
    auto truststore = findTopLevel(data, "truststore", "ietf-truststore");
    if (!truststore) {
        return result;
    }
    if (auto bags = yang::child(*truststore, "certificate-bags", "ietf-truststore")) {
        for (auto bag : yang::children(*bags, "certificate-bag", "ietf-truststore")) {
            const std::string bagName = leaf(bag, "name", "ietf-truststore");
            const std::string description = leaf(bag, "description", "ietf-truststore");
            bool anyCert = false;
            for (auto node : yang::children(bag, "certificate", "ietf-truststore")) {
                TruststoreCertificate cert;
                cert.bag = bagName;
                cert.bagDescription = description;
                cert.name = leaf(node, "name", "ietf-truststore");
                cert.hasCertData = hasLeaf(node, "cert-data");
                if (!cert.name.empty()) {
                    result.certificates.push_back(std::move(cert));
                    anyCert = true;
                }
            }
            if (!anyCert && !bagName.empty()) {
                // An empty bag still exists; report it bag-only.
                result.certificates.push_back(
                    TruststoreCertificate{bagName, description, "", false});
            }
        }
    }
    if (auto bags = yang::child(*truststore, "public-key-bags", "ietf-truststore")) {
        for (auto bag : yang::children(*bags, "public-key-bag", "ietf-truststore")) {
            const std::string bagName = leaf(bag, "name", "ietf-truststore");
            const std::string description = leaf(bag, "description", "ietf-truststore");
            bool anyKey = false;
            for (auto node : yang::children(bag, "public-key", "ietf-truststore")) {
                TruststorePublicKey key;
                key.bag = bagName;
                key.bagDescription = description;
                key.name = leaf(node, "name", "ietf-truststore");
                key.publicKeyFormat = anyLeafValue(node, "public-key-format");
                key.hasPublicKey = hasLeaf(node, "public-key");
                if (!key.name.empty()) {
                    result.publicKeys.push_back(std::move(key));
                    anyKey = true;
                }
            }
            if (!anyKey && !bagName.empty()) {
                result.publicKeys.push_back(
                    TruststorePublicKey{bagName, description, "", "", false});
            }
        }
    }
    return result;
}

Result<Keystore> NetconfSession::keystore()
{
    try {
        auto data = session_->get();
        if (!data) {
            return Keystore{};
        }
        return parseKeystore(*data);
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read the keystore", exception));
    }
}

Result<std::vector<SymmetricKey>> NetconfSession::symmetricKeys()
{
    auto store = keystore();
    if (!store) {
        return std::unexpected(store.error());
    }
    return store->symmetricKeys;
}

Result<std::vector<AsymmetricKey>> NetconfSession::asymmetricKeys()
{
    auto store = keystore();
    if (!store) {
        return std::unexpected(store.error());
    }
    return store->asymmetricKeys;
}

Result<Truststore> NetconfSession::truststore()
{
    try {
        auto data = session_->get();
        if (!data) {
            return Truststore{};
        }
        return parseTruststore(*data);
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read the truststore", exception));
    }
}

Result<std::vector<TruststoreCertificate>> NetconfSession::truststoreCertificates()
{
    auto store = truststore();
    if (!store) {
        return std::unexpected(store.error());
    }
    return store->certificates;
}

Result<std::vector<TruststorePublicKey>> NetconfSession::truststorePublicKeys()
{
    auto store = truststore();
    if (!store) {
        return std::unexpected(store.error());
    }
    return store->publicKeys;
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
                    if (auto address = leaf(*state, "management-address",
                            "openconfig-lldp");
                        !address.empty()) {
                        n.managementAddresses.push_back(address);
                    }
                }
                if (auto addresses = yang::child(node, "mgmt-addresses",
                        "openconfig-lldp")) {
                    for (auto entry : yang::children(*addresses,
                             "mgmt-address", "openconfig-lldp")) {
                        std::string address = leaf(entry, "address",
                            "openconfig-lldp");
                        if (address.empty()) {
                            if (auto state = yang::child(entry, "state",
                                    "openconfig-lldp")) {
                                address = leaf(*state, "address",
                                    "openconfig-lldp");
                            }
                        }
                        if (!address.empty()
                            && std::find(n.managementAddresses.begin(),
                                   n.managementAddresses.end(), address)
                                == n.managementAddresses.end()) {
                            n.managementAddresses.push_back(address);
                        }
                    }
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

Result<> NetconfSession::advertiseInstance(const std::string& name,
    const std::string& description, const std::string& managementInterface)
{
    // Advertising is not part of the LLDP-discovery exception: it is
    // LLDP configuration the server applies to lldpd, written over
    // NETCONF.
    if (managementInterface.find_first_of("*?!,") != std::string::npos) {
        return fail("management pattern '" + managementInterface
            + "' is not supported over NETCONF; name a single "
              "management interface instead");
    }
    LldpEdit edit;
    edit.systemName = name;
    edit.systemDescription = description;
    if (!managementInterface.empty()) {
        edit.managementInterface = managementInterface;
    }
    return applyLldpEdits({edit});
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

Result<SystemConfig> NetconfSession::systemConfig()
{
    try {
        auto data = session_->get();
        if (!data) {
            return SystemConfig{};
        }
        return parseSystemConfig(*data);
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read the system configuration", exception));
    }
}

Result<SystemState> NetconfSession::systemState()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        if (!data) {
            return SystemState{};
        }
        return parseSystemState(*data);
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read the system state", exception));
    }
}

Result<> NetconfSession::applyEditForest(const std::vector<libyang::DataNode>& trees, bool commit)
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
        if (commit) {
            session_->commit();
        }
        return {};
    } catch (const std::exception& exception) {
        if (commit) {
            // Never leave the candidate dirty after a failed
            // edit/commit: the next apply would otherwise commit
            // these changes too. Edit-only callers own the candidate
            // and discard it themselves on failure.
            try {
                session_->discard();
            } catch (const std::exception&) {
                // Best effort; the original error is the one reported.
            }
        }
        return std::unexpected(wrap("cannot apply the configuration", exception));
    }
}

std::vector<std::pair<std::string, std::string>> interfaceCloneTypes()
{
    // Mirrors kernel::ianaTypeForCloneDriver (src/kernel/Interface.cpp)
    // plus wlan, whose VAP creation goes through stelleri-wireless.
    // FreeBSD-only kinds with no iana-if-type identity carry the
    // stelleri-if-type identity of the same name.
    return {
        {"vlan", "iana-if-type:l2vlan"},
        {"bridge", "iana-if-type:bridge"},
        {"lagg", "iana-if-type:ieee8023adLag"},
        {"lo", "iana-if-type:softwareLoopback"},
        {"epair", "stelleri-if-type:epair"},
        {"tap", "stelleri-if-type:tap"},
        {"tun", "stelleri-if-type:tun"},
        {"gif", "stelleri-if-type:gif"},
        {"gre", "stelleri-if-type:gre"},
        {"vxlan", "stelleri-if-type:vxlan"},
        {"geneve", "stelleri-if-type:geneve"},
        {"wg", "stelleri-if-type:wg"},
        {"stf", "iana-if-type:sixToFour"},
        {"ovpn", "stelleri-if-type:ovpn"},
        {"me", "stelleri-if-type:me"},
        {"carp", "iana-if-type:other"},
        {"disc", "stelleri-if-type:disc"},
        {"enc", "stelleri-if-type:enc"},
        {"pflog", "stelleri-if-type:pflog"},
        {"pfsync", "stelleri-if-type:pfsync"},
        {"faith", "stelleri-if-type:faith"},
        {"ppp", "iana-if-type:other"},
        {"sppp", "iana-if-type:other"},
        {"wlan", "iana-if-type:ieee80211"},
    };
}

std::optional<std::string> cloneTypeIdentity(const std::string& cloneType)
{
    for (const auto& [driver, identity] : interfaceCloneTypes()) {
        if (driver == cloneType) {
            return identity;
        }
    }
    return std::nullopt;
}

namespace {

// Forest builder for interface edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildInterfaceForest(libyang::Context& ctx, const std::vector<InterfaceEdit>& edits,
    const std::vector<Interface>& known,
    std::vector<libyang::DataNode>& forest)
{
    const auto typeOf = [&known](const std::string& name) -> std::string {
        for (const auto& interface : known) {
            if (interface.name == name && !interface.type.empty()) {
                return interface.type;
            }
        }
        return "iana-if-type:ethernetCsmacd";
    };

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
        } else if (edit.cloneType) {
            // Every known clone driver names its type identity; an
            // unknown driver must carry an explicit type instead of
            // silently inheriting ethernet.
            auto identity = cloneTypeIdentity(*edit.cloneType);
            if (!identity) {
                return fail("unknown clone-type '" + *edit.cloneType
                    + "' (known: vlan bridge lagg lo epair tap tun gif gre "
                      "vxlan geneve wg stf ovpn me carp disc enc pflog pfsync faith "
                      "ppp sppp wlan; set an explicit type for another "
                      "FreeBSD cloner)");
            }
            desiredType = *identity;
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
        {
            const auto booleanLeaf = [&](const std::string& path,
                                           const std::optional<bool>& value) -> Result<> {
                return value ? setLeaf(ctx, forest, path, *value ? "true" : "false")
                             : Result<>{};
            };
            const auto textLeaf = [&](const std::string& path,
                                        const std::optional<std::string>& value) -> Result<> {
                return value ? setLeaf(ctx, forest, path, *value) : Result<>{};
            };
            const auto numberLeaf = [&](const std::string& path,
                                          const std::optional<std::uint32_t>& value) -> Result<> {
                return value ? setLeaf(ctx, forest, path, std::to_string(*value)) : Result<>{};
            };
            for (const auto& member : edit.memberInterfaces) {
                if (auto res = setLeaf(ctx, forest,
                        base + "/stelleri-interfaces:member-interfaces", member); !res) {
                    return res;
                }
            }
            for (const auto& member : edit.removeMemberInterfaces) {
                if (auto res = setLeaf(ctx, forest,
                        base + "/stelleri-interfaces:member-interfaces", member, true); !res) {
                    return res;
                }
            }
            const std::pair<std::string, Result<>> extra[] = {
                {"link-up-down-trap-enable",
                    booleanLeaf(base + "/link-up-down-trap-enable", edit.linkUpDownTrapEnable)},
                {"lagg-protocol",
                    textLeaf(base + "/stelleri-interfaces:lagg-protocol", edit.laggProtocol)},
                {"tunnel-source",
                    textLeaf(base + "/stelleri-interfaces:tunnel-source", edit.tunnelSource)},
                {"tunnel-destination", textLeaf(base + "/stelleri-interfaces:tunnel-destination",
                                           edit.tunnelDestination)},
                {"tunnel-network-instance",
                    textLeaf(base + "/stelleri-interfaces:bind-tunnel-ni-name",
                        edit.tunnelNetworkInstance)},
                {"ipv4-enabled", booleanLeaf(base + "/ietf-ip:ipv4/enabled", edit.ipv4Enabled)},
                {"ipv4-forwarding",
                    booleanLeaf(base + "/ietf-ip:ipv4/forwarding", edit.ipv4Forwarding)},
                {"ipv6-enabled", booleanLeaf(base + "/ietf-ip:ipv6/enabled", edit.ipv6Enabled)},
                {"ipv6-forwarding",
                    booleanLeaf(base + "/ietf-ip:ipv6/forwarding", edit.ipv6Forwarding)},
                {"ipv6-mtu", numberLeaf(base + "/ietf-ip:ipv6/mtu", edit.ipv6Mtu)},
                {"ipv4-network-instance",
                    textLeaf(base + "/ietf-ip:ipv4/ietf-network-instance:bind-ni-name",
                        edit.ipv4NetworkInstance)},
                {"ipv6-network-instance",
                    textLeaf(base + "/ietf-ip:ipv6/ietf-network-instance:bind-ni-name",
                        edit.ipv6NetworkInstance)},
                {"dup-addr-detect-transmits",
                    numberLeaf(base + "/ietf-ip:ipv6/dup-addr-detect-transmits",
                        edit.dupAddrDetectTransmits)},
                {"autoconf-create-global-addresses",
                    booleanLeaf(base + "/ietf-ip:ipv6/autoconf/create-global-addresses",
                        edit.autoconfCreateGlobalAddresses)},
                {"autoconf-create-temporary-addresses",
                    booleanLeaf(base + "/ietf-ip:ipv6/autoconf/create-temporary-addresses",
                        edit.autoconfCreateTemporaryAddresses)},
                {"temporary-valid-lifetime",
                    numberLeaf(base + "/ietf-ip:ipv6/autoconf/temporary-valid-lifetime",
                        edit.temporaryValidLifetime)},
                {"temporary-preferred-lifetime",
                    numberLeaf(base + "/ietf-ip:ipv6/autoconf/temporary-preferred-lifetime",
                        edit.temporaryPreferredLifetime)},
            };
            for (const auto& [name, result] : extra) {
                if (!result) {
                    return result;
                }
            }
            if (edit.tunnelSource.has_value() != edit.tunnelDestination.has_value()) {
                return fail("tunnel-source and tunnel-destination must be set together");
            }
        }
        for (const auto& [path, value] : edit.localLeaves) {
            if (auto res = setLeaf(ctx, forest,
                    base + "/stelleri-interfaces:" + path, value); !res) {
                return res;
            }
        }
        for (const auto& [path, values] : edit.localLeafLists) {
            for (const auto& value : values) {
                if (auto res = setLeaf(ctx, forest,
                        base + "/stelleri-interfaces:" + path, value); !res) {
                    return res;
                }
            }
        }
        for (const auto& [path, placeholder] : edit.removeLocalLeaves) {
            if (auto res = setLeaf(ctx, forest,
                    base + "/stelleri-interfaces:" + path, placeholder, true);
                !res) {
                return res;
            }
        }
        for (const auto& [path, values] : edit.removeLocalLeafLists) {
            for (const auto& value : values) {
                if (auto res = setLeaf(ctx, forest,
                        base + "/stelleri-interfaces:" + path, value, true);
                    !res) {
                    return res;
                }
            }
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
                {"link-up-down-trap-enable", base + "/link-up-down-trap-enable|true"},
                {"lagg-protocol", base + "/stelleri-interfaces:lagg-protocol|failover"},
                {"tunnel-source", base + "/stelleri-interfaces:tunnel-source|192.0.2.1"},
                {"tunnel-destination",
                    base + "/stelleri-interfaces:tunnel-destination|192.0.2.2"},
                {"tunnel-network-instance",
                    base + "/stelleri-interfaces:bind-tunnel-ni-name|default"},
                {"ipv4-enabled", base + "/ietf-ip:ipv4/enabled|true"},
                {"ipv4-forwarding", base + "/ietf-ip:ipv4/forwarding|false"},
                {"ipv6-enabled", base + "/ietf-ip:ipv6/enabled|true"},
                {"ipv6-forwarding", base + "/ietf-ip:ipv6/forwarding|false"},
                {"ipv6-mtu", base + "/ietf-ip:ipv6/mtu|1280"},
                {"ipv4-network-instance",
                    base + "/ietf-ip:ipv4/ietf-network-instance:bind-ni-name|default"},
                {"ipv6-network-instance",
                    base + "/ietf-ip:ipv6/ietf-network-instance:bind-ni-name|default"},
                {"dup-addr-detect-transmits",
                    base + "/ietf-ip:ipv6/dup-addr-detect-transmits|1"},
                {"autoconf-create-global-addresses",
                    base + "/ietf-ip:ipv6/autoconf/create-global-addresses|true"},
                {"autoconf-create-temporary-addresses",
                    base + "/ietf-ip:ipv6/autoconf/create-temporary-addresses|false"},
                {"temporary-valid-lifetime",
                    base + "/ietf-ip:ipv6/autoconf/temporary-valid-lifetime|604800"},
                {"temporary-preferred-lifetime",
                    base + "/ietf-ip:ipv6/autoconf/temporary-preferred-lifetime|86400"},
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
    return {};
}

} // namespace

Result<> NetconfSession::applyInterfaceEdits(const std::vector<InterfaceEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    // The type leaf is mandatory, so the interfaces are looked up first.
    auto knownResult = interfaces();
    if (!knownResult) {
        return std::unexpected(knownResult.error());
    }
    const std::vector<Interface>& known = *knownResult;
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildInterfaceForest(ctx, edits, known, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builder for address edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildAddressForest(libyang::Context& ctx, const std::vector<AddressEdit>& edits,
    const std::vector<Interface>& known,
    std::vector<libyang::DataNode>& forest)
{
    const auto typeOf = [&known](const std::string& name) -> std::string {
        for (const auto& interface : known) {
            if (interface.name == name && !interface.type.empty()) {
                return interface.type;
            }
        }
        return "iana-if-type:ethernetCsmacd";
    };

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
        for (const auto& [leaf, value] : edit.localLeaves) {
            if (auto res = setLeaf(ctx, forest,
                    addrBase + "/stelleri-interfaces:" + leaf, value); !res) {
                return res;
            }
        }
    }
    return {};
}

} // namespace

Result<> NetconfSession::applyAddressEdits(const std::vector<AddressEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    // The type leaf is mandatory, so the interfaces are looked up first.
    auto knownResult = interfaces();
    if (!knownResult) {
        return std::unexpected(knownResult.error());
    }
    const std::vector<Interface>& known = *knownResult;
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildAddressForest(ctx, edits, known, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builder for static-route edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildStaticRouteForest(libyang::Context& ctx, const std::vector<StaticRouteEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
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
        if (edit.protocolDescription) {
            if (auto res = setLeaf(ctx, forest, protoBase + "/description",
                    *edit.protocolDescription); !res) {
                return res;
            }
        }
        if (edit.description) {
            if (auto res = setLeaf(ctx, forest, routeBase + "/description",
                    *edit.description); !res) {
                return res;
            }
        }
        if (!edit.nextHops.empty()) {
            if (edit.specialNextHop || edit.gateway || edit.outgoingInterface) {
                return fail("next-hop-list cannot combine with a simple/special next-hop");
            }
            std::uint32_t index = 1;
            for (const auto& [gateway, outgoing] : edit.nextHops) {
                const std::string hopBase = routeBase
                    + "/next-hop/next-hop-list/next-hop[index='" + std::to_string(index++) + "']";
                if (auto res = setLeaf(ctx, forest, hopBase + "/index",
                        std::to_string(index - 1)); !res) {
                    return res;
                }
                if (gateway) {
                    if (auto res = setLeaf(ctx, forest, hopBase + "/next-hop-address",
                            *gateway); !res) {
                        return res;
                    }
                }
                if (outgoing) {
                    if (auto res = setLeaf(ctx, forest,
                            hopBase + "/ietf-routing:outgoing-interface", *outgoing); !res) {
                        return res;
                    }
                }
                if (!gateway && !outgoing) {
                    return fail("next-hop-list entry needs a gateway or outgoing interface");
                }
            }
            continue;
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
    return {};
}

} // namespace

Result<> NetconfSession::applyStaticRouteEdits(const std::vector<StaticRouteEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildStaticRouteForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builder for network-instance edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildNetworkInstanceForest(libyang::Context& ctx, const std::vector<NetworkInstanceEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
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
        if (edit.description) {
            if (auto res = setLeaf(ctx, forest, base + "/description", *edit.description);
                !res) {
                return res;
            }
        }
        for (const auto& field : edit.removeFields) {
            const std::pair<std::string, std::string> targets[] = {
                {"fib", base + "/stelleri-network-instance:fib|0"},
                {"firewall-set", base + "/stelleri-ipfw:firewall-set|0"},
                {"enabled", base + "/enabled|true"},
                {"description", base + "/description|"},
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
    return {};
}

} // namespace

Result<> NetconfSession::applyNetworkInstanceEdits(const std::vector<NetworkInstanceEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildNetworkInstanceForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builder for LLDP edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildLldpForest(libyang::Context& ctx, const std::vector<LldpEdit>& edits,
    const std::vector<Interface>& known,
    std::vector<libyang::DataNode>& forest)
{
    const auto typeOf = [&known](const std::string& name) -> std::string {
        for (const auto& interface : known) {
            if (interface.name == name && !interface.type.empty()) {
                return interface.type;
            }
        }
        return "iana-if-type:ethernetCsmacd";
    };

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
            if (edit.interfacePortDescription) {
                if (auto res = setLeaf(ctx, forest, base + "/port-description",
                        *edit.interfacePortDescription, edit.remove); !res) {
                    return res;
                }
            }
            for (const auto& tlv : edit.interfaceCustomTlvNames) {
                if (auto res = setLeaf(ctx, forest, base + "/custom-tlv-names", tlv); !res) {
                    return res;
                }
            }
            for (const auto& tlv : edit.removeInterfaceCustomTlvNames) {
                if (auto res = setLeaf(ctx, forest, base + "/custom-tlv-names", tlv, true);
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
        const std::pair<std::optional<std::string>, const char*> globalText[] = {
            {edit.chassisId, "/chassis-id"},
            {edit.chassisIdType, "/chassis-id-type"},
            {edit.managementInterface, "/management-interface"},
        };
        for (const auto& [value, leafName] : globalText) {
            if (value) {
                if (auto res = setLeaf(ctx, forest, globalBase + leafName, *value,
                        edit.remove); !res) {
                    return res;
                }
            }
        }
        for (const auto& tlv : edit.suppressTlvAdvertisement) {
            if (auto res = setLeaf(ctx, forest, globalBase + "/suppress-tlv-advertisement",
                    tlv); !res) {
                return res;
            }
        }
        for (const auto& tlv : edit.removeSuppressTlvAdvertisement) {
            if (auto res = setLeaf(ctx, forest, globalBase + "/suppress-tlv-advertisement",
                    tlv, true); !res) {
                return res;
            }
        }
        for (const auto& tlv : edit.customTlvs) {
            const std::string tlvBase = "/openconfig-lldp:lldp/custom-tlvs/tlv[name='"
                + tlv.name + "']/config";
            if (tlv.remove) {
                if (auto res = setLeaf(ctx, forest, tlvBase + "/name", tlv.name, true);
                    !res) {
                    return res;
                }
                continue;
            }
            if (auto res = setLeaf(ctx, forest, tlvBase + "/name", tlv.name); !res) {
                return res;
            }
            if (tlv.type) {
                if (auto res = setLeaf(ctx, forest, tlvBase + "/type",
                        std::to_string(*tlv.type)); !res) {
                    return res;
                }
            }
            if (tlv.oui) {
                if (auto res = setLeaf(ctx, forest, tlvBase + "/oui", *tlv.oui); !res) {
                    return res;
                }
            }
            if (tlv.ouiSubtype) {
                if (auto res = setLeaf(ctx, forest, tlvBase + "/oui-subtype",
                        std::to_string(*tlv.ouiSubtype)); !res) {
                    return res;
                }
            }
            if (tlv.value) {
                if (auto res = setLeaf(ctx, forest, tlvBase + "/value", *tlv.value); !res) {
                    return res;
                }
            }
        }
    }
    return {};
}

} // namespace

Result<> NetconfSession::applyLldpEdits(const std::vector<LldpEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    // Interface edits reference an openconfig-interfaces entry (the LLDP
    // interface name is a leafref into it), so the interfaces are looked
    // up for their types first, like in applyInterfaceEdits.
    std::vector<Interface> known;
    for (const auto& edit : edits) {
        if (edit.interfaceName) {
            auto interfacesResult = interfaces();
            if (!interfacesResult) {
                return std::unexpected(interfacesResult.error());
            }
            known = std::move(*interfacesResult);
            break;
        }
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildLldpForest(ctx, edits, known, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builder for neighbor edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildNeighborForest(libyang::Context& ctx, const std::vector<NeighborEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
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
    return {};
}

} // namespace

Result<> NetconfSession::applyNeighborEdits(const std::vector<NeighborEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildNeighborForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builder for ACL edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildAclForest(libyang::Context& ctx, const std::vector<AclEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
    auto qualified = [](const std::string& value, const char* module) {
        return value.find(':') != std::string::npos
            ? value
            : std::string(module) + ":" + value;
    };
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
            if (ace.name.empty()
                || (ace.family != "ipv4" && ace.family != "ipv6"
                    && ace.family != "eth")) {
                return fail("ACE edit requires a name and family ipv4/ipv6/eth");
            }
            const bool hasEth = ace.ethSourceMac || ace.ethSourceMacMask
                || ace.ethDestinationMac || ace.ethDestinationMacMask
                || ace.ethertype;
            if (ace.family == "eth"
                && (ace.protocol || ace.sourceNetwork || ace.destinationNetwork
                    || ace.dscp || ace.ecn || ace.length || ace.ttl
                    || ace.flowLabel || ace.ihl || ace.ipv4Flags || ace.offset
                    || ace.identification || ace.sourcePort
                    || ace.destinationPort || ace.icmpType || ace.icmpCode)) {
                return fail("eth ACE '" + ace.name
                    + "' carries IP/L4 match fields; use family ipv4/ipv6 "
                      "for a mixed eth+IP ACE");
            }
            if (ace.ethSourceMacMask && !ace.ethSourceMac) {
                return fail("ACE '" + ace.name
                    + "' source-mac-address-mask without source-mac-address");
            }
            if (ace.ethDestinationMacMask && !ace.ethDestinationMac) {
                return fail("ACE '" + ace.name
                    + "' destination-mac-address-mask without "
                      "destination-mac-address");
            }
            if (hasEth && edit.type
                && edit.type->find("eth") == std::string::npos) {
                return fail("ACE '" + ace.name
                    + "' has eth matches but ACL type '" + *edit.type
                    + "' is not an eth/mixed-eth type");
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
            {
                const std::string ethBase = aceBase + "/matches/eth";
                const std::pair<const char*, const std::optional<std::string>*> ethFields[] = {
                    {"source-mac-address", &ace.ethSourceMac},
                    {"source-mac-address-mask", &ace.ethSourceMacMask},
                    {"destination-mac-address", &ace.ethDestinationMac},
                    {"destination-mac-address-mask", &ace.ethDestinationMacMask},
                    {"ethertype", &ace.ethertype},
                };
                for (const auto& [leafName, value] : ethFields) {
                    if (value != nullptr && value->has_value()) {
                        if (auto res = setLeaf(ctx, forest,
                                ethBase + "/" + leafName, **value); !res) {
                            return res;
                        }
                    }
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
            {
                const auto num = [&](const std::string& path,
                                       const std::optional<std::uint32_t>& value) -> Result<> {
                    return value ? setLeaf(ctx, forest, path, std::to_string(*value))
                                 : Result<>{};
                };
                const auto text = [&](const std::string& path,
                                        const std::optional<std::string>& value) -> Result<> {
                    return value ? setLeaf(ctx, forest, path, *value) : Result<>{};
                };
                const std::string matches = aceBase + "/matches";
                const Result<> fields[] = {
                    ace.logging ? setLeaf(ctx, forest, aceBase + "/actions/logging",
                                      *ace.logging ? "true" : "false")
                                : Result<>{},
                    text(matches + "/ingress-interface", ace.ingressInterface),
                    text(matches + "/egress-interface", ace.egressInterface),
                    num(matchBase + "/dscp", ace.dscp),
                    num(matchBase + "/ecn", ace.ecn),
                    num(matchBase + "/length", ace.length),
                    num(matchBase + "/ttl", ace.ttl),
                    num(matchBase + "/flow-label", ace.flowLabel),
                    num(matchBase + "/ihl", ace.ihl),
                    text(matchBase + "/flags", ace.ipv4Flags),
                    num(matchBase + "/offset", ace.offset),
                    num(matchBase + "/identification", ace.identification),
                };
                for (const auto& result : fields) {
                    if (!result) {
                        return result;
                    }
                }
                const auto port = [&](const std::string& container,
                                        const std::optional<std::string>& value) -> Result<> {
                    if (!value) {
                        return {};
                    }
                    const auto dash = value->find('-');
                    const auto colon = value->find(':');
                    if (colon != std::string::npos) {
                        if (auto res = setLeaf(ctx, forest, container + "/operator",
                                value->substr(0, colon)); !res) {
                            return res;
                        }
                        return setLeaf(ctx, forest, container + "/port",
                            value->substr(colon + 1));
                    }
                    if (dash == std::string::npos) {
                        return fail("port match must be lower-upper or operator:port, not '"
                            + *value + "'");
                    }
                    if (auto res = setLeaf(ctx, forest, container + "/lower-port",
                            value->substr(0, dash)); !res) {
                        return res;
                    }
                    return setLeaf(ctx, forest, container + "/upper-port",
                        value->substr(dash + 1));
                };
                if (ace.l4 != "tcp" && ace.l4 != "udp" && ace.l4 != "icmp") {
                    return fail("ACE l4 must be tcp, udp or icmp, not '" + ace.l4 + "'");
                }
                const std::string l4Base = matches + "/" + ace.l4;
                if (auto res = port(l4Base + "/source-port", ace.sourcePort); !res) {
                    return res;
                }
                if (auto res = port(l4Base + "/destination-port", ace.destinationPort); !res) {
                    return res;
                }
                const Result<> l4Fields[] = {
                    num(l4Base + "/type", ace.icmpType),
                    num(l4Base + "/code", ace.icmpCode),
                    num(l4Base + "/rest-of-header", ace.icmpRestOfHeader),
                    num(l4Base + "/sequence-number", ace.tcpSequenceNumber),
                    num(l4Base + "/acknowledgement-number", ace.tcpAcknowledgementNumber),
                    num(l4Base + "/data-offset", ace.tcpDataOffset),
                    num(l4Base + "/reserved", ace.tcpReserved),
                    text(l4Base + "/flags", ace.tcpFlags),
                    num(l4Base + "/window-size", ace.tcpWindowSize),
                    num(l4Base + "/urgent-pointer", ace.tcpUrgentPointer),
                    text(l4Base + "/options", ace.tcpOptions),
                    num(l4Base + "/length", ace.udpLength),
                };
                for (const auto& result : l4Fields) {
                    if (!result) {
                        return result;
                    }
                }
            }
        }
    }
    return {};
}

} // namespace

Result<> NetconfSession::applyAclEdits(const std::vector<AclEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildAclForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Shared leaf setters for the typed builders below.
struct LeafSetter {
    libyang::Context& ctx;
    std::vector<libyang::DataNode>& forest;

    Result<> text(const std::string& path, const std::optional<std::string>& value,
        bool remove = false) const
    {
        return value ? setLeaf(ctx, forest, path, *value, remove) : Result<>{};
    }
    Result<> boolean(const std::string& path, const std::optional<bool>& value,
        bool remove = false) const
    {
        return value ? setLeaf(ctx, forest, path, *value ? "true" : "false", remove)
                     : Result<>{};
    }
    template <typename Number>
    Result<> number(const std::string& path, const std::optional<Number>& value,
        bool remove = false) const
    {
        return value ? setLeaf(ctx, forest, path, std::to_string(*value), remove) : Result<>{};
    }
    Result<> removeFields(const std::vector<std::string>& fields,
        const std::vector<std::pair<std::string, std::string>>& targets,
        const std::string& what) const
    {
        for (const auto& field : fields) {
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
                return fail("unknown " + what + " field to remove: " + field);
            }
        }
        return {};
    }
};

bool isDatastoreName(const std::string& name)
{
    return name == "running" || name == "candidate" || name == "startup"
        || name == "operational";
}

std::string datastoreSuffix(const std::string& datastore)
{
    const auto colon = datastore.rfind(':');
    return colon == std::string::npos ? datastore : datastore.substr(colon + 1);
}

} // namespace

namespace {

// Forest builder for ietf-system edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildSystemForest(libyang::Context& ctx, const std::vector<SystemEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
    const LeafSetter set{ctx, forest};
    const std::string base = "/ietf-system:system";
    for (const auto& edit : edits) {
        if (!edit.dnsSearch.empty() || edit.dnsTimeout || edit.dnsAttempts) {
            return fail("dns search/timeout/attempts are stub-resolver "
                        "(resolv.conf) settings and are not supported: "
                        "stelleri DNS servers are unbound root forwarders "
                        "set over the unbound-control socket, which has no "
                        "equivalent; configure dns server addresses only");
        }
        const Result<> fields[] = {
            set.text(base + "/contact", edit.contact),
            set.text(base + "/hostname", edit.hostname),
            set.text(base + "/location", edit.location),
            set.text(base + "/clock/timezone-name", edit.timezoneName),
            set.number(base + "/clock/timezone-utc-offset", edit.timezoneUtcOffset),
            set.boolean(base + "/ntp/enabled", edit.ntpEnabled),
        };
        for (const auto& result : fields) {
            if (!result) {
                return result;
            }
        }
        if (edit.timezoneName && edit.timezoneUtcOffset) {
            return fail("timezone-name and timezone-utc-offset are alternatives");
        }
        for (const auto& server : edit.ntpServers) {
            const std::string serverBase = base + "/ntp/server[name='" + server.name + "']";
            if (server.remove) {
                if (auto res = setLeaf(ctx, forest, serverBase + "/name", server.name, true);
                    !res) {
                    return res;
                }
                continue;
            }
            const Result<> serverFields[] = {
                setLeaf(ctx, forest, serverBase + "/name", server.name),
                set.text(serverBase + "/udp/address", server.address),
                set.text(serverBase + "/association-type", server.associationType),
                set.boolean(serverBase + "/iburst", server.iburst),
                set.boolean(serverBase + "/prefer", server.prefer),
            };
            for (const auto& result : serverFields) {
                if (!result) {
                    return result;
                }
            }
        }
        for (const auto& search : edit.removeDnsSearch) {
            if (auto res = setLeaf(ctx, forest, base + "/dns-resolver/search", search, true);
                !res) {
                return res;
            }
        }
        for (const auto& server : edit.dnsServers) {
            const std::string serverBase
                = base + "/dns-resolver/server[name='" + server.name + "']";
            if (server.remove) {
                if (auto res = setLeaf(ctx, forest, serverBase + "/name", server.name, true);
                    !res) {
                    return res;
                }
                continue;
            }
            if (auto res = setLeaf(ctx, forest, serverBase + "/name", server.name); !res) {
                return res;
            }
            if (auto res = set.text(serverBase + "/udp-and-tcp/address", server.address);
                !res) {
                return res;
            }
        }
        for (const auto& device : edit.gpsDevices) {
            const std::string deviceBase
                = base + "/stelleri-system:gps/device[name='" + device.name + "']";
            if (device.remove) {
                if (auto res = setLeaf(ctx, forest, deviceBase + "/name",
                        device.name, true);
                    !res) {
                    return res;
                }
                continue;
            }
            if (!device.path || device.path->empty()
                || device.path->find_first_of(" \t\r\n") != std::string::npos) {
                return fail("gps device '" + device.name
                    + "' needs a path without whitespace (device path or gpsd URL)");
            }
            if (auto res = setLeaf(ctx, forest, deviceBase + "/name", device.name);
                !res) {
                return res;
            }
            if (auto res = set.text(deviceBase + "/path", device.path); !res) {
                return res;
            }
        }
        if (auto res = set.removeFields(edit.removeFields,
                {{"contact", base + "/contact|"},
                    {"hostname", base + "/hostname|host"},
                    {"location", base + "/location|"},
                    {"timezone-name", base + "/clock/timezone-name|UTC"},
                    {"timezone-utc-offset", base + "/clock/timezone-utc-offset|0"},
                    {"ntp-enabled", base + "/ntp/enabled|true"},
                    {"dns-timeout", base + "/dns-resolver/options/timeout|5"},
                    {"dns-attempts", base + "/dns-resolver/options/attempts|2"}},
                "system");
            !res) {
            return res;
        }
    }
    return {};
}

} // namespace

Result<> NetconfSession::applySystemEdits(const std::vector<SystemEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildSystemForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builder for NACM edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildNacmForest(libyang::Context& ctx, const std::vector<NacmEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
    const LeafSetter set{ctx, forest};
    const std::string base = "/ietf-netconf-acm:nacm";
    for (const auto& edit : edits) {
        const Result<> fields[] = {
            set.boolean(base + "/enable-nacm", edit.enableNacm),
            set.text(base + "/read-default", edit.readDefault),
            set.text(base + "/write-default", edit.writeDefault),
            set.text(base + "/exec-default", edit.execDefault),
            set.boolean(base + "/enable-external-groups", edit.enableExternalGroups),
        };
        for (const auto& result : fields) {
            if (!result) {
                return result;
            }
        }
        for (const auto* value : {&edit.readDefault, &edit.writeDefault, &edit.execDefault}) {
            if (*value && **value != "permit" && **value != "deny") {
                return fail("NACM default action must be permit or deny, not '" + **value + "'");
            }
        }
        for (const auto& group : edit.groups) {
            const std::string groupBase = base + "/groups/group[name='" + group.name + "']";
            if (group.remove) {
                if (auto res = setLeaf(ctx, forest, groupBase + "/name", group.name, true);
                    !res) {
                    return res;
                }
                continue;
            }
            if (auto res = setLeaf(ctx, forest, groupBase + "/name", group.name); !res) {
                return res;
            }
            for (const auto& user : group.userNames) {
                if (auto res = setLeaf(ctx, forest, groupBase + "/user-name", user); !res) {
                    return res;
                }
            }
            for (const auto& user : group.removeUserNames) {
                if (auto res = setLeaf(ctx, forest, groupBase + "/user-name", user, true);
                    !res) {
                    return res;
                }
            }
        }
        for (const auto& list : edit.ruleLists) {
            const std::string listBase = base + "/rule-list[name='" + list.name + "']";
            if (list.remove) {
                if (auto res = setLeaf(ctx, forest, listBase + "/name", list.name, true); !res) {
                    return res;
                }
                continue;
            }
            if (auto res = setLeaf(ctx, forest, listBase + "/name", list.name); !res) {
                return res;
            }
            for (const auto& group : list.groups) {
                if (auto res = setLeaf(ctx, forest, listBase + "/group", group); !res) {
                    return res;
                }
            }
            for (const auto& group : list.removeGroups) {
                if (auto res = setLeaf(ctx, forest, listBase + "/group", group, true); !res) {
                    return res;
                }
            }
            for (const auto& rule : list.rules) {
                const std::string ruleBase = listBase + "/rule[name='" + rule.name + "']";
                if (rule.remove) {
                    if (auto res = setLeaf(ctx, forest, ruleBase + "/name", rule.name, true);
                        !res) {
                        return res;
                    }
                    continue;
                }
                const int kinds = (rule.rpcName ? 1 : 0) + (rule.notificationName ? 1 : 0)
                    + (rule.path ? 1 : 0);
                if (kinds > 1) {
                    return fail("NACM rule '" + rule.name
                        + "' sets more than one of rpc-name/notification-name/path");
                }
                if (rule.action && *rule.action != "permit" && *rule.action != "deny") {
                    return fail("NACM rule action must be permit or deny, not '" + *rule.action
                        + "'");
                }
                const Result<> ruleFields[] = {
                    setLeaf(ctx, forest, ruleBase + "/name", rule.name),
                    set.text(ruleBase + "/module-name", rule.moduleName),
                    set.text(ruleBase + "/rpc-name", rule.rpcName),
                    set.text(ruleBase + "/notification-name", rule.notificationName),
                    set.text(ruleBase + "/path", rule.path),
                    set.text(ruleBase + "/access-operations", rule.accessOperations),
                    set.text(ruleBase + "/action", rule.action),
                    set.text(ruleBase + "/comment", rule.comment),
                };
                for (const auto& result : ruleFields) {
                    if (!result) {
                        return result;
                    }
                }
            }
        }
        if (auto res = set.removeFields(edit.removeFields,
                {{"enable-nacm", base + "/enable-nacm|true"},
                    {"read-default", base + "/read-default|permit"},
                    {"write-default", base + "/write-default|deny"},
                    {"exec-default", base + "/exec-default|deny"},
                    {"enable-external-groups", base + "/enable-external-groups|true"}},
                "nacm");
            !res) {
            return res;
        }
    }
    return {};
}

} // namespace

Result<> NetconfSession::applyNacmEdits(const std::vector<NacmEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildNacmForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builder for ipfw edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildIpfwForest(libyang::Context& ctx, const std::vector<IpfwEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
    const LeafSetter set{ctx, forest};
    const std::string base = "/stelleri-ipfw:ipfw";
    for (const auto& edit : edits) {
        for (const auto& instance : edit.nat44) {
            const std::string instanceBase = base + "/nat44/instance[instance='"
                + std::to_string(instance.instance) + "']";
            if (instance.remove) {
                if (auto res = setLeaf(ctx, forest, instanceBase + "/instance",
                        std::to_string(instance.instance), true);
                    !res) {
                    return res;
                }
                continue;
            }
            if (instance.address.has_value() == instance.interface.has_value()) {
                return fail("NAT44 instance needs exactly one of address/interface (alias)");
            }
            const Result<> fields[] = {
                setLeaf(ctx, forest, instanceBase + "/instance",
                    std::to_string(instance.instance)),
                set.text(instanceBase + "/address", instance.address),
                set.text(instanceBase + "/interface", instance.interface),
            };
            for (const auto& result : fields) {
                if (!result) {
                    return result;
                }
            }
        }
        for (const auto& pipe : edit.pipes) {
            const std::string pipeBase
                = base + "/dummynet/pipe[pipe='" + std::to_string(pipe.pipe) + "']";
            if (pipe.remove) {
                if (auto res = setLeaf(ctx, forest, pipeBase + "/pipe",
                        std::to_string(pipe.pipe), true);
                    !res) {
                    return res;
                }
                continue;
            }
            if (pipe.queueSlots && pipe.queueBytes) {
                return fail("dummynet pipe queue-size is slots or bytes, not both");
            }
            const Result<> fields[] = {
                setLeaf(ctx, forest, pipeBase + "/pipe", std::to_string(pipe.pipe)),
                set.number(pipeBase + "/bandwidth", pipe.bandwidth),
                set.number(pipeBase + "/delay", pipe.delay),
                set.number(pipeBase + "/burst", pipe.burst),
                set.number(pipeBase + "/queue-slots", pipe.queueSlots),
                set.number(pipeBase + "/queue-bytes", pipe.queueBytes),
                set.text(pipeBase + "/packet-loss-rate", pipe.packetLossRate),
                set.boolean(pipeBase + "/noerror", pipe.noerror),
            };
            for (const auto& result : fields) {
                if (!result) {
                    return result;
                }
            }
            if (auto res = set.removeFields(pipe.removeFields,
                    {{"bandwidth", pipeBase + "/bandwidth|0"},
                        {"delay", pipeBase + "/delay|0"},
                        {"burst", pipeBase + "/burst|0"},
                        {"queue-slots", pipeBase + "/queue-slots|0"},
                        {"queue-bytes", pipeBase + "/queue-bytes|0"},
                        {"packet-loss-rate", pipeBase + "/packet-loss-rate|0"},
                        {"noerror", pipeBase + "/noerror|false"}},
                    "dummynet pipe");
                !res) {
                return res;
            }
        }
        for (const auto& queue : edit.queues) {
            const std::string queueBase
                = base + "/dummynet/queue[queue='" + std::to_string(queue.queue) + "']";
            if (queue.remove) {
                if (auto res = setLeaf(ctx, forest, queueBase + "/queue",
                        std::to_string(queue.queue), true);
                    !res) {
                    return res;
                }
                continue;
            }
            if (queue.queueSlots && queue.queueBytes) {
                return fail("dummynet queue queue-size is slots or bytes, not both");
            }
            const Result<> fields[] = {
                setLeaf(ctx, forest, queueBase + "/queue", std::to_string(queue.queue)),
                set.number(queueBase + "/pipe", queue.pipe),
                set.number(queueBase + "/weight", queue.weight),
                set.number(queueBase + "/queue-slots", queue.queueSlots),
                set.number(queueBase + "/queue-bytes", queue.queueBytes),
                set.number(queueBase + "/buckets", queue.buckets),
            };
            for (const auto& result : fields) {
                if (!result) {
                    return result;
                }
            }
            if (auto res = set.removeFields(queue.removeFields,
                    {{"weight", queueBase + "/weight|1"},
                        {"queue-slots", queueBase + "/queue-slots|0"},
                        {"queue-bytes", queueBase + "/queue-bytes|0"},
                        {"buckets", queueBase + "/buckets|0"}},
                    "dummynet queue");
                !res) {
                return res;
            }
        }
    }
    return {};
}

} // namespace

Result<> NetconfSession::applyIpfwEdits(const std::vector<IpfwEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildIpfwForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builder for ACL-attachment edits: appends to `forest` (one tree
// per top-level node, merged with trees other domains already put
// there) instead of sending anything. applyEditBatch builds every
// domain into one forest and sends a single edit-config.
Result<> buildAclAttachmentForest(libyang::Context& ctx, const std::vector<AclAttachmentEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
    for (const auto& edit : edits) {
        if (edit.interface.empty() || edit.aclName.empty()
            || (edit.direction != "ingress" && edit.direction != "egress")) {
            return fail("ACL attachment needs interface, acl name and ingress/egress");
        }
        const std::string base = "/ietf-access-control-list:acls/attachment-points/interface"
            "[interface-id='"
            + edit.interface + "']/" + edit.direction + "/acl-sets/acl-set[name='"
            + edit.aclName + "']";
        if (auto res = setLeaf(ctx, forest, base + "/name", edit.aclName, edit.remove); !res) {
            return res;
        }
    }
    return {};
}

} // namespace

Result<> NetconfSession::applyAclAttachmentEdits(const std::vector<AclAttachmentEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildAclAttachmentForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

namespace {

// Forest builders for keystore/truststore edits (ietf-keystore /
// ietf-truststore with ietf-crypto-types groupings): append to
// `forest` like the other domains. Paths are unqualified below the
// top-level container, as with the ACL packet-fields leaves;
// identity values are qualified with ietf-crypto-types.
Result<> buildEncryptedValue(libyang::Context& ctx,
    std::vector<libyang::DataNode>& forest, const std::string& containerBase,
    const std::optional<std::string>& encryptedValue,
    const std::optional<std::string>& encryptedValueFormat,
    const std::optional<std::string>& symmetricRef,
    const std::optional<std::string>& asymmetricRef, const std::string& what)
{
    if (!encryptedValueFormat) {
        return fail(what + " encrypted value requires encrypted-value-format");
    }
    if (symmetricRef.has_value() == asymmetricRef.has_value()) {
        return fail(what
            + " encrypted value requires exactly one encrypted-by reference "
              "(symmetric-key-ref or asymmetric-key-ref)");
    }
    const Result<> fields[] = {
        setLeaf(ctx, forest, containerBase + "/encrypted-value-format",
            qualifyIdentity(*encryptedValueFormat, "ietf-crypto-types")),
        setLeaf(ctx, forest, containerBase + "/encrypted-value", *encryptedValue),
        symmetricRef ? setLeaf(ctx, forest,
                           containerBase + "/encrypted-by/symmetric-key-ref",
                           *symmetricRef)
                     : Result<>{},
        asymmetricRef ? setLeaf(ctx, forest,
                            containerBase + "/encrypted-by/asymmetric-key-ref",
                            *asymmetricRef)
                      : Result<>{},
    };
    for (const auto& result : fields) {
        if (!result) {
            return result;
        }
    }
    return {};
}

Result<> buildSymmetricKeyForest(libyang::Context& ctx,
    const std::vector<SymmetricKeyEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
    for (const auto& edit : edits) {
        if (edit.name.empty()) {
            return fail("symmetric key edit requires a name");
        }
        const std::string base = "/ietf-keystore:keystore/symmetric-keys/"
                                 "symmetric-key[name='"
            + edit.name + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, base + "/name", edit.name, true); !res) {
                return res;
            }
            continue;
        }
        const int types = (edit.cleartextKey ? 1 : 0) + (edit.hidden ? 1 : 0)
            + (edit.encryptedValue ? 1 : 0);
        if (types > 1) {
            return fail("symmetric key '" + edit.name
                + "' sets more than one of cleartext/hidden/encrypted");
        }
        if (edit.hidden && edit.keyFormat) {
            return fail("hidden symmetric key '" + edit.name
                + "' must not carry key-format (schema must)");
        }
        if ((edit.cleartextKey || edit.encryptedValue) && !edit.keyFormat) {
            return fail("symmetric key '" + edit.name
                + "' cleartext/encrypted value requires key-format");
        }
        if (auto res = setLeaf(ctx, forest, base + "/name", edit.name); !res) {
            return res;
        }
        if (edit.keyFormat) {
            if (auto res = setLeaf(ctx, forest, base + "/key-format",
                    qualifyIdentity(*edit.keyFormat, "ietf-crypto-types")); !res) {
                return res;
            }
        }
        if (edit.cleartextKey) {
            if (auto res = setLeaf(ctx, forest, base + "/cleartext-symmetric-key",
                    *edit.cleartextKey); !res) {
                return res;
            }
        }
        if (edit.hidden) {
            if (auto res = setNode(ctx, forest, base + "/hidden-symmetric-key",
                    std::nullopt); !res) {
                return res;
            }
        }
        if (edit.encryptedValue) {
            if (auto res = buildEncryptedValue(ctx, forest,
                    base + "/encrypted-symmetric-key", edit.encryptedValue,
                    edit.encryptedValueFormat, edit.encryptedBySymmetricKeyRef,
                    edit.encryptedByAsymmetricKeyRef,
                    "symmetric key '" + edit.name + "'"); !res) {
                return res;
            }
        }
    }
    return {};
}

Result<> buildAsymmetricKeyForest(libyang::Context& ctx,
    const std::vector<AsymmetricKeyEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
    for (const auto& edit : edits) {
        if (edit.name.empty()) {
            return fail("asymmetric key edit requires a name");
        }
        const std::string base = "/ietf-keystore:keystore/asymmetric-keys/"
                                 "asymmetric-key[name='"
            + edit.name + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, base + "/name", edit.name, true); !res) {
                return res;
            }
            continue;
        }
        if (edit.publicKey.has_value() != edit.publicKeyFormat.has_value()) {
            return fail("asymmetric key '" + edit.name
                + "' public-key and public-key-format go together");
        }
        const int types = (edit.cleartextPrivateKey ? 1 : 0)
            + (edit.hiddenPrivateKey ? 1 : 0) + (edit.encryptedPrivateKey ? 1 : 0);
        if (types > 1) {
            return fail("asymmetric key '" + edit.name
                + "' sets more than one private-key type");
        }
        if (edit.hiddenPrivateKey && edit.privateKeyFormat) {
            return fail("hidden private key '" + edit.name
                + "' must not carry private-key-format (schema must)");
        }
        if ((edit.cleartextPrivateKey || edit.encryptedPrivateKey)
            && !edit.privateKeyFormat) {
            return fail("asymmetric key '" + edit.name
                + "' cleartext/encrypted private key requires private-key-format");
        }
        if (auto res = setLeaf(ctx, forest, base + "/name", edit.name); !res) {
            return res;
        }
        const auto identity = [&](const std::string& path,
                                  const std::optional<std::string>& value) {
            return value ? setLeaf(ctx, forest, path,
                               qualifyIdentity(*value, "ietf-crypto-types"))
                         : Result<>{};
        };
        const auto text = [&](const std::string& path,
                              const std::optional<std::string>& value) {
            return value ? setLeaf(ctx, forest, path, *value) : Result<>{};
        };
        const Result<> fields[] = {
            identity(base + "/public-key-format", edit.publicKeyFormat),
            text(base + "/public-key", edit.publicKey),
            identity(base + "/private-key-format", edit.privateKeyFormat),
            text(base + "/cleartext-private-key", edit.cleartextPrivateKey),
        };
        for (const auto& result : fields) {
            if (!result) {
                return result;
            }
        }
        if (edit.hiddenPrivateKey) {
            if (auto res = setNode(ctx, forest, base + "/hidden-private-key",
                    std::nullopt); !res) {
                return res;
            }
        }
        if (edit.encryptedPrivateKey) {
            if (auto res = buildEncryptedValue(ctx, forest,
                    base + "/encrypted-private-key", edit.encryptedPrivateKey,
                    edit.encryptedValueFormat, edit.encryptedBySymmetricKeyRef,
                    edit.encryptedByAsymmetricKeyRef,
                    "asymmetric key '" + edit.name + "'"); !res) {
                return res;
            }
        }
        for (const auto& cert : edit.certificates) {
            if (cert.name.empty()) {
                return fail("asymmetric key '" + edit.name
                    + "' certificate requires a name");
            }
            const std::string certBase = base + "/certificates/certificate[name='"
                + cert.name + "']";
            if (cert.remove) {
                if (auto res = setLeaf(ctx, forest, certBase + "/name", cert.name,
                        true); !res) {
                    return res;
                }
                continue;
            }
            if (!cert.certData) {
                return fail("certificate '" + cert.name + "' of asymmetric key '"
                    + edit.name + "' requires cert-data (mandatory in schema)");
            }
            if (auto res = setLeaf(ctx, forest, certBase + "/name", cert.name); !res) {
                return res;
            }
            if (auto res = setLeaf(ctx, forest, certBase + "/cert-data",
                    *cert.certData); !res) {
                return res;
            }
        }
    }
    return {};
}

Result<> buildTruststoreCertificateForest(libyang::Context& ctx,
    const std::vector<TruststoreCertificateEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
    for (const auto& edit : edits) {
        if (edit.bag.empty()) {
            return fail("truststore certificate edit requires a certificate-bag name");
        }
        const std::string bagBase = "/ietf-truststore:truststore/certificate-bags/"
                                    "certificate-bag[name='"
            + edit.bag + "']";
        if (edit.removeBag) {
            if (auto res = setLeaf(ctx, forest, bagBase + "/name", edit.bag, true);
                !res) {
                return res;
            }
            continue;
        }
        if (auto res = setLeaf(ctx, forest, bagBase + "/name", edit.bag); !res) {
            return res;
        }
        if (edit.bagDescription) {
            if (auto res = setLeaf(ctx, forest, bagBase + "/description",
                    *edit.bagDescription); !res) {
                return res;
            }
        }
        if (edit.name.empty()) {
            continue; // bag-only edit
        }
        const std::string certBase = bagBase + "/certificate[name='" + edit.name + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, certBase + "/name", edit.name, true);
                !res) {
                return res;
            }
            continue;
        }
        if (!edit.certData) {
            return fail("truststore certificate '" + edit.name + "' in bag '"
                + edit.bag + "' requires cert-data (mandatory in schema)");
        }
        if (auto res = setLeaf(ctx, forest, certBase + "/name", edit.name); !res) {
            return res;
        }
        if (auto res = setLeaf(ctx, forest, certBase + "/cert-data", *edit.certData);
            !res) {
            return res;
        }
    }
    return {};
}

Result<> buildTruststorePublicKeyForest(libyang::Context& ctx,
    const std::vector<TruststorePublicKeyEdit>& edits,
    std::vector<libyang::DataNode>& forest)
{
    for (const auto& edit : edits) {
        if (edit.bag.empty()) {
            return fail("truststore public-key edit requires a public-key-bag name");
        }
        const std::string bagBase = "/ietf-truststore:truststore/public-key-bags/"
                                    "public-key-bag[name='"
            + edit.bag + "']";
        if (edit.removeBag) {
            if (auto res = setLeaf(ctx, forest, bagBase + "/name", edit.bag, true);
                !res) {
                return res;
            }
            continue;
        }
        if (auto res = setLeaf(ctx, forest, bagBase + "/name", edit.bag); !res) {
            return res;
        }
        if (edit.bagDescription) {
            if (auto res = setLeaf(ctx, forest, bagBase + "/description",
                    *edit.bagDescription); !res) {
                return res;
            }
        }
        if (edit.name.empty()) {
            continue; // bag-only edit
        }
        const std::string keyBase = bagBase + "/public-key[name='" + edit.name + "']";
        if (edit.remove) {
            if (auto res = setLeaf(ctx, forest, keyBase + "/name", edit.name, true);
                !res) {
                return res;
            }
            continue;
        }
        if (!edit.publicKeyFormat || !edit.publicKey) {
            return fail("truststore public key '" + edit.name + "' in bag '"
                + edit.bag
                + "' requires public-key-format and public-key (mandatory)");
        }
        const Result<> fields[] = {
            setLeaf(ctx, forest, keyBase + "/name", edit.name),
            setLeaf(ctx, forest, keyBase + "/public-key-format",
                qualifyIdentity(*edit.publicKeyFormat, "ietf-crypto-types")),
            setLeaf(ctx, forest, keyBase + "/public-key", *edit.publicKey),
        };
        for (const auto& result : fields) {
            if (!result) {
                return result;
            }
        }
    }
    return {};
}

} // namespace


Result<> NetconfSession::applySymmetricKeyEdits(
    const std::vector<SymmetricKeyEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildSymmetricKeyForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

Result<> NetconfSession::applyAsymmetricKeyEdits(
    const std::vector<AsymmetricKeyEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildAsymmetricKeyForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

Result<> NetconfSession::applyTruststoreCertificateEdits(
    const std::vector<TruststoreCertificateEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildTruststoreCertificateForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

Result<> NetconfSession::applyTruststorePublicKeyEdits(
    const std::vector<TruststorePublicKeyEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    auto ctx = session_->libyangContext();
    std::vector<libyang::DataNode> forest;
    if (auto built = buildTruststorePublicKeyForest(ctx, edits, forest); !built) {
        return built;
    }
    return forest.empty() ? Result<>{} : applyEditForest(forest, commit);
}

Result<> validateLeafEdits(const std::vector<LeafEdit>& edits)
{
    for (const auto& edit : edits) {
        if (edit.path.size() < 2 || edit.path.front() != '/'
            || edit.path.find(':') == std::string::npos
            || edit.path.find_first_of("<> \t\n") != std::string::npos) {
            return fail("leaf edit path must be an absolute module-qualified data path "
                        "(no XML, no spaces): '"
                + edit.path + "'");
        }
        if (edit.operation != "merge" && edit.operation != "replace"
            && edit.operation != "create" && edit.operation != "delete"
            && edit.operation != "remove") {
            return fail("leaf edit operation must be merge/replace/create/delete/remove, not '"
                + edit.operation + "'");
        }
    }
    return {};
}

namespace {

// Appends generic leaf edits to an existing forest (the batched
// multi-domain edit merges them with the typed domains' trees).
Result<> buildLeafEditsInto(libyang::Context& context,
    const std::vector<LeafEdit>& edits, const std::vector<ConfigEntry>& current,
    std::vector<libyang::DataNode>& forest)
{
    if (auto valid = validateLeafEdits(edits); !valid) {
        return valid;
    }
    for (const auto& edit : edits) {
        std::optional<std::string> value = edit.value;
        if (!value && (edit.operation == "delete" || edit.operation == "remove")) {
            // Placeholder from the current value so the edit tree can
            // carry the leaf being deleted.
            for (const auto& entry : current) {
                if (entry.path == edit.path) {
                    value = entry.value;
                    break;
                }
            }
        }
        if (auto res = setNode(context, forest, edit.path, value, edit.operation); !res) {
            return res;
        }
    }
    return {};
}

} // namespace

Result<std::vector<libyang::DataNode>> buildLeafEditForest(libyang::Context& context,
    const std::vector<LeafEdit>& edits, const std::vector<ConfigEntry>& current)
{
    std::vector<libyang::DataNode> forest;
    if (auto built = buildLeafEditsInto(context, edits, current, forest); !built) {
        return std::unexpected(built.error());
    }
    return forest;
}

Result<std::vector<libyang::DataNode>> buildEditBatchForest(libyang::Context& context,
    const EditBatch& batch, const std::vector<Interface>& knownInterfaces,
    const std::vector<ConfigEntry>& current)
{
    std::vector<libyang::DataNode> forest;
    const Result<> built[] = {
        buildInterfaceForest(context, batch.interfaces, knownInterfaces, forest),
        buildAddressForest(context, batch.addresses, knownInterfaces, forest),
        buildNeighborForest(context, batch.neighbors, forest),
        buildStaticRouteForest(context, batch.staticRoutes, forest),
        buildNetworkInstanceForest(context, batch.networkInstances, forest),
        buildLldpForest(context, batch.lldp, knownInterfaces, forest),
        buildAclForest(context, batch.acls, forest),
        buildAclAttachmentForest(context, batch.aclAttachments, forest),
    };
    for (const auto& result : built) {
        if (!result) {
            return std::unexpected(result.error());
        }
    }
    // Wireless edits expand to generic leaf edits under the interface
    // entry, so they merge into the same trees as interface edits.
    auto wireless = wirelessLeafEdits(batch.wireless);
    if (!wireless) {
        return std::unexpected(wireless.error());
    }
    auto wirelessRadios = wirelessRadioLeafEdits(batch.wirelessRadios);
    if (!wirelessRadios) {
        return std::unexpected(wirelessRadios.error());
    }
    auto netgraph = netgraphLeafEdits(batch.netgraph);
    if (!netgraph) {
        return std::unexpected(netgraph.error());
    }
    auto vnet = vnetLeafEdits(batch.vnetJails, batch.epairPairs);
    if (!vnet) {
        return std::unexpected(vnet.error());
    }
    auto jails = jailLeafEdits(batch.jails);
    if (!jails) {
        return std::unexpected(jails.error());
    }
    auto virtualMachines = vmLeafEdits(batch.virtualMachines);
    if (!virtualMachines) {
        return std::unexpected(virtualMachines.error());
    }
    auto zfsPools = zfsLeafEdits(batch.zfsPools);
    if (!zfsPools) {
        return std::unexpected(zfsPools.error());
    }
    const Result<> rest[] = {
        buildLeafEditsInto(context, *wireless, current, forest),
        buildLeafEditsInto(context, *wirelessRadios, current, forest),
        buildLeafEditsInto(context, *netgraph, current, forest),
        buildLeafEditsInto(context, *vnet, current, forest),
        buildLeafEditsInto(context, *jails, current, forest),
        buildLeafEditsInto(context, *virtualMachines, current, forest),
        buildLeafEditsInto(context, *zfsPools, current, forest),
        buildSystemForest(context, batch.system, forest),
        buildNacmForest(context, batch.nacm, forest),
        buildIpfwForest(context, batch.ipfw, forest),
        buildSymmetricKeyForest(context, batch.symmetricKeys, forest),
        buildAsymmetricKeyForest(context, batch.asymmetricKeys, forest),
        buildTruststoreCertificateForest(context, batch.truststoreCertificates, forest),
        buildTruststorePublicKeyForest(context, batch.truststorePublicKeys, forest),
        buildLeafEditsInto(context, batch.leaves, current, forest),
    };
    for (const auto& result : rest) {
        if (!result) {
            return std::unexpected(result.error());
        }
    }
    return forest;
}

Result<> NetconfSession::applyLeafEdits(const std::vector<LeafEdit>& edits, bool commit)
{
    if (edits.empty()) {
        return {};
    }
    std::vector<ConfigEntry> current;
    for (const auto& edit : edits) {
        if (!edit.value && (edit.operation == "delete" || edit.operation == "remove")) {
            if (auto running = runningConfig()) {
                current = std::move(*running);
            }
            break;
        }
    }
    auto ctx = session_->libyangContext();
    auto forest = buildLeafEditForest(ctx, edits, current);
    if (!forest) {
        return std::unexpected(forest.error());
    }
    return forest->empty() ? Result<>{} : applyEditForest(*forest, commit);
}

Result<> NetconfSession::editConfig(const std::vector<LeafEdit>& edits)
{
    return applyLeafEdits(edits, false);
}

Result<> NetconfSession::applyEditBatch(const EditBatch& batch, bool commit)
{
    if (batch.empty()) {
        return {};
    }
    // Interface/address/LLDP-interface edits need the mandatory type
    // leaf, looked up once for the whole batch.
    std::vector<Interface> known;
    bool needKnown = !batch.interfaces.empty() || !batch.addresses.empty();
    for (const auto& edit : batch.lldp) {
        needKnown = needKnown || edit.interfaceName.has_value();
    }
    if (needKnown) {
        auto interfacesResult = interfaces();
        if (!interfacesResult) {
            return std::unexpected(interfacesResult.error());
        }
        known = std::move(*interfacesResult);
    }
    // Leaf delete/remove edits without a value take a placeholder
    // from the running configuration, as in applyLeafEdits.
    std::vector<ConfigEntry> current;
    bool needCurrent = false;
    for (const auto& edit : batch.leaves) {
        needCurrent = needCurrent
            || (!edit.value
                && (edit.operation == "delete" || edit.operation == "remove"));
    }
    // Epair a-jail/b-jail deletions likewise carry no value; the
    // placeholder is the running jail name.
    for (const auto& edit : batch.epairPairs) {
        needCurrent = needCurrent || !edit.removeFields.empty();
    }
    if (needCurrent) {
        if (auto running = runningConfig()) {
            current = std::move(*running);
        }
    }
    auto ctx = session_->libyangContext();
    auto forest = buildEditBatchForest(ctx, batch, known, current);
    if (!forest) {
        // Nothing was sent; the candidate is untouched.
        return std::unexpected(forest.error());
    }
    if (forest->empty()) {
        return {};
    }
    // One edit-config carrying every domain, then one commit.
    // applyEditForest discards the candidate on edit/commit failure
    // when committing, so a failed batch leaves nothing applied and
    // no dirty candidate behind.
    return applyEditForest(*forest, commit);
}

Result<std::optional<libyang::DataNode>> NetconfSession::sendNetconfRpc(
    const std::string& module, const std::string& name,
    const std::vector<std::pair<std::string, std::optional<std::string>>>& leaves)
{
    if (!session_) {
        return fail("the session is closed");
    }
    auto ctx = session_->libyangContext();
    if (!ctx.getModuleLatest(module)) {
        return fail("the " + module
            + " module is not loaded in the client context (check the yang directory)");
    }
    const std::string base = "/" + module + ":" + name;
    try {
        std::optional<libyang::DataNode> root;
        if (leaves.empty()) {
            root = treeRoot(ctx.newPath(base));
        }
        for (const auto& [path, value] : leaves) {
            const std::string full = path.starts_with("/") ? path : base + "/" + path;
            if (!root) {
                root = treeRoot(value ? ctx.newPath(full, *value) : ctx.newPath(full));
            } else if (value) {
                if (!root->newPath(full, *value, libyang::CreationOptions::Update)) {
                    return fail("cannot build the " + name + " RPC input for " + full);
                }
            } else if (!root->newPath(full)) {
                return fail("cannot build the " + name + " RPC input for " + full);
            }
        }
        if (!root) {
            return fail("cannot build the " + name + " RPC input");
        }
        return sendRpc(*root);
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot build the " + name + " RPC input", exception));
    }
}

Result<> NetconfSession::sendNetconfRpcOk(const std::string& module, const std::string& name,
    const std::vector<std::pair<std::string, std::optional<std::string>>>& leaves)
{
    auto output = sendNetconfRpc(module, name, leaves);
    if (!output) {
        return std::unexpected(output.error());
    }
    return {};
}

namespace {

std::vector<ConfigEntry> flattenRpcData(const std::optional<libyang::DataNode>& output)
{
    std::vector<ConfigEntry> result;
    if (!output) {
        return result;
    }
    // The output is the <data> anydata/anyxml node (or the RPC output
    // container); flatten every term leaf below it. Anydata children
    // keep their real data paths.
    for (const auto& entry : flattenEntries(*output)) {
        if (entry.path.find(":data") != std::string::npos
            && entry.path.ends_with(":data")) {
            continue;
        }
        result.push_back(entry);
    }
    return result;
}

Result<> checkWithDefaults(const std::optional<std::string>& withDefaults)
{
    if (withDefaults && *withDefaults != "report-all"
        && *withDefaults != "report-all-tagged" && *withDefaults != "trim"
        && *withDefaults != "explicit") {
        return fail("with-defaults must be report-all/report-all-tagged/trim/explicit, not '"
            + *withDefaults + "'");
    }
    return {};
}

} // namespace

Result<std::vector<ConfigEntry>> NetconfSession::get(
    const std::optional<std::string>& withDefaults)
{
    if (auto valid = checkWithDefaults(withDefaults); !valid) {
        return std::unexpected(valid.error());
    }
    std::vector<std::pair<std::string, std::optional<std::string>>> leaves;
    if (withDefaults) {
        leaves.emplace_back("ietf-netconf-with-defaults:with-defaults", *withDefaults);
    }
    auto output = sendNetconfRpc("ietf-netconf", "get", leaves);
    if (!output) {
        return std::unexpected(output.error());
    }
    return flattenRpcData(*output);
}

Result<std::vector<ConfigEntry>> NetconfSession::getConfig(const std::string& datastore,
    const std::optional<std::string>& withDefaults)
{
    const std::string name = datastoreSuffix(datastore);
    if (!isDatastoreName(name) || name == "operational") {
        return fail("get-config source must be running/candidate/startup, not '" + datastore
            + "' (operational is get-data)");
    }
    if (auto valid = checkWithDefaults(withDefaults); !valid) {
        return std::unexpected(valid.error());
    }
    std::vector<std::pair<std::string, std::optional<std::string>>> leaves;
    leaves.emplace_back("source/" + name, std::nullopt);
    if (withDefaults) {
        leaves.emplace_back("ietf-netconf-with-defaults:with-defaults", *withDefaults);
    }
    auto output = sendNetconfRpc("ietf-netconf", "get-config", leaves);
    if (!output) {
        return std::unexpected(output.error());
    }
    return flattenRpcData(*output);
}

Result<std::vector<ConfigEntry>> NetconfSession::getData(const std::string& datastore,
    const std::optional<std::string>& xpathFilter,
    const std::optional<std::string>& withDefaults,
    const std::optional<bool>& configFilter, const std::vector<std::string>& originFilter,
    const std::vector<std::string>& negatedOriginFilter,
    const std::optional<std::string>& maxDepth, bool withOrigin)
{
    const std::string name = datastoreSuffix(datastore);
    if (!isDatastoreName(name)) {
        return fail("get-data datastore must be running/candidate/startup/operational, not '"
            + datastore + "'");
    }
    if (auto valid = checkWithDefaults(withDefaults); !valid) {
        return std::unexpected(valid.error());
    }
    if (!originFilter.empty() && !negatedOriginFilter.empty()) {
        return fail("origin-filter and negated-origin-filter are alternatives");
    }
    std::vector<std::pair<std::string, std::optional<std::string>>> leaves;
    leaves.emplace_back("datastore", qualifyIdentity(name, "ietf-datastores"));
    if (xpathFilter) {
        leaves.emplace_back("xpath-filter", *xpathFilter);
    }
    if (configFilter) {
        leaves.emplace_back("config-filter", *configFilter ? "true" : "false");
    }
    for (const auto& origin : originFilter) {
        leaves.emplace_back("origin-filter", qualifyIdentity(origin, "ietf-origin"));
    }
    for (const auto& origin : negatedOriginFilter) {
        leaves.emplace_back("negated-origin-filter", qualifyIdentity(origin, "ietf-origin"));
    }
    if (maxDepth) {
        leaves.emplace_back("max-depth", *maxDepth);
    }
    if (withOrigin) {
        leaves.emplace_back("with-origin", std::nullopt);
    }
    if (withDefaults) {
        leaves.emplace_back("ietf-netconf-with-defaults:with-defaults", *withDefaults);
    }
    auto output = sendNetconfRpc("ietf-netconf-nmda", "get-data", leaves);
    if (!output) {
        return std::unexpected(output.error());
    }
    return flattenRpcData(*output);
}

Result<std::vector<ConfigEntry>> NetconfSession::datastoreConfig(const std::string& datastore)
{
    return datastoreSuffix(datastore) == "operational" ? getData(datastore)
                                                       : getConfig(datastore);
}

Result<> NetconfSession::editData(const std::string& datastore,
    const std::vector<LeafEdit>& edits)
{
    const std::string name = datastoreSuffix(datastore);
    if (name != "candidate" && name != "operational") {
        return fail("edit-data supports the candidate and operational datastores, not '"
            + datastore + "'");
    }
    auto ctx = session_->libyangContext();
    auto forest = buildLeafEditForest(ctx, edits);
    if (!forest) {
        return std::unexpected(forest.error());
    }
    // Build the RPC tree, then attach the edit forest as the config
    // anydata. libyang-cpp does not bind anydata creation, so that
    // one call uses the C API here (see AGENTS.md), mirroring
    // src/netconf/Notifications.cpp. No XML text is assembled.
    try {
        auto root = treeRoot(ctx.newPath("/ietf-netconf-nmda:edit-data/datastore",
            qualifyIdentity(name, "ietf-datastores")));
        lyd_node* forestRaw = nullptr;
        for (const auto& tree : *forest) {
            lyd_node* copy = nullptr;
            if (lyd_dup_siblings(getRawNode(tree), nullptr, LYD_DUP_RECURSIVE, &copy)
                != LY_SUCCESS) {
                lyd_free_siblings(forestRaw);
                return fail("cannot build the edit-data payload");
            }
            if (!forestRaw) {
                forestRaw = copy;
            } else {
                lyd_node* last = forestRaw;
                while (last->next) {
                    last = last->next;
                }
                last->next = copy;
                copy->prev = last;
            }
        }
        const auto* module
            = ly_ctx_get_module_implemented(retrieveContext(ctx), "ietf-netconf-nmda");
        lyd_node* any = nullptr;
        if (!module
            || lyd_new_any(getRawNode(root), module, "config", forestRaw, nullptr, 0,
                   LYD_NEW_ANY_USE_VALUE, &any)
                != LY_SUCCESS) {
            lyd_free_siblings(forestRaw);
            return fail("cannot build the edit-data payload");
        }
        auto output = sendRpc(root);
        if (!output) {
            return std::unexpected(output.error());
        }
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot build the edit-data RPC input", exception));
    }
}

Result<> NetconfSession::deleteConfig(const std::string& target)
{
    const std::string name = datastoreSuffix(target);
    if (name != "startup") {
        return fail("delete-config target must be startup, not '" + target + "'");
    }
    return sendNetconfRpcOk("ietf-netconf", "delete-config",
        {{"target/startup", std::nullopt}});
}

Result<> NetconfSession::lock(const std::string& target)
{
    const std::string name = datastoreSuffix(target);
    if (!isDatastoreName(name) || name == "operational") {
        return fail("lock target must be running/candidate/startup, not '" + target + "'");
    }
    return sendNetconfRpcOk("ietf-netconf", "lock", {{"target/" + name, std::nullopt}});
}

Result<> NetconfSession::unlock(const std::string& target)
{
    const std::string name = datastoreSuffix(target);
    if (!isDatastoreName(name) || name == "operational") {
        return fail("unlock target must be running/candidate/startup, not '" + target + "'");
    }
    return sendNetconfRpcOk("ietf-netconf", "unlock", {{"target/" + name, std::nullopt}});
}

Result<> validateCommitRequest(const CommitRequest& request)
{
    if (request.persist && !request.confirmed) {
        return fail("persist requires a confirmed commit");
    }
    if (request.persistId && request.confirmed) {
        return fail("persist-id confirms a pending commit; it cannot start one");
    }
    if (request.confirmTimeout && !request.confirmed) {
        return fail("confirm-timeout requires a confirmed commit");
    }
    return {};
}

Result<> NetconfSession::commit(const CommitRequest& request)
{
    if (auto valid = validateCommitRequest(request); !valid) {
        return valid;
    }
    std::vector<std::pair<std::string, std::optional<std::string>>> leaves;
    if (request.confirmed) {
        leaves.emplace_back("confirmed", std::nullopt);
    }
    if (request.confirmTimeout) {
        leaves.emplace_back("confirm-timeout", std::to_string(*request.confirmTimeout));
    }
    if (request.persist) {
        leaves.emplace_back("persist", *request.persist);
    }
    if (request.persistId) {
        leaves.emplace_back("persist-id", *request.persistId);
    }
    return sendNetconfRpcOk("ietf-netconf", "commit", leaves);
}

Result<> NetconfSession::cancelCommit(const std::optional<std::string>& persistId)
{
    std::vector<std::pair<std::string, std::optional<std::string>>> leaves;
    if (persistId) {
        leaves.emplace_back("persist-id", *persistId);
    }
    return sendNetconfRpcOk("ietf-netconf", "cancel-commit", leaves);
}

Result<> NetconfSession::validate(const std::string& source)
{
    const std::string name = datastoreSuffix(source);
    if (!isDatastoreName(name) || name == "operational") {
        return fail("validate source must be running/candidate/startup, not '" + source + "'");
    }
    return sendNetconfRpcOk("ietf-netconf", "validate", {{"source/" + name, std::nullopt}});
}

Result<> NetconfSession::killSession(std::uint32_t sessionId)
{
    if (sessionId == 0) {
        return fail("kill-session requires a nonzero session-id");
    }
    return sendNetconfRpcOk("ietf-netconf", "kill-session",
        {{"session-id", std::to_string(sessionId)}});
}

Result<> NetconfSession::closeSession()
{
    auto result = sendNetconfRpcOk("ietf-netconf", "close-session", {});
    // The server closes the transport after the reply; drop our end
    // either way so later calls fail locally instead of hanging.
    session_.reset();
    rawSession_ = nullptr;
    return result;
}

Result<std::string> NetconfSession::getSchema(const std::string& identifier,
    const std::optional<std::string>& version, const std::optional<std::string>& format)
{
    if (identifier.empty()) {
        return fail("get-schema requires a module identifier");
    }
    std::vector<std::pair<std::string, std::optional<std::string>>> leaves;
    leaves.emplace_back("identifier", identifier);
    if (version) {
        leaves.emplace_back("version", *version);
    }
    if (format) {
        leaves.emplace_back("format", *format);
    }
    auto output = sendNetconfRpc("ietf-netconf-monitoring", "get-schema", leaves);
    if (!output) {
        return std::unexpected(output.error());
    }
    if (*output) {
        if (auto data = yang::value(**output, "data", "ietf-netconf-monitoring")) {
            return *data;
        }
        for (const auto& entry : flattenEntries(**output)) {
            if (entry.path.ends_with("/data")) {
                return entry.value;
            }
        }
    }
    return fail("get-schema reply carried no schema data");
}

Result<> NetconfSession::setCurrentDatetime(const std::string& datetime)
{
    if (datetime.empty()) {
        return fail("set-current-datetime requires a date-and-time value");
    }
    return sendNetconfRpcOk("ietf-system", "set-current-datetime",
        {{"current-datetime", datetime}});
}

Result<> NetconfSession::systemRestart()
{
    return sendNetconfRpcOk("ietf-system", "system-restart", {});
}

Result<> NetconfSession::systemShutdown()
{
    return sendNetconfRpcOk("ietf-system", "system-shutdown", {});
}

Result<> NetconfSession::killSubscription(std::uint32_t id)
{
    auto context = session_->libyangContext();
    // kill-subscription has the delete-subscription input shape.
    auto rpc = buildSubscriptionRpc(context, "delete-subscription", id, {});
    if (!rpc) {
        return std::unexpected(rpc.error());
    }
    // Rebuild under the kill-subscription name: same id leaf.
    try {
        auto kill = treeRoot(context.newPath(
            "/ietf-subscribed-notifications:kill-subscription/id", std::to_string(id)));
        auto output = sendRpc(kill);
        if (!output) {
            return std::unexpected(output.error());
        }
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot build the kill-subscription RPC input", exception));
    }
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

namespace {

Result<> validateSubtreeFilter(const std::vector<SubtreeFilterNode>& filter,
    const char* what)
{
    for (const auto& node : filter) {
        if (node.path.size() < 2 || node.path.front() != '/'
            || node.path.find(':') == std::string::npos
            || node.path.find_first_of("<> \t\n") != std::string::npos) {
            return fail(std::string(what)
                + " node path must be an absolute module-qualified data path "
                  "(no XML, no spaces): '"
                + node.path + "'");
        }
        if (node.value && node.value->empty()) {
            return fail(std::string(what)
                + " content-match value must not be empty; omit the value "
                  "for a containment/selection node: '"
                + node.path + "'");
        }
    }
    return {};
}

/// Builds a subtree filter forest from structured nodes and attaches
/// it as the anydata `name` (in `module`) below `parent`.
/// libyang-cpp does not bind anydata creation, so that one call uses
/// the C API here (see AGENTS.md), mirroring editData above and
/// src/netconf/Notifications.cpp. No XML text is assembled.
Result<> attachSubtreeFilter(libyang::Context& context, libyang::DataNode& parent,
    const char* module, const char* name,
    const std::vector<SubtreeFilterNode>& filter)
{
    std::vector<libyang::DataNode> forest;
    for (const auto& node : filter) {
        if (auto res = setNode(context, forest, node.path, node.value); !res) {
            return res;
        }
    }
    lyd_node* forestRaw = nullptr;
    for (const auto& tree : forest) {
        lyd_node* copy = nullptr;
        if (lyd_dup_siblings(getRawNode(tree), nullptr, LYD_DUP_RECURSIVE, &copy)
            != LY_SUCCESS) {
            lyd_free_siblings(forestRaw);
            return fail(std::string("cannot build the ") + name + " filter");
        }
        if (!forestRaw) {
            forestRaw = copy;
        } else {
            lyd_node* last = forestRaw;
            while (last->next) {
                last = last->next;
            }
            last->next = copy;
            copy->prev = last;
        }
    }
    const auto* schemaModule
        = ly_ctx_get_module_implemented(retrieveContext(context), module);
    lyd_node* any = nullptr;
    if (!schemaModule
        || lyd_new_any(getRawNode(parent), schemaModule, name, forestRaw, nullptr, 0,
               LYD_NEW_ANY_USE_VALUE, &any)
            != LY_SUCCESS) {
        lyd_free_siblings(forestRaw);
        return fail(std::string("cannot build the ") + name
            + " filter (is the subtree feature/module loaded?)");
    }
    return {};
}

} // namespace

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
            || !request.datastoreSubtreeFilter.empty()
            || request.trigger.kind != YangPushTrigger::Kind::None) {
            return fail("datastore filters and yang-push triggers need a datastore target");
        }
        const int streamFilters = (request.streamFilterName ? 1 : 0)
            + (request.streamXpathFilter ? 1 : 0)
            + (request.streamSubtreeFilter.empty() ? 0 : 1);
        if (streamFilters > 1) {
            return fail("stream-filter-name, stream-xpath-filter and "
                        "stream-subtree-filter are alternatives");
        }
        if (auto valid = validateSubtreeFilter(request.streamSubtreeFilter,
                "stream-subtree-filter");
            !valid) {
            return valid;
        }
    }
    if (request.datastore) {
        if (request.datastore->empty()) {
            return fail("subscription datastore must not be empty");
        }
        if (request.replayStartTime || request.streamFilterName || request.streamXpathFilter
            || !request.streamSubtreeFilter.empty()) {
            return fail("stream filters and replay need a stream target");
        }
        const int datastoreFilters = (request.selectionFilterRef ? 1 : 0)
            + (request.datastoreXpathFilter ? 1 : 0)
            + (request.datastoreSubtreeFilter.empty() ? 0 : 1);
        if (datastoreFilters > 1) {
            return fail("selection-filter-ref, datastore-xpath-filter and "
                        "datastore-subtree-filter are alternatives");
        }
        if (auto valid = validateSubtreeFilter(request.datastoreSubtreeFilter,
                "datastore-subtree-filter");
            !valid) {
            return valid;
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
            // modify-subscription has no stream leaf (its input is id plus
            // subscription-policy-modifiable, which carries only the filter
            // choice); stream/replay are establish-only.
            if (!modify) {
                leaves.emplace_back(base + "/stream", *request.stream);
                if (request.replayStartTime) {
                    leaves.emplace_back(base + "/replay-start-time", *request.replayStartTime);
                }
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
        // Subtree filters are anydata: attach the structured filter
        // forest below the RPC input (stream target in
        // ietf-subscribed-notifications, datastore target in the
        // ietf-yang-push augment). Modify carries them too.
        if (!idOnly && !request.streamSubtreeFilter.empty()) {
            if (auto attached = attachSubtreeFilter(context, *root,
                    "ietf-subscribed-notifications", "stream-subtree-filter",
                    request.streamSubtreeFilter);
                !attached) {
                return std::unexpected(attached.error());
            }
        }
        if (!idOnly && !request.datastoreSubtreeFilter.empty()) {
            if (auto attached = attachSubtreeFilter(context, *root,
                    "ietf-yang-push", "datastore-subtree-filter",
                    request.datastoreSubtreeFilter);
                !attached) {
                return std::unexpected(attached.error());
            }
        }
        return *root;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot build the " + rpcName + " RPC input", exception));
    }
}

Notification parseNotification(const libyang::DataNode& data, const std::string& eventTime)
{
    Notification notification;
    if (data.isOpaque()) {
        // Unknown notification (its module is not in the client context):
        // keep the wire name and flattened entries, skip typed lookups.
        const auto opaque = data.asOpaque().name();
        notification.module = opaque.moduleOrNamespace.value_or("");
        notification.name = opaque.name;
        notification.eventTime = eventTime;
        notification.entries = flattenEntries(data);
        return notification;
    }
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
        // datastore-changes uses the ietf-yang-patch grouping:
        // datastore-changes/yang-patch/edit[...]. Grouping nodes take
        // the namespace of the using module (ietf-yang-push).
        auto patch = yang::child(*changes, "yang-patch", "ietf-yang-push");
        const auto& container = patch ? *patch : *changes;
        for (auto edit : yang::children(container, "edit", "ietf-yang-push")) {
            NotificationChange change;
            change.editId = leaf(edit, "edit-id", "ietf-yang-push");
            change.operation = leaf(edit, "operation", "ietf-yang-push");
            change.target = leaf(edit, "target", "ietf-yang-push");
            if (auto value = yang::child(edit, "value", "ietf-yang-push")) {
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
    nc_rpc* rpcObject = nc_rpc_act_generic(getRawNode(rpc), NC_PARAMTYPE_CONST);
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
            std::optional<libyang::DataNode> envelopeNode;
            std::optional<libyang::DataNode> result;
            if (envelope) {
                envelopeNode = libyang::wrapRawNode(envelope);
            }
            if (output) {
                result = libyang::wrapRawNode(output);
            }
            // An rpc-error is delivered as NC_MSG_REPLY; surface it as a failure.
            std::string detail;
            auto extractErrors = [&](const std::optional<libyang::DataNode>& node) {
                if (!node) {
                    return;
                }
                for (const auto& entry : flattenEntries(*node)) {
                    if (entry.path.find("rpc-error") != std::string::npos) {
                        detail += (detail.empty() ? "" : "; ") + entry.path + "=" + entry.value;
                    }
                }
            };
            extractErrors(envelopeNode);
            extractErrors(result);
            if (!detail.empty()) {
                return fail("the RPC failed: " + detail);
            }
            return result;
        }
        if (type == NC_MSG_NOTIF || type == NC_MSG_REPLY_ERR_MSGID) {
            // libnetconf2 discards notifications met while waiting for a
            // reply (both out-params are empty); wait for the reply itself.
            // The server defers notifications until after the reply, so
            // this is only a safety net. Free anything handed back.
            if (envelope) {
                lyd_free_all(envelope);
            }
            if (output) {
                lyd_free_all(output);
            }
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
            for (const auto& [name, module, target] :
                 {std::tuple{"stream-subtree-filter", "ietf-subscribed-notifications",
                      &info.streamSubtreeFilter},
                     std::tuple{"datastore-subtree-filter", "ietf-yang-push",
                         &info.datastoreSubtreeFilter}}) {
                if (auto filter = yang::child(node, name, module)) {
                    *target = flattenEntries(*filter);
                    if (target->empty()) {
                        // Containment-only filter: no leaves to flatten.
                        target->push_back(ConfigEntry{filter->path(), ""});
                    }
                }
            }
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
    // nc_recv_notif() takes the envelope pointer before the content pointer.
    const NC_MSG_TYPE type = nc_recv_notif(rawSession_, timeoutMs, &envelope, &notification);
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
    try {
        return parseNotification(libyang::wrapRawNode(notification), eventTime);
    } catch (const std::exception& exception) {
        return fail(std::string("cannot parse the notification: ") + exception.what());
    }
}

} // namespace stelleri::client
