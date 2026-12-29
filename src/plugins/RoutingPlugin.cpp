#include "plugins/RoutingPlugin.hpp"

#include "kernel/Route.hpp"
#include "plugins/LocalYang.hpp"
#include "plugins/NetworkInstance.hpp"
#include "core/YangUtils.hpp"

#include <libyang-cpp/Context.hpp>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <net/route.h>
#include <netinet/in.h>

#include <cerrno>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace stelleri {

namespace {

struct DesiredRoute {
    kernel::Route route;
    int fib = 0;

    bool operator==(const DesiredRoute&) const = default;
};

std::optional<kernel::Address> parseAddress(const std::string& text, int family, [[maybe_unused]] bool prefix)
{
    kernel::Address address;
    address.family = family;
    std::string host = text;
    const std::uint8_t maxPrefix = family == AF_INET ? 32 : 128;
    if (auto slash = text.find('/'); slash != std::string::npos) {
        host = text.substr(0, slash);
        const std::string prefixText = text.substr(slash + 1);
        if (prefixText.empty()) {
            return std::nullopt;
        }
        try {
            std::size_t used = 0;
            const auto value = std::stoul(prefixText, &used);
            if (used != prefixText.size() || value > maxPrefix) {
                return std::nullopt;
            }
            address.prefixLength = static_cast<std::uint8_t>(value);
        } catch (...) {
            return std::nullopt;
        }
    } else {
        address.prefixLength = maxPrefix;
    }

    if (family == AF_INET) {
        in_addr parsed{};
        if (::inet_pton(AF_INET, host.c_str(), &parsed) != 1) {
            return std::nullopt;
        }
        std::memcpy(address.bytes.data(), &parsed, 4);
    } else {
        in6_addr parsed{};
        if (::inet_pton(AF_INET6, host.c_str(), &parsed) != 1) {
            return std::nullopt;
        }
        std::memcpy(address.bytes.data(), &parsed, 16);
    }
    return address;
}

Result<> collectRoutes(const libyang::DataNode& protocol, const std::string& familyModule, int family,
    int fib, std::vector<DesiredRoute>& out)
{
    auto staticRoutes = yang::child(protocol, "static-routes", "ietf-routing");
    if (!staticRoutes) {
        return {};
    }
    auto familyContainer = yang::child(*staticRoutes, family == AF_INET ? "ipv4" : "ipv6", familyModule);
    if (!familyContainer) {
        return {};
    }
    for (auto route : yang::children(*familyContainer, "route", familyModule)) {
        auto prefix = yang::value(route, "destination-prefix", familyModule);
        if (!prefix) {
            return fail("static route is missing destination-prefix");
        }
        DesiredRoute desired;
        desired.fib = fib;
        desired.route.family = family;
        auto destination = parseAddress(*prefix, family, true);
        if (!destination) {
            return fail("invalid destination-prefix '" + *prefix + "'");
        }
        desired.route.destination = *destination;

        // next-hop-options is a choice inside route/next-hop: both
        // special-next-hop and next-hop-list live below that container.
        auto nextHop = yang::child(route, "next-hop", familyModule);
        if (!nextHop) {
            return fail("static route is missing next-hop");
        }
        if (yang::child(*nextHop, "next-hop-list", familyModule)) {
            return fail("next-hop-list is not supported");
        }
        if (auto special = yang::value(*nextHop, "special-next-hop")) {
            if (*special == "blackhole") {
                desired.route.blackhole = true;
            } else if (*special == "unreachable" || *special == "prohibit") {
                desired.route.reject = true;
            } else if (*special == "receive") {
                return fail("special-next-hop 'receive' is not supported");
            } else {
                return fail("unsupported special-next-hop '" + *special + "'");
            }
        } else {
            if (auto gateway = yang::value(*nextHop, "next-hop-address", familyModule)) {
                auto parsed = parseAddress(*gateway, family, false);
                if (!parsed) {
                    return fail("invalid next-hop-address '" + *gateway + "'");
                }
                desired.route.gateway = *parsed;
            }
            if (auto iface = yang::value(*nextHop, "outgoing-interface", "ietf-routing")) {
                desired.route.interface = *iface;
            }
        }
        out.push_back(std::move(desired));
    }
    return {};
}

Result<> collectRouting(const libyang::DataNode& routing,
    std::optional<int> forcedFib,
    const std::map<std::string, std::uint32_t>& fibs,
    std::vector<DesiredRoute>& result)
{
    auto protocols = yang::child(routing, "control-plane-protocols", "ietf-routing");
    if (!protocols) {
        return {};
    }
    for (auto protocol : yang::children(*protocols, "control-plane-protocol", "ietf-routing")) {
        auto enabled = yang::boolean(protocol, "enabled", "ietf-routing");
        if (enabled && !*enabled) {
            continue;
        }
        auto type = yang::value(protocol, "type", "ietf-routing");
        if (type && type->find("static") == std::string::npos) {
            return fail("unsupported control-plane-protocol type '" + *type + "' (only static is supported)");
        }

        int fib = forcedFib.value_or(0);
        if (!forcedFib) {
            if (auto networkInstance = localyang::value(protocol, "network-instance")) {
                const auto it = fibs.find(*networkInstance);
                if (it == fibs.end()) {
                    return fail("unknown or disabled network-instance '" + *networkInstance + "' for static route");
                }
                fib = static_cast<int>(it->second);
            }
        }
        if (auto res = collectRoutes(protocol, "ietf-ipv4-unicast-routing", AF_INET, fib, result); !res) {
            return res;
        }
        if (auto res = collectRoutes(protocol, "ietf-ipv6-unicast-routing", AF_INET6, fib, result); !res) {
            return res;
        }
    }
    return {};
}

Result<std::vector<DesiredRoute>> desiredRoutes(const std::optional<libyang::DataNode>& tree)
{
    std::vector<DesiredRoute> result;
    const auto fibs = networkInstanceFibs(tree);

    if (auto routing = yang::subtree(tree, "/ietf-routing:routing")) {
        if (auto res = collectRouting(*routing, std::nullopt, fibs, result); !res) {
            return std::unexpected(res.error());
        }
    }

    // Mounted routing data below each network instance root uses that
    // instance's FIB.
    auto instances = yang::subtree(tree, "/ietf-network-instance:network-instances");
    if (instances) {
        for (auto instance : yang::children(*instances, "network-instance", "ietf-network-instance")) {
            if (!localyang::instanceEnabled(instance)) {
                continue; // disabled: mounted routes are not desired
            }
            auto name = yang::value(instance, "name", "ietf-network-instance");
            int fib = 0;
            if (name) {
                const auto it = fibs.find(*name);
                if (it == fibs.end()) {
                    return fail("unknown network-instance '" + *name + "' for mounted routing");
                }
                fib = static_cast<int>(it->second);
            }
            for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
                auto rootNode = mountedRoot.node;
                if (auto mounted = yang::child(rootNode, "routing", "ietf-routing")) {
                    if (mountedRoot.rootName == "vsi-root") {
                        return fail("routing below a vsi-root (L2) network instance");
                    }
                    if (auto res = collectRouting(*mounted, fib, fibs, result); !res) {
                        return std::unexpected(res.error());
                    }
                }
            }
        }
    }
    return result;
}

struct DesiredAlgorithm {
    int fib = 0;
    int family = 0;
    std::string name;
    std::string ribName;

    bool operator==(const DesiredAlgorithm&) const = default;
};

struct RoutingSettings {
    std::optional<bool> multipath;
    std::vector<DesiredAlgorithm> algorithms;
};

/// System RIB names are fib<N>-ipv4 / fib<N>-ipv6 (see
/// provideOperational); those are the only RIBs that name a kernel
/// table a lookup algorithm can be fixed on.
bool parseSystemRibName(const std::string& name, int& fib, int& family)
{
    if (!name.starts_with("fib")) {
        return false;
    }
    const auto dash = name.find('-', 3);
    if (dash == std::string::npos || dash == 3) {
        return false;
    }
    const std::string suffix = name.substr(dash + 1);
    if (suffix == "ipv4") {
        family = AF_INET;
    } else if (suffix == "ipv6") {
        family = AF_INET6;
    } else {
        return false;
    }
    try {
        std::size_t used = 0;
        const auto value = std::stoul(name.substr(3, dash - 3), &used);
        if (used != dash - 3 || value > 2147483647ul) {
            return false;
        }
        fib = static_cast<int>(value);
    } catch (...) {
        return false;
    }
    return true;
}

Result<> collectSettingsFromRouting(const libyang::DataNode& routing,
    std::optional<int> mountedFib, RoutingSettings& settings)
{
    if (auto multipath = localyang::boolean(routing, "multipath")) {
        if (mountedFib) {
            return fail("stelleri-routing:multipath below a network "
                        "instance: net.route.multipath is per-VNET, set "
                        "it on the global routing container");
        }
        if (settings.multipath && *settings.multipath != *multipath) {
            return fail("conflicting stelleri-routing:multipath values");
        }
        settings.multipath = *multipath;
    }
    auto ribs = yang::child(routing, "ribs", "ietf-routing");
    if (!ribs) {
        return {};
    }
    for (auto rib : yang::children(*ribs, "rib", "ietf-routing")) {
        auto algorithm = localyang::value(rib, "lookup-algorithm");
        if (!algorithm) {
            continue;
        }
        const auto ribName = yang::value(rib, "name", "ietf-routing")
            .value_or("");
        DesiredAlgorithm desired;
        desired.name = *algorithm;
        desired.ribName = ribName;
        if (!parseSystemRibName(ribName, desired.fib, desired.family)) {
            return fail("lookup-algorithm on RIB '" + ribName
                + "': only the system RIBs fib<N>-ipv4 / fib<N>-ipv6 "
                  "name a kernel table");
        }
        if (auto family = yang::value(rib, "address-family",
                "ietf-routing")) {
            const std::string wanted = desired.family == AF_INET
                ? "ietf-routing:ipv4" : "ietf-routing:ipv6";
            if (*family != wanted) {
                return fail("lookup-algorithm on RIB '" + ribName
                    + "' with address-family " + *family
                    + " does not match the RIB name");
            }
        }
        if (mountedFib && desired.fib != *mountedFib) {
            return fail("lookup-algorithm on RIB '" + ribName
                + "' below a network instance owning FIB "
                + std::to_string(*mountedFib));
        }
        for (const auto& existing : settings.algorithms) {
            if (existing.fib == desired.fib
                && existing.family == desired.family) {
                if (existing.name != desired.name) {
                    return fail("conflicting lookup-algorithm values '"
                        + existing.name + "' and '" + desired.name
                        + "' for FIB " + std::to_string(desired.fib)
                        + (desired.family == AF_INET ? " IPv4" : " IPv6"));
                }
                desired.name.clear(); // duplicate of the same setting
                break;
            }
        }
        if (!desired.name.empty()) {
            settings.algorithms.push_back(std::move(desired));
        }
    }
    return {};
}

Result<RoutingSettings> desiredSettings(
    const std::optional<libyang::DataNode>& tree)
{
    RoutingSettings settings;
    if (auto routing = yang::subtree(tree, "/ietf-routing:routing")) {
        if (auto res = collectSettingsFromRouting(*routing, std::nullopt,
                settings);
            !res) {
            return std::unexpected(res.error());
        }
    }
    auto instances = yang::subtree(tree,
        "/ietf-network-instance:network-instances");
    if (instances) {
        const auto fibs = networkInstanceFibs(tree);
        for (auto instance : yang::children(*instances,
                 "network-instance", "ietf-network-instance")) {
            if (!localyang::instanceEnabled(instance)) {
                continue;
            }
            auto name = yang::value(instance, "name",
                "ietf-network-instance");
            if (!name) {
                continue;
            }
            const auto it = fibs.find(*name);
            if (it == fibs.end()) {
                continue; // desiredRoutes reports the unknown instance
            }
            for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
                auto rootNode = mountedRoot.node;
                if (auto mounted = yang::child(rootNode, "routing",
                        "ietf-routing")) {
                    if (mountedRoot.rootName == "vsi-root") {
                        continue; // desiredRoutes rejects L3 below vsi
                    }
                    if (auto res = collectSettingsFromRouting(*mounted,
                            static_cast<int>(it->second), settings);
                        !res) {
                        return std::unexpected(res.error());
                    }
                }
            }
        }
    }
    return settings;
}

/// Apply the candidate's multipath / lookup-algorithm settings.
/// Presence-managed: a leaf absent from the candidate is not touched
/// (and the kernel cannot return a fixed algorithm to automatic
/// selection), while a present leaf is enforced against the kernel on
/// every apply, so drift is corrected on the next commit.
Result<> applySettings(const std::optional<libyang::DataNode>& candidate)
{
    auto settings = desiredSettings(candidate);
    if (!settings) {
        return std::unexpected(settings.error());
    }
    if (settings->multipath) {
        auto current = kernel::routeMultipath();
        if (!current) {
            return std::unexpected(current.error());
        }
        if (*current != *settings->multipath) {
            if (auto res = kernel::setRouteMultipath(*settings->multipath);
                !res) {
                return res;
            }
        }
    }
    for (const auto& desired : settings->algorithms) {
        auto info = kernel::fibLookupAlgorithm(desired.fib, desired.family);
        if (!info) {
            return fail("lookup-algorithm for RIB '" + desired.ribName
                + "': " + info.error().message);
        }
        bool available = false;
        std::string availableList;
        for (const auto& name : info->available) {
            available = available || name == desired.name;
            availableList += (availableList.empty() ? "" : ", ") + name;
        }
        if (!available) {
            return fail("lookup-algorithm '" + desired.name + "' for RIB '"
                + desired.ribName + "' is not available for "
                + (desired.family == AF_INET ? "IPv4" : "IPv6")
                + " (available: " + availableList
                + "; module algorithms need their kernel module loaded)");
        }
        if (info->current != desired.name) {
            if (auto res = kernel::setFibLookupAlgorithm(desired.fib,
                    desired.family, desired.name);
                !res) {
                return fail("lookup-algorithm for RIB '" + desired.ribName
                    + "': " + res.error().message);
            }
        }
    }
    return {};
}

bool contains(const std::vector<DesiredRoute>& routes, const DesiredRoute& route)
{
    for (const auto& candidate : routes) {
        if (candidate == route) {
            return true;
        }
    }
    return false;
}

} // namespace

std::vector<std::string> RoutingPlugin::roots() const
{
    return {"/ietf-routing:routing", "/ietf-network-instance:network-instances"};
}

Result<> RoutingPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    auto previous = desiredRoutes(running);
    if (!previous) {
        return std::unexpected(previous.error());
    }
    auto desired = desiredRoutes(candidate);
    if (!desired) {
        return std::unexpected(desired.error());
    }
    if (auto res = applySettings(candidate); !res) {
        return res;
    }

    for (const auto& route : *previous) {
        if (contains(*desired, route)) {
            continue;
        }
        auto socket = kernel::RouteSocket::open(route.fib);
        if (!socket) {
            return fail(socket.error().message);
        }
        auto res = socket->remove(route.route);
        if (!res && res.error().code != ESRCH && res.error().code != ENOENT) {
            return res;
        }
    }

    for (const auto& route : *desired) {
        if (contains(*previous, route)) {
            continue;
        }
        auto socket = kernel::RouteSocket::open(route.fib);
        if (!socket) {
            return fail(socket.error().message);
        }
        auto res = socket->add(route.route);
        if (!res && res.error().code != EEXIST) {
            return res;
        }
    }
    return {};
}

Result<> RoutingPlugin::provideOperational(std::optional<libyang::DataNode>& root, libyang::Context& ctx)
{
    // Standard ietf-routing RIBs: one per FIB and address family,
    // named fib<N>-ipv4 / fib<N>-ipv6, with stelleri-routing:fib and
    // per-route stelleri-routing:flags. Global RIBs cover every FIB in
    // use; mounted RIBs below a network instance root report that
    // instance's FIB in its own tree.
    const auto instances = networkInstances(root);
    std::set<int> fibs{0};
    for (const auto& instance : instances) {
        if (instance.enabled && instance.fib <= 2147483647u) {
            fibs.insert(static_cast<int>(instance.fib));
        }
    }

    // Lookup-algorithm state per (FIB, family), read once; a kernel
    // without FIB_ALGO has no such sysctls and the leaves are omitted
    // rather than invented. Multipath state is global (per-VNET) and
    // only reported on the global routing container.
    std::map<std::pair<int, int>,
        std::optional<kernel::FibLookupAlgorithm>> algorithmCache;
    auto algorithmInfo = [&](int fib, int family)
        -> const std::optional<kernel::FibLookupAlgorithm>& {
        const auto key = std::make_pair(fib, family);
        auto it = algorithmCache.find(key);
        if (it == algorithmCache.end()) {
            std::optional<kernel::FibLookupAlgorithm> info;
            if (auto read = kernel::fibLookupAlgorithm(fib, family)) {
                info = *read;
            }
            it = algorithmCache.emplace(key, std::move(info)).first;
        }
        return it->second;
    };
    const auto multipath = kernel::routeMultipath();
    bool multipathReported = false;

    auto fillRibs = [&](const std::optional<libyang::DataNode>& parent,
                        const std::set<int>& whichFibs) -> Result<> {
        for (const int fib : whichFibs) {
            auto listed = kernel::RouteSocket::list(fib);
            if (!listed) {
                continue;
            }
            for (const int family : {AF_INET, AF_INET6}) {
                const std::string familyName = family == AF_INET ? "ipv4" : "ipv6";
                const std::string familyModule = family == AF_INET
                    ? "ietf-ipv4-unicast-routing" : "ietf-ipv6-unicast-routing";
                const std::string ribName =
                    "fib" + std::to_string(fib) + "-" + familyName;
                const std::string ribPath = "/ietf-routing:routing/ribs/rib[name='"
                    + ribName + "']";
                std::optional<libyang::DataNode> rib;
                try {
                    if (parent) {
                        rib = parent->newPath(
                            "ietf-routing:routing/ribs/rib[name='" + ribName
                                + "']/address-family",
                            "ietf-routing:" + familyName,
                            libyang::CreationOptions::Update);
                    } else {
                        rib = ctx.newPath(ribPath + "/address-family",
                            "ietf-routing:" + familyName);
                    }
                } catch (const std::exception& e) {
                    return fail(std::string("cannot add RIB state: ") + e.what());
                }
                if (!rib) {
                    continue;
                }
                // newPath() returns the first created (topmost) node, so
                // resolve the actual rib entry by path.
                auto ribNodeOpt = rib->findPath(
                    parent ? "ietf-routing:routing/ribs/rib[name='" + ribName + "']"
                           : ribPath);
                auto ribNode = ribNodeOpt ? *ribNodeOpt
                                          : (rib->parent() ? *rib->parent() : *rib);
                localyang::add(ribNode, "fib", std::to_string(fib), true);
                if (const auto& info = algorithmInfo(fib, family)) {
                    localyang::add(ribNode, "current-lookup-algorithm",
                        info->current, true);
                    for (const auto& name : info->available) {
                        localyang::add(ribNode,
                            "available-lookup-algorithms", name);
                    }
                }
                if (!parent && !multipathReported && multipath) {
                    auto routingNode = ribNode;
                    while (routingNode.parent()
                        && routingNode.schema().name() != "routing") {
                        routingNode = *routingNode.parent();
                    }
                    localyang::add(routingNode, "multipath-state",
                        *multipath ? "true" : "false", true);
                    multipathReported = true;
                }
                if (fib == 0) {
                    try {
                        ribNode.newPath("ietf-routing:default-rib", "true",
                            libyang::CreationOptions::Update);
                    } catch (const std::exception&) {
                        // default-rib is if-feature multiple-ribs; absent
                        // when the feature is not enabled.
                    }
                }
                for (const auto& route : *listed) {
                    if (route.family != family) {
                        continue;
                    }
                    char destination[INET6_ADDRSTRLEN] = {};
                    if (::inet_ntop(route.family, route.destination.bytes.data(),
                            destination, sizeof(destination)) == nullptr) {
                        continue;
                    }
                    const std::string prefix = std::string(destination) + "/"
                        + std::to_string(route.destination.prefixLength);
                    try {
                        // routes/route is a keyless list: each newPath
                        // creates a fresh entry, and the remaining
                        // leaves are added relative to that entry.
                        auto destNode = ribNode.newPath(
                            "ietf-routing:routes/route/" + familyModule
                                + ":destination-prefix",
                            prefix);
                        if (!destNode) {
                            continue;
                        }
                        // newPath() returns the topmost created node; locate
                        // the route entry we just added (keyless list, so
                        // pick the last route child).
                        auto routesNode = ribNode.findPath("ietf-routing:routes");
                        if (!routesNode) {
                            continue;
                        }
                        std::optional<libyang::DataNode> lastRoute;
                        for (auto child : routesNode->immediateChildren()) {
                            if (child.schema().name() == "route") {
                                lastRoute = child;
                            }
                        }
                        if (!lastRoute) {
                            continue;
                        }
                        auto entry = *lastRoute;
                        const bool isStatic = (route.flags & RTF_STATIC) != 0;
                        entry.newPath("ietf-routing:source-protocol",
                            isStatic ? "ietf-routing:static"
                                     : "ietf-routing:direct",
                            libyang::CreationOptions::Update);
                        entry.newPath("ietf-routing:active", std::nullopt,
                            libyang::CreationOptions::Update);
                        localyang::add(entry, "flags",
                            std::to_string(static_cast<std::uint32_t>(route.flags)),
                            true);
                        if ((route.flags & RTF_BLACKHOLE) != 0) {
                            entry.newPath(
                                "ietf-routing:next-hop/special-next-hop",
                                "blackhole", libyang::CreationOptions::Update);
                        } else if ((route.flags & RTF_REJECT) != 0) {
                            entry.newPath(
                                "ietf-routing:next-hop/special-next-hop",
                                "unreachable", libyang::CreationOptions::Update);
                        } else {
                            if (route.gateway) {
                                char gateway[INET6_ADDRSTRLEN] = {};
                                if (::inet_ntop(route.gateway->family,
                                        route.gateway->bytes.data(), gateway,
                                        sizeof(gateway))) {
                                    entry.newPath(
                                        "ietf-routing:next-hop/" + familyModule
                                            + ":next-hop-address",
                                        gateway,
                                        libyang::CreationOptions::Update);
                                }
                            }
                            if (!route.interface.empty()) {
                                entry.newPath(
                                    "ietf-routing:next-hop/outgoing-interface",
                                    route.interface,
                                    libyang::CreationOptions::Update);
                            }
                        }
                    } catch (const std::exception& e) {
                        return fail(std::string("cannot add kernel route state: ")
                            + e.what());
                    }
                }
                if (!parent) {
                    if (!root) {
                        root = ribNode;
                        // Move to the top-level routing node for merging.
                        while (root->parent()) {
                            root = root->parent();
                        }
                    } else {
                        auto top = ribNode;
                        while (top.parent()) {
                            top = *top.parent();
                        }
                        root->mergeWithSiblings(std::move(top));
                    }
                }
            }
        }
        return {};
    };

    if (auto res = fillRibs(std::nullopt, fibs); !res) {
        return res;
    }
    // Mounted RIBs below each enabled instance root.
    if (root) {
        if (auto instancesNode = yang::subtree(
                root, "/ietf-network-instance:network-instances")) {
            for (auto instance : yang::children(*instancesNode,
                     "network-instance", "ietf-network-instance")) {
                if (!localyang::instanceEnabled(instance)) {
                    continue;
                }
                auto name = yang::value(instance, "name",
                    "ietf-network-instance");
                if (!name) {
                    continue;
                }
                std::optional<std::uint32_t> fib;
                for (const auto& info : instances) {
                    if (info.name == *name) {
                        fib = info.fib;
                    }
                }
                if (!fib || *fib > 2147483647u) {
                    continue;
                }
                for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
                    if (mountedRoot.rootName == "vsi-root") {
                        continue;
                    }
                    if (auto res = fillRibs(mountedRoot.node,
                            {static_cast<int>(*fib)}); !res) {
                        return res;
                    }
                }
            }
        }
    }
    return {};
}

} // namespace stelleri
