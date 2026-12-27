#include "plugins/RoutingPlugin.hpp"

#include "kernel/Route.hpp"
#include "plugins/LocalYang.hpp"
#include "plugins/NetworkInstance.hpp"
#include "core/YangUtils.hpp"

#include <libyang-cpp/Context.hpp>

#include <arpa/inet.h>
#include <net/route.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cerrno>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <string>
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
                // Walk back to the rib list entry.
                auto ribNode = *rib;
                while (ribNode.parent() && ribNode.schema().name() != "rib") {
                    ribNode = *ribNode.parent();
                }
                localyang::add(ribNode, "fib", std::to_string(fib), true);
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
                        auto entry = *destNode;
                        while (entry.parent()
                            && entry.schema().name() != "route") {
                            entry = *entry.parent();
                        }
                        const bool isStatic = (route.flags & RTF_STATIC) != 0;
                        entry.newPath("ietf-routing:source-protocol",
                            isStatic ? "ietf-routing:static"
                                     : "ietf-routing:direct",
                            libyang::CreationOptions::Update);
                        entry.newPath("ietf-routing:active", "true",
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
