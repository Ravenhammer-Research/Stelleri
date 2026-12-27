#include "plugins/RoutingPlugin.hpp"

#include "kernel/Route.hpp"
#include "plugins/NetworkInstance.hpp"
#include "core/YangUtils.hpp"

#include <libyang-cpp/Context.hpp>

#include <arpa/inet.h>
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
            if (auto networkInstance = yang::value(protocol, "network-instance", "stelleri")) {
                const auto it = fibs.find(*networkInstance);
                if (it == fibs.end()) {
                    return fail("unknown network-instance '" + *networkInstance + "' for static route");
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
            auto name = yang::value(instance, "name", "ietf-network-instance");
            int fib = 0;
            if (name) {
                const auto it = fibs.find(*name);
                if (it == fibs.end()) {
                    return fail("unknown network-instance '" + *name + "' for mounted routing");
                }
                fib = static_cast<int>(it->second);
            }
            for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
                auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
                if (!rootNode) {
                    continue;
                }
                if (auto mounted = yang::child(*rootNode, "routing", "ietf-routing")) {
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
    std::set<int> fibs{0};
    for (const auto& [name, fib] : networkInstanceFibs(root)) {
        [[maybe_unused]] const auto& instanceName = name;
        fibs.insert(static_cast<int>(fib));
    }

    std::optional<libyang::DataNode> routes;
    try {
        for (const int fib : fibs) {
            auto listed = kernel::RouteSocket::list(fib);
            if (!listed) {
                continue;
            }
            for (const auto& route : *listed) {
                char destination[INET6_ADDRSTRLEN] = {};
                if (::inet_ntop(route.family, route.destination.bytes.data(), destination, sizeof(destination)) == nullptr) {
                    continue;
                }
                if (!routes) {
                    routes = ctx.newPath("/stelleri:kernel-routes");
                    if (!routes) {
                        return {};
                    }
                }
                const std::string family = route.family == AF_INET ? "ipv4" : "ipv6";
                const std::string entryPath = "route[fib='" + std::to_string(fib)
                    + "'][family='" + family + "'][destination='" + destination
                    + "'][prefix-length='" + std::to_string(route.destination.prefixLength)
                    + "']";
                // The predicates already create the key leafs (fib, family,
                // destination, prefix-length). Update handles routes the
                // kernel lists twice.
                auto entry = routes->newPath(entryPath + "/flags",
                    std::to_string(static_cast<std::uint32_t>(route.flags)),
                    libyang::CreationOptions::Update);
                if (!entry) {
                    continue;
                }
                if (route.gateway) {
                    char gateway[INET6_ADDRSTRLEN] = {};
                    if (::inet_ntop(route.gateway->family, route.gateway->bytes.data(), gateway, sizeof(gateway))) {
                        routes->newPath(entryPath + "/gateway", gateway,
                            libyang::CreationOptions::Update);
                    }
                }
                if (!route.interface.empty()) {
                    routes->newPath(entryPath + "/interface", route.interface,
                        libyang::CreationOptions::Update);
                }
            }
        }
    } catch (const std::exception& e) {
        return fail(std::string("cannot add kernel route state: ") + e.what());
    }

    if (!routes) {
        return {};
    }
    if (!root) {
        root = std::move(routes);
    } else {
        root->mergeWithSiblings(std::move(*routes));
    }
    return {};
}

} // namespace stelleri
