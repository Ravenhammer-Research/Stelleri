#include "plugins/RoutingPlugin.hpp"

#include "kernel/Route.hpp"
#include "plugins/NetworkInstance.hpp"
#include "core/YangUtils.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cerrno>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace netrepo {

namespace {

struct DesiredRoute {
    kernel::Route route;
    int fib = 0;

    bool operator==(const DesiredRoute&) const = default;
};

std::optional<kernel::Address> parseAddress(const std::string& text, int family, bool prefix)
{
    kernel::Address address;
    address.family = family;
    std::string host = text;
    if (auto slash = text.find('/'); slash != std::string::npos) {
        host = text.substr(0, slash);
        try {
            address.prefixLength = static_cast<std::uint8_t>(std::stoul(text.substr(slash + 1)));
        } catch (...) {
            return std::nullopt;
        }
    } else {
        address.prefixLength = family == AF_INET ? 32 : 128;
    }
    (void)prefix;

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

void collectRoutes(const libyang::DataNode& protocol, const std::string& familyModule, int family,
    int fib, std::vector<DesiredRoute>& out)
{
    auto staticRoutes = yang::child(protocol, "static-routes", "ietf-routing");
    if (!staticRoutes) {
        return;
    }
    auto familyContainer = yang::child(*staticRoutes, family == AF_INET ? "ipv4" : "ipv6", familyModule);
    if (!familyContainer) {
        return;
    }
    for (auto route : yang::children(*familyContainer, "route", familyModule)) {
        auto prefix = yang::value(route, "destination-prefix", familyModule);
        if (!prefix) {
            continue;
        }
        DesiredRoute desired;
        desired.fib = fib;
        desired.route.family = family;
        auto destination = parseAddress(*prefix, family, true);
        if (!destination) {
            continue;
        }
        desired.route.destination = *destination;

        auto nextHop = yang::child(route, "next-hop", familyModule);
        if (nextHop) {
            if (auto gateway = yang::value(*nextHop, "next-hop-address", familyModule)) {
                desired.route.gateway = parseAddress(*gateway, family, false);
            }
            if (auto iface = yang::value(*nextHop, "outgoing-interface", "ietf-routing")) {
                desired.route.interface = *iface;
            }
        }
        out.push_back(std::move(desired));
    }
}

std::vector<DesiredRoute> desiredRoutes(const std::optional<libyang::DataNode>& tree)
{
    std::vector<DesiredRoute> result;
    auto routing = yang::subtree(tree, "/ietf-routing:routing");
    if (!routing) {
        return result;
    }
    const auto fibs = networkInstanceFibs(tree);

    for (auto instance : yang::children(*routing, "routing-instance", "ietf-routing")) {
        auto name = yang::value(instance, "name", "ietf-routing");
        int fib = 0;
        if (name) {
            const auto it = fibs.find(*name);
            if (it != fibs.end()) {
                fib = static_cast<int>(it->second);
            }
        }

        auto protocols = yang::child(instance, "control-plane-protocols", "ietf-routing");
        if (!protocols) {
            continue;
        }
        for (auto protocol : yang::children(*protocols, "control-plane-protocol", "ietf-routing")) {
            collectRoutes(protocol, "ietf-ipv4-unicast-routing", AF_INET, fib, result);
            collectRoutes(protocol, "ietf-ipv6-unicast-routing", AF_INET6, fib, result);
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
    const auto previous = desiredRoutes(running);
    const auto desired = desiredRoutes(candidate);

    for (const auto& route : previous) {
        if (contains(desired, route)) {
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

    for (const auto& route : desired) {
        if (contains(previous, route)) {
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

Result<> RoutingPlugin::provideOperational(std::optional<libyang::DataNode>&, libyang::Context&)
{
    // TODO: dump routes and counters from the routing socket.
    return {};
}

} // namespace netrepo
