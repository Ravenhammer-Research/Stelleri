#include "plugins/InterfacesPlugin.hpp"

#include "kernel/Interface.hpp"
#include "plugins/NetworkInstance.hpp"
#include "core/YangUtils.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <net/if.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include <vector>

namespace netrepo {

namespace {

std::optional<kernel::Address> parseAddress(const std::string& text, std::uint8_t prefixLength)
{
    kernel::Address address;
    address.prefixLength = prefixLength;
    if (text.find(':') != std::string::npos) {
        address.family = AF_INET6;
        in6_addr parsed{};
        if (::inet_pton(AF_INET6, text.c_str(), &parsed) != 1) {
            return std::nullopt;
        }
        std::memcpy(address.bytes.data(), &parsed, 16);
        return address;
    }
    address.family = AF_INET;
    in_addr parsed{};
    if (::inet_pton(AF_INET, text.c_str(), &parsed) != 1) {
        return std::nullopt;
    }
    std::memcpy(address.bytes.data(), &parsed, 4);
    return address;
}

std::vector<kernel::Address> interfaceAddresses(const libyang::DataNode& iface)
{
    std::vector<kernel::Address> result;
    for (const auto* familyName : {"ipv4", "ipv6"}) {
        auto family = yang::child(iface, familyName, "ietf-ip");
        if (!family) {
            continue;
        }
        for (auto address : yang::children(*family, "address", "ietf-ip")) {
            auto ip = yang::value(address, "ip", "ietf-ip");
            auto prefixLength = yang::u16(address, "prefix-length", "ietf-ip");
            if (!ip || !prefixLength) {
                continue;
            }
            if (auto parsed = parseAddress(*ip, static_cast<std::uint8_t>(*prefixLength))) {
                result.push_back(*parsed);
            }
        }
    }
    return result;
}

std::map<std::string, std::vector<kernel::Address>> configuredAddresses(
    const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, std::vector<kernel::Address>> result;
    auto interfaces = yang::subtree(tree, "/ietf-interfaces:interfaces");
    if (!interfaces) {
        return result;
    }
    for (auto iface : yang::children(*interfaces, "interface", "ietf-interfaces")) {
        auto name = yang::value(iface, "name", "ietf-interfaces");
        if (name) {
            result[*name] = interfaceAddresses(iface);
        }
    }
    return result;
}

bool contains(const std::vector<kernel::Address>& addresses, const kernel::Address& address)
{
    return std::find(addresses.begin(), addresses.end(), address) != addresses.end();
}

} // namespace

std::vector<std::string> InterfacesPlugin::roots() const
{
    return {"/ietf-interfaces:interfaces", "/ietf-network-instance:network-instances"};
}

Result<> InterfacesPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    auto interfaces = yang::subtree(candidate, "/ietf-interfaces:interfaces");
    if (!interfaces) {
        return {};
    }

    const auto fibs = networkInstanceFibs(candidate);
    const auto previousAddresses = configuredAddresses(running);

    for (auto iface : yang::children(*interfaces, "interface", "ietf-interfaces")) {
        auto name = yang::value(iface, "name", "ietf-interfaces");
        if (!name) {
            continue;
        }
        if (auto managed = yang::boolean(iface, "managed", "netrepo"); managed && !*managed) {
            continue;
        }

        kernel::Interface handle(*name);
        auto state = kernel::Interface::get(*name);
        if (!state) {
            return fail("interface " + *name + ": " + state.error().message);
        }

        if (auto mtu = yang::u32(iface, "mtu", "ietf-interfaces")) {
            if (auto res = handle.setMtu(*mtu); !res) {
                return res;
            }
        }
        if (auto description = yang::value(iface, "description", "ietf-interfaces")) {
            if (auto res = handle.setDescription(*description); !res) {
                return res;
            }
        }
        if (auto networkInstance = yang::value(iface, "network-instance", "netrepo")) {
            const auto it = fibs.find(*networkInstance);
            if (it == fibs.end()) {
                return fail("interface " + *name + " references unknown network instance " + *networkInstance);
            }
            if (auto res = handle.setFib(it->second); !res) {
                return res;
            }
        }

        const auto desired = interfaceAddresses(iface);
        for (const auto& address : desired) {
            if (!contains(state->addresses, address)) {
                if (auto res = handle.addAddress(address); !res) {
                    return res;
                }
            }
        }

        const auto previousIt = previousAddresses.find(*name);
        if (previousIt != previousAddresses.end()) {
            for (const auto& address : previousIt->second) {
                if (!contains(desired, address) && contains(state->addresses, address)) {
                    if (auto res = handle.removeAddress(address); !res) {
                        return res;
                    }
                }
            }
        }

        if (auto enabled = yang::boolean(iface, "enabled", "ietf-interfaces")) {
            if (auto res = handle.setEnabled(*enabled); !res) {
                return res;
            }
        }
    }
    return {};
}

Result<> InterfacesPlugin::provideOperational(std::optional<libyang::DataNode>& root, libyang::Context&)
{
    auto interfaces = yang::subtree(root, "/ietf-interfaces:interfaces");
    if (!interfaces) {
        return {};
    }

    for (auto iface : yang::children(*interfaces, "interface", "ietf-interfaces")) {
        auto name = yang::value(iface, "name", "ietf-interfaces");
        if (!name) {
            continue;
        }
        auto state = kernel::Interface::get(*name);
        if (!state) {
            continue;
        }

        if (!yang::child(iface, "oper-status", "ietf-interfaces")) {
            const char* status = "down";
            if (state->flags & IFF_UP) {
                status = (state->flags & IFF_RUNNING) ? "up" : "lower-layer-down";
            }
            iface.newPath("ietf-interfaces:oper-status", status);
        }

        if (!yang::child(iface, "if-index", "ietf-interfaces")) {
            const auto index = ::if_nametoindex(name->c_str());
            if (index != 0) {
                iface.newPath("ietf-interfaces:if-index", std::to_string(index));
            }
        }
    }
    return {};
}

} // namespace netrepo
