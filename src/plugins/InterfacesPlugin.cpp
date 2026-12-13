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
#include <ctime>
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

std::string formatTime(std::uint64_t epochSeconds)
{
    const auto time = static_cast<std::time_t>(epochSeconds);
    std::tm brokenDown{};
    ::gmtime_r(&time, &brokenDown);
    char buffer[32] = {};
    ::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &brokenDown);
    return buffer;
}

std::map<std::string, libyang::DataNode> interfaceEntries(const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, libyang::DataNode> result;
    auto interfaces = yang::subtree(tree, "/ietf-interfaces:interfaces");
    if (!interfaces) {
        return result;
    }
    for (auto iface : yang::children(*interfaces, "interface", "ietf-interfaces")) {
        if (auto name = yang::value(iface, "name", "ietf-interfaces")) {
            result.emplace(*name, iface);
        }
    }
    return result;
}

/// epair instances are named epair<N>a/b but must be created as epair<N>.
std::string cloneCreateName(const std::string& cloneType, const std::string& name)
{
    if (cloneType == "epair" && name.size() > 6 && name.starts_with("epair")
        && (name.back() == 'a' || name.back() == 'b')) {
        return name.substr(0, name.size() - 1);
    }
    return name;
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
            const auto cloneType = yang::value(iface, "clone-type", "netrepo");
            if (!cloneType) {
                return fail("interface " + *name + " does not exist and has no netrepo:clone-type");
            }
            const auto createName = cloneCreateName(*cloneType, *name);
            if (auto res = kernel::Interface::create(createName); !res && res.error().code != EEXIST) {
                return res;
            }
            state = kernel::Interface::get(*name);
            if (!state) {
                return fail("created clone interface " + createName + " but " + *name + " did not appear");
            }
        }

        if (yang::value(iface, "clone-type", "netrepo").value_or("") == "vlan") {
            const auto parent = yang::value(iface, "parent-interface", "netrepo");
            const auto tag = yang::u16(iface, "vlan-id", "netrepo");
            if (!parent || !tag) {
                return fail("VLAN interface " + *name + " needs parent-interface and vlan-id");
            }
            if (auto res = handle.setVlan(*parent, *tag); !res) {
                return res;
            }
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

    // Destroy clone interfaces that netrepo created from a previous
    // configuration and that are no longer present.
    const auto previous = interfaceEntries(running);
    const auto current = interfaceEntries(candidate);
    for (const auto& [name, entry] : previous) {
        if (current.contains(name)) {
            continue;
        }
        if (auto managed = yang::boolean(entry, "managed", "netrepo"); managed && !*managed) {
            continue;
        }
        if (!yang::value(entry, "clone-type", "netrepo")) {
            continue;
        }
        if (kernel::Interface::exists(name)) {
            if (auto res = kernel::Interface(name).destroy(); !res && res.error().code != ENOENT) {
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

        if (!yang::child(iface, "if-index", "ietf-interfaces") && state->ifIndex != 0) {
            iface.newPath("ietf-interfaces:if-index", std::to_string(state->ifIndex));
        }
        if (!yang::child(iface, "phys-address", "ietf-interfaces") && !state->physAddress.empty()) {
            iface.newPath("ietf-interfaces:phys-address", state->physAddress);
        }
        if (!yang::child(iface, "speed", "ietf-interfaces") && state->speed != 0) {
            iface.newPath("ietf-interfaces:speed", std::to_string(state->speed));
        }
        if (!yang::child(iface, "statistics", "ietf-interfaces")) {
            const auto& counters = state->counters;
            iface.newPath("ietf-interfaces:statistics/discontinuity-time",
                formatTime(counters.discontinuityTime));
            iface.newPath("ietf-interfaces:statistics/in-octets", std::to_string(counters.inOctets));
            iface.newPath("ietf-interfaces:statistics/in-multicast-pkts", std::to_string(counters.inMulticast));
            iface.newPath("ietf-interfaces:statistics/in-discards", std::to_string(counters.inDrops));
            iface.newPath("ietf-interfaces:statistics/in-errors", std::to_string(counters.inErrors));
            iface.newPath("ietf-interfaces:statistics/in-unknown-protos", std::to_string(counters.unknownProtocols));
            iface.newPath("ietf-interfaces:statistics/out-octets", std::to_string(counters.outOctets));
            iface.newPath("ietf-interfaces:statistics/out-multicast-pkts", std::to_string(counters.outMulticast));
            iface.newPath("ietf-interfaces:statistics/out-discards", std::to_string(counters.outDrops));
            iface.newPath("ietf-interfaces:statistics/out-errors", std::to_string(counters.outErrors));
        }
    }
    return {};
}

} // namespace netrepo
