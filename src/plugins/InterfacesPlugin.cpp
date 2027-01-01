#include "plugins/InterfacesPlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/Interface.hpp"
#include "kernel/Neighbor.hpp"
#include "plugins/LocalYang.hpp"
#include "plugins/NetworkInstance.hpp"

#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <format>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace stelleri {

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

std::optional<std::uint8_t> netmaskToPrefix(const std::string& text)
{
    in_addr parsed{};
    if (::inet_pton(AF_INET, text.c_str(), &parsed) != 1) {
        return std::nullopt;
    }
    std::uint32_t v = ntohl(parsed.s_addr);
    bool zero = false;
    std::uint8_t prefix = 0;
    for (int i = 31; i >= 0; --i) {
        const bool bit = (v & (std::uint32_t{1} << i)) != 0;
        if (bit) {
            if (zero) {
                return std::nullopt;
            }
            ++prefix;
        } else {
            zero = true;
        }
    }
    return prefix;
}

struct ConfiguredAddress {
    kernel::Address address;
    kernel::AddressOptions options;
    bool eui64 = false; // resolve low 64 bits from the MAC at apply
    bool operator==(const ConfiguredAddress&) const = default;
};

Result<std::vector<ConfiguredAddress>> interfaceAddresses(const libyang::DataNode& iface)
{
    std::vector<ConfiguredAddress> result;
    for (const auto* familyName : {"ipv4", "ipv6"}) {
        auto family = yang::child(iface, familyName, "ietf-ip");
        if (!family) {
            continue;
        }
        for (auto address : yang::children(*family, "address", "ietf-ip")) {
            auto ip = yang::value(address, "ip", "ietf-ip");
            auto prefixLength = yang::u16(address, "prefix-length", "ietf-ip");
            if (!ip) {
                return fail("ietf-ip address entry missing ip");
            }
            std::optional<std::uint8_t> prefix;
            if (prefixLength) {
                prefix = static_cast<std::uint8_t>(*prefixLength);
            } else if (std::string_view(familyName) == "ipv4") {
                if (auto netmask = yang::value(address, "netmask", "ietf-ip")) {
                    prefix = netmaskToPrefix(*netmask);
                }
            }
            if (!prefix) {
                return fail(std::format("ietf-ip address {} missing prefix-length/netmask", *ip));
            }
            auto parsed = parseAddress(*ip, *prefix);
            if (!parsed) {
                return fail(std::format("invalid ietf-ip address '{}'", *ip));
            }
            const int wantFamily = std::string_view(familyName) == "ipv4" ? AF_INET : AF_INET6;
            if (parsed->family != wantFamily) {
                return fail(
                    std::format("ietf-ip address '{}' is in the wrong family container", *ip));
            }
            ConfiguredAddress configured;
            configured.address = *parsed;
            // stelleri-interfaces per-address augment leaves.
            if (auto vhid = localyang::u32(address, "vhid")) {
                configured.options.vhid = static_cast<int>(*vhid);
            }
            if (auto broadcast = localyang::value(address, "broadcast-address")) {
                auto parsedBroadcast = parseAddress(*broadcast, 32);
                if (!parsedBroadcast || parsedBroadcast->family != AF_INET) {
                    return fail(std::format("invalid broadcast-address '{}'", *broadcast));
                }
                configured.options.broadcast = *parsedBroadcast;
            }
            if (auto destination = localyang::value(address, "destination-address")) {
                auto parsedDestination = parseAddress(*destination, 0);
                if (!parsedDestination || parsedDestination->family != wantFamily) {
                    return fail(std::format("invalid destination-address '{}'", *destination));
                }
                configured.options.destination = *parsedDestination;
            }
            if (auto deprecated = localyang::boolean(address, "deprecated")) {
                configured.options.deprecated = *deprecated;
            }
            if (auto autoconf = localyang::boolean(address, "autoconf")) {
                configured.options.autoconf = *autoconf;
            }
            if (auto anycast = localyang::boolean(address, "anycast")) {
                configured.options.anycast = *anycast;
            }
            if (auto prefer = localyang::boolean(address, "prefer-source")) {
                configured.options.preferSource = *prefer;
            }
            if (auto eui64 = localyang::boolean(address, "eui64")) {
                if (*eui64 && wantFamily != AF_INET6) {
                    return fail("eui64 is only valid on ipv6 addresses");
                }
                configured.eui64 = *eui64;
            }
            configured.options.preferredLifetime = localyang::u32(address, "preferred-lifetime");
            configured.options.validLifetime = localyang::u32(address, "valid-lifetime");
            result.push_back(configured);
        }
    }
    return result;
}

struct Neighbor {
    kernel::Address ip;
    std::array<std::uint8_t, 6> mac{};

    bool operator==(const Neighbor&) const = default;
};

std::optional<std::array<std::uint8_t, 6>> parseMac(const std::string& text)
{
    std::array<std::uint8_t, 6> mac{};
    int index = 0;
    std::size_t i = 0;
    while (i < text.size() && index < 6) {
        if ((text[i] == ':' || text[i] == '-') && index > 0) {
            ++i;
            continue;
        }
        if (i + 1 >= text.size() || !std::isxdigit(static_cast<unsigned char>(text[i]))
            || !std::isxdigit(static_cast<unsigned char>(text[i + 1]))) {
            return std::nullopt;
        }
        char* end = nullptr;
        const auto value = std::strtoul(text.substr(i, 2).c_str(), &end, 16);
        if (!end || *end != '\0' || value > 255) {
            return std::nullopt;
        }
        mac[index++] = static_cast<std::uint8_t>(value);
        i += 2;
    }
    if (index != 6 || i != text.size()) {
        return std::nullopt;
    }
    return mac;
}

Result<std::vector<Neighbor>> interfaceNeighbors(const libyang::DataNode& iface)
{
    std::vector<Neighbor> result;
    for (const auto* familyName : {"ipv4", "ipv6"}) {
        const int family = std::string_view(familyName) == "ipv4" ? AF_INET : AF_INET6;
        auto container = yang::child(iface, familyName, "ietf-ip");
        if (!container) {
            continue;
        }
        for (auto neighbor : yang::children(*container, "neighbor", "ietf-ip")) {
            auto ip = yang::value(neighbor, "ip", "ietf-ip");
            auto mac = yang::value(neighbor, "link-layer-address", "ietf-ip");
            if (!ip || !mac) {
                return fail("neighbor entry missing ip or link-layer-address");
            }
            auto parsedMac = parseMac(*mac);
            Neighbor entry;
            entry.ip.family = family;
            entry.ip.prefixLength = family == AF_INET ? 32 : 128;
            if (::inet_pton(family, ip->c_str(), entry.ip.bytes.data()) != 1) {
                return fail(std::format("invalid neighbor ip '{}'", *ip));
            }
            if (!parsedMac) {
                return fail(std::format("invalid neighbor link-layer-address '{}'", *mac));
            }
            entry.mac = *parsedMac;
            result.push_back(entry);
        }
    }
    return result;
}

std::map<std::string, std::vector<Neighbor>> configuredNeighbors(
    const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, std::vector<Neighbor>> result;
    auto collect = [&result](const libyang::DataNode& container) {
        for (auto iface : yang::children(container, "interface", "ietf-interfaces")) {
            auto name = yang::value(iface, "name", "ietf-interfaces");
            if (!name) {
                continue;
            }
            auto parsed = interfaceNeighbors(iface);
            if (parsed) {
                auto& neighbors = result[*name];
                neighbors.insert(neighbors.end(), parsed->begin(), parsed->end());
            }
        }
    };

    if (auto interfaces = yang::subtree(tree, "/ietf-interfaces:interfaces")) {
        collect(*interfaces);
    }
    if (auto instances = yang::subtree(tree, "/ietf-network-instance:network-instances")) {
        for (auto instance :
            yang::children(*instances, "network-instance", "ietf-network-instance")) {
            for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
                auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
                if (!rootNode) {
                    continue;
                }
                if (auto mounted = yang::child(*rootNode, "interfaces", "ietf-interfaces")) {
                    collect(*mounted);
                }
            }
        }
    }
    return result;
}

bool contains(const std::vector<Neighbor>& neighbors, const Neighbor& neighbor)
{
    return std::find(neighbors.begin(), neighbors.end(), neighbor) != neighbors.end();
}

std::map<std::string, std::vector<ConfiguredAddress>> configuredAddresses(
    const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, std::vector<ConfiguredAddress>> result;
    auto interfaces = yang::subtree(tree, "/ietf-interfaces:interfaces");
    if (!interfaces) {
        return result;
    }
    auto collect = [&result](const libyang::DataNode& container) {
        for (auto iface : yang::children(container, "interface", "ietf-interfaces")) {
            auto name = yang::value(iface, "name", "ietf-interfaces");
            if (!name) {
                continue;
            }
            auto& addresses = result[*name];
            if (auto configured = interfaceAddresses(iface)) {
                addresses.insert(addresses.end(), configured->begin(), configured->end());
            }
        }
    };
    collect(*interfaces);

    if (auto instances = yang::subtree(tree, "/ietf-network-instance:network-instances")) {
        for (auto instance :
            yang::children(*instances, "network-instance", "ietf-network-instance")) {
            for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
                auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
                if (!rootNode) {
                    continue;
                }
                if (auto mounted = yang::child(*rootNode, "interfaces", "ietf-interfaces")) {
                    collect(*mounted);
                }
            }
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

std::map<std::string, libyang::DataNode> interfaceEntries(
    const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, libyang::DataNode> result;
    auto collect = [&result](const libyang::DataNode& container) {
        for (auto iface : yang::children(container, "interface", "ietf-interfaces")) {
            if (auto name = yang::value(iface, "name", "ietf-interfaces")) {
                result.emplace(*name, iface);
            }
        }
    };

    if (auto interfaces = yang::subtree(tree, "/ietf-interfaces:interfaces")) {
        collect(*interfaces);
    }
    if (auto instances = yang::subtree(tree, "/ietf-network-instance:network-instances")) {
        for (auto instance :
            yang::children(*instances, "network-instance", "ietf-network-instance")) {
            for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
                auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
                if (!rootNode) {
                    continue;
                }
                if (auto mounted = yang::child(*rootNode, "interfaces", "ietf-interfaces")) {
                    collect(*mounted);
                }
            }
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

/// "addr/prefix" as used by wg allowed-ips (inet:ip-prefix).
std::optional<kernel::Address> parsePrefix(const std::string& text)
{
    const auto slash = text.rfind('/');
    if (slash == std::string::npos) {
        return std::nullopt;
    }
    int prefix = -1;
    try {
        std::size_t used = 0;
        prefix = std::stoi(text.substr(slash + 1), &used);
        if (used != text.size() - slash - 1) {
            return std::nullopt;
        }
    } catch (...) {
        return std::nullopt;
    }
    auto address = parseAddress(text.substr(0, slash), 0);
    if (!address) {
        return std::nullopt;
    }
    const int maxPrefix = address->family == AF_INET ? 32 : 128;
    if (prefix < 0 || prefix > maxPrefix) {
        return std::nullopt;
    }
    address->prefixLength = static_cast<std::uint8_t>(prefix);
    return address;
}

/// wg key leaf (YANG binary, base64) as 32 raw bytes.
Result<std::array<std::uint8_t, 32>> decodeKey(const std::string& text, const std::string& what)
{
    auto decoded = kernel::base64Decode(text);
    if (!decoded) {
        return fail(std::format("{}: {}", what, decoded.error().message));
    }
    if (decoded->size() != 32) {
        return fail(std::format("{}: key must be 32 bytes, got {}", what, decoded->size()));
    }
    std::array<std::uint8_t, 32> key{};
    std::memcpy(key.data(), decoded->data(), key.size());
    return key;
}

std::string encodeKey(const std::array<std::uint8_t, 32>& key)
{
    return kernel::base64Encode(key.data(), key.size());
}

bool contains(const std::vector<kernel::Address>& addresses, const kernel::Address& address)
{
    return std::find(addresses.begin(), addresses.end(), address) != addresses.end();
}

bool contains(const std::vector<ConfiguredAddress>& addresses, const ConfiguredAddress& address)
{
    return std::find(addresses.begin(), addresses.end(), address) != addresses.end();
}

std::string formatMacAddress(const std::array<std::uint8_t, 6>& mac)
{
    char buffer[18] = {};
    std::snprintf(buffer, sizeof(buffer), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2],
        mac[3], mac[4], mac[5]);
    return buffer;
}

} // namespace

std::vector<std::string> InterfacesPlugin::roots() const
{
    return {"/ietf-interfaces:interfaces", "/ietf-network-instance:network-instances"};
}

Result<> InterfacesPlugin::ensureLoopback()
{
    // Kernel state only: loopback is not configuration data and nothing is
    // written into the datastore for it.
    auto state = kernel::Interface::get("lo0");
    if (!state) {
        return fail(std::format("loopback interface lo0 not found: {}", state.error().message));
    }
    kernel::Interface handle("lo0");
    for (const auto& [text, prefix] :
        {std::pair{"127.0.0.1", std::uint8_t{8}}, std::pair{"::1", std::uint8_t{128}}}) {
        auto address = parseAddress(text, prefix);
        if (!address) {
            return fail(std::string("cannot parse loopback address ") + text);
        }
        if (!contains(state->addresses, *address)) {
            if (auto res = handle.addAddress(*address); !res) {
                return res;
            }
        }
    }
    if (!state->enabled()) {
        if (auto res = handle.setEnabled(true); !res) {
            return res;
        }
    }
    return {};
}

Result<> InterfacesPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    const auto fibs = networkInstanceFibs(candidate);
    const auto previousAddresses = configuredAddresses(running);
    const auto previousEntries = interfaceEntries(running);
    const auto previousNeighbors = configuredNeighbors(running);

    auto configure = [&](const libyang::DataNode& iface, std::optional<int> forcedFib,
                         const std::string& rootName = "") -> Result<> {
        auto name = yang::value(iface, "name", "ietf-interfaces");
        if (!name) {
            return {};
        }
        if (auto managed = localyang::boolean(iface, "managed"); managed && !*managed) {
            return {};
        }
        // link-up-down-trap-enable=true has no FreeBSD mechanism (no
        // SNMP trap generation in stelleri) and is rejected rather than
        // silently ignored. false is genuinely satisfied: no traps are
        // ever sent. Likewise ipv4 enabled=true and
        // create-temporary-addresses=false below are accepted as the
        // state stelleri maintains; ipv4 enabled=false is rejected
        // because FreeBSD has no per-interface IPv4 disable. The
        // ietf-ip forwarding leaves are checked against the global
        // router-mode sysctls (the only forwarding switch FreeBSD has):
        // a value equal to the global state is genuinely satisfied on
        // every interface, a differing value cannot be made true
        // per-interface and is rejected naming the sysctl.
        if (auto trap = yang::boolean(iface, "link-up-down-trap-enable", "ietf-interfaces");
            trap && *trap) {
            return fail(std::format(
                "interface {}: link-up-down-trap-enable=true is not supported (no SNMP trap mechanism)",
                *name));
        }
        // Validate carp leaf combinations before touching the kernel.
        for (auto carp : localyang::children(iface, "carp")) {
            const bool vrrpLeaves =
                localyang::value(carp, "vrrp-priority") || localyang::value(carp, "vrrp-interval");
            if (vrrpLeaves && localyang::value(carp, "version").value_or("carp") != "vrrpv3") {
                return fail(std::format(
                    "interface {}: carp vrrp-priority/vrrp-interval need version 'vrrpv3'", *name));
            }
            if (auto peer = localyang::value(carp, "peer")) {
                auto parsed = parseAddress(*peer, 32);
                if (!parsed || parsed->family != AF_INET) {
                    return fail(std::format("interface {}: invalid carp peer '{}'", *name, *peer));
                }
            }
            if (auto peer6 = localyang::value(carp, "peer6")) {
                auto parsed = parseAddress(*peer6, 128);
                if (!parsed || parsed->family != AF_INET6) {
                    return fail(
                        std::format("interface {}: invalid carp peer6 '{}'", *name, *peer6));
                }
            }
        }
        const bool hasIpv4 = yang::child(iface, "ipv4", "ietf-ip").has_value();
        const bool hasIpv6 = yang::child(iface, "ipv6", "ietf-ip").has_value();
        if (auto res = localyang::checkRootAllows(rootName, hasIpv4 || hasIpv6,
                std::format("IP configuration on interface {}", *name));
            !res) {
            return res;
        }
        std::optional<std::uint32_t> desiredMtu;
        std::optional<bool> ipv6Enabled;
        std::optional<bool> acceptRtadv;
        std::optional<bool> noDad;
        if (auto ipv4 = yang::child(iface, "ipv4", "ietf-ip")) {
            // FreeBSD has no per-interface IPv4 disable; enabled=false would
            // have to mean removing addresses, which is not the same thing.
            if (auto enabled = yang::boolean(*ipv4, "enabled", "ietf-ip"); enabled && !*enabled) {
                return fail(std::format(
                    "interface {}: ietf-ip ipv4 enabled=false is not supported (FreeBSD has no per-interface IPv4 disable)",
                    *name));
            }
            if (auto forwarding = yang::boolean(*ipv4, "forwarding", "ietf-ip")) {
                auto global = kernel::globalIpForwarding();
                if (!global) {
                    return fail(std::format("interface {}: cannot read global forwarding state: {}",
                        *name, global.error().message));
                }
                if (*forwarding != global->ipv4) {
                    return fail(std::format(
                        "interface {}: ietf-ip ipv4 forwarding={} cannot be set per-interface; FreeBSD forwarding is the global sysctl net.inet.ip.forwarding, currently {}",
                        *name, (*forwarding ? "true" : "false"), (global->ipv4 ? "1" : "0")));
                }
            }
            if (auto mtu = yang::u16(*ipv4, "mtu", "ietf-ip")) {
                desiredMtu = *mtu;
            }
        }
        if (auto ipv6 = yang::child(iface, "ipv6", "ietf-ip")) {
            ipv6Enabled = yang::boolean(*ipv6, "enabled", "ietf-ip");
            if (auto forwarding = yang::boolean(*ipv6, "forwarding", "ietf-ip")) {
                auto global = kernel::globalIpForwarding();
                if (!global) {
                    return fail(std::format("interface {}: cannot read global forwarding state: {}",
                        *name, global.error().message));
                }
                if (*forwarding != global->ipv6) {
                    return fail(std::format(
                        "interface {}: ietf-ip ipv6 forwarding={} cannot be set per-interface; FreeBSD forwarding is the global sysctl net.inet6.ip6.forwarding, currently {}",
                        *name, (*forwarding ? "true" : "false"), (global->ipv6 ? "1" : "0")));
                }
            }
            if (auto dad = yang::u32(*ipv6, "dup-addr-detect-transmits", "ietf-ip")) {
                if (*dad == 0) {
                    noDad = true; // ND6_IFF_NO_DAD
                } else {
                    return fail(std::format(
                        "interface {}: dup-addr-detect-transmits={} is not supported (FreeBSD has no per-interface DAD transmit count; 0 maps to ND6_IFF_NO_DAD)",
                        *name, *dad));
                }
            }
            if (auto autoconf = yang::child(*ipv6, "autoconf", "ietf-ip")) {
                acceptRtadv = yang::boolean(*autoconf, "create-global-addresses", "ietf-ip");
                if (auto temporary =
                        yang::boolean(*autoconf, "create-temporary-addresses", "ietf-ip");
                    temporary && *temporary) {
                    return fail(std::format(
                        "interface {}: autoconf create-temporary-addresses is a global sysctl (net.inet6.ip6.use_tempaddr), not per-interface",
                        *name));
                }
                if (yang::value(*autoconf, "temporary-valid-lifetime", "ietf-ip")
                    || yang::value(*autoconf, "temporary-preferred-lifetime", "ietf-ip")) {
                    return fail(std::format(
                        "interface {}: autoconf temporary lifetimes are global sysctls, not per-interface",
                        *name));
                }
            }
            if (auto mtu = yang::u32(*ipv6, "mtu", "ietf-ip")) {
                if (desiredMtu && *desiredMtu != *mtu) {
                    return fail(std::format(
                        "interface {}: conflicting ietf-ip ipv4/ipv6 mtu values", *name));
                }
                desiredMtu = *mtu;
            }
        }

        kernel::Interface handle(*name);
        const auto cloneType = localyang::value(iface, "clone-type");
        const auto typeIdentity = yang::value(iface, "type", "ietf-interfaces")
            ? std::optional<std::string>(
                  yang::identitySuffix(*yang::value(iface, "type", "ietf-interfaces")))
            : std::nullopt;
        // stelleri-if-type identities and the IANA identities with one
        // driver mapping name the clone driver; the rest (ethernetCsmacd,
        // ieee80211 physical; tunnel/other/propVirtual ambiguous) do not.
        std::optional<std::string> driverFromType;
        if (typeIdentity) {
            driverFromType = kernel::cloneDriverForIanaType(*typeIdentity);
        }
        if (cloneType && driverFromType && *cloneType != *driverFromType) {
            return fail(std::format("interface {}: type '{}", *name, *typeIdentity)
                + std::format("' conflicts with clone-type '{}'", *cloneType));
        }
        const std::optional<std::string> effectiveClone = cloneType ? cloneType : driverFromType;
        const auto renameFrom = localyang::value(iface, "rename-from");
        if (renameFrom && *renameFrom == *name) {
            return fail(
                std::format("interface {}: rename-from is the interface's own name", *name));
        }
        if (effectiveClone) {
            if (*effectiveClone == "faith") {
                return fail(std::format("interface {}", *name)
                    + ": faith was removed from FreeBSD in 2014 and is "
                      "not a clone type on this system");
            }
            if (*effectiveClone == "carp") {
                return fail(std::format("interface {}", *name)
                    + ": carp is not a clone interface; configure vhids "
                      "with the carp list on an existing interface");
            }
            if (*effectiveClone == "wlan") {
                return fail(std::format("interface {}", *name)
                    + ": wlan VAPs are cloned from a parent radio by the "
                      "wireless plugin (stelleri-wireless), not here");
            }
            if (*effectiveClone == "ppp" || *effectiveClone == "sppp"
                || *effectiveClone == "pppoe") {
                return fail(std::format("interface {}: {}", *name, *effectiveClone)
                    + " has no if_clone cloner on FreeBSD; model it in "
                      "stelleri-netgraph (ng_ppp/ng_pppoe nodes, the "
                      "ng_iface interface referenced from the node) with "
                      "the PPP session under ppp/session, negotiated by "
                      "the bypass daemon stelleri configures over its "
                      "control socket");
            }
            if (*effectiveClone == "bridge" && rootName == "vrf-root") {
                return fail(std::format("interface {}", *name)
                    + ": bridge clone below a vrf-root (L3) network instance");
            }
            if (auto ensured = kernel::Interface::ensureCloneType(*effectiveClone); !ensured) {
                return fail(std::format("interface {}: {}", *name, ensured.error().message));
            }
            // With rename-from, the clone is created under that name and
            // renamed; the final name need not carry the driver prefix.
            const std::string driver = kernel::stelleriIfType(renameFrom.value_or(*name));
            if (driver != *effectiveClone && *effectiveClone != "lo") {
                return fail(std::format(
                    "interface {}: name does not match clone-type '{}'", *name, *effectiveClone));
            }
        }

        auto state = kernel::Interface::get(*name);
        if (renameFrom) {
            const bool sourceExists = kernel::Interface::exists(*renameFrom);
            if (state && sourceExists) {
                return fail(
                    std::format("interface {}: rename-from '{}' and the target name both exist",
                        *name, *renameFrom));
            }
            if (!state && sourceExists) {
                if (auto res = kernel::Interface(*renameFrom).renameTo(*name); !res) {
                    return res;
                }
                state = kernel::Interface::get(*name);
                if (!state) {
                    return fail(
                        std::format("renamed {} to {} but it did not appear", *renameFrom, *name));
                }
            }
            // Target exists, source gone: rename already done. Neither
            // exists: fall through to clone creation under rename-from.
        }
        if (!state) {
            if (!effectiveClone) {
                return fail(std::format("interface {}", *name)
                    + " does not exist and has no clone-type or mappable type "
                      "(physical and tunnel/other/propVirtual types need clone-type)");
            }
            const auto createName = cloneCreateName(*effectiveClone, renameFrom.value_or(*name));
            kernel::CreateParams createParams;
            if (*effectiveClone == "lagg") {
                if (auto lagg = localyang::child(iface, "lagg")) {
                    createParams.laggType = localyang::value(*lagg, "lagg-type");
                }
            }
            if (*effectiveClone == "geneve") {
                // Geneve creation is netlink-only (generic clone ioctl
                // is EINVAL); mode defaults to l2, as ifconfig does.
                createParams.geneveMode = "l2";
                if (auto geneve = localyang::child(iface, "geneve")) {
                    if (auto mode = localyang::value(*geneve, "mode")) {
                        createParams.geneveMode = mode;
                    }
                }
            }
            if (auto res = kernel::Interface::create(createName, createParams);
                !res && res.error().code != EEXIST) {
                return res;
            }
            if (createParams.laggType) {
                m_baselines[*name].laggType = createParams.laggType;
            }
            if (renameFrom) {
                if (auto res = kernel::Interface(*renameFrom).renameTo(*name); !res) {
                    return res;
                }
            }
            state = kernel::Interface::get(*name);
            if (!state) {
                return fail(std::format("created clone interface {} but {}", createName, *name)
                    + " did not appear");
            }
        } else if (typeIdentity) {
            // Existing interface: the configured type must match the kernel.
            // Under rename-from the final name carries no driver prefix;
            // the source name does.
            const std::string driver = kernel::stelleriIfType(renameFrom.value_or(*name));
            const bool stelleriIdentity = kernel::isStelleriIfType(*typeIdentity);
            if (stelleriIdentity && driver != *typeIdentity) {
                return fail(std::format("interface {}: type '{}", *name, *typeIdentity)
                    + "' does not match the existing interface");
            }
            if (!stelleriIdentity && !effectiveClone
                && kernel::ianaIfType(state->ifType) != *typeIdentity) {
                return fail(std::format("interface {}: type '{}' does not match kernel type '{}'",
                    *name, *typeIdentity, kernel::ianaIfType(state->ifType)));
            }
        }

        // Capture the pre-stelleri baseline once, before changing anything.
        auto& baseline = m_baselines[*name];
        if (!baseline.mtu) {
            baseline.mtu = state->mtu;
        }
        if (!baseline.capsEnabled) {
            if (auto caps = handle.getCapabilities()) {
                baseline.capsEnabled = caps->enabled;
                if (caps->cap2Known) {
                    baseline.cap2Enabled = caps->cap2Enabled;
                }
            }
        }
        if (!baseline.media) {
            if (auto media = handle.getMedia()) {
                baseline.media = media->current;
            }
        }
        if (!baseline.flagsOn) {
            baseline.flagsOn = kernel::interfaceFlagsOn(state->flags);
        }

        // Per-type configuration. `driver` is the clone driver being
        // configured: the effective clone type when creating/configuring
        // a clone, else the existing interface's driver prefix (so an
        // existing bridge0/lagg0/gif0 can be configured without restating
        // clone-type). Parameter containers on the wrong driver are
        // rejected, never silently ignored.
        const auto members = localyang::values(iface, "member-interfaces");
        const std::string clone = effectiveClone.value_or("");
        const std::string driver =
            clone.empty() ? kernel::stelleriIfType(renameFrom.value_or(*name)) : clone;
        const auto prevEntry = previousEntries.find(*name);
        const bool hasPrev = prevEntry != previousEntries.end();
        auto prevValues = [&](const std::string& leaf) {
            return hasPrev ? localyang::values(prevEntry->second, leaf)
                           : std::vector<std::string>{};
        };
        auto prevValue = [&](const std::string& leaf) {
            return hasPrev ? localyang::value(prevEntry->second, leaf)
                           : std::optional<std::string>{};
        };
        auto prevChild = [&](const std::string& leaf) {
            return hasPrev ? localyang::child(prevEntry->second, leaf)
                           : std::optional<libyang::DataNode>{};
        };
        auto requireDriver = [&](bool present, const std::string& what,
                                 const std::string& want) -> Result<> {
            if (present && driver != want) {
                return fail(std::format("interface {}: {}", *name, what)
                    + std::format(" is only valid for {} interfaces", want));
            }
            return {};
        };

        if (auto res = requireDriver(
                localyang::child(iface, "bridge").has_value(), "bridge container", "bridge");
            !res)
            return res;
        if (auto res = requireDriver(
                localyang::child(iface, "lagg").has_value(), "lagg container", "lagg");
            !res)
            return res;
        if (auto res =
                requireDriver(localyang::child(iface, "gif").has_value(), "gif container", "gif");
            !res)
            return res;
        if (auto res =
                requireDriver(localyang::child(iface, "gre").has_value(), "gre container", "gre");
            !res)
            return res;
        if (auto res = requireDriver(
                localyang::child(iface, "vxlan").has_value(), "vxlan container", "vxlan");
            !res)
            return res;
        if (auto res = requireDriver(
                localyang::child(iface, "geneve").has_value(), "geneve container", "geneve");
            !res)
            return res;
        if (auto res = requireDriver(
                localyang::child(iface, "pfsync").has_value(), "pfsync container", "pfsync");
            !res)
            return res;
        if (auto res =
                requireDriver(localyang::child(iface, "wg").has_value(), "wg container", "wg");
            !res)
            return res;
        if (auto res = requireDriver(
                localyang::child(iface, "ovpn").has_value(), "ovpn container", "ovpn");
            !res)
            return res;
        if (localyang::value(iface, "lagg-protocol") && driver != "lagg") {
            return fail(std::format("interface {}: lagg-protocol is only valid for lagg", *name));
        }
        if ((localyang::value(iface, "tunnel-source")
                || localyang::value(iface, "tunnel-destination"))
            && driver != "gif" && driver != "gre") {
            return fail(std::format("interface {}", *name)
                + ": tunnel endpoints are only valid for gif/gre "
                  "(vxlan endpoints are in the vxlan container)");
        }
        if (!members.empty() && driver != "bridge" && driver != "lagg") {
            return fail(std::format("interface {}: member-interfaces is only valid "
                                    "for bridge/lagg clone types",
                *name));
        }
        if (localyang::value(iface, "bind-tunnel-ni-name") && driver != "gif" && driver != "gre"
            && driver != "vxlan" && driver != "wg") {
            return fail(std::format("interface {}", *name)
                + ": bind-tunnel-ni-name is only valid for "
                  "gif/gre/vxlan/wg");
        }

        if (driver == "vlan" && clone == "vlan") {
            const auto parent = localyang::value(iface, "parent-interface");
            const auto tag = localyang::u16(iface, "vlan-id");
            if (!parent || !tag) {
                return fail(std::format("VLAN interface {}", *name)
                    + " needs parent-interface and vlan-id");
            }
            std::uint16_t proto = 0;
            if (auto protoLeaf = localyang::value(iface, "vlan-protocol")) {
                proto = *protoLeaf == "802.1ad" ? 0x88a8 : 0x8100;
            }
            if (auto res = handle.setVlan(*parent, *tag, proto); !res) {
                return res;
            }
            if (auto pcp = localyang::u32(iface, "vlan-pcp")) {
                if (localyang::value(iface, "pcp")) {
                    return fail(std::format("interface {}", *name)
                        + ": set at most one of pcp and vlan-pcp");
                }
                if (auto res = handle.setPcp(static_cast<std::uint8_t>(*pcp)); !res) {
                    return res;
                }
            }
        }

        if (driver == "bridge") {
            // Desired members: member-interfaces union bridge/member names.
            std::vector<std::string> desiredMembers = members;
            std::map<std::string, libyang::DataNode> memberNodes;
            if (auto bridge = localyang::child(iface, "bridge")) {
                for (auto member : localyang::children(*bridge, "member")) {
                    if (auto memberName = localyang::value(member, "name")) {
                        memberNodes.emplace(*memberName, member);
                        if (std::find(desiredMembers.begin(), desiredMembers.end(), *memberName)
                            == desiredMembers.end()) {
                            desiredMembers.push_back(*memberName);
                        }
                    }
                }
            }
            auto current = handle.bridgeMembers();
            if (!current) {
                return fail(std::format("interface {}: {}", *name, current.error().message));
            }
            for (const auto& member : desiredMembers) {
                if (std::find(current->begin(), current->end(), member) == current->end()) {
                    if (auto res = handle.addBridgeMember(member); !res) {
                        return res;
                    }
                }
            }
            // Removing a member removes exactly the members stelleri
            // previously configured (either list).
            std::vector<std::string> prevMembers = prevValues("member-interfaces");
            if (auto prevBridge = prevChild("bridge")) {
                for (auto member : localyang::children(*prevBridge, "member")) {
                    if (auto memberName = localyang::value(member, "name")) {
                        prevMembers.push_back(*memberName);
                    }
                }
            }
            for (const auto& member : prevMembers) {
                if (std::find(desiredMembers.begin(), desiredMembers.end(), member)
                        == desiredMembers.end()
                    && std::find(current->begin(), current->end(), member) != current->end()) {
                    if (auto res = handle.removeBridgeMember(member); !res) {
                        return res;
                    }
                }
            }
            if (auto bridge = localyang::child(iface, "bridge")) {
                kernel::BridgeParams params;
                params.timeout = localyang::u32(*bridge, "timeout");
                if (auto v = localyang::u32(*bridge, "priority")) {
                    params.priority = static_cast<std::uint16_t>(*v);
                }
                params.protocol = localyang::value(*bridge, "protocol");
                if (auto v = localyang::u32(*bridge, "hellotime")) {
                    params.helloTime = static_cast<std::uint8_t>(*v);
                }
                if (auto v = localyang::u32(*bridge, "fwddelay")) {
                    params.forwardDelay = static_cast<std::uint8_t>(*v);
                }
                if (auto v = localyang::u32(*bridge, "maxage")) {
                    params.maxAge = static_cast<std::uint8_t>(*v);
                }
                if (auto v = localyang::u32(*bridge, "holdcnt")) {
                    params.holdCount = static_cast<std::uint8_t>(*v);
                }
                params.vlanFilter = localyang::boolean(*bridge, "vlanfilter");
                params.defaultQinq = localyang::boolean(*bridge, "defqinq");
                if (auto v = localyang::u32(*bridge, "defuntagged")) {
                    params.defaultPvid = static_cast<std::uint16_t>(*v);
                }
                if (auto res = handle.setBridgeParams(params); !res) {
                    return res;
                }
                // Per-member options.
                for (const auto& [memberName, member] : memberNodes) {
                    kernel::BridgeMember config;
                    config.name = memberName;
                    std::vector<std::pair<std::string, bool>> flagChanges;
                    for (const auto& flag : kernel::bridgeMemberFlagNames()) {
                        if (auto on = localyang::boolean(member, flag)) {
                            flagChanges.emplace_back(flag, *on);
                        }
                    }
                    if (auto v = localyang::u32(member, "ifpriority")) {
                        config.priority = static_cast<std::uint8_t>(*v);
                    }
                    config.pathCost = localyang::u32(member, "ifpathcost");
                    config.addrMax = localyang::u32(member, "ifmaxaddr");
                    if (auto v = localyang::u32(member, "untagged")) {
                        config.pvid = static_cast<std::uint16_t>(*v);
                    }
                    if (auto protoLeaf = localyang::value(member, "vlan-protocol")) {
                        config.vlanProto = *protoLeaf == "802.1ad" ? 0x88a8 : 0x8100;
                    }
                    const bool applyTagged = localyang::child(member, "tagged").has_value()
                        || !localyang::values(member, "tagged").empty();
                    for (const auto& vid : localyang::values(member, "tagged")) {
                        config.taggedVlans.push_back(static_cast<std::uint16_t>(std::stoul(vid)));
                    }
                    if (auto res = handle.configureBridgeMember(config, flagChanges, applyTagged);
                        !res) {
                        return res;
                    }
                }
                // Static forwarding entries: add desired, remove previously
                // configured ones no longer listed.
                auto parseStatic = [](const libyang::DataNode& bridgeNode) {
                    std::vector<kernel::BridgeStaticAddress> entries;
                    for (auto entry : localyang::children(bridgeNode, "static-address")) {
                        auto mac = localyang::value(entry, "mac");
                        auto member = localyang::value(entry, "interface");
                        if (!mac || !member) {
                            continue;
                        }
                        auto parsed = parseMac(*mac);
                        if (!parsed) {
                            continue;
                        }
                        kernel::BridgeStaticAddress staticEntry;
                        staticEntry.member = *member;
                        staticEntry.mac = *parsed;
                        staticEntry.vlan =
                            static_cast<std::uint16_t>(localyang::u32(entry, "vlan").value_or(0));
                        entries.push_back(staticEntry);
                    }
                    return entries;
                };
                const auto desiredStatic = parseStatic(*bridge);
                for (const auto& entry : desiredStatic) {
                    if (auto res = handle.addBridgeStaticAddress(entry); !res) {
                        return res;
                    }
                }
                if (auto prevBridge = prevChild("bridge")) {
                    for (const auto& entry : parseStatic(*prevBridge)) {
                        if (std::find(desiredStatic.begin(), desiredStatic.end(), entry)
                            == desiredStatic.end()) {
                            if (auto res = handle.removeBridgeStaticAddress(entry);
                                !res && res.error().code != ENOENT) {
                                return res;
                            }
                        }
                    }
                }
            }
        }

        if (driver == "lagg") {
            if (auto protocol = localyang::value(iface, "lagg-protocol")) {
                if (auto res = handle.setLaggProtocol(*protocol); !res) {
                    return res;
                }
            } else if (prevValue("lagg-protocol")) {
                if (auto res = handle.setLaggProtocol("failover"); !res) {
                    return res;
                }
            }
            auto current = handle.laggPorts();
            if (!current) {
                return fail(std::format("interface {}: {}", *name, current.error().message));
            }
            for (const auto& member : members) {
                if (std::find(current->begin(), current->end(), member) == current->end()) {
                    if (auto res = handle.addLaggPort(member); !res) {
                        return res;
                    }
                }
            }
            for (const auto& member : prevValues("member-interfaces")) {
                if (std::find(members.begin(), members.end(), member) == members.end()
                    && std::find(current->begin(), current->end(), member) != current->end()) {
                    if (auto res = handle.removeLaggPort(member); !res) {
                        return res;
                    }
                }
            }
            if (auto lagg = localyang::child(iface, "lagg")) {
                if (auto type = localyang::value(*lagg, "lagg-type")) {
                    if (baseline.laggType && *baseline.laggType != *type) {
                        return fail(std::format(
                            "interface {}: lagg type '{}' is create-only and this interface was created as '{}'",
                            *name, *type, *baseline.laggType));
                    }
                    baseline.laggType = type;
                }
                kernel::LaggOptions options;
                options.hash = localyang::values(*lagg, "hash");
                std::vector<std::pair<std::string, bool>> optionChanges;
                for (const char* option : {"use-flowid", "use-numa", "lacp-strict",
                         "lacp-fast-timeout", "lacp-txtest", "lacp-rxtest"}) {
                    if (auto on = localyang::boolean(*lagg, option)) {
                        optionChanges.emplace_back(option, *on);
                    }
                }
                const bool applyHash = !options.hash.empty();
                const bool applyShift = localyang::value(*lagg, "flowid-shift").has_value();
                const bool applyRr = localyang::value(*lagg, "rr-limit").has_value();
                if (applyShift) {
                    options.flowidShift =
                        static_cast<std::uint8_t>(*localyang::u32(*lagg, "flowid-shift"));
                }
                if (applyRr) {
                    options.rrLimit = *localyang::u32(*lagg, "rr-limit");
                }
                if (auto res = handle.setLaggOptions(
                        options, optionChanges, applyHash, applyShift, applyRr);
                    !res) {
                    return res;
                }
            }
        }

        if (driver == "gif" || driver == "gre") {
            const auto source = localyang::value(iface, "tunnel-source");
            const auto destination = localyang::value(iface, "tunnel-destination");
            if (source || destination) {
                if (!source || !destination) {
                    return fail(std::format("interface {}", *name)
                        + ": tunnel-source and tunnel-destination must be set together");
                }
                auto src = parseAddress(*source, 0);
                auto dst = parseAddress(*destination, 0);
                if (!src || !dst) {
                    return fail(std::format("interface {}: invalid tunnel endpoint", *name));
                }
                if (auto res = handle.setTunnel(*src, *dst); !res) {
                    return res;
                }
            } else if (prevValue("tunnel-source")) {
                if (auto res = handle.clearTunnel(); !res) {
                    return res;
                }
            }
        }
        if (driver == "gif") {
            if (auto gif = localyang::child(iface, "gif")) {
                for (const char* option : {"noclamp", "ignore-source"}) {
                    if (auto on = localyang::boolean(*gif, option)) {
                        if (auto res = handle.setGifOption(option, *on); !res) {
                            return res;
                        }
                    }
                }
                if (auto on = localyang::boolean(*gif, "ecn-friendly")) {
                    if (auto res = handle.setFlag("link1", *on); !res) return res;
                }
                if (auto on = localyang::boolean(*gif, "ingress-filter-off")) {
                    if (auto res = handle.setFlag("link2", *on); !res) return res;
                }
            }
        }
        if (driver == "gre") {
            if (auto gre = localyang::child(iface, "gre")) {
                if (auto key = localyang::u32(*gre, "grekey")) {
                    if (auto res = handle.setGreKey(*key); !res) return res;
                }
                if (auto protocol = localyang::value(*gre, "protocol")) {
                    if (auto res = handle.setGreProtocol(*protocol); !res) return res;
                }
                for (const char* option : {"checksum", "sequence"}) {
                    if (auto on = localyang::boolean(*gre, option)) {
                        if (auto res = handle.setGreOption(option, *on); !res) {
                            return res;
                        }
                    }
                }
            }
        }

        if (driver == "vxlan") {
            if (auto vxlan = localyang::child(iface, "vxlan")) {
                kernel::VxlanConfig config;
                std::vector<std::string> fields;
                if (auto v = localyang::u32(*vxlan, "vni")) {
                    config.vni = *v;
                    fields.emplace_back("vni");
                }
                auto endpoint = [&](const char* leaf, const char* field,
                                    std::optional<kernel::Address>& slot) -> Result<> {
                    if (auto text = localyang::value(*vxlan, leaf)) {
                        auto parsed = parseAddress(*text, 0);
                        if (!parsed) {
                            return fail(std::format("interface {}: invalid vxlan {}", *name, leaf));
                        }
                        slot = *parsed;
                        fields.emplace_back(field);
                    }
                    return {};
                };
                if (auto res = endpoint("local", "local", config.local); !res) return res;
                if (auto res = endpoint("remote", "remote", config.remote); !res) return res;
                if (auto res = endpoint("group", "remote", config.remote); !res) return res;
                if (auto v = localyang::u32(*vxlan, "local-port")) {
                    config.localPort = static_cast<std::uint16_t>(*v);
                    fields.emplace_back("local-port");
                }
                if (auto v = localyang::u32(*vxlan, "remote-port")) {
                    config.remotePort = static_cast<std::uint16_t>(*v);
                    fields.emplace_back("remote-port");
                }
                if (localyang::value(*vxlan, "port-range-low")
                    || localyang::value(*vxlan, "port-range-high")) {
                    config.portRangeLow = static_cast<std::uint16_t>(
                        localyang::u32(*vxlan, "port-range-low").value_or(0));
                    config.portRangeHigh = static_cast<std::uint16_t>(
                        localyang::u32(*vxlan, "port-range-high").value_or(0));
                    fields.emplace_back("port-range");
                }
                if (auto v = localyang::u32(*vxlan, "timeout")) {
                    config.ftableTimeout = *v;
                    fields.emplace_back("ftable-timeout");
                }
                if (auto v = localyang::u32(*vxlan, "maxaddr")) {
                    config.ftableMax = *v;
                    fields.emplace_back("ftable-max");
                }
                if (auto dev = localyang::value(*vxlan, "dev")) {
                    config.multicastInterface = *dev;
                    fields.emplace_back("multicast-interface");
                }
                if (auto v = localyang::u32(*vxlan, "ttl")) {
                    config.ttl = static_cast<std::uint8_t>(*v);
                    fields.emplace_back("ttl");
                }
                if (auto learn = localyang::boolean(*vxlan, "learn")) {
                    config.learn = *learn;
                    fields.emplace_back("learn");
                }
                if (auto res = handle.setVxlanConfig(config, fields); !res) {
                    return res;
                }
                auto parseEntries = [](const libyang::DataNode& vxlanNode) {
                    std::vector<std::pair<std::array<std::uint8_t, 6>, kernel::Address>> entries;
                    for (auto entry : localyang::children(vxlanNode, "ftable-entry")) {
                        auto mac = localyang::value(entry, "mac");
                        auto remote = localyang::value(entry, "remote");
                        if (!mac || !remote) continue;
                        auto parsedMac = parseMac(*mac);
                        auto parsedRemote = parseAddress(*remote, 0);
                        if (parsedMac && parsedRemote) {
                            entries.emplace_back(*parsedMac, *parsedRemote);
                        }
                    }
                    return entries;
                };
                const auto desiredEntries = parseEntries(*vxlan);
                for (const auto& [mac, remote] : desiredEntries) {
                    if (auto res = handle.addVxlanFtableEntry(mac, remote); !res) {
                        return res;
                    }
                }
                if (auto prevVxlan = prevChild("vxlan")) {
                    for (const auto& [mac, remote] : parseEntries(*prevVxlan)) {
                        if (std::find(desiredEntries.begin(), desiredEntries.end(),
                                std::pair(mac, remote))
                            == desiredEntries.end()) {
                            if (auto res = handle.removeVxlanFtableEntry(mac, remote);
                                !res && res.error().code != ENOENT) {
                                return res;
                            }
                        }
                    }
                }
            }
        }

        if (driver == "geneve") {
            if (auto geneve = localyang::child(iface, "geneve")) {
                kernel::GeneveConfig config;
                std::vector<std::string> fields;
                if (auto mode = localyang::value(*geneve, "mode")) {
                    // Create-only in the kernel: a mode leaf naming a
                    // different mode than the existing interface is an error,
                    // never a silent no-op.
                    if (auto current = handle.geneveConfig();
                        current && !current->mode.empty() && current->mode != *mode) {
                        return fail(std::format(
                            "interface {}: geneve mode is create-only (kernel has {}, config asks {}); destroy and recreate to change it",
                            *name, current->mode, *mode));
                    }
                }
                if (auto v = localyang::u32(*geneve, "vni")) {
                    config.vni = *v;
                    fields.emplace_back("vni");
                }
                auto endpoint = [&](const char* leaf, const char* field,
                                    std::optional<kernel::Address>& slot) -> Result<> {
                    if (auto text = localyang::value(*geneve, leaf)) {
                        auto parsed = parseAddress(*text, 0);
                        if (!parsed) {
                            return fail(
                                std::format("interface {}: invalid geneve {}", *name, leaf));
                        }
                        slot = *parsed;
                        fields.emplace_back(field);
                    }
                    return {};
                };
                if (auto res = endpoint("local", "local", config.local); !res) return res;
                if (auto res = endpoint("remote", "remote", config.remote); !res) return res;
                if (auto res = endpoint("group", "group", config.remote); !res) return res;
                if (localyang::value(*geneve, "remote") && localyang::value(*geneve, "group")) {
                    return fail(std::format(
                        "interface {}: geneve remote and group are mutually exclusive", *name));
                }
                if (auto v = localyang::u32(*geneve, "local-port")) {
                    config.localPort = static_cast<std::uint16_t>(*v);
                    fields.emplace_back("local-port");
                }
                if (auto v = localyang::u32(*geneve, "remote-port")) {
                    config.remotePort = static_cast<std::uint16_t>(*v);
                    fields.emplace_back("remote-port");
                }
                if (localyang::value(*geneve, "port-range-low")
                    || localyang::value(*geneve, "port-range-high")) {
                    config.portRangeLow = static_cast<std::uint16_t>(
                        localyang::u32(*geneve, "port-range-low").value_or(0));
                    config.portRangeHigh = static_cast<std::uint16_t>(
                        localyang::u32(*geneve, "port-range-high").value_or(0));
                    fields.emplace_back("port-range");
                }
                if (auto v = localyang::u32(*geneve, "timeout")) {
                    config.ftableTimeout = *v;
                    fields.emplace_back("ftable-timeout");
                }
                if (auto v = localyang::u32(*geneve, "maxaddr")) {
                    config.ftableMax = *v;
                    fields.emplace_back("ftable-max");
                }
                if (auto dev = localyang::value(*geneve, "dev")) {
                    config.multicastInterface = *dev;
                    fields.emplace_back("multicast-interface");
                }
                if (auto df = localyang::value(*geneve, "df")) {
                    config.df = *df;
                    fields.emplace_back("df");
                } else if (auto prevGeneve = prevChild("geneve");
                    prevGeneve && localyang::value(*prevGeneve, "df")) {
                    config.df = "inherit"; // leaf removed: kernel default
                    fields.emplace_back("df");
                }
                const bool ttlSet = localyang::value(*geneve, "ttl").has_value();
                const auto ttlInherit = localyang::boolean(*geneve, "ttl-inherit");
                if (ttlSet && ttlInherit && *ttlInherit) {
                    return fail(std::format(
                        "interface {}: geneve ttl and ttl-inherit true conflict", *name));
                }
                if (auto v = localyang::u32(*geneve, "ttl")) {
                    config.ttl = static_cast<std::uint8_t>(*v);
                    fields.emplace_back("ttl");
                } else if (ttlInherit) {
                    config.ttlInherit = *ttlInherit;
                    fields.emplace_back("ttl-inherit");
                } else if (auto prevGeneve = prevChild("geneve"); prevGeneve
                    && (localyang::value(*prevGeneve, "ttl")
                        || localyang::boolean(*prevGeneve, "ttl-inherit"))) {
                    config.ttlInherit = true; // leaves removed: kernel default
                    fields.emplace_back("ttl-inherit");
                }
                auto boolLeaf = [&](const char* leaf, const char* field, bool& slot,
                                    bool revertTo) {
                    if (auto on = localyang::boolean(*geneve, leaf)) {
                        slot = *on;
                        fields.emplace_back(field);
                    } else if (auto prevGeneve = prevChild("geneve");
                        prevGeneve && localyang::boolean(*prevGeneve, leaf)) {
                        slot = revertTo; // leaf removed: kernel default
                        fields.emplace_back(field);
                    }
                };
                boolLeaf("dscp-inherit", "dscp-inherit", config.dscpInherit, false);
                boolLeaf("learn", "learn", config.learn, true);
                boolLeaf("external", "external", config.external, false);
                if (auto res = handle.setGeneveConfig(config, fields); !res) {
                    return res;
                }
            }
        }

        if (driver == "pfsync") {
            if (auto pfsync = localyang::child(iface, "pfsync")) {
                kernel::PfsyncConfig config;
                if (auto current = handle.pfsyncConfig()) {
                    config = *current;
                }
                if (auto dev = localyang::value(*pfsync, "sync-device")) {
                    config.syncDevice = *dev;
                }
                if (auto peer = localyang::value(*pfsync, "sync-peer")) {
                    auto parsed = parseAddress(*peer, 0);
                    if (!parsed) {
                        return fail(std::format("interface {}: invalid pfsync sync-peer", *name));
                    }
                    parsed->prefixLength = parsed->family == AF_INET ? 32 : 128;
                    config.syncPeer = *parsed;
                } else if (auto prevPfsync = prevChild("pfsync");
                    prevPfsync && localyang::value(*prevPfsync, "sync-peer")) {
                    config.syncPeer = std::nullopt; // back to multicast group
                }
                if (auto v = localyang::u32(*pfsync, "max-updates")) {
                    config.maxUpdates = static_cast<std::uint8_t>(*v);
                }
                if (auto defer = localyang::boolean(*pfsync, "defer")) {
                    config.defer = *defer;
                }
                if (auto v = localyang::u32(*pfsync, "version")) {
                    config.version = *v;
                } else if (auto prevPfsync = prevChild("pfsync");
                    prevPfsync && localyang::value(*prevPfsync, "version")) {
                    // Leaf removed: kernel default (setPfsyncConfig sends
                    // PFSYNC_MSG_VERSION_DEFAULT for an absent version).
                    config.version = std::nullopt;
                }
                if (auto res = handle.setPfsyncConfig(config); !res) {
                    return res;
                }
            }
        }

        if (driver == "wg") {
            const auto wg = localyang::child(iface, "wg");
            const auto prevWg = prevChild("wg");
            if (wg || prevWg) {
                kernel::WgConfig config;
                if (!wg) {
                    // Container removed: clear peers, private key, listen
                    // port and fwmark.
                    config.replacePeers = true;
                    config.listenPort = 0;
                    config.fwmark = 0;
                } else {
                    if (auto key = localyang::value(*wg, "private-key")) {
                        auto decoded =
                            decodeKey(*key, std::format("interface {} wg private-key", *name));
                        if (!decoded) {
                            return std::unexpected(decoded.error());
                        }
                        config.privateKey = *decoded;
                    }
                    // Absent private-key/listener/fwmark leaves clear to
                    // zero (desired state), like the container removal above.
                    config.listenPort =
                        static_cast<std::uint16_t>(localyang::u32(*wg, "listen-port").value_or(0));
                    config.fwmark = localyang::u32(*wg, "fwmark").value_or(0);
                    std::vector<std::string> desiredPeerKeys;
                    for (auto peerNode : localyang::children(*wg, "peer")) {
                        kernel::WgPeer peer;
                        auto publicKey = localyang::value(peerNode, "public-key");
                        if (!publicKey) {
                            return fail(
                                std::format("interface {}: wg peer missing public-key", *name));
                        }
                        auto decoded = decodeKey(
                            *publicKey, std::format("interface {} wg peer public-key", *name));
                        if (!decoded) {
                            return std::unexpected(decoded.error());
                        }
                        peer.publicKey = *decoded;
                        desiredPeerKeys.push_back(*publicKey);
                        if (auto psk = localyang::value(peerNode, "preshared-key")) {
                            auto decodedPsk = decodeKey(
                                *psk, std::format("interface {} wg peer preshared-key", *name));
                            if (!decodedPsk) {
                                return std::unexpected(decodedPsk.error());
                            }
                            peer.presharedKey = *decodedPsk;
                        }
                        const auto endpointAddress = localyang::value(peerNode, "endpoint-address");
                        const auto endpointPort = localyang::u32(peerNode, "endpoint-port");
                        if (endpointAddress.has_value() != endpointPort.has_value()) {
                            return fail(std::format(
                                "interface {}: wg peer endpoint-address and endpoint-port "
                                "must be set together",
                                *name));
                        }
                        if (endpointAddress) {
                            auto parsed = parseAddress(*endpointAddress, 0);
                            if (!parsed) {
                                return fail(std::format(
                                    "interface {}: invalid wg peer endpoint-address '{}' (literal IP required)",
                                    *name, *endpointAddress));
                            }
                            parsed->prefixLength = parsed->family == AF_INET ? 32 : 128;
                            peer.endpointAddress = *parsed;
                            peer.endpointPort = static_cast<std::uint16_t>(*endpointPort);
                        }
                        if (auto keepalive = localyang::u32(peerNode, "persistent-keepalive")) {
                            peer.persistentKeepalive = static_cast<std::uint16_t>(*keepalive);
                        }
                        for (const auto& prefix : localyang::values(peerNode, "allowed-ips")) {
                            auto parsed = parsePrefix(prefix);
                            if (!parsed) {
                                return fail(
                                    std::format("interface {}: invalid wg peer allowed-ips '{}'",
                                        *name, prefix));
                            }
                            peer.allowedIps.push_back(*parsed);
                        }
                        config.peers.push_back(peer);
                    }
                    // Peers stelleri configured before and no longer lists
                    // are removed; an endpoint dropped from a kept peer
                    // cannot be cleared in the wg protocol.
                    if (prevWg) {
                        for (auto prevPeer : localyang::children(*prevWg, "peer")) {
                            auto prevKey = localyang::value(prevPeer, "public-key");
                            if (!prevKey) {
                                continue;
                            }
                            const bool kept =
                                std::find(desiredPeerKeys.begin(), desiredPeerKeys.end(), *prevKey)
                                != desiredPeerKeys.end();
                            if (!kept) {
                                auto decoded = decodeKey(*prevKey,
                                    std::format("interface {} wg peer public-key", *name));
                                if (!decoded) {
                                    return std::unexpected(decoded.error());
                                }
                                kernel::WgPeer removal;
                                removal.publicKey = *decoded;
                                removal.remove = true;
                                config.peers.push_back(removal);
                            } else if (localyang::value(prevPeer, "endpoint-address")) {
                                for (auto peerNode : localyang::children(*wg, "peer")) {
                                    if (localyang::value(peerNode, "public-key") == prevKey
                                        && !localyang::value(peerNode, "endpoint-address")) {
                                        return fail(std::format(
                                            "interface {}: wg peer endpoint cannot be cleared; remove the peer instead",
                                            *name));
                                    }
                                }
                            }
                        }
                    }
                }
                if (auto res = handle.setWgConfig(config); !res) {
                    return res;
                }
            }
        }

        if (driver == "ovpn") {
            if (auto ovpn = localyang::child(iface, "ovpn")) {
                if (auto ifmode = localyang::value(*ovpn, "ifmode")) {
                    const unsigned want =
                        (*ifmode == "pointopoint" ? IFF_POINTOPOINT : IFF_BROADCAST)
                        | IFF_MULTICAST;
                    const unsigned modeBits = IFF_POINTOPOINT | IFF_BROADCAST | IFF_MULTICAST;
                    // Skip the ioctl when already in the mode: the kernel
                    // refuses it while the interface is up (EBUSY), and a
                    // daemon-owned interface is normally up. If this config
                    // also disables the interface, down it first (enabled is
                    // applied at the end of configure()).
                    if ((state->flags & modeBits) != want) {
                        if (state->enabled()
                            && !yang::boolean(iface, "enabled", "ietf-interfaces").value_or(true)) {
                            if (auto res = handle.setEnabled(false); !res) {
                                return res;
                            }
                        }
                        if (auto res = handle.setOvpnIfmode(*ifmode); !res) {
                            return fail(std::format(
                                "interface {}: {} (ovpn ifmode can only change while down)", *name,
                                res.error().message));
                        }
                        state = kernel::Interface::get(*name);
                        if (!state) {
                            return fail(std::format(
                                "interface {} disappeared after ovpn ifmode change", *name));
                        }
                    }
                }
            }
        }

        // vlan -> non-vlan transition clears the VLAN assignment.
        if (hasPrev) {
            const std::string prevClone =
                localyang::value(prevEntry->second, "clone-type").value_or("");
            if (prevClone == "vlan" && clone != "vlan") {
                if (auto res = handle.clearVlan(); !res) {
                    return res;
                }
            }
        }

        if (desiredMtu) {
            if (auto res = handle.setMtu(*desiredMtu); !res) {
                return res;
            }
        } else if (baseline.mtu && state->mtu != *baseline.mtu) {
            // mtu leaf removed: revert to the captured baseline.
            if (auto res = handle.setMtu(*baseline.mtu); !res) {
                return res;
            }
        }
        const auto description = yang::value(iface, "description", "ietf-interfaces").value_or("");
        if (auto res = handle.setDescription(description); !res) {
            return res;
        }

        const auto mediaOptions = localyang::values(iface, "media-options");
        const auto media = localyang::value(iface, "media");
        const auto mediaInstanceLeaf = localyang::u32(iface, "media-instance");
        if (auto currentMedia = handle.getMedia()) {
            std::optional<std::uint32_t> desired;
            if (!media && mediaOptions.empty() && !mediaInstanceLeaf) {
                // No media leaves: revert only if a previous config set
                // them; otherwise leave media exactly as-is (composing
                // autoselect breaks media-less clones like vlan/tap).
                if (baseline.media
                    && (prevValue("media") || !prevValues("media-options").empty()
                        || prevValue("media-instance"))) {
                    desired = baseline.media;
                }
            } else {
                const auto desiredSubtype =
                    media ? media : std::optional<std::string>("autoselect");
                // media-instance absent but previously set: revert to the
                // instance in the captured baseline media word.
                std::optional<std::uint8_t> instance;
                if (mediaInstanceLeaf) {
                    instance = static_cast<std::uint8_t>(*mediaInstanceLeaf);
                } else if (prevValue("media-instance") && baseline.media) {
                    instance = kernel::mediaInstance(*baseline.media);
                }
                auto composed = kernel::composeMedia(
                    currentMedia->current, desiredSubtype, mediaOptions, instance);
                if (!composed) {
                    return fail(std::format("interface {}: {}", *name, composed.error().message));
                }
                desired = *composed;
                // The requested media must be one the interface supports
                // (instance bits aside: supported words carry their own).
                if (media && !currentMedia->supported.empty() && *media != "autoselect"
                    && std::find_if(currentMedia->supported.begin(), currentMedia->supported.end(),
                           [&](std::uint32_t word) {
                               return (word & ~static_cast<std::uint32_t>(IFM_IMASK))
                                   == (*desired & ~static_cast<std::uint32_t>(IFM_IMASK));
                           })
                        == currentMedia->supported.end()) {
                    return fail(
                        std::format("interface {}: media '{}' is not in the supported media list",
                            *name, *media));
                }
            }
            if (desired && *desired != currentMedia->current) {
                const bool wasUp = state->enabled();
                // The kernel only accepts a media change on a down interface.
                if (auto res = handle.setEnabled(false); !res) {
                    return res;
                }
                if (auto res = handle.setMedia(*desired); !res) {
                    return res;
                }
                if (wasUp) {
                    if (auto res = handle.setEnabled(true); !res) {
                        return fail(std::format("interface {}", *name)
                            + std::format(
                                "interface {} came up after a media change but its address family no longer has a link-local: {} (SLAAC/DAD may not recover until manually toggled)",
                                *name, res.error().message));
                    }
                }
                state = kernel::Interface::get(*name);
                if (!state) {
                    return fail(
                        std::format("interface {} disappeared after a media change", *name));
                }
            }
        }

        const auto capabilityChanges = localyang::values(iface, "capabilities");
        {
            auto caps = handle.getCapabilities();
            if (!caps) {
                return fail(std::format("interface {}: {}", *name, caps.error().message));
            }
            std::optional<int> desiredCaps;
            std::vector<std::pair<std::string, bool>> cap2Changes;
            if (!capabilityChanges.empty()) {
                auto split = kernel::splitCapabilityChanges(capabilityChanges);
                if (!split) {
                    return fail(std::format("interface {}: {}", *name, split.error().message));
                }
                auto applied =
                    kernel::applyCapabilityChanges(caps->enabled, caps->supported, split->first);
                if (!applied) {
                    return fail(std::format("interface {}: {}", *name, applied.error().message));
                }
                desiredCaps = *applied;
                cap2Changes = split->second;
                if (!cap2Changes.empty() && !caps->cap2Known) {
                    return fail(std::format("interface {}: IFCAP2 capabilities need IFCAP_NV "
                                            "(SIOCGIFCAPNV/SIOCSIFCAPNV), which this interface "
                                            "does not report",
                        *name));
                }
                for (const auto& change : cap2Changes) {
                    const auto& capName = change.first;
                    if (std::find(caps->cap2Supported.begin(), caps->cap2Supported.end(), capName)
                        == caps->cap2Supported.end()) {
                        return fail(std::format(
                            "interface {}: capability '{}' is not supported by this interface",
                            *name, capName));
                    }
                }
            } else if (baseline.capsEnabled && previousEntries.contains(*name)
                && !localyang::values(previousEntries.at(*name), "capabilities").empty()) {
                desiredCaps = baseline.capsEnabled; // leaf-list removed: revert
                if (baseline.cap2Enabled && caps->cap2Known) {
                    for (const auto& capName : caps->cap2Supported) {
                        const bool wasOn = std::find(baseline.cap2Enabled->begin(),
                                               baseline.cap2Enabled->end(), capName)
                            != baseline.cap2Enabled->end();
                        cap2Changes.emplace_back(capName, wasOn);
                    }
                }
            }
            if (desiredCaps) {
                if (auto res = handle.setCapabilities(*desiredCaps); !res) {
                    return res;
                }
            }
            if (!cap2Changes.empty()) {
                if (auto res = handle.setCap2Capabilities(cap2Changes); !res) {
                    return res;
                }
            }
        }

        if (!state) {
            return fail(std::format("interface {}: kernel state unavailable", *name));
        }
        auto desiredResult = interfaceAddresses(iface);
        if (!desiredResult) {
            return fail(std::format("interface {}: {}", *name, desiredResult.error().message));
        }
        auto desired = *desiredResult;
        for (auto& configured : desired) {
            if (configured.eui64) {
                auto mac = parseMac(state->physAddress);
                if (!mac) {
                    return fail(
                        std::format("interface {}: eui64 needs a link-layer address, kernel "
                                    "reports '{}'",
                            *name, state->physAddress));
                }
                configured.address = kernel::eui64Address(configured.address, *mac);
            }
        }
        auto previousResolved = previousAddresses;
        if (auto it = previousResolved.find(*name); it != previousResolved.end()) {
            for (auto& configured : it->second) {
                if (configured.eui64) {
                    if (auto mac = parseMac(state->physAddress)) {
                        configured.address = kernel::eui64Address(configured.address, *mac);
                    }
                }
            }
        }
        const auto previousIt = previousResolved.find(*name);
        for (const auto& configured : desired) {
            const bool present = contains(state->addresses, configured.address);
            const bool wasConfigured =
                previousIt != previousResolved.end() && contains(previousIt->second, configured);
            if (present && wasConfigured) {
                continue;
            }
            if (present) {
                // Same address, changed options (vhid/broadcast/destination/
                // lifetimes): the kernel takes options at add time, so
                // re-add. An address stelleri did not configure before is
                // also re-added so the configured options take effect.
                if (auto res = handle.removeAddress(configured.address);
                    !res && res.error().code != EADDRNOTAVAIL) {
                    return res;
                }
            }
            if (auto res = handle.addAddress(configured.address, configured.options);
                !res && res.error().code != EEXIST) {
                return res;
            }
        }
        if (previousIt != previousResolved.end()) {
            for (const auto& configured : previousIt->second) {
                const bool stillDesired = std::any_of(
                    desired.begin(), desired.end(), [&](const ConfiguredAddress& entry) {
                        return entry.address == configured.address;
                    });
                if (!stillDesired && contains(state->addresses, configured.address)) {
                    if (auto res = handle.removeAddress(configured.address); !res) {
                        return res;
                    }
                }
            }
        }

        // carp vhids after addresses: adding an address with ifra_vhid
        // creates the vhid softc that SIOCSVH then configures. Removing
        // the last address of a vhid (above) removes the vhid.
        for (auto carp : localyang::children(iface, "carp")) {
            kernel::CarpVhid vhid;
            vhid.vhid = static_cast<int>(localyang::u32(carp, "vhid").value_or(0));
            if (vhid.vhid == 0) {
                return fail(std::format("interface {}: carp entry missing vhid", *name));
            }
            vhid.advBase = static_cast<int>(localyang::u32(carp, "advbase").value_or(1));
            vhid.advSkew = static_cast<int>(localyang::u32(carp, "advskew").value_or(0));
            vhid.password = localyang::value(carp, "password").value_or("");
            vhid.state = localyang::value(carp, "state").value_or("");
            if (auto peer = localyang::value(carp, "peer")) {
                vhid.peer = parseAddress(*peer, 32); // validated earlier
            }
            if (auto peer6 = localyang::value(carp, "peer6")) {
                vhid.peer6 = parseAddress(*peer6, 128);
            }
            vhid.version = localyang::value(carp, "version");
            if (auto prio = localyang::u32(carp, "vrrp-priority")) {
                vhid.vrrpPriority = static_cast<std::uint8_t>(*prio);
            }
            if (auto interval = localyang::u32(carp, "vrrp-interval")) {
                vhid.vrrpInterval = static_cast<std::uint16_t>(*interval);
            }
            if (auto res = handle.setCarpVhid(vhid); !res) {
                return res;
            }
        }

        const auto desiredNeighbors = interfaceNeighbors(iface);
        if (!desiredNeighbors) {
            return fail(std::format("interface {}: {}", *name, desiredNeighbors.error().message));
        }
        if (!desiredNeighbors->empty()
            || (previousNeighbors.contains(*name) && !previousNeighbors.at(*name).empty())) {
            auto neighbors = kernel::NeighborSocket::open();
            if (!neighbors) {
                return fail(neighbors.error().message);
            }
            auto currentNeighbors = neighbors->list();
            if (!currentNeighbors) {
                return fail(currentNeighbors.error().message);
            }
            for (const auto& neighbor : *desiredNeighbors) {
                const auto present = std::find_if(currentNeighbors->begin(),
                    currentNeighbors->end(), [&](const kernel::NeighborEntry& entry) {
                        return entry.ip == neighbor.ip && entry.mac == neighbor.mac;
                    });
                if (present == currentNeighbors->end()) {
                    if (auto res = neighbors->add(*name, neighbor.ip, neighbor.mac); !res) {
                        return res;
                    }
                }
            }
            if (auto it = previousNeighbors.find(*name); it != previousNeighbors.end()) {
                for (const auto& neighbor : it->second) {
                    if (!contains(*desiredNeighbors, neighbor)) {
                        if (auto res = neighbors->remove(*name, neighbor.ip);
                            !res && res.error().code != ESRCH && res.error().code != ENOENT) {
                            return res;
                        }
                    }
                }
            }
        }

        if (forcedFib) {
            if (auto res = handle.setFib(static_cast<std::uint32_t>(*forcedFib)); !res) {
                return res;
            }
        } else if (auto networkInstance =
                       yang::value(iface, "bind-ni-name", "ietf-network-instance")) {
            const auto it = fibs.find(*networkInstance);
            if (it == fibs.end()) {
                return fail(std::format("interface {}", *name)
                    + std::format(
                        " references unknown or disabled network instance {}", *networkInstance));
            }
            if (auto res = handle.setFib(it->second); !res) {
                return res;
            }
        } else {
            if (auto res = handle.setFib(0); !res) {
                return res;
            }
        }

        // Generic ifconfig parameters. Flag leaves present are applied;
        // a flag leaf removed since the previous configuration reverts to
        // the baseline captured before stelleri first touched it.
        for (const auto& flag : kernel::interfaceFlagNames()) {
            if (flag == "up") {
                continue; // ietf-interfaces enabled owns IFF_UP
            }
            if (auto on = localyang::boolean(iface, flag)) {
                if (auto res = handle.setFlag(flag, *on); !res) {
                    return res;
                }
            } else if (hasPrev && localyang::boolean(prevEntry->second, flag) && baseline.flagsOn) {
                const bool wasOn =
                    std::find(baseline.flagsOn->begin(), baseline.flagsOn->end(), flag)
                    != baseline.flagsOn->end();
                if (auto res = handle.setFlag(flag, wasOn); !res) {
                    return res;
                }
            }
        }
        if (auto metric = localyang::value(iface, "metric")) {
            if (auto res = handle.setMetric(std::stoi(*metric)); !res) {
                return res;
            }
        }
        if (auto ether = localyang::value(iface, "ether-address")) {
            if (localyang::boolean(iface, "ether-address-random").value_or(false)) {
                return fail(std::format(
                    "interface {}: ether-address and ether-address-random conflict", *name));
            }
            auto mac = parseMac(*ether);
            if (!mac) {
                return fail(std::format("interface {}: invalid ether-address", *name));
            }
            if (auto res = handle.setEtherAddress(*mac); !res) {
                return res;
            }
        } else if (localyang::boolean(iface, "ether-address-random").value_or(false)
            && !(hasPrev
                && localyang::boolean(prevEntry->second, "ether-address-random").value_or(false))) {
            // Only on the transition to true: re-randomising on every
            // apply would churn the address (and break eui64/neighbors).
            if (auto res = handle.setRandomEtherAddress(); !res) {
                return fail(std::format("interface {}: {}", *name, res.error().message));
            }
        }
        if (auto maclabel = localyang::value(iface, "maclabel")) {
            if (auto res = handle.setMacLabel(*maclabel); !res) {
                return res;
            }
        } else if (prevValue("maclabel")) {
            // Leaf removed: clear with the empty label; refusal by the
            // kernel/MAC policy surfaces as an error.
            if (auto res = handle.setMacLabel(""); !res) {
                return res;
            }
        }
        {
            const auto desiredGroups = localyang::values(iface, "groups");
            auto currentGroups = handle.groups();
            if (currentGroups) {
                for (const auto& group : desiredGroups) {
                    if (std::find(currentGroups->begin(), currentGroups->end(), group)
                        == currentGroups->end()) {
                        if (auto res = handle.addGroup(group); !res) return res;
                    }
                }
                for (const auto& group : prevValues("groups")) {
                    if (std::find(desiredGroups.begin(), desiredGroups.end(), group)
                        == desiredGroups.end()) {
                        if (auto res = handle.removeGroup(group);
                            !res && res.error().code != ENOENT) {
                            return res;
                        }
                    }
                }
            }
        }
        // Tunnel outer FIB (SIOCSTUNFIB), configured by network-instance
        // name: resolve the instance's FIB on every apply, so changing
        // the instance's fib leaf rebinds its tunnels. Removing the leaf
        // (or the whole entry, below) reverts to FIB 0, the kernel
        // default. A disabled instance is an error, never a silent
        // fallback to FIB 0 (same rule as bind-ni-name above).
        if (auto tunnelNi = localyang::value(iface, "bind-tunnel-ni-name")) {
            const auto instance = findNetworkInstance(candidate, *tunnelNi);
            if (!instance) {
                return fail(std::format(
                    "interface {} bind-tunnel-ni-name references unknown network instance {}",
                    *name, *tunnelNi));
            }
            if (!instance->enabled) {
                return fail(std::format(
                    "interface {} bind-tunnel-ni-name references disabled network instance {}",
                    *name, *tunnelNi));
            }
            if (auto res = handle.setTunnelFib(instance->fib); !res) {
                return res;
            }
        } else if (prevValue("bind-tunnel-ni-name")) {
            if (auto res = handle.setTunnelFib(0); !res) {
                return res;
            }
        }
        if (auto pcp = localyang::u32(iface, "pcp")) {
            if (auto res = handle.setPcp(static_cast<std::uint8_t>(*pcp)); !res) {
                return res;
            }
        } else if (prevValue("pcp") || prevValue("vlan-pcp")) {
            if (auto res = handle.setPcp(std::nullopt); !res) {
                return res;
            }
        }

        const auto nd6AutoLinkLocal = localyang::boolean(iface, "ipv6-auto-link-local");
        const auto nd6NoRadr = localyang::boolean(iface, "ipv6-no-radr");
        const auto nd6DefaultIf = localyang::boolean(iface, "ipv6-default-interface");
        const auto nd6Nud = localyang::boolean(iface, "ipv6-nud");
        const auto nd6NoPrefer = localyang::boolean(iface, "ipv6-no-prefer-iface");
        const auto nd6Stable = localyang::boolean(iface, "ipv6-stable-address");
        if (ipv6Enabled || acceptRtadv || noDad || nd6AutoLinkLocal || nd6NoRadr || nd6DefaultIf
            || nd6Nud || nd6NoPrefer || nd6Stable) {
            auto flags = handle.nd6Flags();
            if (!flags) {
                return fail(std::format("interface {}: {}", *name, flags.error().message));
            }
            if (ipv6Enabled) {
                flags->ifDisabled = !*ipv6Enabled;
            }
            if (acceptRtadv) {
                flags->acceptRtadv = *acceptRtadv;
            }
            if (noDad) {
                flags->noDad = *noDad;
            }
            if (nd6AutoLinkLocal) flags->autoLinkLocal = *nd6AutoLinkLocal;
            if (nd6NoRadr) flags->noRadr = *nd6NoRadr;
            if (nd6DefaultIf) flags->defaultInterface = *nd6DefaultIf;
            if (nd6Nud) flags->nud = *nd6Nud;
            if (nd6NoPrefer) flags->noPreferIface = *nd6NoPrefer;
            if (nd6Stable) flags->stableAddress = *nd6Stable;
            if (auto res = handle.setNd6Flags(*flags); !res) {
                return res;
            }
        }

        const auto enabled = yang::boolean(iface, "enabled", "ietf-interfaces").value_or(true);
        if (auto res = handle.setEnabled(enabled); !res) {
            return res;
        }
        return {};
    };

    if (auto interfaces = yang::subtree(candidate, "/ietf-interfaces:interfaces")) {
        for (auto iface : yang::children(*interfaces, "interface", "ietf-interfaces")) {
            auto res = configure(iface, std::nullopt);
            if (!res) {
                return res;
            }
        }
    }

    // Mounted interfaces below a network instance are bound to that
    // instance's FIB.
    if (auto instances = yang::subtree(candidate, "/ietf-network-instance:network-instances")) {
        for (auto instance :
            yang::children(*instances, "network-instance", "ietf-network-instance")) {
            if (!localyang::instanceEnabled(instance)) {
                continue; // disabled instance: mounted config is not applied
            }
            int fib = 0;
            if (auto name = yang::value(instance, "name", "ietf-network-instance")) {
                const auto it = fibs.find(*name);
                if (it != fibs.end()) {
                    fib = static_cast<int>(it->second);
                }
            }
            for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
                auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
                if (!rootNode) {
                    continue;
                }
                auto mounted = yang::child(*rootNode, "interfaces", "ietf-interfaces");
                if (!mounted) {
                    continue;
                }
                for (auto iface : yang::children(*mounted, "interface", "ietf-interfaces")) {
                    auto res = configure(iface, fib, rootName);
                    if (!res) {
                        return res;
                    }
                }
            }
        }
    }

    // Remove configured addresses/neighbors for interfaces removed from config.
    const auto previous = interfaceEntries(running);
    const auto current = interfaceEntries(candidate);
    for (const auto& [name, entry] : previous) {
        if (current.contains(name)) {
            continue;
        }
        if (auto managed = localyang::boolean(entry, "managed"); managed && !*managed) {
            continue;
        }
        if (!kernel::Interface::exists(name)) {
            continue;
        }
        kernel::Interface handle(name);
        // A removed entry that bound a tunnel FIB reverts it to 0 (a
        // clone destroyed below takes its tunnel FIB with it, so this
        // only matters for a pre-existing gif/gre/vxlan/wg).
        if (localyang::value(entry, "bind-tunnel-ni-name")) {
            if (auto res = handle.setTunnelFib(0); !res) {
                return res;
            }
        }
        // A removed entry that configured wg keys/peers on a
        // pre-existing interface clears them (a clone destroyed below
        // takes them with it).
        if (localyang::child(entry, "wg")) {
            kernel::WgConfig clear;
            clear.replacePeers = true;
            clear.listenPort = 0;
            clear.fwmark = 0;
            if (auto res = handle.setWgConfig(clear); !res) {
                return res;
            }
        }
        if (localyang::value(entry, "maclabel")) {
            if (auto res = handle.setMacLabel(""); !res) {
                return res;
            }
        }
        if (auto it = previousAddresses.find(name); it != previousAddresses.end()) {
            for (const auto& configured : it->second) {
                if (auto res = handle.removeAddress(configured.address);
                    !res && res.error().code != EADDRNOTAVAIL && res.error().code != ENOENT) {
                    return res;
                }
            }
        }
        if (auto it = previousNeighbors.find(name); it != previousNeighbors.end()) {
            auto neighbors = kernel::NeighborSocket::open();
            if (!neighbors) {
                return fail(neighbors.error().message);
            }
            for (const auto& neighbor : it->second) {
                if (auto res = neighbors->remove(name, neighbor.ip);
                    !res && res.error().code != ESRCH && res.error().code != ENOENT) {
                    return res;
                }
            }
        }
    }

    // Destroy clone interfaces that stelleri created from a previous
    // configuration and that are no longer present.
    for (const auto& [name, entry] : previous) {
        if (current.contains(name)) {
            continue;
        }
        if (auto managed = localyang::boolean(entry, "managed"); managed && !*managed) {
            continue;
        }
        // Destroy clones created via clone-type or via a mappable type
        // identity alone.
        std::optional<std::string> createdClone = localyang::value(entry, "clone-type");
        if (!createdClone) {
            if (auto type = yang::value(entry, "type", "ietf-interfaces")) {
                createdClone = kernel::cloneDriverForIanaType(yang::identitySuffix(*type));
            }
        }
        if (!createdClone) {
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

Result<> InterfacesPlugin::provideOperational(
    std::optional<libyang::DataNode>& root, libyang::Context&)
{
    if (!root) {
        return {};
    }

    // Dynamic neighbor cache, grouped by interface, for the ietf-ip
    // neighbor operational entries (origin/state/is-router).
    std::map<std::string, std::vector<kernel::NeighborEntry>> neighborsByIface;
    if (auto socket = kernel::NeighborSocket::open()) {
        if (auto entries = socket->list()) {
            for (auto& entry : *entries) {
                neighborsByIface[entry.interface].push_back(std::move(entry));
            }
        }
    }

    auto formatMac = [](const std::array<std::uint8_t, 6>& mac) {
        char buffer[18] = {};
        std::snprintf(buffer, sizeof(buffer), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1],
            mac[2], mac[3], mac[4], mac[5]);
        return std::string(buffer);
    };

    // One fill function for configured, mounted and unmanaged interfaces
    // so mounted entries have full parity. in/out-broadcast-pkts are left
    // absent: FreeBSD 16.0-CURRENT has no generic broadcast counter.
    // struct if_data (net/if.h), struct ifmibdata / ifmib_iso_8802_3
    // (net/if_mib.h; net.link.generic.ifdata general is if_data_copy(),
    // linkspecific is dot3 error/collision stats only), ift_counter
    // (net/if_var.h, the 12 IFCOUNTER_* values) and netlink
    // rtnl_link_stats64 (netlink/route/interface.h, IFLA_STATS64) all
    // stop at total/multicast packets, and ifi_imcasts/ifi_omcasts
    // already include broadcast (ether_input counts ETHER_IS_MULTICAST,
    // which covers the broadcast address; if_handoff counts
    // M_BCAST|M_MCAST), so broadcast cannot be split out or derived.
    // Some Ethernet drivers expose hardware MAC broadcast counters under
    // driver-specific dev.<driver>.<unit> sysctls with inconsistent
    // names, widths and reset semantics, and clone/virtual interfaces
    // have none; that is not a generic source, so the leaves stay absent
    // rather than fabricated or populated for a few drivers only.
    // Forwarding is read once for the whole operational snapshot:
    // the sysctls are global (per-VNET), so every host interface
    // reports the same pair and a per-interface re-read could only
    // straddle a sysctl change. Mounted (jail vnet-root) entries
    // pass nullopt: the host sysctl is not the jail's, and the
    // jail's per-VNET value is not readable from here, so the
    // leaves are omitted rather than inherited from the host.
    const std::optional<kernel::GlobalIpForwarding> hostForwarding =
        []() -> std::optional<kernel::GlobalIpForwarding> {
        if (auto forwarding = kernel::globalIpForwarding()) {
            return *forwarding;
        }
        return std::nullopt;
    }();
    auto fill = [&](libyang::DataNode iface, const kernel::InterfaceState& state,
                    const std::optional<kernel::GlobalIpForwarding>& forwarding) -> std::string {
        const std::string& name = state.name;
        auto add = [&iface](const std::string& path, const std::string& value) {
            iface.newPath(path, value, libyang::CreationOptions::Update);
        };
        add("ietf-interfaces:admin-status", (state.flags & IFF_UP) ? "up" : "down");
        const char* status = "down";
        if (state.flags & IFF_UP) {
            status = (state.flags & IFF_RUNNING) ? "up" : "lower-layer-down";
        }
        add("ietf-interfaces:oper-status", status);
        if (state.lastChange != 0) {
            add("ietf-interfaces:last-change", formatTime(state.lastChange));
        }
        if (state.ifIndex != 0) {
            add("ietf-interfaces:if-index", std::to_string(state.ifIndex));
        }
        if (!state.physAddress.empty()) {
            add("ietf-interfaces:phys-address", state.physAddress);
        }
        if (state.speed != 0) {
            add("ietf-interfaces:speed", std::to_string(state.speed));
        }
        // ietf-ip family state. IPv4 has no per-interface disable on
        // FreeBSD, so enabled is true for every existing interface (the
        // config side rejects enabled=false for the same reason).
        // IPv6 enabled is ND6_IFF_IFDISABLED inverted; when the ND6
        // flags cannot be read the leaf is omitted, not guessed.
        // Forwarding is the global router-mode sysctl value, effective
        // on every interface; there is no per-interface source.
        add("ietf-ip:ipv4/enabled", "true");
        if (state.mtu >= 68 && state.mtu <= 65535) {
            add("ietf-ip:ipv4/mtu", std::to_string(state.mtu));
        }
        if (auto nd6 = kernel::Interface(name).nd6Flags()) {
            add("ietf-ip:ipv6/enabled", nd6->ifDisabled ? "false" : "true");
        }
        if (state.mtu >= 1280) {
            add("ietf-ip:ipv6/mtu", std::to_string(state.mtu));
        }
        if (forwarding) {
            add("ietf-ip:ipv4/forwarding", forwarding->ipv4 ? "true" : "false");
            add("ietf-ip:ipv6/forwarding", forwarding->ipv6 ? "true" : "false");
        }
        // Driver-gated state containers must not key off the current
        // name prefix alone: a renamed interface (rename-from, or an
        // unmanaged interface renamed outside stelleri) keeps its
        // driver but not its prefix. The configured entry names the
        // driver (clone-type, rename-from prefix, type identity); when
        // none of those is a gated kind, probe the driver-specific
        // getters -- each fails on other drivers (SIOCGETVLAN,
        // BRDGGIFS, SIOCGLAGG and the vxlan/geneve/pfsync ioctls are
        // driver-private), so a success identifies the driver. gif/gre
        // share SIOCGIFPHYADDR with other point-to-point interfaces, so
        // they are only claimed when their own option getters succeed.
        kernel::Interface handle(name);
        std::string driver = kernel::stelleriIfType(name);
        if (auto cloneType = localyang::value(iface, "clone-type")) {
            driver = *cloneType;
        } else if (auto renameFrom = localyang::value(iface, "rename-from")) {
            driver = kernel::stelleriIfType(*renameFrom);
        } else if (auto type = yang::value(iface, "type", "ietf-interfaces")) {
            const std::string identity = yang::identitySuffix(*type);
            if (auto mapped = kernel::cloneDriverForIanaType(identity)) {
                driver = *mapped;
            } else if (kernel::isStelleriIfType(identity)) {
                driver = identity;
            }
        }
        const auto gated = [](const std::string& value) {
            return value == "bridge" || value == "lagg" || value == "vlan" || value == "gif"
                || value == "gre" || value == "vxlan" || value == "geneve" || value == "pfsync"
                || value == "wg";
        };
        if (!gated(driver)) {
            if (handle.vlan()) {
                driver = "vlan";
            } else if (handle.bridgeMembers()) {
                driver = "bridge";
            } else if (handle.laggProtocol()) {
                driver = "lagg";
            } else if (handle.vxlanConfig()) {
                driver = "vxlan";
            } else if (handle.geneveConfig()) {
                driver = "geneve";
            } else if (handle.pfsyncConfig()) {
                driver = "pfsync";
            } else if (handle.gifOptions()) {
                driver = "gif";
            } else if (handle.greKey()) {
                driver = "gre";
            } else if (handle.wgConfig()) {
                driver = "wg";
            } else if (kernel::epairPeer(name)) {
                driver = "epair";
            } else if (handle.ovpnCounters()) {
                driver = "ovpn";
            }
        }
        // Lower-layer interfaces for the clone kinds that have them.
        std::vector<std::string> lower;
        if (driver == "bridge") {
            if (auto members = handle.bridgeMembers()) {
                lower = *members;
            }
        } else if (driver == "lagg") {
            if (auto ports = handle.laggPorts()) {
                lower = *ports;
            }
        }
        for (const auto& member : lower) {
            add("ietf-interfaces:lower-layer-if", member);
        }
        if (auto media = handle.getMedia()) {
            localyang::add(iface, "media-state/current", kernel::mediaName(media->current), true);
            localyang::add(iface, "media-state/active", kernel::mediaName(media->active), true);
            localyang::add(
                iface, "media-state/active-now", media->activeNow() ? "true" : "false", true);
            for (const auto word : media->supported) {
                localyang::add(iface, "media-state/supported", kernel::mediaName(word));
            }
            localyang::add(iface, "media-state/instance",
                std::to_string(kernel::mediaInstance(media->current)), true);
        }
        if (auto caps = handle.getCapabilities()) {
            for (const auto& cap : kernel::capabilityNames(caps->enabled)) {
                localyang::add(iface, "capability-state/enabled", cap);
            }
            for (const auto& cap : caps->cap2Enabled) {
                localyang::add(iface, "capability-state/enabled", cap);
            }
            for (const auto& cap : kernel::capabilityNames(caps->supported)) {
                localyang::add(iface, "capability-state/supported", cap);
            }
            for (const auto& cap : caps->cap2Supported) {
                localyang::add(iface, "capability-state/supported", cap);
            }
        }
        // Kernel state containers (config false), filled for configured
        // and unmanaged interfaces alike so shrike can show every
        // parameter the kernel reports.
        if (auto flags = handle.flags()) {
            for (const auto& flag : kernel::interfaceFlagsOn(*flags)) {
                localyang::add(iface, "kernel-state/flags", flag);
            }
        }
        if (auto groups = handle.groups()) {
            for (const auto& group : *groups) {
                localyang::add(iface, "kernel-state/groups", group);
            }
        }
        if (auto metric = handle.metric()) {
            localyang::add(iface, "kernel-state/metric", std::to_string(*metric), true);
        }
        if (auto pcp = handle.pcp(); pcp && *pcp) {
            localyang::add(iface, "kernel-state/pcp", std::to_string(**pcp), true);
        }
        if (driver == "gif" || driver == "gre" || driver == "vxlan" || driver == "wg") {
            if (auto fib = handle.tunnelFib()) {
                localyang::add(iface, "kernel-state/tunnel-fib", std::to_string(*fib), true);
            }
        }
        if (auto peer = kernel::epairPeer(name)) {
            localyang::add(iface, "kernel-state/epair-peer", *peer, true);
            add("ietf-interfaces:lower-layer-if", *peer);
        }
        if (auto label = handle.macLabel(); label && *label) {
            localyang::add(iface, "kernel-state/maclabel", **label, true);
        }
        if (driver == "vlan") {
            if (auto vlan = handle.vlan()) {
                const auto& [parent, tag, proto] = *vlan;
                if (!parent.empty()) {
                    localyang::add(iface, "vlan-state/parent-interface", parent, true);
                    add("ietf-interfaces:lower-layer-if", parent);
                }
                localyang::add(iface, "vlan-state/vlan-id", std::to_string(tag), true);
                localyang::add(iface, "vlan-state/vlan-protocol",
                    proto == 0x88a8 ? "802.1ad" : "802.1q", true);
            }
        }
        if (driver == "bridge") {
            if (auto params = handle.bridgeParams()) {
                auto addParam = [&](const char* leaf, const auto& value) {
                    if (value) {
                        localyang::add(iface, std::string("bridge-state/") + leaf,
                            std::to_string(*value), true);
                    }
                };
                addParam("timeout", params->timeout);
                addParam("priority", params->priority);
                addParam("hellotime", params->helloTime);
                addParam("fwddelay", params->forwardDelay);
                addParam("maxage", params->maxAge);
                addParam("holdcnt", params->holdCount);
                addParam("defuntagged", params->defaultPvid);
                if (params->protocol) {
                    localyang::add(iface, "bridge-state/protocol", *params->protocol, true);
                }
                if (params->vlanFilter) {
                    localyang::add(iface, "bridge-state/vlanfilter",
                        *params->vlanFilter ? "true" : "false", true);
                }
                if (params->defaultQinq) {
                    localyang::add(iface, "bridge-state/defqinq",
                        *params->defaultQinq ? "true" : "false", true);
                }
            }
            if (auto members = handle.bridgeMemberState()) {
                for (const auto& member : *members) {
                    const std::string base =
                        std::format("bridge-state/member[name='{}']", member.name);
                    for (const auto& flag : member.flagNames) {
                        localyang::add(iface, std::format("{}/flags", base), flag);
                    }
                    localyang::add(
                        iface, std::format("{}/span", base), member.span ? "true" : "false", true);
                    if (member.priority) {
                        localyang::add(iface, std::format("{}/ifpriority", base),
                            std::to_string(*member.priority), true);
                    }
                    if (member.pathCost) {
                        localyang::add(iface, std::format("{}/ifpathcost", base),
                            std::to_string(*member.pathCost), true);
                    }
                    if (member.addrMax) {
                        localyang::add(iface, std::format("{}/ifmaxaddr", base),
                            std::to_string(*member.addrMax), true);
                    }
                    localyang::add(iface, std::format("{}/addr-count", base),
                        std::to_string(member.addrCount), true);
                    if (member.pvid) {
                        localyang::add(iface, std::format("{}/untagged", base),
                            std::to_string(*member.pvid), true);
                    }
                    for (const auto vid : member.taggedVlans) {
                        localyang::add(iface, std::format("{}/tagged", base), std::to_string(vid));
                    }
                    if (member.vlanProto && *member.vlanProto != 0) {
                        localyang::add(iface, std::format("{}/vlan-protocol", base),
                            *member.vlanProto == 0x88a8 ? "802.1ad" : "802.1q", true);
                    }
                }
            }
            if (auto statics = handle.bridgeStaticAddresses()) {
                for (const auto& entry : *statics) {
                    const std::string base = std::format(
                        "bridge-state/static-address[mac='{}'][interface='{}'][vlan='{}']",
                        formatMac(entry.mac), entry.member, entry.vlan);
                    localyang::add(iface, std::format("{}/mac", base), formatMac(entry.mac), true);
                }
            }
            if (auto cache = handle.bridgeAddressCache()) {
                for (const auto& entry : *cache) {
                    const std::string base = std::format(
                        "bridge-state/address-cache[mac='{}'][interface='{}'][vlan='{}']",
                        formatMac(entry.mac), entry.member, entry.vlan);
                    localyang::add(iface, std::format("{}/static", base),
                        entry.isStatic ? "true" : "false", true);
                    localyang::add(iface, std::format("{}/sticky", base),
                        entry.sticky ? "true" : "false", true);
                    localyang::add(
                        iface, std::format("{}/expire", base), std::to_string(entry.expire), true);
                }
            }
        }
        if (driver == "lagg") {
            if (auto protocol = handle.laggProtocol()) {
                localyang::add(iface, "lagg-state/protocol", *protocol, true);
            }
            if (auto ports = handle.laggPorts()) {
                for (const auto& port : *ports) {
                    localyang::add(iface, "lagg-state/ports", port);
                }
            }
            if (auto options = handle.laggOptions()) {
                for (const auto& layer : options->hash) {
                    localyang::add(iface, "lagg-state/hash", layer);
                }
                auto addBool = [&](const char* leaf, bool value) {
                    localyang::add(
                        iface, std::string("lagg-state/") + leaf, value ? "true" : "false", true);
                };
                addBool("use-flowid", options->useFlowid);
                addBool("use-numa", options->useNuma);
                addBool("lacp-strict", options->lacpStrict);
                addBool("lacp-fast-timeout", options->lacpFastTimeout);
                addBool("lacp-txtest", options->lacpTxTest);
                addBool("lacp-rxtest", options->lacpRxTest);
                localyang::add(
                    iface, "lagg-state/flowid-shift", std::to_string(options->flowidShift), true);
                localyang::add(
                    iface, "lagg-state/rr-limit", std::to_string(options->rrLimit), true);
                localyang::add(
                    iface, "lagg-state/active-ports", std::to_string(options->activePorts), true);
                localyang::add(
                    iface, "lagg-state/flapping", std::to_string(options->flapping), true);
            }
        }
        if (driver == "gif" || driver == "gre") {
            if (auto tunnel = handle.tunnel(); tunnel && *tunnel) {
                char text[INET6_ADDRSTRLEN] = {};
                ::inet_ntop(
                    (*tunnel)->first.family, (*tunnel)->first.bytes.data(), text, sizeof(text));
                localyang::add(iface, "tunnel-state/source", text, true);
                ::inet_ntop(
                    (*tunnel)->second.family, (*tunnel)->second.bytes.data(), text, sizeof(text));
                localyang::add(iface, "tunnel-state/destination", text, true);
            }
            if (driver == "gif") {
                if (auto options = handle.gifOptions()) {
                    for (const auto& option : *options) {
                        localyang::add(iface, "tunnel-state/gif-options", option);
                    }
                }
            } else {
                if (auto key = handle.greKey()) {
                    localyang::add(iface, "tunnel-state/gre-key", std::to_string(*key), true);
                }
                if (auto protocol = handle.greProtocol()) {
                    localyang::add(iface, "tunnel-state/gre-protocol", *protocol, true);
                }
                if (auto options = handle.greOptions()) {
                    for (const auto& option : *options) {
                        localyang::add(iface, "tunnel-state/gre-options", option);
                    }
                }
            }
        }
        if (driver == "vxlan") {
            if (auto config = handle.vxlanConfig()) {
                localyang::add(iface, "vxlan-state/vni", std::to_string(config->vni), true);
                auto addAddress = [&](const char* leaf,
                                      const std::optional<kernel::Address>& address) {
                    if (address) {
                        char text[INET6_ADDRSTRLEN] = {};
                        ::inet_ntop(address->family, address->bytes.data(), text, sizeof(text));
                        localyang::add(iface, std::string("vxlan-state/") + leaf, text, true);
                    }
                };
                addAddress("local", config->local);
                addAddress("remote", config->remote);
                localyang::add(
                    iface, "vxlan-state/local-port", std::to_string(config->localPort), true);
                localyang::add(
                    iface, "vxlan-state/remote-port", std::to_string(config->remotePort), true);
                localyang::add(iface, "vxlan-state/port-range-low",
                    std::to_string(config->portRangeLow), true);
                localyang::add(iface, "vxlan-state/port-range-high",
                    std::to_string(config->portRangeHigh), true);
                localyang::add(
                    iface, "vxlan-state/timeout", std::to_string(config->ftableTimeout), true);
                localyang::add(
                    iface, "vxlan-state/maxaddr", std::to_string(config->ftableMax), true);
                localyang::add(
                    iface, "vxlan-state/ftable-count", std::to_string(config->ftableCount), true);
                if (!config->multicastInterface.empty()) {
                    localyang::add(iface, "vxlan-state/dev", config->multicastInterface, true);
                }
                localyang::add(iface, "vxlan-state/ttl", std::to_string(config->ttl), true);
                localyang::add(iface, "vxlan-state/learn", config->learn ? "true" : "false", true);
            }
        }
        if (driver == "geneve") {
            if (auto config = handle.geneveConfig()) {
                if (!config->mode.empty()) {
                    localyang::add(iface, "geneve-state/mode", config->mode, true);
                }
                if (config->vni) {
                    localyang::add(iface, "geneve-state/vni", std::to_string(*config->vni), true);
                }
                auto addAddress = [&](const char* leaf,
                                      const std::optional<kernel::Address>& address) {
                    if (address) {
                        char text[INET6_ADDRSTRLEN] = {};
                        ::inet_ntop(address->family, address->bytes.data(), text, sizeof(text));
                        localyang::add(iface, std::string("geneve-state/") + leaf, text, true);
                    }
                };
                addAddress("local", config->local);
                addAddress(config->remoteIsGroup ? "group" : "remote", config->remote);
                auto addNumber = [&](const char* leaf, std::uint64_t value) {
                    localyang::add(
                        iface, std::string("geneve-state/") + leaf, std::to_string(value), true);
                };
                addNumber("local-port", config->localPort);
                addNumber("remote-port", config->remotePort);
                addNumber("port-range-low", config->portRangeLow);
                addNumber("port-range-high", config->portRangeHigh);
                addNumber("timeout", config->ftableTimeout);
                addNumber("maxaddr", config->ftableMax);
                addNumber("ftable-count", config->ftableCount);
                addNumber("ftable-nospace", config->ftableNospace);
                addNumber("ftable-lock-upgrade-failed", config->ftableLockUpgradeFailed);
                addNumber("ttl", config->ttl);
                addNumber("txcsum-count", config->txcsumCount);
                addNumber("tso-count", config->tsoCount);
                addNumber("rxcsum-count", config->rxcsumCount);
                if (!config->multicastInterface.empty()) {
                    localyang::add(iface, "geneve-state/dev", config->multicastInterface, true);
                    add("ietf-interfaces:lower-layer-if", config->multicastInterface);
                }
                if (!config->df.empty()) {
                    localyang::add(iface, "geneve-state/df", config->df, true);
                }
                auto addBool = [&](const char* leaf, bool value) {
                    localyang::add(
                        iface, std::string("geneve-state/") + leaf, value ? "true" : "false", true);
                };
                addBool("ttl-inherit", config->ttlInherit);
                addBool("dscp-inherit", config->dscpInherit);
                addBool("learn", config->learn);
                addBool("external", config->external);
            }
        }
        if (auto vhids = handle.carpVhids()) {
            for (const auto& vhid : *vhids) {
                const std::string base = std::format("carp-state[vhid='{}']", vhid.vhid);
                localyang::add(
                    iface, std::format("{}/advbase", base), std::to_string(vhid.advBase), true);
                localyang::add(
                    iface, std::format("{}/advskew", base), std::to_string(vhid.advSkew), true);
                localyang::add(iface, std::format("{}/state", base), vhid.state, true);
                auto addCarpAddress = [&](const char* leaf,
                                          const std::optional<kernel::Address>& addr) {
                    if (addr) {
                        char text[INET6_ADDRSTRLEN] = {};
                        ::inet_ntop(addr->family, addr->bytes.data(), text, sizeof(text));
                        localyang::add(iface, std::format("{}/{}", base, leaf), text, true);
                    }
                };
                addCarpAddress("peer", vhid.peer);
                addCarpAddress("peer6", vhid.peer6);
                if (vhid.version) {
                    localyang::add(iface, std::format("{}/version", base), *vhid.version, true);
                }
                if (vhid.vrrpPriority) {
                    localyang::add(iface, std::format("{}/vrrp-priority", base),
                        std::to_string(*vhid.vrrpPriority), true);
                }
                if (vhid.vrrpInterval) {
                    localyang::add(iface, std::format("{}/vrrp-interval", base),
                        std::to_string(*vhid.vrrpInterval), true);
                }
                // vhid.password is never reported.
            }
        }
        if (driver == "pfsync") {
            if (auto config = handle.pfsyncConfig()) {
                if (!config->syncDevice.empty()) {
                    localyang::add(iface, "pfsync-state/sync-device", config->syncDevice, true);
                }
                if (config->syncPeer) {
                    char text[INET6_ADDRSTRLEN] = {};
                    ::inet_ntop(config->syncPeer->family, config->syncPeer->bytes.data(), text,
                        sizeof(text));
                    localyang::add(iface, "pfsync-state/sync-peer", text, true);
                }
                localyang::add(
                    iface, "pfsync-state/max-updates", std::to_string(config->maxUpdates), true);
                localyang::add(iface, "pfsync-state/defer", config->defer ? "true" : "false", true);
                if (config->version) {
                    localyang::add(
                        iface, "pfsync-state/version", std::to_string(*config->version), true);
                }
                localyang::add(
                    iface, "pfsync-state/sync-ok", config->syncOk ? "true" : "false", true);
            }
        }
        // wg/ovpn state is attempted on every interface (like
        // carp-state), not gated on the name prefix, so a renamed
        // wg/ovpn interface still reports; the ioctls fail on other
        // drivers and the containers stay absent.
        if (auto config = handle.wgConfig()) {
            if (config->publicKey) {
                localyang::add(iface, "wg-state/public-key", encodeKey(*config->publicKey), true);
            }
            if (config->listenPort) {
                localyang::add(
                    iface, "wg-state/listen-port", std::to_string(*config->listenPort), true);
            }
            if (config->fwmark) {
                localyang::add(iface, "wg-state/fwmark", std::to_string(*config->fwmark), true);
            }
            for (const auto& peer : config->peers) {
                // The peer list is keyed by a YANG binary leaf, so the path
                // predicate carries base64 (which may contain '+' and '/'
                // and always ends in '=' padding for a 32-byte key). Create
                // the entry through rx-bytes first and check it landed; if
                // the predicate form is ever refused, fall back to creating
                // the entry by its key leaf and retry, rather than silently
                // dropping the peer from operational state.
                const std::string base =
                    std::format("wg-state/peer[public-key='{}']", encodeKey(peer.publicKey));
                if (!localyang::add(iface, std::format("{}/rx-bytes", base),
                        std::to_string(peer.rxBytes), true)) {
                    localyang::add(
                        iface, "wg-state/peer/public-key", encodeKey(peer.publicKey), true);
                    if (!localyang::add(iface, std::format("{}/rx-bytes", base),
                            std::to_string(peer.rxBytes), true)) {
                        continue;
                    }
                }
                if (peer.endpointAddress) {
                    char text[INET6_ADDRSTRLEN] = {};
                    ::inet_ntop(peer.endpointAddress->family, peer.endpointAddress->bytes.data(),
                        text, sizeof(text));
                    localyang::add(iface, std::format("{}/endpoint-address", base), text, true);
                    localyang::add(iface, std::format("{}/endpoint-port", base),
                        std::to_string(peer.endpointPort), true);
                }
                if (peer.persistentKeepalive) {
                    localyang::add(iface, std::format("{}/persistent-keepalive", base),
                        std::to_string(*peer.persistentKeepalive), true);
                }
                for (const auto& allowed : peer.allowedIps) {
                    localyang::add(
                        iface, std::format("{}/allowed-ips", base), kernel::formatAddress(allowed));
                }
                localyang::add(
                    iface, std::format("{}/rx-bytes", base), std::to_string(peer.rxBytes), true);
                localyang::add(
                    iface, std::format("{}/tx-bytes", base), std::to_string(peer.txBytes), true);
                if (peer.lastHandshake > 0) {
                    localyang::add(iface, std::format("{}/last-handshake-time", base),
                        formatTime(static_cast<std::uint64_t>(peer.lastHandshake)), true);
                }
            }
        }
        if (auto counters = handle.ovpnCounters()) {
            localyang::add(iface, "ovpn-state/ifmode",
                (state.flags & IFF_POINTOPOINT) ? "pointopoint" : "broadcast", true);
            auto addCounter = [&](const char* leaf, std::uint64_t value) {
                localyang::add(
                    iface, std::string("ovpn-state/counters/") + leaf, std::to_string(value), true);
            };
            addCounter("lost-ctrl-in", counters->lostCtrlIn);
            addCounter("lost-ctrl-out", counters->lostCtrlOut);
            addCounter("lost-data-in", counters->lostDataIn);
            addCounter("lost-data-out", counters->lostDataOut);
            addCounter("nomem-data-in", counters->nomemDataIn);
            addCounter("nomem-data-out", counters->nomemDataOut);
            addCounter("data-in", counters->dataIn);
            addCounter("data-out", counters->dataOut);
            addCounter("ctrl-in", counters->ctrlIn);
            addCounter("ctrl-out", counters->ctrlOut);
            addCounter("tunnel-in", counters->tunnelIn);
            addCounter("tunnel-out", counters->tunnelOut);
            addCounter("transport-in", counters->transportIn);
            addCounter("transport-out", counters->transportOut);
            if (auto peers = handle.ovpnPeerStats()) {
                for (const auto& peer : *peers) {
                    const std::string base =
                        std::format("ovpn-state/peer[peer-id='{}']", peer.peerId);
                    localyang::add(iface, std::format("{}/packets-in", base),
                        std::to_string(peer.packetsIn), true);
                    localyang::add(iface, std::format("{}/packets-out", base),
                        std::to_string(peer.packetsOut), true);
                    localyang::add(iface, std::format("{}/bytes-in", base),
                        std::to_string(peer.bytesIn), true);
                    localyang::add(iface, std::format("{}/bytes-out", base),
                        std::to_string(peer.bytesOut), true);
                }
            }
        }
        const auto& counters = state.counters;
        add("ietf-interfaces:statistics/discontinuity-time",
            formatTime(counters.discontinuityTime));
        add("ietf-interfaces:statistics/in-octets", std::to_string(counters.inOctets));
        add("ietf-interfaces:statistics/in-unicast-pkts", std::to_string(counters.inUnicast));
        add("ietf-interfaces:statistics/in-multicast-pkts", std::to_string(counters.inMulticast));
        add("ietf-interfaces:statistics/in-discards", std::to_string(counters.inDrops));
        add("ietf-interfaces:statistics/in-errors", std::to_string(counters.inErrors));
        add("ietf-interfaces:statistics/in-unknown-protos",
            std::to_string(counters.unknownProtocols));
        add("ietf-interfaces:statistics/out-octets", std::to_string(counters.outOctets));
        add("ietf-interfaces:statistics/out-unicast-pkts", std::to_string(counters.outUnicast));
        add("ietf-interfaces:statistics/out-multicast-pkts", std::to_string(counters.outMulticast));
        add("ietf-interfaces:statistics/out-discards", std::to_string(counters.outDrops));
        add("ietf-interfaces:statistics/out-errors", std::to_string(counters.outErrors));
        // Kernel addresses with origin/status.
        for (const auto& info : state.addressInfo) {
            char ip[INET6_ADDRSTRLEN] = {};
            ::inet_ntop(info.address.family, info.address.bytes.data(), ip, sizeof(ip));
            const std::string family = info.address.family == AF_INET ? "ipv4" : "ipv6";
            const std::string base = std::format("ietf-ip:{}/address[ip='{}']", family, ip);
            add(std::format("{}/prefix-length", base), std::to_string(info.address.prefixLength));
            add(std::format("{}/origin", base), info.origin);
            if (info.address.family == AF_INET6) {
                add(std::format("{}/status", base), info.status);
            }
        }
        // Neighbor cache entries for this interface.
        if (auto it = neighborsByIface.find(name); it != neighborsByIface.end()) {
            for (const auto& entry : it->second) {
                char ip[INET6_ADDRSTRLEN] = {};
                ::inet_ntop(entry.ip.family, entry.ip.bytes.data(), ip, sizeof(ip));
                const std::string family = entry.ip.family == AF_INET ? "ipv4" : "ipv6";
                const std::string base = std::format("ietf-ip:{}/neighbor[ip='{}']", family, ip);
                if (entry.hasMac) {
                    add(std::format("{}/link-layer-address", base), formatMac(entry.mac));
                }
                add(std::format("{}/origin", base), entry.permanent ? "static" : "dynamic");
                if (entry.ip.family == AF_INET6) {
                    add(std::format("{}/is-router", base), entry.isRouter ? "true" : "false");
                    if (auto stateName = kernel::neighborStateName(entry.state, entry.hasMac)) {
                        add(std::format("{}/state", base), *stateName);
                    }
                }
            }
        }
        return driver;
    };

    std::vector<std::string> configured;
    auto fillContainer = [&](const libyang::DataNode& container,
                             const std::optional<kernel::GlobalIpForwarding>& forwarding) {
        for (auto iface : yang::children(container, "interface", "ietf-interfaces")) {
            auto name = yang::value(iface, "name", "ietf-interfaces");
            if (!name) {
                continue;
            }
            if (std::find(configured.begin(), configured.end(), *name) == configured.end()) {
                configured.push_back(*name);
            }
            if (auto state = kernel::Interface::get(*name)) {
                fill(iface, *state, forwarding);
            }
        }
    };

    if (auto interfaces = yang::subtree(root, "/ietf-interfaces:interfaces")) {
        fillContainer(*interfaces, hostForwarding);
    }
    if (auto instances = yang::subtree(root, "/ietf-network-instance:network-instances")) {
        for (auto instance :
            yang::children(*instances, "network-instance", "ietf-network-instance")) {
            for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
                if (auto mounted = yang::child(mountedRoot.node, "interfaces", "ietf-interfaces")) {
                    // No forwarding leaves under a mount (see hostForwarding).
                    fillContainer(*mounted, std::nullopt);
                }
            }
        }
    }

    // Kernel interfaces that are not configured: unmanaged, with the
    // real type (stelleri-if-type identity for FreeBSD clone drivers
    // with no iana-if-type identity, else the iana-if-type identity for
    // the kernel ifi_type; never guessed).
    auto kernelInterfaces = kernel::Interface::list();
    if (!kernelInterfaces) {
        return {};
    }
    for (const auto& state : *kernelInterfaces) {
        if (std::find(configured.begin(), configured.end(), state.name) != configured.end()) {
            continue;
        }
        const std::string base =
            std::format("/ietf-interfaces:interfaces/interface[name='{}']", state.name);
        const std::string driver = kernel::stelleriIfType(state.name);
        std::string type;
        if (kernel::isStelleriIfType(driver)) {
            type = std::format("stelleri-if-type:{}", driver);
        } else if (const std::string iana = kernel::ianaIfType(state.ifType);
            kernel::isStelleriIfType(iana)) {
            type = std::format("stelleri-if-type:{}", iana);
        } else {
            type = std::format("iana-if-type:{}", kernel::ianaIfType(state.ifType));
        }
        auto node =
            root->newPath(std::format("{}/type", base), type, libyang::CreationOptions::Update);
        if (!node) {
            continue;
        }
        // The interface list entry itself. newPath returns the
        // topmost created node, which is the interfaces container
        // when it did not exist yet, so walking parents from the
        // result lands on the container and every relative fill()
        // path then fails to resolve (admin-status under
        // /ietf-interfaces:interfaces). Look the entry up by path.
        auto entry = yang::subtree(root, base);
        if (!entry) {
            continue;
        }
        auto iface = *entry;
        const std::string probedDriver = fill(iface, state, hostForwarding);
        // A renamed unmanaged interface keeps its driver but not its
        // name prefix, so the provisional type above (name prefix /
        // ifi_type) can be wrong: when fill() probed a gated driver
        // from its driver-private getter, that driver names the type.
        if (probedDriver != driver) {
            std::string probedType;
            if (kernel::isStelleriIfType(probedDriver)) {
                probedType = std::format("stelleri-if-type:{}", probedDriver);
            } else if (auto iana = kernel::ianaTypeForCloneDriver(probedDriver)) {
                probedType = std::format("iana-if-type:{}", *iana);
            }
            if (!probedType.empty()) {
                iface.newPath("ietf-interfaces:type", probedType, libyang::CreationOptions::Update);
            }
        }
        localyang::add(iface, "managed", "false", true);
    }
    return {};
}

} // namespace stelleri
