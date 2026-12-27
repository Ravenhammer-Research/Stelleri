#include "plugins/VnetPlugin.hpp"

#include "core/YangUtils.hpp"
#include "plugins/LocalYang.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <arpa/inet.h>
#include <sys/socket.h>

#include <algorithm>
#include <cerrno>
#include <set>
#include <utility>

namespace stelleri {
namespace {

constexpr const char* kModule = "stelleri-vnet";
constexpr const char* kRootPath = "/stelleri-vnet:vnet";

/// Interface entries by name from the top-level ietf-interfaces
/// list. Mounted entries below a network-instance root are not
/// host interfaces and are not assignment targets.
std::map<std::string, libyang::DataNode> interfaceEntries(
    const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, libyang::DataNode> result;
    auto interfaces = yang::subtree(tree, "/ietf-interfaces:interfaces");
    if (!interfaces) {
        return result;
    }
    for (auto entry : yang::children(*interfaces, "interface", "ietf-interfaces")) {
        if (auto name = yang::value(entry, "name", "ietf-interfaces")) {
            result.emplace(*name, entry);
        }
    }
    return result;
}

/// Effective assignment interface -> jail name for a desired
/// config: interfaces of enabled jail bindings plus epair ends
/// pointing at an enabled jail. Disabled bindings assign nothing
/// (their interfaces are reclaimed, see apply()).
std::map<std::string, std::string> assignments(
    const VnetPlugin::Desired& desired)
{
    std::map<std::string, std::string> result;
    for (const auto& [name, jail] : desired.jails) {
        if (!jail.enabled) {
            continue;
        }
        for (const auto& interface : jail.interfaces) {
            result[interface] = name;
        }
    }
    for (const auto& [_, pair] : desired.pairs) {
        auto ends = kernel::epairEnds(pair.name);
        if (!ends) {
            continue;
        }
        const std::pair<std::string, std::optional<std::string>> sides[] = {
            {ends->first, pair.aJail},
            {ends->second, pair.bJail},
        };
        for (const auto& [interface, jailName] : sides) {
            if (!jailName) {
                continue;
            }
            auto jail = desired.jails.find(*jailName);
            if (jail != desired.jails.end() && jail->second.enabled) {
                result[interface] = *jailName;
            }
        }
    }
    return result;
}

/// Interfaces a desired config explicitly wants back on the host:
/// listed under a disabled jail, or an epair end pointing at a
/// disabled jail. Reclaiming these even when the previous config
/// also had them disabled keeps reconcile honest after a manual
/// loan outside stelleri.
std::map<std::string, std::string> disabledAssignments(
    const VnetPlugin::Desired& desired)
{
    std::map<std::string, std::string> result;
    for (const auto& [name, jail] : desired.jails) {
        if (jail.enabled) {
            continue;
        }
        for (const auto& interface : jail.interfaces) {
            result[interface] = name;
        }
    }
    for (const auto& [_, pair] : desired.pairs) {
        auto ends = kernel::epairEnds(pair.name);
        if (!ends) {
            continue;
        }
        const std::pair<std::string, std::optional<std::string>> sides[] = {
            {ends->first, pair.aJail},
            {ends->second, pair.bJail},
        };
        for (const auto& [interface, jailName] : sides) {
            if (!jailName) {
                continue;
            }
            auto jail = desired.jails.find(*jailName);
            if (jail != desired.jails.end() && !jail->second.enabled) {
                result[interface] = *jailName;
            }
        }
    }
    return result;
}

Result<> validateDesired(const VnetPlugin::Desired& desired,
    const std::optional<libyang::DataNode>& candidate)
{
    for (const auto& [name, jail] : desired.jails) {
        if (!kernel::validJailName(name)) {
            return fail("vnet jail '" + name
                + "': invalid jail name (no dot, slash or whitespace; "
                  "a dot would be a hierarchical child-jail name)");
        }
        std::set<std::string> seen;
        for (const auto& interface : jail.interfaces) {
            if (interface.empty() || interface.size() >= 16
                || interface.find_first_of(" \t/'\"[]")
                    != std::string::npos) {
                return fail("vnet jail '" + name + "': interface name '"
                    + interface + "' is not a usable interface name");
            }
            if (!seen.insert(interface).second) {
                return fail("vnet jail '" + name + "': interface '"
                    + interface + "' is listed twice");
            }
        }
    }
    std::set<std::string> pairEnds;
    for (const auto& [name, pair] : desired.pairs) {
        if (!kernel::validEpairPairName(name)) {
            return fail("epair pair '" + name
                + "': name must be epair<N> (the ends are epair<N>a "
                  "and epair<N>b)");
        }
        auto ends = kernel::epairEnds(name);
        pairEnds.insert(ends->first);
        pairEnds.insert(ends->second);
        for (const auto& jailName : {pair.aJail, pair.bJail}) {
            if (jailName && !desired.jails.contains(*jailName)) {
                return fail("epair pair '" + name + "': jail '" + *jailName
                    + "' has no vnet jail binding");
            }
        }
    }
    // A pair end is owned by the pair entry; listing it under a
    // jail as well would give it two owners.
    for (const auto& [name, jail] : desired.jails) {
        for (const auto& interface : jail.interfaces) {
            if (pairEnds.contains(interface)) {
                return fail("vnet jail '" + name + "': interface '"
                    + interface
                    + "' is an epair-pair end; assign it with the "
                      "pair's a-jail/b-jail, not the jail's interface "
                      "list");
            }
        }
    }

    const auto assigned = assignments(desired);
    // Duplicate assignment across jails (assignments() above would
    // silently keep the last): count from the source lists.
    std::map<std::string, std::string> owner;
    auto claim = [&owner](const std::string& interface,
                     const std::string& jail) -> Result<> {
        auto [it, inserted] = owner.emplace(interface, jail);
        if (!inserted && it->second != jail) {
            return fail("interface '" + interface
                + "' is assigned to both vnet jail '" + it->second
                + "' and '" + jail + "'");
        }
        return {};
    };
    for (const auto& [name, jail] : desired.jails) {
        if (!jail.enabled) {
            continue;
        }
        for (const auto& interface : jail.interfaces) {
            if (auto res = claim(interface, name); !res) {
                return res;
            }
        }
    }
    for (const auto& [_, pair] : desired.pairs) {
        auto ends = kernel::epairEnds(pair.name);
        const std::pair<std::string, std::optional<std::string>> sides[] = {
            {ends->first, pair.aJail},
            {ends->second, pair.bJail},
        };
        for (const auto& [interface, jailName] : sides) {
            if (!jailName) {
                continue;
            }
            auto jail = desired.jails.find(*jailName);
            if (jail != desired.jails.end() && jail->second.enabled) {
                if (auto res = claim(interface, *jailName); !res) {
                    return res;
                }
            }
        }
    }

    const auto entries = interfaceEntries(candidate);
    for (const auto& [interface, jail] : assigned) {
        if (interface == "lo0") {
            return fail("vnet jail '" + jail
                + "': lo0 cannot be loaned; every vnet has its own "
                  "loopback");
        }
        if (interface.empty() || interface.size() >= 16) {
            return fail("vnet jail '" + jail + "': interface name '"
                + interface + "' does not fit IFNAMSIZ");
        }
        auto entry = entries.find(interface);
        if (entry == entries.end()) {
            continue;
        }
        // The move strips host configuration and the interface
        // then vanishes from the host, so host-side configuration
        // for it is either dropped silently or breaks every later
        // commit in the interfaces plugin. Reject it by name.
        const auto managed = localyang::boolean(entry->second, "managed");
        if (!managed || *managed) {
            return fail("interface '" + interface + "' is assigned to "
                "vnet jail '" + jail
                + "' but has a managed ietf-interfaces entry; a "
                  "loaned interface is absent from the host and "
                  "cannot be configured there -- remove the entry "
                  "or set stelleri-interfaces:managed=false (name/"
                  "type/peer-interface only)");
        }
        for (const char* container : {"ipv4", "ipv6"}) {
            if (yang::child(entry->second, container, "ietf-ip")) {
                return fail("interface '" + interface
                    + "' is assigned to vnet jail '" + jail + "' but has "
                    + container
                    + " configuration; the move strips host "
                      "configuration -- address it in the jail's "
                      "mounted vnet-root ietf-interfaces tree "
                      "instead");
            }
        }
        if (yang::value(entry->second, "bind-ni-name",
                "ietf-network-instance")) {
            return fail("interface '" + interface
                + "' is assigned to vnet jail '" + jail
                + "' but has a bind-ni-name; a FIB binding is host-"
                  "stack state and does not survive the move into "
                  "the jail's own stack");
        }
        if (localyang::child(entry->second, "wireless")) {
            return fail("interface '" + interface
                + "' is assigned to vnet jail '" + jail
                + "' but has wireless configuration; the wireless "
                  "plugin configures the host stack and cannot see "
                  "a loaned VAP");
        }
    }

    // peer-interface: for an epair end it must name the other
    // end, and a peer entry that names a peer must point back.
    for (const auto& [name, entry] : entries) {
        auto peer = yang::value(entry, "peer-interface", kModule);
        if (!peer) {
            continue;
        }
        if (auto expected = kernel::epairPeer(name);
            expected && *peer != *expected) {
            return fail("interface '" + name + "': peer-interface '"
                + *peer + "' is not the other end of the pair ('"
                + *expected + "')");
        }
        if (*peer == name) {
            return fail("interface '" + name
                + "': peer-interface cannot be itself");
        }
        auto peerEntry = entries.find(*peer);
        if (peerEntry != entries.end()) {
            if (auto back = yang::value(peerEntry->second,
                    "peer-interface", kModule);
                back && *back != name) {
                return fail("interface '" + name + "': peer-interface '"
                    + *peer + "' points back at '" + *back + "'");
            }
        }
    }
    return {};
}

void unlinkChildren(const libyang::DataNode& parent, const char* name)
{
    for (auto child : yang::children(parent, name, kModule)) {
        child.unlink();
    }
}

} // namespace


namespace {

std::optional<kernel::Address> parseInJailAddress(const std::string& text,
    int family, std::uint8_t prefixLength)
{
    kernel::Address address;
    address.family = family;
    address.prefixLength = prefixLength;
    if (::inet_pton(family, text.c_str(), address.bytes.data()) != 1) {
        return std::nullopt;
    }
    return address;
}

Result<> rejectUnsupported(const libyang::DataNode& parent,
    const std::set<std::string>& allowed, const std::string& where)
{
    for (auto child : parent.immediateChildren()) {
        const std::string name(child.schema().name());
        if (!allowed.contains(name)) {
            return fail(where + ": mounted node '" + name
                + "' (" + std::string(child.schema().module().name())
                + ") is not applied inside a jail yet; refusing "
                  "rather than accepting configuration that would "
                  "be silently dropped or applied to the host stack");
        }
    }
    return {};
}

} // namespace

Result<std::map<std::string, VnetPlugin::MountedConfig>>
VnetPlugin::mountedConfig(const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, MountedConfig> result;
    auto jails = yang::subtree(tree, "/stelleri-jail:jails");
    if (!jails) {
        return result;
    }
    for (auto jail : yang::children(*jails, "jail", "stelleri-jail")) {
        const std::string jailName
            = yang::value(jail, "name", "stelleri-jail").value_or("");
        auto root = yang::child(jail, "vnet-root", kModule);
        if (!root || jailName.empty()) {
            continue;
        }
        const std::string where = "jail '" + jailName + "' vnet-root";
        if (auto res = rejectUnsupported(*root,
                {"interfaces", "routing", "yang-library"}, where);
            !res) {
            return std::unexpected(res.error());
        }
        MountedConfig mounted;
        if (auto interfaces
            = yang::child(*root, "interfaces", "ietf-interfaces")) {
            for (auto entry : yang::children(*interfaces, "interface",
                     "ietf-interfaces")) {
                kernel::InJailInterface interface;
                interface.name = yang::value(entry, "name",
                                     "ietf-interfaces")
                                     .value_or("");
                const std::string iwhere
                    = where + " interface '" + interface.name + "'";
                if (auto res = rejectUnsupported(entry,
                        {"name", "type", "enabled", "mtu", "ipv4", "ipv6"},
                        iwhere);
                    !res) {
                    return std::unexpected(res.error());
                }
                interface.enabled
                    = yang::boolean(entry, "enabled", "ietf-interfaces");
                interface.mtu
                    = yang::u32(entry, "mtu", "ietf-interfaces");
                for (const auto& [container, family, keyLeaf] :
                    {std::tuple{"ipv4", AF_INET, "ip"},
                        std::tuple{"ipv6", AF_INET6, "ip"}}) {
                    auto ip = yang::child(entry, container, "ietf-ip");
                    if (!ip) {
                        continue;
                    }
                    if (auto res = rejectUnsupported(*ip,
                            {"enabled", "address"}, iwhere);
                        !res) {
                        return std::unexpected(res.error());
                    }
                    if (auto enabled
                        = yang::boolean(*ip, "enabled", "ietf-ip");
                        enabled && !*enabled) {
                        return fail(iwhere + ": " + container
                            + " enabled=false is not applied inside a "
                              "jail; remove the addresses instead");
                    }
                    for (auto addressEntry
                        : yang::children(*ip, "address", "ietf-ip")) {
                        if (auto res = rejectUnsupported(addressEntry,
                                {keyLeaf, "prefix-length", "netmask"},
                                iwhere);
                            !res) {
                            return std::unexpected(res.error());
                        }
                        const auto ipText
                            = yang::value(addressEntry, keyLeaf, "ietf-ip");
                        auto prefix = yang::u32(addressEntry,
                            "prefix-length", "ietf-ip");
                        if (!prefix
                            && yang::value(addressEntry, "netmask",
                                "ietf-ip")) {
                            return fail(iwhere
                                + ": netmask form is not applied "
                                  "inside a jail; use prefix-length");
                        }
                        if (!ipText || !prefix || *prefix > 128) {
                            return fail(iwhere
                                + ": address needs ip and "
                                  "prefix-length");
                        }
                        auto parsed = parseInJailAddress(*ipText, family,
                            static_cast<std::uint8_t>(*prefix));
                        if (!parsed) {
                            return fail(iwhere + ": invalid address '"
                                + *ipText + "'");
                        }
                        interface.addresses.push_back(*parsed);
                    }
                }
                if (!interface.name.empty()) {
                    mounted.interfaces.push_back(std::move(interface));
                }
            }
        }
        if (auto routing = yang::child(*root, "routing", "ietf-routing")) {
            if (auto res = rejectUnsupported(*routing,
                    {"control-plane-protocols", "ribs"}, where);
                !res) {
                return std::unexpected(res.error());
            }
            if (auto protocols = yang::child(*routing,
                    "control-plane-protocols", "ietf-routing")) {
                for (auto protocol : yang::children(*protocols,
                         "control-plane-protocol", "ietf-routing")) {
                    const std::string type = yang::identitySuffix(
                        yang::value(protocol, "type", "ietf-routing")
                            .value_or(""));
                    if (type != "static") {
                        return fail(where
                            + ": routing protocol '" + type
                            + "' is not applied inside a jail; only "
                              "static routes are");
                    }
                    if (auto res = rejectUnsupported(protocol,
                            {"type", "name", "static-routes"}, where);
                        !res) {
                        return std::unexpected(res.error());
                    }
                    auto staticRoutes = yang::child(protocol,
                        "static-routes", "ietf-routing");
                    if (!staticRoutes) {
                        continue;
                    }
                    for (const auto& [familyName, family, module] :
                        {std::tuple{"ipv4", AF_INET,
                             "ietf-ipv4-unicast-routing"},
                            std::tuple{"ipv6", AF_INET6,
                                "ietf-ipv6-unicast-routing"}}) {
                        auto familyNode = yang::child(*staticRoutes,
                            familyName, module);
                        if (!familyNode) {
                            continue;
                        }
                        for (auto routeNode
                            : yang::children(*familyNode, "route", module)) {
                            const auto prefix = yang::value(routeNode,
                                "destination-prefix", module);
                            if (!prefix) {
                                return fail(where
                                    + ": static route is missing "
                                      "destination-prefix");
                            }
                            const auto slash = prefix->rfind('/');
                            if (slash == std::string::npos) {
                                return fail(where
                                    + ": invalid destination-prefix '"
                                    + *prefix + "'");
                            }
                            int prefixLength = -1;
                            try {
                                prefixLength
                                    = std::stoi(prefix->substr(slash + 1));
                            } catch (...) {
                            }
                            auto destination = parseInJailAddress(
                                prefix->substr(0, slash), family,
                                static_cast<std::uint8_t>(
                                    prefixLength < 0 ? 0 : prefixLength));
                            if (!destination || prefixLength < 0
                                || prefixLength > 128) {
                                return fail(where
                                    + ": invalid destination-prefix '"
                                    + *prefix + "'");
                            }
                            kernel::Route route;
                            route.family = family;
                            route.destination = *destination;
                            auto nextHop
                                = yang::child(routeNode, "next-hop", module);
                            if (!nextHop) {
                                return fail(where + ": static route "
                                    + *prefix + " is missing next-hop");
                            }
                            if (yang::child(*nextHop, "next-hop-list",
                                    module)) {
                                return fail(where + ": static route "
                                    + *prefix
                                    + ": next-hop-list is not applied "
                                      "inside a jail");
                            }
                            if (auto special = yang::value(*nextHop,
                                    "special-next-hop")) {
                                const std::string kind
                                    = yang::identitySuffix(*special);
                                if (kind == "blackhole") {
                                    route.blackhole = true;
                                } else if (kind == "unreachable"
                                    || kind == "prohibit") {
                                    route.reject = true;
                                } else {
                                    return fail(where + ": static route "
                                        + *prefix
                                        + ": special-next-hop '" + kind
                                        + "' is not applied inside a "
                                          "jail");
                                }
                            }
                            if (auto gateway = yang::value(*nextHop,
                                    "next-hop-address", module)) {
                                auto parsed = parseInJailAddress(*gateway,
                                    family, 0);
                                if (!parsed) {
                                    return fail(where + ": static route "
                                        + *prefix
                                        + ": invalid next-hop-address '"
                                        + *gateway + "'");
                                }
                                route.gateway = *parsed;
                            }
                            if (auto outgoing = yang::value(*nextHop,
                                    "outgoing-interface", module)) {
                                route.interface = *outgoing;
                            }
                            mounted.routes.push_back(std::move(route));
                        }
                    }
                }
            }
        }
        result[jailName] = std::move(mounted);
    }
    return result;
}

VnetPlugin::VnetPlugin(Backend backend)
    : m_backend(std::move(backend))
{
}

std::vector<std::string> VnetPlugin::roots() const
{
    // The interfaces root is included so peer-interface and
    // assigned-entry validation run on interface-only commits;
    // apply() returns immediately when neither tree has vnet
    // configuration and no peer leaf is present.
    return {kRootPath, "/ietf-interfaces:interfaces",
        "/stelleri-jail:jails"};
}

VnetPlugin::Desired VnetPlugin::desiredConfig(
    const std::optional<libyang::DataNode>& tree)
{
    Desired desired;
    auto vnet = yang::subtree(tree, kRootPath);
    if (!vnet) {
        return desired;
    }
    for (auto entry : yang::children(*vnet, "jail", kModule)) {
        JailBinding jail;
        jail.name = yang::value(entry, "name", kModule).value_or("");
        jail.enabled = yang::boolean(entry, "enabled", kModule).value_or(true);
        jail.interfaces = yang::values(entry, "interfaces", kModule);
        if (!jail.name.empty()) {
            desired.jails[jail.name] = std::move(jail);
        }
    }
    for (auto entry : yang::children(*vnet, "epair-pair", kModule)) {
        EpairPair pair;
        pair.name = yang::value(entry, "name", kModule).value_or("");
        pair.aJail = yang::value(entry, "a-jail", kModule);
        pair.bJail = yang::value(entry, "b-jail", kModule);
        if (!pair.name.empty()) {
            desired.pairs[pair.name] = std::move(pair);
        }
    }
    return desired;
}

Result<> VnetPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    const Desired desired = desiredConfig(candidate);
    const Desired previous = desiredConfig(running);

    if (auto res = validateDesired(desired, candidate); !res) {
        return res;
    }
    auto mounted = mountedConfig(candidate);
    if (!mounted) {
        return std::unexpected(mounted.error());
    }
    auto previousMounted = mountedConfig(running);
    if (!previousMounted) {
        // The running tree was validated when committed; if it
        // no longer parses as mounted config, say so rather than
        // skipping in-jail removals silently.
        return std::unexpected(previousMounted.error());
    }
    if (desired.empty() && previous.empty() && mounted->empty()
        && previousMounted->empty()) {
        return {};
    }
    // Mounted interfaces must be assigned to that jail (or be
    // its lo0): the in-jail worker cannot configure an interface
    // that is not inside the prison.
    {
        const auto assigned = assignments(desired);
        for (const auto& [jailName, config] : *mounted) {
            auto binding = desired.jails.find(jailName);
            if (binding == desired.jails.end() || !binding->second.enabled) {
                return fail("jail '" + jailName
                    + "' has a mounted vnet-root tree but no enabled "
                      "vnet jail binding; bind it (vnet jail "
                    + jailName + ") so its interfaces are loaned in "
                      "before the mounted tree is applied");
            }
            for (const auto& interface : config.interfaces) {
                if (interface.name == "lo0") {
                    continue;
                }
                const auto owner = assigned.find(interface.name);
                if (owner == assigned.end() || owner->second != jailName) {
                    return fail("jail '" + jailName
                        + "' vnet-root interface '" + interface.name
                        + "' is not assigned to that jail; assign it "
                          "in the vnet binding or epair pair first");
                }
            }
        }
    }

    const auto desiredAssignments = assignments(desired);
    const auto previousAssignments = assignments(previous);

    // Resolve every jail that will receive an interface (or has
    // a mounted tree) before changing anything. This plugin does
    // not create jails -- JailPlugin/sparverius already ran --
    // so absent or non-vnet is a plain error naming the
    // boundary. A binding
    // with no assignments may name a jail that does not exist yet
    // (pre-provisioned; sparverius may create it later), and a
    // disabled binding never needs the jail.
    std::map<std::string, kernel::JailInfo> jailInfos;
    std::set<std::string> jailsToResolve;
    for (const auto& [_, jailName] : desiredAssignments) {
        jailsToResolve.insert(jailName);
    }
    for (const auto& [jailName, config] : *mounted) {
        [[maybe_unused]] const auto& mountedConfigForJail = config;
        jailsToResolve.insert(jailName);
    }
    for (const auto& jailName : jailsToResolve) {
        if (jailInfos.contains(jailName)) {
            continue;
        }
        auto info = m_backend.findJail(jailName);
        if (!info) {
            return std::unexpected(info.error());
        }
        if (!*info) {
            return fail("vnet jail '" + jailName
                + "' does not exist; define it in stelleri-jail "
                  "(vnet=new) in the same commit so sparverius "
                  "creates it before interfaces are loaned, or "
                  "create it with sparverius first");
        }
        if (!(*info)->vnet) {
            return fail("jail '" + jailName
                + "' exists but has no virtual network stack "
                  "(vnet=inherit"
                + ((*info)->vnetKnown
                        ? std::string{})
                        : std::string{", or this kernel has no VIMAGE "
                                      "vnet parameter"})
                + "); interfaces cannot be loaned into it -- set "
                  "vnet=new in stelleri-jail so sparverius recreates "
                  "the prison with its own stack");
        }
        jailInfos.emplace(jailName, **info);
    }

    // 1. Reclaim assignments that went away, moved to another
    //    jail, or belong to a now-disabled binding. An interface
    //    already visible on the host needs no reclaim. If the
    //    jail itself is gone, its loaned interfaces were released
    //    to the host when the prison was destroyed; one that is
    //    in neither place is gone, and removing its assignment
    //    must not be trapped by that.
    std::map<std::string, std::string> reclaim;
    for (const auto& [interface, jailName] : previousAssignments) {
        auto now = desiredAssignments.find(interface);
        if (now == desiredAssignments.end() || now->second != jailName) {
            reclaim[interface] = jailName;
        }
    }
    // A disabled binding's list is reclaimed too, unless the
    // interface is assigned (enabled) somewhere in the desired
    // config: then the previous assignment above is the reclaim
    // source, and reclaiming from the disabled jail would name a
    // jail the interface is not in.
    for (const auto& [interface, jailName] : disabledAssignments(desired)) {
        if (!desiredAssignments.contains(interface)) {
            reclaim.try_emplace(interface, jailName);
        }
    }
    for (const auto& [interface, jailName] : reclaim) {
        if (desiredAssignments.contains(interface)
            && desiredAssignments.at(interface) == jailName) {
            continue;
        }
        if (m_backend.interfaceExists(interface)) {
            continue;
        }
        auto info = m_backend.findJail(jailName);
        if (!info) {
            return std::unexpected(info.error());
        }
        if (!*info) {
            continue; // jail gone; interface released or gone with it
        }
        if (auto res = m_backend.reclaimInterface(interface, (*info)->jid);
            !res) {
            return fail("cannot reclaim interface '" + interface
                + "' from vnet jail '" + jailName + "': "
                + res.error().message);
        }
    }

    // 2. Destroy epair pairs that went away (ends already
    //    reclaimed above). Destroying one end destroys the pair;
    //    a pair with neither end on the host is already gone.
    for (const auto& [name, pair] : previous.pairs) {
        [[maybe_unused]] const auto& previousPair = pair;
        if (desired.pairs.contains(name)) {
            continue;
        }
        auto ends = kernel::epairEnds(name);
        if (!ends) {
            continue;
        }
        for (const auto& end : {ends->first, ends->second}) {
            if (m_backend.interfaceExists(end)) {
                if (auto res = m_backend.destroyInterface(end); !res) {
                    return fail("cannot destroy epair pair '" + name
                        + "' via '" + end + "': " + res.error().message);
                }
                break;
            }
        }
    }

    // 3. Create epair pairs that are not there. One end visible
    //    on the host means the pair exists; neither end visible
    //    with the pair already in the previous config means both
    //    ends are loaned (or were destroyed outside stelleri,
    //    which pair-state reports as absent rather than silently
    //    recreating a pair under a running jail).
    for (const auto& [name, pair] : desired.pairs) {
        [[maybe_unused]] const auto& desiredPair = pair;
        auto ends = kernel::epairEnds(name);
        if (m_backend.interfaceExists(ends->first)
            || m_backend.interfaceExists(ends->second)) {
            continue;
        }
        if (previous.pairs.contains(name)) {
            continue;
        }
        if (auto res = m_backend.createEpair(name);
            !res && res.error().code != EEXIST) {
            return fail("cannot create epair pair '" + name + "': "
                + res.error().message);
        }
    }

    // 4. Loan assigned interfaces in. Host-visible means not yet
    //    loaned. Absent with the same assignment in the previous
    //    config means already loaned. Absent otherwise is an
    //    error: it does not exist, or it is in a jail stelleri
    //    does not own, and the host cannot tell which.
    for (const auto& [interface, jailName] : desiredAssignments) {
        if (m_backend.interfaceExists(interface)) {
            const int jid = jailInfos.at(jailName).jid;
            if (auto res = m_backend.moveInterface(interface, jid); !res) {
                return fail("cannot loan interface '" + interface
                    + "' into vnet jail '" + jailName + "' (jid "
                    + std::to_string(jid) + "): " + res.error().message);
            }
            continue;
        }
        auto before = previousAssignments.find(interface);
        if (before != previousAssignments.end() && before->second == jailName) {
            continue;
        }
        return fail("interface '" + interface
            + "' is not on the host, so it cannot be loaned into "
              "vnet jail '"
            + jailName
            + "' (it does not exist, or it is already in another "
              "jail)");
    }
    // 5. Mounted vnet-root trees, inside each jail, after the
    //    loans above. Diff against the running mounted tree:
    //    addresses/routes that went away are removed in-jail,
    //    the desired interfaces/routes are (re)applied
    //    idempotently by the worker.
    for (const auto& [jailName, config] : *mounted) {
        kernel::JailNetworkOps ops;
        ops.interfaces = config.interfaces;
        ops.addRoutes = config.routes;
        if (auto before = previousMounted->find(jailName);
            before != previousMounted->end()) {
            for (const auto& interface : before->second.interfaces) {
                for (const auto& address : interface.addresses) {
                    bool kept = false;
                    for (const auto& desiredInterface : config.interfaces) {
                        if (desiredInterface.name != interface.name) {
                            continue;
                        }
                        for (const auto& keptAddress
                            : desiredInterface.addresses) {
                            if (keptAddress == address) {
                                kept = true;
                            }
                        }
                    }
                    if (!kept) {
                        ops.removeAddresses.emplace_back(interface.name,
                            address);
                    }
                }
            }
            for (const auto& route : before->second.routes) {
                if (std::find(config.routes.begin(), config.routes.end(),
                        route)
                    == config.routes.end()) {
                    ops.removeRoutes.push_back(route);
                }
            }
        }
        if (ops.empty()) {
            continue;
        }
        const int jid = jailInfos.at(jailName).jid;
        if (auto res = m_backend.applyInJail(jid, ops); !res) {
            return fail("cannot apply mounted vnet-root tree in jail '"
                + jailName + "' (jid " + std::to_string(jid)
                + "): " + res.error().message);
        }
    }
    // A mounted tree that was deleted entirely while the jail
    // stays bound: remove its addresses/routes in-jail. (If the
    // binding also went away, interfaces were reclaimed above
    // and the in-jail state died with the loan.)
    for (const auto& [jailName, config] : *previousMounted) {
        if (mounted->contains(jailName)) {
            continue;
        }
        auto binding = desired.jails.find(jailName);
        if (binding == desired.jails.end() || !binding->second.enabled) {
            continue;
        }
        auto info = m_backend.findJail(jailName);
        if (!info || !*info || !(*info)->vnet) {
            continue;
        }
        kernel::JailNetworkOps ops;
        for (const auto& interface : config.interfaces) {
            for (const auto& address : interface.addresses) {
                ops.removeAddresses.emplace_back(interface.name, address);
            }
        }
        ops.removeRoutes = config.routes;
        if (!ops.empty()) {
            if (auto res = m_backend.applyInJail((*info)->jid, ops); !res) {
                return fail("cannot remove mounted vnet-root tree in "
                            "jail '"
                    + jailName + "': " + res.error().message);
            }
        }
    }
    return {};
}

Result<> VnetPlugin::provideOperational(
    std::optional<libyang::DataNode>& root, libyang::Context& ctx)
{
    const Desired desired = desiredConfig(root);
    if (desired.empty()) {
        return {};
    }
    try {
        auto vnet = yang::subtree(root, kRootPath);
        if (!vnet) {
            auto created = ctx.newPath(kRootPath);
            if (!root) {
                root = std::move(created);
            } else {
                root->mergeWithSiblings(std::move(created));
            }
            vnet = yang::subtree(root, kRootPath);
            if (!vnet) {
                return fail("cannot create stelleri-vnet operational tree");
            }
        }

        const auto update = [](libyang::DataNode& parent,
                                const std::string& path,
                                const std::string& value) {
            parent.newPath(path, value, libyang::CreationOptions::Update);
        };

        // Configured jail entries already in the tree; state goes
        // under them. A configured jail that does not exist gets
        // no jail-state: absence is the report.
        for (auto entry : yang::children(*vnet, "jail", kModule)) {
            const std::string name
                = yang::value(entry, "name", kModule).value_or("");
            unlinkChildren(entry, "jail-state");
            auto binding = desired.jails.find(name);
            if (binding == desired.jails.end()) {
                continue;
            }
            auto info = m_backend.findJail(name);
            if (!info) {
                return std::unexpected(info.error());
            }
            if (!*info) {
                continue;
            }
            auto state = entry.newPath("jail-state/jid",
                std::to_string((*info)->jid),
                libyang::CreationOptions::Update);
            if (!state) {
                return fail("cannot create jail-state for '" + name + "'");
            }
            // newPath returns the created leaf; state leaves are
            // siblings under jail-state, reached via the parent.
            auto jailState = yang::child(entry, "jail-state", kModule);
            if (!jailState) {
                return fail("cannot create jail-state for '" + name + "'");
            }
            update(*jailState, "vnet", (*info)->vnet ? "true" : "false");
            update(*jailState, "persist",
                (*info)->persist ? "true" : "false");
            if (!(*info)->path.empty()) {
                update(*jailState, "path", (*info)->path);
            }
            if (!(*info)->hostname.empty()) {
                update(*jailState, "hostname", (*info)->hostname);
            }

            std::optional<std::vector<std::string>> present;
            if ((*info)->vnet) {
                auto listed = m_backend.listJailInterfaces((*info)->jid);
                if (listed) {
                    present = *listed;
                    for (const auto& interface : *present) {
                        jailState->newPath("interfaces-present", interface);
                    }
                } else {
                    update(*jailState, "present-error",
                        listed.error().message);
                }
            } else {
                update(*jailState, "present-error",
                    "jail has no virtual network stack");
            }

            // Assigned interfaces: this jail's list plus epair
            // ends pointing at it.
            std::set<std::string> assigned(
                binding->second.interfaces.begin(),
                binding->second.interfaces.end());
            for (const auto& [_, pair] : desired.pairs) {
                auto ends = kernel::epairEnds(pair.name);
                if (!ends) {
                    continue;
                }
                if (pair.aJail == name) {
                    assigned.insert(ends->first);
                }
                if (pair.bJail == name) {
                    assigned.insert(ends->second);
                }
            }
            for (const auto& interface : assigned) {
                std::string location;
                if (m_backend.interfaceExists(interface)) {
                    location = "host";
                } else if (present
                    && std::find(present->begin(), present->end(), interface)
                        != present->end()) {
                    location = "jail";
                } else if (!present && binding->second.enabled) {
                    // Absent from the host, jail exists, in-jail
                    // list unreadable: the loan is the only
                    // explanation stelleri can offer, and
                    // present-error says the list is missing.
                    location = "jail";
                } else {
                    location = "absent";
                }
                jailState->newPath(
                    "assigned-interface[name='" + interface + "']/location",
                    location, libyang::CreationOptions::Update);
            }
        }

        for (auto entry : yang::children(*vnet, "epair-pair", kModule)) {
            const std::string name
                = yang::value(entry, "name", kModule).value_or("");
            unlinkChildren(entry, "pair-state");
            auto ends = kernel::epairEnds(name);
            auto pair = desired.pairs.find(name);
            if (!ends || pair == desired.pairs.end()) {
                continue;
            }
            auto location = [&](const std::string& interface,
                                const std::optional<std::string>& jailName) {
                if (m_backend.interfaceExists(interface)) {
                    return std::string("host");
                }
                if (jailName) {
                    auto jail = desired.jails.find(*jailName);
                    if (jail != desired.jails.end() && jail->second.enabled) {
                        if (auto info = m_backend.findJail(*jailName);
                            info && *info) {
                            return std::string("jail");
                        }
                    }
                }
                return std::string("absent");
            };
            entry.newPath("pair-state/a-interface", ends->first,
                libyang::CreationOptions::Update);
            auto pairState = yang::child(entry, "pair-state", kModule);
            if (!pairState) {
                return fail("cannot create pair-state for '" + name + "'");
            }
            update(*pairState, "b-interface", ends->second);
            update(*pairState, "a-peer", ends->second);
            update(*pairState, "b-peer", ends->first);
            update(*pairState, "a-location",
                location(ends->first, pair->second.aJail));
            update(*pairState, "b-location",
                location(ends->second, pair->second.bJail));
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add stelleri-vnet state: ")
            + e.what());
    }
}

} // namespace stelleri
