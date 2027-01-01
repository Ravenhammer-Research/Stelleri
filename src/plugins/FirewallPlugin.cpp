#include "plugins/FirewallPlugin.hpp"

#include "kernel/Ipfw.hpp"
#include "core/YangUtils.hpp"
#include "plugins/LocalYang.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstring>
#include <format>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

namespace stelleri {

namespace {

struct Attachment {
    kernel::IpfwDirection direction = kernel::IpfwDirection::None;
    std::string interface;
};

using Attachments = std::vector<Attachment>;

void collectDirections(const libyang::DataNode& acls,
    std::map<std::string, Attachments>& result,
    const std::string& scope = {})
{
    auto attachment = yang::child(acls, "attachment-points");
    if (!attachment) {
        return;
    }
    for (auto iface : yang::children(*attachment, "interface")) {
        const auto interfaceId = yang::value(iface, "interface-id").value_or("");
        for (const auto& [containerName, direction] :
            {std::pair{"ingress", kernel::IpfwDirection::Ingress},
                std::pair{"egress", kernel::IpfwDirection::Egress}}) {
            auto container = yang::child(iface, containerName);
            if (!container) {
                continue;
            }
            auto sets = yang::child(*container, "acl-sets");
            if (!sets) {
                continue;
            }
            for (auto aclSet : yang::children(*sets, "acl-set")) {
                if (auto name = yang::value(aclSet, "name")) {
                    const auto key = scope.empty() ? *name : std::format("{}{}", scope, *name);
                    result[key].push_back(Attachment{direction, interfaceId});
                }
            }
        }
    }
}

struct PlannedRule {
    kernel::IpfwRule rule;
    std::string aceName;
    Attachment attachment;
    bool countOnly = false;
};

struct Plan {
    std::uint8_t set = 0;
    std::string fingerprint;
    std::string aclName;
    std::string scope; // network instance name, empty for global
    std::vector<PlannedRule> planned;
    std::vector<kernel::IpfwRule> rules; // planned rules, in order
};

std::optional<kernel::Address> parseNetwork(const std::string& text)
{
    kernel::Address address;
    std::string host = text;
    if (auto slash = text.find('/'); slash != std::string::npos) {
        host = text.substr(0, slash);
        try {
            address.prefixLength = static_cast<std::uint8_t>(std::stoul(text.substr(slash + 1)));
        } catch (...) {
            return std::nullopt;
        }
    } else {
        address.prefixLength = text.find(':') == std::string::npos ? 32 : 128;
    }
    if (host.find(':') != std::string::npos) {
        address.family = AF_INET6;
        in6_addr parsed{};
        if (::inet_pton(AF_INET6, host.c_str(), &parsed) != 1) {
            return std::nullopt;
        }
        std::memcpy(address.bytes.data(), &parsed, 16);
    } else {
        address.family = AF_INET;
        in_addr parsed{};
        if (::inet_pton(AF_INET, host.c_str(), &parsed) != 1) {
            return std::nullopt;
        }
        std::memcpy(address.bytes.data(), &parsed, 4);
    }
    return address;
}

std::string identitySuffix(const std::string& value)
{
    const auto colon = value.rfind(':');
    return colon == std::string::npos ? value : value.substr(colon + 1);
}

Result<std::optional<std::pair<std::uint16_t, std::uint16_t>>> portRange(
    const libyang::DataNode& container)
{
    if (!container.child()) {
        // libyang materializes empty non-presence containers for every case.
        return std::optional<std::pair<std::uint16_t, std::uint16_t>>{};
    }
    const auto lower = yang::u16(container, "lower-port");
    const auto upper = yang::u16(container, "upper-port");
    if (lower && upper) {
        return std::optional(std::pair{*lower, *upper});
    }
    const auto port = yang::u16(container, "port");
    const auto op = yang::value(container, "operator").value_or("eq");
    if (port && op == "eq") {
        return std::optional(std::pair{*port, *port});
    }
    return fail(
        std::format("unsupported port operator '{}' (ipfw supports equality and ranges)", op));
}

// Every leaf below matches/actions must be one the encoder honours;
// anything else is an explicit error, never silently ignored.
Result<> checkSupportedLeaves(const libyang::DataNode& node, const std::string& path)
{
    static const std::set<std::string> kSupported = {
        "matches/ipv4/protocol",
        "matches/ipv4/source-ipv4-network",
        "matches/ipv4/destination-ipv4-network",
        "matches/ipv6/protocol",
        "matches/ipv6/source-ipv6-network",
        "matches/ipv6/destination-ipv6-network",
        "matches/tcp/source-port",
        "matches/tcp/destination-port",
        "matches/udp/source-port",
        "matches/udp/destination-port",
        "matches/tcp/source-port/lower-port",
        "matches/tcp/source-port/upper-port",
        "matches/tcp/source-port/operator",
        "matches/tcp/source-port/port",
        "matches/tcp/destination-port/lower-port",
        "matches/tcp/destination-port/upper-port",
        "matches/tcp/destination-port/operator",
        "matches/tcp/destination-port/port",
        "matches/udp/source-port/lower-port",
        "matches/udp/source-port/upper-port",
        "matches/udp/source-port/operator",
        "matches/udp/source-port/port",
        "matches/udp/destination-port/lower-port",
        "matches/udp/destination-port/upper-port",
        "matches/udp/destination-port/operator",
        "matches/udp/destination-port/port",
        "matches/eth/destination-mac-address",
        "matches/eth/destination-mac-address-mask",
        "matches/eth/source-mac-address",
        "matches/eth/source-mac-address-mask",
        "matches/eth/ethertype",
        "matches/ingress-interface",
        "matches/egress-interface",
        "actions/forwarding",
        "actions/logging",
        "actions/nat-instance",
        "actions/pipe",
        "actions/queue",
    };
    for (auto child = node.child(); child; child = child->nextSibling()) {
        const std::string name(child->schema().name());
        const std::string childPath = std::format("{}/{}", path, name);
        if (!child->child()) {
            // Leaf (or empty materialized container).
            if (name == "ipv4" || name == "ipv6" || name == "tcp" || name == "udp" || name == "eth"
                || name == "icmp" || name == "mpls") {
                continue; // empty non-presence container
            }
            if (!kSupported.contains(childPath)) {
                return fail(std::format("unsupported ACL field '{}'", childPath));
            }
            continue;
        }
        if (auto res = checkSupportedLeaves(*child, childPath); !res) {
            return res;
        }
    }
    return {};
}

/// Which header families an ACL type may match on
/// (ietf-access-control-list acl-base identities).
struct AclType {
    bool eth = false;
    bool ipv4 = false;
    bool ipv6 = false;
    bool pureEth() const { return eth && !ipv4 && !ipv6; }
};

Result<AclType> aclTypeOf(const libyang::DataNode& acl)
{
    auto type = yang::value(acl, "type");
    if (!type) {
        return fail("ACL has no type");
    }
    const auto name = identitySuffix(*type);
    if (name == "ipv4" || name == "ipv4-acl-type") {
        return AclType{false, true, false};
    }
    if (name == "ipv6" || name == "ipv6-acl-type") {
        return AclType{false, false, true};
    }
    if (name == "eth-acl-type") {
        return AclType{true, false, false};
    }
    if (name == "mixed-eth-ipv4-acl-type") {
        return AclType{true, true, false};
    }
    if (name == "mixed-eth-ipv6-acl-type") {
        return AclType{true, false, true};
    }
    if (name == "mixed-eth-ipv4-ipv6-acl-type") {
        return AclType{true, true, true};
    }
    return fail(std::format("unsupported ACL type '{}'", *type));
}

/// ietf-yang-types mac-address: six hex pairs, colon separated.
/// libyang already validated the pattern; parse strictly anyway so a
/// value that reaches here in another form fails loudly.
std::optional<kernel::MacAddress> parseMac(const std::string& text)
{
    if (text.size() != 17) {
        return std::nullopt;
    }
    kernel::MacAddress mac;
    for (std::size_t i = 0; i < mac.bytes.size(); ++i) {
        const auto digit = [](char c) -> std::optional<std::uint8_t> {
            if (c >= '0' && c <= '9') {
                return static_cast<std::uint8_t>(c - '0');
            }
            if (c >= 'a' && c <= 'f') {
                return static_cast<std::uint8_t>(c - 'a' + 10);
            }
            if (c >= 'A' && c <= 'F') {
                return static_cast<std::uint8_t>(c - 'A' + 10);
            }
            return std::nullopt;
        };
        const auto high = digit(text[i * 3]);
        const auto low = digit(text[i * 3 + 1]);
        if (!high || !low || (i + 1 < mac.bytes.size() && text[i * 3 + 2] != ':')) {
            return std::nullopt;
        }
        mac.bytes[i] = static_cast<std::uint8_t>((*high << 4) | *low);
    }
    return mac;
}

/// ietf-ethertypes ethertype leaf: a uint16 or one of the module's
/// enumeration names. The table is the bundled module's full enum
/// set (ietf-ethertypes@2019-03-04); keep it in sync with that file.
std::optional<std::uint16_t> etherTypeValue(const std::string& text)
{
    static const std::map<std::string, std::uint16_t> kNamed = {
        {"ipv4", 2048},
        {"arp", 2054},
        {"wlan", 2114},
        {"trill", 8947},
        {"srp", 8938},
        {"decnet", 24579},
        {"rarp", 32821},
        {"appletalk", 32923},
        {"aarp", 33011},
        {"vlan", 33024},
        {"ipx", 33079},
        {"qnx", 33284},
        {"ipv6", 34525},
        {"efc", 34824},
        {"esp", 34825},
        {"cobranet", 34841},
        {"mpls-unicast", 34887},
        {"mpls-multicast", 34888},
        {"pppoe-discovery", 34915},
        {"pppoe-session", 34916},
        {"intel-ans", 34925},
        {"jumbo-frames", 34928},
        {"homeplug", 34939},
        {"eap", 34958},
        {"profinet", 34962},
        {"hyperscsi", 34970},
        {"aoe", 34978},
        {"ethercat", 34980},
        {"provider-bridging", 34984},
        {"ethernet-powerlink", 34987},
        {"goose", 35000},
        {"gse", 35001},
        {"sv", 35002},
        {"lldp", 35020},
        {"sercos", 35021},
        {"wsmp", 35036},
        {"homeplug-av-mme", 35041},
        {"mrp", 35043},
        {"macsec", 35045},
        {"pbb", 35047},
        {"cfm", 35074},
        {"fcoe", 35078},
        {"fcoe-ip", 35092},
        {"roce", 35093},
        {"tte", 35101},
        {"hsr", 35119},
    };
    if (auto it = kNamed.find(text); it != kNamed.end()) {
        return it->second;
    }
    try {
        std::size_t used = 0;
        const auto number = std::stoul(text, &used);
        if (used == text.size() && number <= 0xffff) {
            return static_cast<std::uint16_t>(number);
        }
    } catch (...) {
    }
    return std::nullopt;
}

Result<kernel::IpfwRule> encodeAce(
    const libyang::DataNode& ace, std::uint8_t set, const AclType& aclType)
{
    kernel::IpfwRule rule;
    rule.set = set;
    // Plain IPv4/IPv6 ACLs constrain every ACE to that family, as
    // before. Eth and mixed ACEs take their family from the IP
    // matches they actually carry: a mixed ACE matching only
    // ethertype arp must not gain an O_IP4 that can never match.
    if (!aclType.eth) {
        rule.family = aclType.ipv4 ? AF_INET : AF_INET6;
    }
    rule.layer2 = aclType.eth;

    auto matches = yang::child(ace, "matches");
    if (matches) {
        if (auto res = checkSupportedLeaves(*matches, "matches"); !res) {
            return std::unexpected(res.error());
        }
        if (auto ingress = yang::value(*matches, "ingress-interface")) {
            rule.direction = kernel::IpfwDirection::Ingress;
            rule.interface = *ingress;
        }
        if (auto egress = yang::value(*matches, "egress-interface")) {
            if (rule.direction == kernel::IpfwDirection::Ingress) {
                return fail("ACE matches both ingress-interface and egress-interface");
            }
            rule.direction = kernel::IpfwDirection::Egress;
            rule.interface = *egress;
        }
        // Ethernet header matches. An eth container with leaves in
        // an ACL type that does not include eth is an error, as is
        // a mask with no address to mask.
        if (auto eth = yang::child(*matches, "eth"); eth && eth->child()) {
            if (!aclType.eth) {
                return fail("ACE has eth matches in an ACL type without eth");
            }
            auto parseMacField =
                [&](const char* leaf,
                    const char* maskLeaf) -> Result<std::optional<kernel::MacMatch>> {
                auto text = yang::value(*eth, leaf);
                auto maskText = yang::value(*eth, maskLeaf);
                if (!text) {
                    if (maskText) {
                        return fail(std::format("{} without {}", maskLeaf, leaf));
                    }
                    return std::optional<kernel::MacMatch>{};
                }
                auto address = parseMac(*text);
                if (!address) {
                    return fail(std::format("invalid {} '{}'", leaf, *text));
                }
                kernel::MacMatch match;
                match.address = *address;
                if (maskText) {
                    auto mask = parseMac(*maskText);
                    if (!mask) {
                        return fail(std::format("invalid {} '{}'", maskLeaf, *maskText));
                    }
                    match.mask = *mask;
                }
                return match;
            };
            auto destinationMac =
                parseMacField("destination-mac-address", "destination-mac-address-mask");
            if (!destinationMac) {
                return std::unexpected(destinationMac.error());
            }
            rule.destinationMac = *destinationMac;
            auto sourceMac = parseMacField("source-mac-address", "source-mac-address-mask");
            if (!sourceMac) {
                return std::unexpected(sourceMac.error());
            }
            rule.sourceMac = *sourceMac;
            if (auto text = yang::value(*eth, "ethertype")) {
                auto etherType = etherTypeValue(*text);
                if (!etherType) {
                    return fail(std::format("invalid ethertype '{}'", *text));
                }
                rule.etherType = *etherType;
            }
        }

        // IP header matches, per family the ACL type allows. One
        // ACE is one ipfw rule, so it cannot carry both families.
        bool sawIpv4 = false;
        bool sawIpv6 = false;
        for (const auto& [familyName, family, allowed] : {std::tuple{"ipv4", AF_INET, aclType.ipv4},
                 std::tuple{"ipv6", AF_INET6, aclType.ipv6}}) {
            auto ip = yang::child(*matches, familyName);
            if (!ip || !ip->child()) {
                continue;
            }
            if (!allowed) {
                return fail(std::format(
                    "ACE has {} matches in an ACL type without {}", familyName, familyName));
            }
            (family == AF_INET ? sawIpv4 : sawIpv6) = true;
            rule.family = family;
            const int fam = family; // structured bindings don't capture
            if (auto protocol = yang::u16(*ip, "protocol")) {
                rule.protocol = static_cast<int>(*protocol);
            }
            auto parseField = [&](const char* leaf) -> Result<std::optional<kernel::Address>> {
                auto text = yang::value(*ip, leaf);
                if (!text) {
                    return std::optional<kernel::Address>{};
                }
                auto parsed = parseNetwork(*text);
                if (!parsed) {
                    return fail(std::format("invalid {} '{}'", leaf, *text));
                }
                if (parsed->family != fam) {
                    return fail(std::format("{} '{}' is in the wrong address family", leaf, *text));
                }
                const int maxPrefix = fam == AF_INET ? 32 : 128;
                if (parsed->prefixLength > maxPrefix) {
                    return fail(std::format("{} '{}' prefix length out of range", leaf, *text));
                }
                return parsed;
            };
            auto source =
                parseField(fam == AF_INET ? "source-ipv4-network" : "source-ipv6-network");
            if (!source) {
                return std::unexpected(source.error());
            }
            rule.source = *source;
            auto destination = parseField(
                fam == AF_INET ? "destination-ipv4-network" : "destination-ipv6-network");
            if (!destination) {
                return std::unexpected(destination.error());
            }
            rule.destination = *destination;
        }
        if (sawIpv4 && sawIpv6) {
            return fail("ACE has both ipv4 and ipv6 matches");
        }

        bool sawTcp = false;
        bool sawUdp = false;
        for (const auto* protocolName : {"tcp", "udp"}) {
            auto transport = yang::child(*matches, protocolName);
            if (!transport || !transport->child()) {
                continue;
            }
            if (aclType.pureEth()) {
                return fail(std::format(
                    "ACE has {} matches in an eth ACL (no layer-4 in eth-acl-type)", protocolName));
            }
            const bool isTcp = std::string(protocolName) == "tcp";
            (isTcp ? sawTcp : sawUdp) = true;
            const int want = isTcp ? IPPROTO_TCP : IPPROTO_UDP;
            if (rule.protocol && *rule.protocol != want) {
                return fail(std::format(
                    "ACE {} matches conflict with ip protocol {}", protocolName, *rule.protocol));
            }
            rule.protocol = want;
            if (auto sourcePort = yang::child(*transport, "source-port")) {
                auto range = portRange(*sourcePort);
                if (!range) {
                    return std::unexpected(range.error());
                }
                rule.sourcePort = *range;
            }
            if (auto destinationPort = yang::child(*transport, "destination-port")) {
                auto range = portRange(*destinationPort);
                if (!range) {
                    return std::unexpected(range.error());
                }
                rule.destinationPort = *range;
            }
        }
        if (sawTcp && sawUdp) {
            return fail("ACE has both tcp and udp matches");
        }
        // Layer-4 matches in a single-family mixed ACL are that
        // family's; in mixed-eth-ipv4-ipv6 with no IP container they
        // stay family-less and match either at layer 2.
        if ((sawTcp || sawUdp) && rule.family == 0 && aclType.ipv4 != aclType.ipv6) {
            rule.family = aclType.ipv4 ? AF_INET : AF_INET6;
        }
        // An ethertype that is not the family of the ACE's IP/L4
        // matches can never match them (ethertype arp + ipv4
        // source, ethertype ipv6 + tcp in a mixed-eth-ipv4 ACL).
        // Ethertype-only ACEs in a mixed ACL stay legal.
        if (rule.etherType && rule.family != 0 && (sawIpv4 || sawIpv6 || sawTcp || sawUdp)) {
            const std::uint16_t want = rule.family == AF_INET ? 0x0800 : 0x86dd;
            if (*rule.etherType != want) {
                return fail("ACE ethertype does not match its IP matches");
            }
        }
    }

    auto actions = yang::child(ace, "actions");
    if (!actions) {
        return fail("ACE has no actions");
    }
    if (auto res = checkSupportedLeaves(*actions, "actions"); !res) {
        return std::unexpected(res.error());
    }
    auto forwarding = yang::value(*actions, "forwarding");
    if (!forwarding) {
        return fail("ACE has no forwarding action");
    }
    const auto action = identitySuffix(*forwarding);
    if (action == "accept") {
        rule.action = kernel::IpfwAction::Accept;
    } else if (action == "drop") {
        rule.action = kernel::IpfwAction::Deny;
    } else if (action == "reject") {
        rule.action = kernel::IpfwAction::Reject;
    } else {
        return fail(std::format("unsupported forwarding action '{}'", action));
    }

    if (auto logging = yang::value(*actions, "logging")) {
        rule.log = identitySuffix(*logging) != "log-none";
    }
    // stelleri-ipfw NAT/dummynet actions (feature-gated in YANG).
    rule.natInstance = localyang::u16(*actions, "nat-instance");
    rule.pipe = localyang::u16(*actions, "pipe");
    rule.queue = localyang::u16(*actions, "queue");
    if (aclType.pureEth() && (rule.pipe || rule.queue)) {
        // Dummynet shaping is an IP-layer mechanism here; a pure
        // Ethernet ACE has no IP header to shape. NAT in a pure eth
        // ACE is rejected by the encoder (no IPv4 family).
        return fail("ACE has pipe/queue action in an eth ACL");
    }
    if (auto encoded = kernel::encodeIpfwRule(rule); !encoded) {
        return std::unexpected(encoded.error());
    }
    return rule;
}

Result<Plan> planAcl(
    const libyang::DataNode& acl, const Attachments& attachments, std::uint16_t set)
{
    if (set > 30) {
        return fail("ipfw set must be 0..30 (31 is the reserved set)");
    }
    auto aclType = aclTypeOf(acl);
    if (!aclType) {
        return std::unexpected(aclType.error());
    }

    Plan plan;
    plan.set = static_cast<std::uint8_t>(set);
    plan.aclName = yang::value(acl, "name").value_or("");
    plan.fingerprint = std::format("{}/set={}", yang::canonical(acl), set);
    for (const auto& attachment : attachments) {
        plan.fingerprint.append(
            std::format("/{}:{}", static_cast<int>(attachment.direction), attachment.interface));
    }

    auto aces = yang::child(acl, "aces");
    if (!aces) {
        return plan;
    }
    for (auto ace : yang::children(*aces, "ace")) {
        const std::string aceName = yang::value(ace, "name").value_or("");
        auto rule = encodeAce(ace, plan.set, *aclType);
        if (!rule) {
            return fail(std::format("ACE {}: {}", aceName, rule.error().message));
        }
        std::vector<Attachment> targets = attachments;
        if (targets.empty()) {
            targets.push_back(Attachment{rule->direction, rule->interface});
        }
        for (const auto& attachment : targets) {
            if (rule->direction != kernel::IpfwDirection::None && !attachments.empty()
                && (rule->direction != attachment.direction
                    || (!rule->interface.empty() && rule->interface != attachment.interface))) {
                return fail(std::format(
                    "ACE {}: ingress/egress-interface match conflicts with its attachment point",
                    aceName));
            }
            auto copy = *rule;
            copy.direction = attachment.direction;
            copy.interface = attachment.interface;
            // A count copy precedes each action rule: O_COUNT is the
            // accounting rule the statistics are read from, so counters
            // attribute per ACE and per attachment direction/interface.
            auto count = copy;
            count.action = kernel::IpfwAction::Count;
            count.log = false;
            count.natInstance.reset();
            count.pipe.reset();
            count.queue.reset();
            plan.planned.push_back(PlannedRule{count, aceName, attachment, true});
            plan.planned.push_back(PlannedRule{copy, aceName, attachment, false});
        }
    }
    for (const auto& planned : plan.planned) {
        plan.rules.push_back(planned.rule);
    }
    return plan;
}

struct AclDescriptor {
    libyang::DataNode acl;
    std::string scope;
    std::optional<std::uint16_t> instanceSet; // firewall-set base
    std::string rootName;
};

Result<std::map<std::uint8_t, Plan>> plans(
    const std::optional<libyang::DataNode>& tree, bool strict)
{
    std::map<std::string, Attachments> attachments;
    std::vector<AclDescriptor> descriptors;

    if (auto acls = yang::subtree(tree, "/ietf-access-control-list:acls")) {
        collectDirections(*acls, attachments);
        for (auto acl : yang::children(*acls, "acl", "ietf-access-control-list")) {
            descriptors.push_back(AclDescriptor{acl, {}, std::nullopt, {}});
        }
    }
    if (auto instances = yang::subtree(tree, "/ietf-network-instance:network-instances")) {
        for (auto instance :
            yang::children(*instances, "network-instance", "ietf-network-instance")) {
            if (!localyang::instanceEnabled(instance)) {
                continue;
            }
            const auto instanceName =
                yang::value(instance, "name", "ietf-network-instance").value_or("");
            const auto firewallSet = localyang::u16(instance, "firewall-set");
            for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
                auto acls = yang::child(mountedRoot.node, "acls", "ietf-access-control-list");
                if (!acls) {
                    continue;
                }
                collectDirections(*acls, attachments, instanceName);
                for (auto acl : yang::children(*acls, "acl", "ietf-access-control-list")) {
                    descriptors.push_back(
                        AclDescriptor{acl, instanceName, firewallSet, mountedRoot.rootName});
                }
            }
        }
    }

    // Set ownership: an explicit ipfw-set claims that set; mounted ACLs
    // without one allocate from their instance's firewall-set base
    // upward, skipping claimed sets. Two ACLs never share a set, and
    // set 31 (reserved) is never allocated.
    std::map<std::uint8_t, std::string> claimed;
    std::vector<std::optional<std::uint16_t>> allocated(descriptors.size());
    for (std::size_t i = 0; i < descriptors.size(); ++i) {
        if (auto explicitSet = localyang::u16(descriptors[i].acl, "ipfw-set")) {
            if (*explicitSet > 30) {
                if (strict) {
                    return fail(std::format("ACL {}: ipfw set must be 0..30 (31 is reserved)",
                        yang::value(descriptors[i].acl, "name").value_or("")));
                }
                continue;
            }
            const auto set = static_cast<std::uint8_t>(*explicitSet);
            if (claimed.contains(set)) {
                if (strict) {
                    return fail(std::format("ipfw set {} is claimed by both '{}' and '{}'", set,
                        claimed[set], yang::value(descriptors[i].acl, "name").value_or("")));
                }
                continue;
            }
            claimed[set] = yang::value(descriptors[i].acl, "name").value_or("");
            allocated[i] = *explicitSet;
        }
    }
    for (std::size_t i = 0; i < descriptors.size(); ++i) {
        if (allocated[i]) {
            continue;
        }
        const auto& descriptor = descriptors[i];
        if (!descriptor.instanceSet) {
            if (strict) {
                return fail(std::format(
                    "ACL {} has no ipfw-set (and its network instance has no firewall-set)",
                    yang::value(descriptor.acl, "name").value_or("")));
            }
            continue;
        }
        std::optional<std::uint16_t> chosen;
        for (std::uint32_t candidate = *descriptor.instanceSet; candidate <= 30; ++candidate) {
            if (!claimed.contains(static_cast<std::uint8_t>(candidate))) {
                chosen = static_cast<std::uint16_t>(candidate);
                break;
            }
        }
        if (!chosen) {
            if (strict) {
                return fail(std::format("no free ipfw set at or above firewall-set {} for ACL {}",
                    *descriptor.instanceSet, yang::value(descriptor.acl, "name").value_or("")));
            }
            continue;
        }
        claimed[static_cast<std::uint8_t>(*chosen)] =
            yang::value(descriptor.acl, "name").value_or("");
        allocated[i] = chosen;
    }

    std::map<std::uint8_t, Plan> result;
    for (std::size_t i = 0; i < descriptors.size(); ++i) {
        if (!allocated[i]) {
            continue;
        }
        const auto& descriptor = descriptors[i];
        if (strict && !descriptor.rootName.empty()) {
            // Root semantics as in LocalYang::checkRootAllows:
            // vsi-root is L2 only (pure eth ACLs belong there, IP
            // and mixed do not), vrf-root is L3 only (pure eth does
            // not), vv-root takes both.
            auto aclType = aclTypeOf(descriptor.acl);
            if (!aclType) {
                return fail(std::format("ACL {}: {}",
                    yang::value(descriptor.acl, "name").value_or(""), aclType.error().message));
            }
            if (descriptor.rootName == "vsi-root" && !aclType->pureEth()) {
                return fail("IP/mixed ACL below a vsi-root (L2) network instance");
            }
            if (descriptor.rootName == "vrf-root" && aclType->pureEth()) {
                return fail("eth ACL below a vrf-root (L3) network instance");
            }
        }
        const auto aclName = yang::value(descriptor.acl, "name").value_or("");
        const auto key =
            descriptor.scope.empty() ? aclName : std::format("{}{}", descriptor.scope, aclName);
        const auto attachmentIt = attachments.find(key);
        static const Attachments none;
        auto plan = planAcl(descriptor.acl,
            attachmentIt != attachments.end() ? attachmentIt->second : none, *allocated[i]);
        if (!plan) {
            if (strict) {
                return fail(std::format("ACL {}: {}", aclName, plan.error().message));
            }
            continue;
        }
        plan->scope = descriptor.scope;
        result[plan->set] = std::move(*plan);
    }
    return result;
}

struct NatInstance {
    std::uint16_t instance = 0;
    std::optional<kernel::Address> address;
    std::string interface;
    bool operator==(const NatInstance&) const = default;
};

/// NAT44 instances and dummynet pipes/queues from
/// /stelleri-ipfw:ipfw, keyed by number.
struct IpfwObjects {
    std::map<std::uint16_t, NatInstance> nat;
    std::map<std::uint16_t, kernel::DummynetPipe> pipes;
    std::map<std::uint16_t, kernel::DummynetQueue> queues;
};

std::optional<std::uint64_t> u64Leaf(const libyang::DataNode& node, const char* name)
{
    auto text = localyang::value(node, name);
    if (!text) {
        return std::nullopt;
    }
    try {
        std::size_t used = 0;
        const auto number = std::stoull(*text, &used);
        if (used != text->size()) {
            return std::nullopt;
        }
        return number;
    } catch (...) {
        return std::nullopt;
    }
}

Result<IpfwObjects> ipfwObjects(const std::optional<libyang::DataNode>& tree, bool strict)
{
    IpfwObjects result;
    auto ipfw = yang::subtree(tree, "/stelleri-ipfw:ipfw");
    if (!ipfw) {
        return result;
    }
    auto failOrSkip = [&strict](const std::string& message) -> Result<> {
        return strict ? fail(message) : Result<>{};
    };

    if (auto nat44 = yang::child(*ipfw, "nat44", "stelleri-ipfw")) {
        for (auto entry : yang::children(*nat44, "instance", "stelleri-ipfw")) {
            NatInstance nat;
            nat.instance = localyang::u16(entry, "instance").value_or(0);
            if (auto address = localyang::value(entry, "address")) {
                nat.address = parseNetwork(*address);
                if (!nat.address || nat.address->family != AF_INET) {
                    if (auto res =
                            failOrSkip(std::format("NAT44 instance {}: invalid alias address '{}'",
                                nat.instance, *address));
                        !res) {
                        return std::unexpected(res.error());
                    }
                    continue;
                }
            }
            nat.interface = localyang::value(entry, "interface").value_or("");
            if (nat.instance == 0 || nat.instance > 65534
                || (nat.address.has_value() == !nat.interface.empty())) {
                if (auto res = failOrSkip(std::format(
                        "NAT44 instance {}: needs a number 1..65534 and exactly one of address/interface",
                        nat.instance));
                    !res) {
                    return std::unexpected(res.error());
                }
                continue;
            }
            result.nat[nat.instance] = nat;
        }
    }

    auto dummynet = yang::child(*ipfw, "dummynet", "stelleri-ipfw");
    if (!dummynet) {
        return result;
    }
    for (auto entry : yang::children(*dummynet, "pipe", "stelleri-ipfw")) {
        kernel::DummynetPipe pipe;
        pipe.number = localyang::u16(entry, "pipe").value_or(0);
        pipe.bandwidth = localyang::u32(entry, "bandwidth").value_or(0);
        pipe.delayMs = localyang::u16(entry, "delay").value_or(0);
        pipe.burst = u64Leaf(entry, "burst").value_or(0);
        if (auto slots = localyang::u32(entry, "queue-slots")) {
            pipe.queueSize = *slots;
        } else if (auto bytes = localyang::u32(entry, "queue-bytes")) {
            pipe.queueSize = *bytes;
            pipe.queueSizeBytes = true;
        }
        if (auto plr = localyang::value(entry, "packet-loss-rate")) {
            try {
                const double rate = std::stod(*plr);
                if (rate < 0.0 || rate > 1.0) {
                    throw std::out_of_range("plr");
                }
                pipe.packetLossRate = static_cast<std::int32_t>(
                    std::llround(rate * std::numeric_limits<std::int32_t>::max()));
            } catch (...) {
                if (auto res = failOrSkip(std::format(
                        "dummynet pipe {}: invalid packet-loss-rate '{}'", pipe.number, *plr));
                    !res) {
                    return std::unexpected(res.error());
                }
                continue;
            }
        }
        pipe.noError = localyang::boolean(entry, "noerror").value_or(false);
        if (auto encoded = kernel::encodeDummynetPipe(pipe); !encoded) {
            if (auto res = failOrSkip(encoded.error().message); !res) {
                return std::unexpected(res.error());
            }
            continue;
        }
        result.pipes[pipe.number] = pipe;
    }
    for (auto entry : yang::children(*dummynet, "queue", "stelleri-ipfw")) {
        kernel::DummynetQueue queue;
        queue.number = localyang::u16(entry, "queue").value_or(0);
        queue.pipe = localyang::u16(entry, "pipe").value_or(0);
        queue.weight = localyang::u16(entry, "weight");
        if (auto slots = localyang::u32(entry, "queue-slots")) {
            queue.queueSize = *slots;
        } else if (auto bytes = localyang::u32(entry, "queue-bytes")) {
            queue.queueSize = *bytes;
            queue.queueSizeBytes = true;
        }
        queue.buckets = localyang::u32(entry, "buckets").value_or(0);
        if (auto encoded = kernel::encodeDummynetQueue(queue); !encoded) {
            if (auto res = failOrSkip(encoded.error().message); !res) {
                return std::unexpected(res.error());
            }
            continue;
        }
        result.queues[queue.number] = queue;
    }
    return result;
}

/// Configure every desired object that differs from the previous
/// configuration. On failure the objects changed so far are rolled
/// back best-effort (previous value reconfigured, new one destroyed).
Result<> configureObjects(
    kernel::IpfwSocket& socket, const IpfwObjects& desired, const IpfwObjects& previous)
{
    auto rollback = [&socket, &desired, &previous]() {
        for (const auto& [number, nat] : desired.nat) {
            const auto old = previous.nat.find(number);
            if (old != previous.nat.end() && !(old->second == nat)) {
                [[maybe_unused]] auto restored =
                    socket.configureNat44(number, old->second.address, old->second.interface);
            } else if (old == previous.nat.end()) {
                [[maybe_unused]] auto destroyed = socket.destroyNat44(number);
            }
        }
        for (const auto& [number, pipe] : desired.pipes) {
            const auto old = previous.pipes.find(number);
            if (old != previous.pipes.end() && !(old->second == pipe)) {
                [[maybe_unused]] auto restored = socket.configureDummynetPipe(old->second);
            } else if (old == previous.pipes.end()) {
                [[maybe_unused]] auto destroyed = socket.destroyDummynetPipe(number);
            }
        }
        for (const auto& [number, queue] : desired.queues) {
            const auto old = previous.queues.find(number);
            if (old != previous.queues.end() && !(old->second == queue)) {
                [[maybe_unused]] auto restored = socket.configureDummynetQueue(old->second);
            } else if (old == previous.queues.end()) {
                [[maybe_unused]] auto destroyed = socket.destroyDummynetQueue(number);
            }
        }
    };

    for (const auto& [number, nat] : desired.nat) {
        const auto old = previous.nat.find(number);
        if (old != previous.nat.end() && old->second == nat) {
            continue;
        }
        if (auto res = socket.configureNat44(number, nat.address, nat.interface); !res) {
            rollback();
            return res;
        }
    }
    for (const auto& [number, pipe] : desired.pipes) {
        const auto old = previous.pipes.find(number);
        if (old != previous.pipes.end() && old->second == pipe) {
            continue;
        }
        if (auto res = socket.configureDummynetPipe(pipe); !res) {
            rollback();
            return res;
        }
    }
    for (const auto& [number, queue] : desired.queues) {
        const auto old = previous.queues.find(number);
        if (old != previous.queues.end() && old->second == queue) {
            continue;
        }
        if (auto res = socket.configureDummynetQueue(queue); !res) {
            rollback();
            return res;
        }
    }
    return {};
}

/// Destroy objects present in the previous configuration but not in
/// the desired one. Runs after the rule sets are updated, so no rule
/// still references them.
Result<> destroyRemovedObjects(
    kernel::IpfwSocket& socket, const IpfwObjects& desired, const IpfwObjects& previous)
{
    for (const auto& [number, queue] : previous.queues) {
        [[maybe_unused]] const auto& unused = queue;
        if (!desired.queues.contains(number)) {
            if (auto res = socket.destroyDummynetQueue(number); !res) {
                return res;
            }
        }
    }
    for (const auto& [number, pipe] : previous.pipes) {
        [[maybe_unused]] const auto& unused = pipe;
        if (!desired.pipes.contains(number)) {
            if (auto res = socket.destroyDummynetPipe(number); !res) {
                return res;
            }
        }
    }
    for (const auto& [number, nat] : previous.nat) {
        [[maybe_unused]] const auto& unused = nat;
        if (!desired.nat.contains(number)) {
            if (auto res = socket.destroyNat44(number); !res) {
                return res;
            }
        }
    }
    return {};
}

/// True when any planned rule matches on the Ethernet header
/// (O_LAYER2): such rules only evaluate when net.link.ether.ipfw
/// subjects frames to ipfw.
bool hasLayer2Rules(const std::map<std::uint8_t, Plan>& plans)
{
    for (const auto& [set, plan] : plans) {
        [[maybe_unused]] const auto planSet = set;
        for (const auto& rule : plan.rules) {
            if (rule.layer2 || rule.sourceMac || rule.destinationMac || rule.etherType) {
                return true;
            }
        }
    }
    return false;
}

/// True when applyFirewall would touch the kernel: NAT/dummynet
/// objects differ, or a rule set is added, removed or rebuilt.
/// A no-change apply must not open the ipfw socket (or install
/// the guard) at all, so it also succeeds with ipfw unloaded.
bool firewallChanged(const std::map<std::uint8_t, Plan>& desired,
    const std::map<std::uint8_t, Plan>& previous,
    const IpfwObjects& desiredObjects,
    const IpfwObjects& previousObjects)
{
    if (!(desiredObjects.nat == previousObjects.nat)
        || !(desiredObjects.pipes == previousObjects.pipes)
        || !(desiredObjects.queues == previousObjects.queues)) {
        return true;
    }
    for (const auto& [set, plan] : previous) {
        const auto it = desired.find(set);
        if (it == desired.end() || it->second.fingerprint != plan.fingerprint) {
            return true;
        }
    }
    for (const auto& [set, plan] : desired) {
        [[maybe_unused]] const auto& unused = plan;
        if (!previous.contains(set)) {
            return true;
        }
    }
    return false;
}

/// Install the desired rule sets and NAT/dummynet objects,
/// replacing the previous ones. The caller owns the socket and
/// the IpfwAllowGuard: deleting a set before its replacement
/// rules land leaves only the default rule, which on a
/// default-deny kernel cuts all traffic (SSH included), so this
/// must only run with the guard installed (or a default-accept
/// kernel, where the guard is a no-op).
Result<> applyFirewall(kernel::IpfwSocket& socket,
    const std::map<std::uint8_t, Plan>& desired,
    const std::map<std::uint8_t, Plan>& previous,
    const IpfwObjects& desiredObjects,
    const IpfwObjects& previousObjects)
{
    std::set<std::uint8_t> sets;
    for (const auto& [set, plan] : previous) {
        sets.insert(set);
    }
    for (const auto& [set, plan] : desired) {
        sets.insert(set);
    }

    // NAT44 instances and dummynet pipes/queues first, so the rules
    // added below can reference them.
    const bool objectsChanged = !(desiredObjects.nat == previousObjects.nat)
        || !(desiredObjects.pipes == previousObjects.pipes)
        || !(desiredObjects.queues == previousObjects.queues);
    if (objectsChanged) {
        if (auto res = configureObjects(socket, desiredObjects, previousObjects); !res) {
            return res;
        }
    }

    for (const auto set : sets) {
        const auto oldIt = previous.find(set);
        const auto newIt = desired.find(set);
        const bool changed = newIt == desired.end() || oldIt == previous.end()
            || oldIt->second.fingerprint != newIt->second.fingerprint;
        if (!changed) {
            continue;
        }
        if (auto res = socket.deleteSet(set); !res) {
            return res;
        }
        if (newIt != desired.end()) {
            for (const auto& rule : newIt->second.rules) {
                if (auto res = socket.addRule(rule); !res) {
                    // Best-effort rollback: restore the previous ruleset
                    // and the previous NAT/dummynet objects.
                    [[maybe_unused]] auto cleared = socket.deleteSet(set);
                    if (oldIt != previous.end()) {
                        for (const auto& oldRule : oldIt->second.rules) {
                            [[maybe_unused]] auto restored = socket.addRule(oldRule);
                        }
                    }
                    if (objectsChanged) {
                        [[maybe_unused]] auto objectsRestored =
                            configureObjects(socket, previousObjects, desiredObjects);
                        [[maybe_unused]] auto objectsDestroyed =
                            destroyRemovedObjects(socket, previousObjects, desiredObjects);
                    }
                    return res;
                }
            }
        }
    }

    // Removed instances/pipes/queues are destroyed last, after the
    // rule sets no longer reference them.
    if (objectsChanged) {
        if (auto res = destroyRemovedObjects(socket, desiredObjects, previousObjects); !res) {
            return res;
        }
    }
    return {};
}

} // namespace

std::vector<std::string> FirewallPlugin::roots() const
{
    return {"/ietf-access-control-list:acls", "/ietf-network-instance:network-instances",
        "/stelleri-ipfw:ipfw"};
}

Result<> FirewallPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    auto previous = plans(running, false);
    if (!previous) {
        return std::unexpected(previous.error());
    }
    auto desired = plans(candidate, true);
    if (!desired) {
        return std::unexpected(desired.error());
    }
    auto previousObjects = ipfwObjects(running, false);
    if (!previousObjects) {
        return std::unexpected(previousObjects.error());
    }
    auto desiredObjects = ipfwObjects(candidate, true);
    if (!desiredObjects) {
        return std::unexpected(desiredObjects.error());
    }

    // Layer-2 rules are inert unless net.link.ether.ipfw subjects
    // Ethernet frames to ipfw. Enabling it is itself a traffic
    // hazard: with a default-deny default rule and no allow rules
    // installed yet, every frame (SSH included) is dropped. The
    // order below therefore is: install the accept-all guard,
    // rebuild the rule sets, only then flip net.link.ether.ipfw,
    // and remove the guard last, restoring the configured policy.
    // Symmetrically, removing the last layer-2 rule restores 0,
    // but only when this plugin turned it on (m_etherIpfwOwned);
    // a value set by anyone else, or left on by a previous daemon
    // run, is left alone.
    const bool desiredLayer2 = hasLayer2Rules(*desired);
    bool enableEther = false;
    bool disableEther = false;
    if (desiredLayer2) {
        auto current = kernel::etherIpfw();
        if (!current) {
            return fail(
                std::format(
                    "layer-2 ACL rules require net.link.ether.ipfw=1, but reading it failed: {}",
                    current.error().message),
                current.error().code);
        }
        enableEther = *current == 0;
    } else if (m_etherIpfwOwned) {
        auto current = kernel::etherIpfw();
        if (!current) {
            // The sysctl is gone (or unreadable): Ethernet ipfw
            // cannot be evaluating the rules being removed, so
            // proceed with the removal and drop ownership rather
            // than making the layer-2 ACL impossible to delete.
            m_etherIpfwOwned = false;
        } else if (*current == 0) {
            m_etherIpfwOwned = false; // already restored externally
        } else {
            disableEther = true;
        }
    }

    const bool changed = firewallChanged(*desired, *previous, *desiredObjects, *previousObjects);
    if (!changed && !enableEther && !disableEther) {
        return {};
    }

    auto socket = kernel::IpfwSocket::open();
    if (!socket) {
        return std::unexpected(socket.error());
    }
    // Guard first, before any set is deleted or ether ipfw is
    // enabled. On a default-accept kernel this installs nothing.
    // If the guard cannot be installed the commit aborts with
    // the kernel untouched instead of opening a default-deny
    // window that cuts all traffic.
    auto guard = kernel::IpfwAllowGuard::install(*socket);
    if (!guard) {
        return std::unexpected(guard.error());
    }

    auto res = applyFirewall(*socket, *desired, *previous, *desiredObjects, *previousObjects);

    if (res && enableEther) {
        if (auto set = kernel::setEtherIpfw(1); !set) {
            // Rules are installed but layer-2 evaluation could
            // not be enabled: roll the rule sets back under the
            // guard rather than silently committing rules that
            // never match.
            [[maybe_unused]] auto rolledBack =
                applyFirewall(*socket, *previous, *desired, *previousObjects, *desiredObjects);
            res = fail(
                std::format(
                    "layer-2 ACL rules require net.link.ether.ipfw=1, but setting it failed: {}",
                    set.error().message),
                set.error().code);
        } else {
            m_etherIpfwOwned = true;
        }
    }
    if (res && disableEther) {
        if (auto set = kernel::setEtherIpfw(0); !set) {
            // The layer-2 rules are gone but Ethernet frames are
            // still subject to ipfw: with the guard removed that
            // is a default-deny cut, so reinstall the previous
            // rules under the guard and keep ownership for a
            // later retry.
            [[maybe_unused]] auto rolledBack =
                applyFirewall(*socket, *previous, *desired, *previousObjects, *desiredObjects);
            res = fail(
                std::format(
                    "removing the last layer-2 ACL rule requires restoring net.link.ether.ipfw=0, but setting it failed: {}",
                    set.error().message),
                set.error().code);
        } else {
            m_etherIpfwOwned = false;
        }
    }

    // Guard last: only now is the configured policy restored.
    if (auto removed = guard->remove(); !removed) {
        return fail(
            std::format("{}; also failed to remove the ipfw accept-all guard "
                        "(set {} rule {} remains, traffic is not filtered): {}",
                res ? std::string("firewall applied") : res.error().message, kernel::kIpfwGuardSet,
                kernel::kIpfwGuardRuleNumber, removed.error().message),
            removed.error().code);
    }
    return res;
}

Result<> FirewallPlugin::provideOperational(
    std::optional<libyang::DataNode>& root, libyang::Context&)
{
    if (!root) {
        return {};
    }
    auto socket = kernel::IpfwSocket::open();
    if (!socket) {
        return {}; // no counters readable; operational read still succeeds
    }
    auto kernelRules = socket->listRules();
    if (!kernelRules) {
        return {};
    }
    auto desired = plans(root, false);
    if (!desired) {
        return {};
    }

    // Attribute counters by decoding/matching kernel instruction words
    // against the encoded desired rules, consuming kernel rules
    // one-for-one. Count rules carry the statistics; the action rule
    // behind each count rule is not double-counted. This keeps
    // ingress+egress duplication of one ACE attributed per direction
    // instead of by position.
    struct Counters {
        std::uint64_t packets = 0;
        std::uint64_t bytes = 0;
    };
    // scope\0acl\0ace -> aggregate; scope\0acl\0iface\0dir\0ace -> per-attachment
    std::map<std::string, Counters> aggregate;
    std::map<std::string, Counters> perAttachment;
    std::vector<bool> consumed(kernelRules->size(), false);
    for (const auto& [set, plan] : *desired) {
        [[maybe_unused]] const auto planSet = set;
        for (const auto& planned : plan.planned) {
            if (!planned.countOnly) {
                continue;
            }
            auto encoded = kernel::encodeIpfwRule(planned.rule);
            if (!encoded) {
                continue;
            }
            for (std::size_t i = 0; i < kernelRules->size(); ++i) {
                const auto& kernelRule = (*kernelRules)[i];
                if (consumed[i] || kernelRule.set != plan.set || kernelRule.number == 65535
                    || kernelRule.words != encoded->words) {
                    continue;
                }
                // Cross-check the decoded direction/interface and
                // port ranges (host order in the instruction words).
                auto decoded = kernel::decodeIpfwRule(kernelRule.words);
                if (!decoded
                    || decoded->direction != planned.attachment.direction
                    || decoded->interface != planned.attachment.interface
                    || decoded->sourcePort != planned.rule.sourcePort
                    || decoded->destinationPort != planned.rule.destinationPort
                    || decoded->action != kernel::IpfwAction::Count) {
                    continue;
                }
                consumed[i] = true;
                auto& agg =
                    aggregate[std::format("{}{}{}", plan.scope, plan.aclName, planned.aceName)];
                agg.packets += kernelRule.packets;
                agg.bytes += kernelRule.bytes;
                auto& per = perAttachment[std::format("{}{}{}{}{}", plan.scope, plan.aclName,
                    planned.attachment.interface,
                    std::to_string(static_cast<int>(planned.attachment.direction)),
                    planned.aceName)];
                per.packets += kernelRule.packets;
                per.bytes += kernelRule.bytes;
                break;
            }
        }
    }

    auto fillAcls = [&](const libyang::DataNode& acls, const std::string& scope) {
        for (auto acl : yang::children(acls, "acl", "ietf-access-control-list")) {
            const auto aclName = yang::value(acl, "name").value_or("");
            auto aces = yang::child(acl, "aces");
            if (!aces) {
                continue;
            }
            for (auto ace : yang::children(*aces, "ace")) {
                const auto aceName = yang::value(ace, "name").value_or("");
                const auto it = aggregate.find(std::format("{}{}{}", scope, aclName, aceName));
                const Counters counters = it != aggregate.end() ? it->second : Counters{};
                ace.newPath("ietf-access-control-list:statistics/matched-packets",
                    std::to_string(counters.packets), libyang::CreationOptions::Update);
                ace.newPath("ietf-access-control-list:statistics/matched-octets",
                    std::to_string(counters.bytes), libyang::CreationOptions::Update);
            }
        }
        // True per-interface counters from the count rules bound to
        // that interface and direction.
        auto attachmentPoints = yang::child(acls, "attachment-points");
        if (!attachmentPoints) {
            return;
        }
        for (auto iface : yang::children(*attachmentPoints, "interface")) {
            const auto interfaceId = yang::value(iface, "interface-id").value_or("");
            for (const auto& [dirName, direction] :
                {std::pair{"ingress", kernel::IpfwDirection::Ingress},
                    std::pair{"egress", kernel::IpfwDirection::Egress}}) {
                auto dir = yang::child(iface, dirName);
                if (!dir) {
                    continue;
                }
                auto aclSets = yang::child(*dir, "acl-sets");
                if (!aclSets) {
                    continue;
                }
                for (auto aclSet : yang::children(*aclSets, "acl-set")) {
                    const auto aclName = yang::value(aclSet, "name").value_or("");
                    const std::string prefix = std::format("{}{}{}{}{}", scope, aclName,
                        interfaceId, std::to_string(static_cast<int>(direction)), "");
                    for (const auto& [key, counters] : perAttachment) {
                        if (!key.starts_with(prefix)) {
                            continue;
                        }
                        const std::string aceName = key.substr(prefix.size());
                        const std::string base = std::format("ace-statistics[name='{}']", aceName);
                        try {
                            aclSet.newPath(std::format("{}/matched-packets", base),
                                std::to_string(counters.packets), libyang::CreationOptions::Update);
                            aclSet.newPath(std::format("{}/matched-octets", base),
                                std::to_string(counters.bytes), libyang::CreationOptions::Update);
                        } catch (const std::exception&) {
                            // interface-stats feature not enabled in schema
                        }
                    }
                }
            }
        }
    };

    if (auto acls = yang::subtree(root, "/ietf-access-control-list:acls")) {
        fillAcls(*acls, "");
    }
    if (auto instances = yang::subtree(root, "/ietf-network-instance:network-instances")) {
        for (auto instance :
            yang::children(*instances, "network-instance", "ietf-network-instance")) {
            const auto instanceName =
                yang::value(instance, "name", "ietf-network-instance").value_or("");
            for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
                if (auto mounted =
                        yang::child(mountedRoot.node, "acls", "ietf-access-control-list")) {
                    fillAcls(*mounted, instanceName);
                }
            }
        }
    }
    return {};
}

} // namespace stelleri
