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
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <set>
#include <stdexcept>
#include <vector>

namespace stelleri {

namespace {

struct Attachment {
    kernel::IpfwDirection direction = kernel::IpfwDirection::None;
    std::string interface;
};

using Attachments = std::vector<Attachment>;

void collectDirections(const libyang::DataNode& acls, std::map<std::string, Attachments>& result,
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
                    const auto key = scope.empty() ? *name : scope + "\0" + *name;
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

Result<std::optional<std::pair<std::uint16_t, std::uint16_t>>> portRange(const libyang::DataNode& container)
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
    return fail("unsupported port operator '" + op + "' (ipfw supports equality and ranges)");
}

// Every leaf below matches/actions must be one the encoder honours;
// anything else is an explicit error, never silently ignored.
Result<> checkSupportedLeaves(const libyang::DataNode& node,
    const std::string& path)
{
    static const std::set<std::string> kSupported = {
        "matches/ipv4/protocol",
        "matches/ipv4/source-ipv4-network",
        "matches/ipv4/destination-ipv4-network",
        "matches/ipv6/protocol",
        "matches/ipv6/source-ipv6-network",
        "matches/ipv6/destination-ipv6-network",
        "matches/tcp/source-port", "matches/tcp/destination-port",
        "matches/udp/source-port", "matches/udp/destination-port",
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
        "matches/ingress-interface", "matches/egress-interface",
        "actions/forwarding", "actions/logging",
        "actions/nat-instance", "actions/pipe", "actions/queue",
    };
    for (auto child = node.child(); child; child = child->nextSibling()) {
        const std::string name(child->schema().name());
        const std::string childPath = path + "/" + name;
        if (!child->child()) {
            // Leaf (or empty materialized container).
            if (name == "ipv4" || name == "ipv6" || name == "tcp"
                || name == "udp" || name == "eth" || name == "icmp"
                || name == "mpls") {
                continue; // empty non-presence container
            }
            if (!kSupported.contains(childPath)) {
                return fail("unsupported ACL field '" + childPath + "'");
            }
            continue;
        }
        if (auto res = checkSupportedLeaves(*child, childPath); !res) {
            return res;
        }
    }
    return {};
}

Result<kernel::IpfwRule> encodeAce(const libyang::DataNode& ace, std::uint8_t set, int family)
{
    kernel::IpfwRule rule;
    rule.set = set;
    rule.family = family;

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
        const auto* familyName = family == AF_INET ? "ipv4" : "ipv6";
        const auto* otherFamilyName = family == AF_INET ? "ipv6" : "ipv4";
        if (auto other = yang::child(*matches, otherFamilyName);
            other && other->child()) {
            return fail(std::string("ACE has ") + otherFamilyName
                + " matches in a " + familyName + " ACL");
        }
        if (auto ip = yang::child(*matches, familyName)) {
            if (auto protocol = yang::u16(*ip, "protocol")) {
                rule.protocol = static_cast<int>(*protocol);
            }
            auto parseField = [&](const char* leaf)
                -> Result<std::optional<kernel::Address>> {
                auto text = yang::value(*ip, leaf);
                if (!text) {
                    return std::optional<kernel::Address>{};
                }
                auto parsed = parseNetwork(*text);
                if (!parsed) {
                    return fail(std::string("invalid ") + leaf + " '" + *text + "'");
                }
                if (parsed->family != family) {
                    return fail(std::string(leaf) + " '" + *text
                        + "' is in the wrong address family");
                }
                const int maxPrefix = family == AF_INET ? 32 : 128;
                if (parsed->prefixLength > maxPrefix) {
                    return fail(std::string(leaf) + " '" + *text
                        + "' prefix length out of range");
                }
                return parsed;
            };
            auto source = parseField(family == AF_INET
                ? "source-ipv4-network" : "source-ipv6-network");
            if (!source) {
                return std::unexpected(source.error());
            }
            rule.source = *source;
            auto destination = parseField(family == AF_INET
                ? "destination-ipv4-network" : "destination-ipv6-network");
            if (!destination) {
                return std::unexpected(destination.error());
            }
            rule.destination = *destination;
        }

        bool sawTcp = false;
        bool sawUdp = false;
        for (const auto* protocolName : {"tcp", "udp"}) {
            auto transport = yang::child(*matches, protocolName);
            if (!transport || !transport->child()) {
                continue;
            }
            const bool isTcp = std::string(protocolName) == "tcp";
            (isTcp ? sawTcp : sawUdp) = true;
            const int want = isTcp ? IPPROTO_TCP : IPPROTO_UDP;
            if (rule.protocol && *rule.protocol != want) {
                return fail(std::string("ACE ") + protocolName
                    + " matches conflict with ip protocol "
                    + std::to_string(*rule.protocol));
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
        return fail("unsupported forwarding action '" + action + "'");
    }

    if (auto logging = yang::value(*actions, "logging")) {
        rule.log = identitySuffix(*logging) != "log-none";
    }
    // stelleri-ipfw NAT/dummynet actions (feature-gated in YANG).
    rule.natInstance = localyang::u16(*actions, "nat-instance");
    rule.pipe = localyang::u16(*actions, "pipe");
    rule.queue = localyang::u16(*actions, "queue");
    if (auto encoded = kernel::encodeIpfwRule(rule); !encoded) {
        return std::unexpected(encoded.error());
    }
    return rule;
}

Result<Plan> planAcl(const libyang::DataNode& acl,
    const Attachments& attachments, std::uint16_t set)
{
    if (set > 30) {
        return fail("ipfw set must be 0..30 (31 is the reserved set)");
    }
    int family = 0;
    if (auto type = yang::value(acl, "type")) {
        const auto typeName = identitySuffix(*type);
        if (typeName == "ipv4" || typeName == "ipv4-acl-type") {
            family = AF_INET;
        } else if (typeName == "ipv6" || typeName == "ipv6-acl-type") {
            family = AF_INET6;
        } else {
            return fail("unsupported ACL type '" + *type + "'");
        }
    } else {
        return fail("ACL has no type");
    }

    Plan plan;
    plan.set = static_cast<std::uint8_t>(set);
    plan.aclName = yang::value(acl, "name").value_or("");
    plan.fingerprint = yang::canonical(acl) + "/set=" + std::to_string(set);
    for (const auto& attachment : attachments) {
        plan.fingerprint += "/" + std::to_string(static_cast<int>(attachment.direction)) + ":" + attachment.interface;
    }

    auto aces = yang::child(acl, "aces");
    if (!aces) {
        return plan;
    }
    for (auto ace : yang::children(*aces, "ace")) {
        auto rule = encodeAce(ace, plan.set, family);
        if (!rule) {
            auto aceName = yang::value(ace, "name").value_or("<unnamed>");
            return fail("ACE " + aceName + ": " + rule.error().message);
        }
        const std::string aceName = yang::value(ace, "name").value_or("");
        std::vector<Attachment> targets = attachments;
        if (targets.empty()) {
            targets.push_back(Attachment{rule->direction, rule->interface});
        }
        for (const auto& attachment : targets) {
            if (rule->direction != kernel::IpfwDirection::None
                && !attachments.empty()
                && (rule->direction != attachment.direction
                    || (!rule->interface.empty()
                        && rule->interface != attachment.interface))) {
                return fail("ACE " + aceName
                    + ": ingress/egress-interface match conflicts with its attachment point");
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

Result<std::map<std::uint8_t, Plan>> plans(const std::optional<libyang::DataNode>& tree, bool strict)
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
        for (auto instance : yang::children(*instances, "network-instance", "ietf-network-instance")) {
            if (!localyang::instanceEnabled(instance)) {
                continue;
            }
            const auto instanceName = yang::value(instance, "name", "ietf-network-instance").value_or("");
            const auto firewallSet = localyang::u16(instance, "firewall-set");
            for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
                auto acls = yang::child(mountedRoot.node, "acls", "ietf-access-control-list");
                if (!acls) {
                    continue;
                }
                collectDirections(*acls, attachments, instanceName);
                for (auto acl : yang::children(*acls, "acl", "ietf-access-control-list")) {
                    descriptors.push_back(AclDescriptor{acl, instanceName,
                        firewallSet, mountedRoot.rootName});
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
                    return fail("ACL " + yang::value(descriptors[i].acl, "name").value_or("")
                        + ": ipfw set must be 0..30 (31 is reserved)");
                }
                continue;
            }
            const auto set = static_cast<std::uint8_t>(*explicitSet);
            if (claimed.contains(set)) {
                if (strict) {
                    return fail("ipfw set " + std::to_string(set)
                        + " is claimed by both '" + claimed[set] + "' and '"
                        + yang::value(descriptors[i].acl, "name").value_or("") + "'");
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
                return fail("ACL " + yang::value(descriptor.acl, "name").value_or("")
                    + " has no ipfw-set (and its network instance has no firewall-set)");
            }
            continue;
        }
        std::optional<std::uint16_t> chosen;
        for (std::uint32_t candidate = *descriptor.instanceSet; candidate <= 30;
             ++candidate) {
            if (!claimed.contains(static_cast<std::uint8_t>(candidate))) {
                chosen = static_cast<std::uint16_t>(candidate);
                break;
            }
        }
        if (!chosen) {
            if (strict) {
                return fail("no free ipfw set at or above firewall-set "
                    + std::to_string(*descriptor.instanceSet) + " for ACL "
                    + yang::value(descriptor.acl, "name").value_or(""));
            }
            continue;
        }
        claimed[static_cast<std::uint8_t>(*chosen)]
            = yang::value(descriptor.acl, "name").value_or("");
        allocated[i] = chosen;
    }

    std::map<std::uint8_t, Plan> result;
    for (std::size_t i = 0; i < descriptors.size(); ++i) {
        if (!allocated[i]) {
            continue;
        }
        const auto& descriptor = descriptors[i];
        if (descriptor.rootName == "vsi-root" && strict) {
            return fail("IP ACL below a vsi-root (L2) network instance");
        }
        const auto aclName = yang::value(descriptor.acl, "name").value_or("");
        const auto key = descriptor.scope.empty()
            ? aclName : descriptor.scope + "\0" + aclName;
        const auto attachmentIt = attachments.find(key);
        static const Attachments none;
        auto plan = planAcl(descriptor.acl,
            attachmentIt != attachments.end() ? attachmentIt->second : none,
            *allocated[i]);
        if (!plan) {
            if (strict) {
                return fail("ACL " + aclName + ": " + plan.error().message);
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
                    if (auto res = failOrSkip("NAT44 instance "
                            + std::to_string(nat.instance)
                            + ": invalid alias address '" + *address + "'");
                        !res) {
                        return std::unexpected(res.error());
                    }
                    continue;
                }
            }
            nat.interface = localyang::value(entry, "interface").value_or("");
            if (nat.instance == 0 || nat.instance > 65534
                || (nat.address.has_value() == !nat.interface.empty())) {
                if (auto res = failOrSkip("NAT44 instance "
                        + std::to_string(nat.instance)
                        + ": needs a number 1..65534 and exactly one of address/interface");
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
                pipe.packetLossRate = static_cast<std::int32_t>(std::llround(
                    rate * std::numeric_limits<std::int32_t>::max()));
            } catch (...) {
                if (auto res = failOrSkip("dummynet pipe "
                        + std::to_string(pipe.number)
                        + ": invalid packet-loss-rate '" + *plr + "'");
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
Result<> configureObjects(kernel::IpfwSocket& socket,
    const IpfwObjects& desired, const IpfwObjects& previous)
{
    auto rollback = [&socket, &desired, &previous]() {
        for (const auto& [number, nat] : desired.nat) {
            const auto old = previous.nat.find(number);
            if (old != previous.nat.end() && !(old->second == nat)) {
                [[maybe_unused]] auto restored = socket.configureNat44(
                    number, old->second.address, old->second.interface);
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
Result<> destroyRemovedObjects(kernel::IpfwSocket& socket,
    const IpfwObjects& desired, const IpfwObjects& previous)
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

    std::set<std::uint8_t> sets;
    for (const auto& [set, plan] : *previous) {
        sets.insert(set);
    }
    for (const auto& [set, plan] : *desired) {
        sets.insert(set);
    }

    std::optional<kernel::IpfwSocket> socket;
    auto ensureSocket = [&socket]() -> Result<> {
        if (socket) {
            return {};
        }
        auto opened = kernel::IpfwSocket::open();
        if (!opened) {
            return fail(opened.error().message);
        }
        socket.emplace(std::move(*opened));
        return {};
    };

    // NAT44 instances and dummynet pipes/queues first, so the rules
    // added below can reference them.
    const bool objectsChanged = !(desiredObjects->nat == previousObjects->nat)
        || !(desiredObjects->pipes == previousObjects->pipes)
        || !(desiredObjects->queues == previousObjects->queues);
    if (objectsChanged) {
        if (auto res = ensureSocket(); !res) {
            return res;
        }
        if (auto res = configureObjects(*socket, *desiredObjects, *previousObjects); !res) {
            return res;
        }
    }

    for (const auto set : sets) {
        const auto oldIt = previous->find(set);
        const auto newIt = desired->find(set);
        const bool changed = newIt == desired->end()
            || oldIt == previous->end()
            || oldIt->second.fingerprint != newIt->second.fingerprint;
        if (!changed) {
            continue;
        }
        if (auto res = ensureSocket(); !res) {
            return res;
        }
        if (auto res = socket->deleteSet(set); !res) {
            return res;
        }
        if (newIt != desired->end()) {
            for (const auto& rule : newIt->second.rules) {
                if (auto res = socket->addRule(rule); !res) {
                    // Best-effort rollback: restore the previous ruleset
                    // and the previous NAT/dummynet objects.
                    [[maybe_unused]] auto cleared = socket->deleteSet(set);
                    if (oldIt != previous->end()) {
                        for (const auto& oldRule : oldIt->second.rules) {
                            [[maybe_unused]] auto restored = socket->addRule(oldRule);
                        }
                    }
                    if (objectsChanged) {
                        [[maybe_unused]] auto objectsRestored = configureObjects(
                            *socket, *previousObjects, *desiredObjects);
                        [[maybe_unused]] auto objectsDestroyed = destroyRemovedObjects(
                            *socket, *previousObjects, *desiredObjects);
                    }
                    return res;
                }
            }
        }
    }

    // Removed instances/pipes/queues are destroyed last, after the
    // rule sets no longer reference them.
    if (objectsChanged) {
        if (auto res = destroyRemovedObjects(*socket, *desiredObjects, *previousObjects);
            !res) {
            return res;
        }
    }
    return {};
}

Result<> FirewallPlugin::provideOperational(std::optional<libyang::DataNode>& root, libyang::Context&)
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
                if (consumed[i] || kernelRule.set != plan.set
                    || kernelRule.number == 65535
                    || kernelRule.words != encoded->words) {
                    continue;
                }
                // Cross-check the decoded direction/interface.
                auto decoded = kernel::decodeIpfwRule(kernelRule.words);
                if (!decoded
                    || decoded->direction != planned.attachment.direction
                    || decoded->interface != planned.attachment.interface
                    || decoded->action != kernel::IpfwAction::Count) {
                    continue;
                }
                consumed[i] = true;
                auto& agg = aggregate[plan.scope + "\0" + plan.aclName + "\0"
                    + planned.aceName];
                agg.packets += kernelRule.packets;
                agg.bytes += kernelRule.bytes;
                auto& per = perAttachment[plan.scope + "\0" + plan.aclName
                    + "\0" + planned.attachment.interface + "\0"
                    + std::to_string(static_cast<int>(planned.attachment.direction))
                    + "\0" + planned.aceName];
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
                const auto it = aggregate.find(scope + "\0" + aclName + "\0" + aceName);
                const Counters counters = it != aggregate.end() ? it->second : Counters{};
                ace.newPath("ietf-access-control-list:statistics/matched-packets",
                    std::to_string(counters.packets),
                    libyang::CreationOptions::Update);
                ace.newPath("ietf-access-control-list:statistics/matched-octets",
                    std::to_string(counters.bytes),
                    libyang::CreationOptions::Update);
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
                    const std::string prefix = scope + "\0" + aclName + "\0"
                        + interfaceId + "\0"
                        + std::to_string(static_cast<int>(direction)) + "\0";
                    for (const auto& [key, counters] : perAttachment) {
                        if (!key.starts_with(prefix)) {
                            continue;
                        }
                        const std::string aceName = key.substr(prefix.size());
                        const std::string base = "ace-statistics[name='" + aceName + "']";
                        aclSet.newPath(base + "/matched-packets",
                            std::to_string(counters.packets),
                            libyang::CreationOptions::Update);
                        aclSet.newPath(base + "/matched-octets",
                            std::to_string(counters.bytes),
                            libyang::CreationOptions::Update);
                    }
                }
            }
        }
    };

    if (auto acls = yang::subtree(root, "/ietf-access-control-list:acls")) {
        fillAcls(*acls, "");
    }
    if (auto instances = yang::subtree(root, "/ietf-network-instance:network-instances")) {
        for (auto instance : yang::children(*instances, "network-instance",
                "ietf-network-instance")) {
            const auto instanceName = yang::value(instance, "name",
                "ietf-network-instance").value_or("");
            for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
                if (auto mounted = yang::child(mountedRoot.node, "acls",
                        "ietf-access-control-list")) {
                    fillAcls(*mounted, instanceName);
                }
            }
        }
    }
    return {};
}

} // namespace stelleri
