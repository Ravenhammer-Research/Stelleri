#include "plugins/FirewallPlugin.hpp"

#include "kernel/Ipfw.hpp"
#include "core/YangUtils.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <set>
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

struct Plan {
    std::uint8_t set = 0;
    std::string fingerprint;
    std::vector<kernel::IpfwRule> rules;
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

Result<kernel::IpfwRule> encodeAce(const libyang::DataNode& ace, std::uint8_t set, int family)
{
    kernel::IpfwRule rule;
    rule.set = set;
    rule.family = family;

    auto matches = yang::child(ace, "matches");
    if (matches) {
        for (auto child = matches->child(); child; child = child->nextSibling()) {
            const std::string name = std::string(child->schema().name());
            if (name != "ipv4" && name != "ipv6" && name != "tcp" && name != "udp") {
                return fail("unsupported ACL match field '" + name + "'");
            }
        }
        {
            const auto* familyName = family == AF_INET ? "ipv4" : "ipv6";
            auto ip = yang::child(*matches, familyName);
            if (ip) {
                if (auto protocol = yang::u16(*ip, "protocol")) {
                    rule.protocol = static_cast<int>(*protocol);
                }
                if (auto source = yang::value(*ip, "source-ipv4-network"); source && family == AF_INET) {
                    rule.source = parseNetwork(*source);
                } else if (auto source6 = yang::value(*ip, "source-ipv6-network"); source6 && family == AF_INET6) {
                    rule.source = parseNetwork(*source6);
                }
                if (auto destination = yang::value(*ip, "destination-ipv4-network"); destination && family == AF_INET) {
                    rule.destination = parseNetwork(*destination);
                } else if (auto destination6 = yang::value(*ip, "destination-ipv6-network"); destination6 && family == AF_INET6) {
                    rule.destination = parseNetwork(*destination6);
                }
            }
        }

        {
            for (const auto* protocolName : {"tcp", "udp"}) {
                auto transport = yang::child(*matches, protocolName);
                if (!transport) {
                    continue;
                }
                if (!rule.protocol) {
                    rule.protocol = std::string(protocolName) == "tcp" ? IPPROTO_TCP : IPPROTO_UDP;
                }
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
        }
    }

    auto actions = yang::child(ace, "actions");
    if (!actions) {
        return fail("ACE has no actions");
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
    return rule;
}

Result<Plan> planAcl(const libyang::DataNode& acl,
    const Attachments& attachments,
    std::optional<std::uint16_t> forcedSet = std::nullopt)
{
    const auto setName = forcedSet ? forcedSet : yang::u16(acl, "ipfw-set", "stelleri");
    if (!setName) {
        return fail("ACL has no stelleri:ipfw-set (and its network instance has no firewall-set)");
    }
    if (*setName > 31) {
        return fail("ipfw set must be 0..31");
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
    plan.set = static_cast<std::uint8_t>(*setName);
    plan.fingerprint = yang::canonical(acl);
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
        if (attachments.empty()) {
            plan.rules.push_back(std::move(*rule));
        } else {
            for (const auto& attachment : attachments) {
                auto copy = *rule;
                copy.direction = attachment.direction;
                copy.interface = attachment.interface;
                plan.rules.push_back(std::move(copy));
            }
        }
    }
    return plan;
}

Result<std::map<std::uint8_t, Plan>> plans(const std::optional<libyang::DataNode>& tree, bool strict)
{
    std::map<std::uint8_t, Plan> result;

    std::map<std::string, Attachments> attachments;
    auto addAcl = [&result, &attachments](const libyang::DataNode& acl,
                       std::optional<std::uint16_t> forcedSet,
                       const std::string& scope = {}) -> Result<> {
        const auto aclName = yang::value(acl, "name").value_or("");
        const auto key = scope.empty() ? aclName : scope + "\0" + aclName;
        const auto attachmentIt = attachments.find(key);
        static const Attachments none;
        auto plan = planAcl(acl,
            attachmentIt != attachments.end() ? attachmentIt->second : none,
            forcedSet);
        if (!plan) {
            auto name = yang::value(acl, "name").value_or("<unnamed>");
            return fail("ACL " + name + ": " + plan.error().message);
        }
        if (result.contains(plan->set)) {
            return fail("multiple ACLs use ipfw set " + std::to_string(plan->set));
        }
        result[plan->set] = std::move(*plan);
        return {};
    };

    if (auto acls = yang::subtree(tree, "/ietf-access-control-list:acls")) {
        collectDirections(*acls, attachments);
        for (auto acl : yang::children(*acls, "acl", "ietf-access-control-list")) {
            auto res = addAcl(acl, std::nullopt);
            if (!res) {
                if (strict) {
                    return std::unexpected(res.error());
                }
                continue;
            }
        }
    }

    // ACLs mounted below a network-instance root inherit the network instance's ipfw set.
    if (auto instances = yang::subtree(tree, "/ietf-network-instance:network-instances")) {
        for (auto instance : yang::children(*instances, "network-instance", "ietf-network-instance")) {
            const auto instanceName = yang::value(instance, "name", "ietf-network-instance").value_or("");
            const auto firewallSet = yang::u16(instance, "firewall-set", "stelleri");
            for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
                auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
                if (!rootNode) {
                    continue;
                }
                auto acls = yang::child(*rootNode, "acls", "ietf-access-control-list");
                if (!acls) {
                    continue;
                }
                collectDirections(*acls, attachments, instanceName);
                for (auto acl : yang::children(*acls, "acl", "ietf-access-control-list")) {
                    auto res = addAcl(acl, firewallSet, instanceName);
                    if (!res) {
                        if (strict) {
                            return std::unexpected(res.error());
                        }
                        continue;
                    }
                }
            }
        }
    }
    return result;
}

} // namespace

std::vector<std::string> FirewallPlugin::roots() const
{
    return {"/ietf-access-control-list:acls", "/ietf-network-instance:network-instances"};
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

    std::set<std::uint8_t> sets;
    for (const auto& [set, plan] : *previous) {
        sets.insert(set);
    }
    for (const auto& [set, plan] : *desired) {
        sets.insert(set);
    }

    std::optional<kernel::IpfwSocket> socket;
    for (const auto set : sets) {
        const auto oldIt = previous->find(set);
        const auto newIt = desired->find(set);
        const bool changed = newIt == desired->end()
            || oldIt == previous->end()
            || oldIt->second.fingerprint != newIt->second.fingerprint;
        if (!changed) {
            continue;
        }
        if (!socket) {
            auto opened = kernel::IpfwSocket::open();
            if (!opened) {
                return fail(opened.error().message);
            }
            socket.emplace(std::move(*opened));
        }
        if (auto res = socket->deleteSet(set); !res) {
            return res;
        }
        if (newIt != desired->end()) {
            for (const auto& rule : newIt->second.rules) {
                if (auto res = socket->addRule(rule); !res) {
                    // Best-effort rollback: restore the previous ruleset.
                    [[maybe_unused]] auto cleared = socket->deleteSet(set);
                    if (oldIt != previous->end()) {
                        for (const auto& oldRule : oldIt->second.rules) {
                            [[maybe_unused]] auto restored = socket->addRule(oldRule);
                        }
                    }
                    return res;
                }
            }
        }
    }
    return {};
}

Result<> FirewallPlugin::provideOperational(std::optional<libyang::DataNode>& root, libyang::Context&)
{
    auto acls = yang::subtree(root, "/ietf-access-control-list:acls");
    if (!acls) {
        return {};
    }

    // Without privileges there are no counters to read; operational reads
    // should still succeed, so treat an unavailable socket as "no statistics".
    auto socket = kernel::IpfwSocket::open();
    if (!socket) {
        return {};
    }
    auto rules = socket->listRules();
    if (!rules) {
        return {};
    }
    std::sort(rules->begin(), rules->end(), [](const auto& a, const auto& b) {
        return a.number < b.number;
    });

    for (auto acl : yang::children(*acls, "acl", "ietf-access-control-list")) {
        const auto set = yang::u16(acl, "ipfw-set", "stelleri");
        if (!set) {
            continue;
        }
        std::vector<const kernel::IpfwRuleState*> setRules;
        for (const auto& rule : *rules) {
            if (rule.set == *set && rule.number != 65535) {
                setRules.push_back(&rule);
            }
        }

        auto aces = yang::child(acl, "aces");
        if (!aces) {
            continue;
        }
        std::vector<libyang::DataNode> aceNodes;
        for (auto ace : yang::children(*aces, "ace")) {
            aceNodes.push_back(std::move(ace));
        }
        const std::size_t aceCount = aceNodes.size();
        const std::size_t rulesPerAce = (aceCount > 0 && setRules.size() % aceCount == 0)
            ? (setRules.size() / aceCount)
            : 1;
        std::size_t index = 0;
        for (auto& aceNode : aceNodes) {
            std::uint64_t packets = 0;
            std::uint64_t bytes = 0;
            for (std::size_t i = 0; i < rulesPerAce && index < setRules.size(); ++i) {
                packets += setRules[index]->packets;
                bytes += setRules[index]->bytes;
                ++index;
            }
            if (!yang::child(aceNode, "statistics")) {
                aceNode.newPath("ietf-access-control-list:statistics/matched-packets",
                    std::to_string(packets));
                aceNode.newPath("ietf-access-control-list:statistics/matched-octets",
                    std::to_string(bytes));
            }
        }
    }

    auto attachmentPoints = yang::child(*acls, "attachment-points");
    if (attachmentPoints) {
        for (auto iface : yang::children(*attachmentPoints, "interface")) {
            for (const char* dirName : {"ingress", "egress"}) {
                auto dir = yang::child(iface, dirName);
                if (!dir) continue;
                auto aclSets = yang::child(*dir, "acl-sets");
                if (!aclSets) continue;
                for (auto aclSet : yang::children(*aclSets, "acl-set")) {
                    auto aclName = yang::value(aclSet, "name");
                    if (!aclName) continue;
                    // Mirror per-ACE counters onto interface-stats when available.
                    for (auto aclNode : yang::children(*acls, "acl", "ietf-access-control-list")) {
                        if (yang::value(aclNode, "name") != aclName) continue;
                        auto sourceAces = yang::child(aclNode, "aces");
                        if (!sourceAces) continue;
                        for (auto sourceAce : yang::children(*sourceAces, "ace")) {
                            auto aceName = yang::value(sourceAce, "name");
                            if (!aceName) continue;
                            auto stats = yang::child(sourceAce, "statistics");
                            if (!stats) continue;
                            auto pkts = yang::value(*stats, "matched-packets", "ietf-access-control-list");
                            auto octs = yang::value(*stats, "matched-octets", "ietf-access-control-list");
                            const std::string basePath = "ace-statistics[name='" + *aceName + "']";
                            if (pkts) aclSet.newPath(basePath + "/matched-packets", *pkts, libyang::CreationOptions::Update);
                            if (octs) aclSet.newPath(basePath + "/matched-octets", *octs, libyang::CreationOptions::Update);
                        }
                    }
                }
            }
        }
    }

    auto instances = yang::subtree(root, "/ietf-network-instance:network-instances");
    if (instances) {
        for (auto instance : yang::children(*instances, "network-instance", "ietf-network-instance")) {
            for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
                auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
                if (!rootNode) {
                    continue;
                }
                auto mounted = yang::child(*rootNode, "acls", "ietf-access-control-list");
                if (!mounted) {
                    continue;
                }
                for (auto acl : yang::children(*mounted, "acl", "ietf-access-control-list")) {
                const auto set = yang::u16(acl, "ipfw-set", "stelleri");
                if (!set) {
                    continue;
                }
                std::vector<const kernel::IpfwRuleState*> setRules;
                for (const auto& rule : *rules) {
                    if (rule.set == *set && rule.number != 65535) {
                        setRules.push_back(&rule);
                    }
                }
                auto maces = yang::child(acl, "aces");
                if (!maces) {
                    continue;
                }
                std::vector<libyang::DataNode> aceNodes;
                for (auto ace : yang::children(*maces, "ace")) {
                    aceNodes.push_back(std::move(ace));
                }
                const std::size_t aceCount = aceNodes.size();
                const std::size_t rulesPerAce = (aceCount > 0 && setRules.size() % aceCount == 0)
                    ? (setRules.size() / aceCount)
                    : 1;
                std::size_t index = 0;
                for (auto& aceNode : aceNodes) {
                    std::uint64_t packets = 0;
                    std::uint64_t bytes = 0;
                    for (std::size_t i = 0; i < rulesPerAce && index < setRules.size(); ++i) {
                        packets += setRules[index]->packets;
                        bytes += setRules[index]->bytes;
                        ++index;
                    }
                    if (!yang::child(aceNode, "statistics")) {
                        aceNode.newPath("ietf-access-control-list:statistics/matched-packets",
                            std::to_string(packets));
                        aceNode.newPath("ietf-access-control-list:statistics/matched-octets",
                            std::to_string(bytes));
                    }
                }
            }
            }
        }
    }
    return {};
}

} // namespace stelleri
