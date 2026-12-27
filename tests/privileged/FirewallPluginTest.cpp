#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "kernel/Ipfw.hpp"
#include "plugins/FirewallPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

bool privileged()
{
    return std::getenv("STELLERI_PRIVILEGED_TESTS") && ::geteuid() == 0;
}

std::optional<libyang::DataNode> build(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = schema.context().newPath(path, value);
            if (!root) {
                return std::nullopt;
            }
        } else if (!root->newPath(path, value, libyang::CreationOptions::Update)) {
            return std::nullopt;
        }
    }
    return root;
}

int countSetRules(kernel::IpfwSocket& socket, int set)
{
    auto rules = socket.listRules();
    if (!rules) {
        return -1;
    }
    return static_cast<int>(std::count_if(rules->begin(), rules->end(),
        [set](const kernel::IpfwRuleState& rule) {
            return rule.set == set && rule.number != 65535;
        }));
}

TEST(PrivilegedFirewall, AppliesMountedAcl)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string acl =
        "/ietf-network-instance:network-instances/network-instance[name='red']"
        "/vrf-root/ietf-access-control-list:acls/acl[name='mounted']";
    auto candidate = build(schema, {
        {"/ietf-network-instance:network-instances/network-instance[name='red']/stelleri-ipfw:firewall-set", "29"},
        {acl + "/type", "ietf-access-control-list:ipv4-acl-type"},
        {acl + "/aces/ace[name='allow-http']/matches/ipv4/protocol", "6"},
        {acl + "/aces/ace[name='allow-http']/matches/ipv4/destination-ipv4-network", "192.0.2.2/32"},
        {acl + "/aces/ace[name='allow-http']/actions/forwarding", "ietf-access-control-list:accept"},
    });
    ASSERT_TRUE(candidate.has_value());

    FirewallPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    if (!applied && applied.error().code == ENOPROTOOPT) {
        GTEST_SKIP() << "ipfw kernel module is not loaded";
    }
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto socket = kernel::IpfwSocket::open();
    ASSERT_TRUE(socket.has_value()) << socket.error().message;
    // One ACE compiles to a count rule plus its action rule.
    EXPECT_EQ(countSetRules(*socket, 29), 2);
    EXPECT_TRUE(socket->deleteSet(29).has_value());
}

TEST(PrivilegedFirewall, TwoMountedAclsAllocateDistinctSets)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string base =
        "/ietf-network-instance:network-instances/network-instance[name='red']";
    auto aclPath = [&base](const std::string& name) {
        return base + "/vrf-root/ietf-access-control-list:acls/acl[name='"
            + name + "']";
    };
    auto candidate = build(schema, {
        {base + "/stelleri-ipfw:firewall-set", "25"},
        {aclPath("one") + "/type", "ietf-access-control-list:ipv4-acl-type"},
        {aclPath("one") + "/aces/ace[name='a']/actions/forwarding", "ietf-access-control-list:accept"},
        {aclPath("two") + "/type", "ietf-access-control-list:ipv4-acl-type"},
        {aclPath("two") + "/aces/ace[name='a']/actions/forwarding", "ietf-access-control-list:drop"},
    });
    ASSERT_TRUE(candidate.has_value());

    FirewallPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    if (!applied && applied.error().code == ENOPROTOOPT) {
        GTEST_SKIP() << "ipfw kernel module is not loaded";
    }
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto socket = kernel::IpfwSocket::open();
    ASSERT_TRUE(socket.has_value());
    EXPECT_EQ(countSetRules(*socket, 25), 2);
    EXPECT_EQ(countSetRules(*socket, 26), 2);
    EXPECT_TRUE(socket->deleteSet(25).has_value());
    EXPECT_TRUE(socket->deleteSet(26).has_value());
}

TEST(PrivilegedFirewall, AppliesAttachmentPointDirection)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string acl = "/ietf-access-control-list:acls/acl[name='attached']";
    auto candidate = build(schema, {
        {"/ietf-interfaces:interfaces/interface[name='lo0']/type", "iana-if-type:softwareLoopback"},
        {acl + "/type", "ietf-access-control-list:ipv4-acl-type"},
        {acl + "/stelleri-ipfw:ipfw-set", "28"},
        {acl + "/aces/ace[name='allow-tcp']/matches/ipv4/protocol", "6"},
        {acl + "/aces/ace[name='allow-tcp']/actions/forwarding", "ietf-access-control-list:accept"},
        {"/ietf-access-control-list:acls/attachment-points/interface[interface-id='lo0']/ingress/acl-sets/acl-set[name='attached']/name", "attached"},
        {"/ietf-access-control-list:acls/attachment-points/interface[interface-id='lo0']/egress/acl-sets/acl-set[name='attached']/name", "attached"},
    });
    ASSERT_TRUE(candidate.has_value());

    FirewallPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    if (!applied && applied.error().code == ENOPROTOOPT) {
        GTEST_SKIP() << "ipfw kernel module is not loaded";
    }
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto socket = kernel::IpfwSocket::open();
    ASSERT_TRUE(socket.has_value()) << socket.error().message;
    auto rules = socket->listRules();
    ASSERT_TRUE(rules.has_value()) << rules.error().message;

    bool hasIngress = false;
    bool hasEgress = false;
    bool hasCount = false;
    for (const auto& rule : *rules) {
        if (rule.set != 28 || rule.number == 65535) {
            continue;
        }
        auto decoded = kernel::decodeIpfwRule(rule.words);
        ASSERT_TRUE(decoded.has_value());
        hasIngress = hasIngress
            || decoded->direction == kernel::IpfwDirection::Ingress;
        hasEgress = hasEgress
            || decoded->direction == kernel::IpfwDirection::Egress;
        hasCount = hasCount
            || decoded->action == kernel::IpfwAction::Count;
        EXPECT_EQ(decoded->interface, "lo0");
    }
    EXPECT_TRUE(hasIngress);
    EXPECT_TRUE(hasEgress);
    EXPECT_TRUE(hasCount);

    // Operational statistics are present per ACE and per interface.
    std::optional<libyang::DataNode> root = candidate;
    ASSERT_TRUE(plugin.provideOperational(root, schema.context()).has_value());
    auto ace = root->findPath(acl + "/aces/ace[name='allow-tcp']");
    ASSERT_TRUE(ace.has_value());
    EXPECT_TRUE(ace->findPath(
        "ietf-access-control-list:statistics/matched-packets").has_value());
    auto ingressStats = root->findPath(
        "/ietf-access-control-list:acls/attachment-points"
        "/interface[interface-id='lo0']/ingress/acl-sets"
        "/acl-set[name='attached']/ace-statistics[name='allow-tcp']"
        "/matched-packets");
    EXPECT_TRUE(ingressStats.has_value());

    EXPECT_TRUE(socket->deleteSet(28).has_value());
}

TEST(PrivilegedFirewall, NatAndDummynetActions)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string acl = "/ietf-access-control-list:acls/acl[name='shaped']";
    auto candidate = build(schema, {
        {acl + "/type", "ietf-access-control-list:ipv4-acl-type"},
        {acl + "/stelleri-ipfw:ipfw-set", "27"},
        {acl + "/aces/ace[name='nat']/matches/ipv4/source-ipv4-network", "10.0.0.0/8"},
        {acl + "/aces/ace[name='nat']/actions/forwarding", "ietf-access-control-list:accept"},
        {acl + "/aces/ace[name='nat']/actions/stelleri-ipfw:nat-instance", "7"},
        {acl + "/aces/ace[name='pipe']/actions/forwarding", "ietf-access-control-list:accept"},
        {acl + "/aces/ace[name='pipe']/actions/stelleri-ipfw:pipe", "3"},
        {"/stelleri-ipfw:ipfw/nat44/instance[instance='7']/address", "192.0.2.1"},
        {"/stelleri-ipfw:ipfw/dummynet/pipe[pipe='3']/bandwidth", "10000000"},
        {"/stelleri-ipfw:ipfw/dummynet/pipe[pipe='3']/delay", "50"},
        {"/stelleri-ipfw:ipfw/dummynet/queue[queue='9']/pipe", "3"},
        {"/stelleri-ipfw:ipfw/dummynet/queue[queue='9']/weight", "10"},
    });
    ASSERT_TRUE(candidate.has_value());

    FirewallPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    if (!applied && applied.error().code == ENOPROTOOPT) {
        GTEST_SKIP() << "ipfw kernel module is not loaded";
    }
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto socket = kernel::IpfwSocket::open();
    ASSERT_TRUE(socket.has_value());
    auto rules = socket->listRules();
    ASSERT_TRUE(rules.has_value());
    bool hasNat = false;
    bool hasPipe = false;
    for (const auto& rule : *rules) {
        if (rule.set != 27 || rule.number == 65535) {
            continue;
        }
        auto decoded = kernel::decodeIpfwRule(rule.words);
        ASSERT_TRUE(decoded.has_value());
        hasNat = hasNat || decoded->natInstance == std::optional<std::uint16_t>(7);
        hasPipe = hasPipe || decoded->pipe == std::optional<std::uint16_t>(3);
    }
    EXPECT_TRUE(hasNat);
    EXPECT_TRUE(hasPipe);
    // Removing the whole configuration destroys the rule set, the
    // NAT44 instance and the dummynet pipe/queue.
    EXPECT_TRUE(plugin.apply(std::nullopt, candidate).has_value());
    EXPECT_EQ(countSetRules(*socket, 27), 0);
}

TEST(PrivilegedFirewall, FirewallSetOnlyChangeMovesRules)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string base =
        "/ietf-network-instance:network-instances/network-instance[name='red']";
    const std::string acl = base
        + "/vrf-root/ietf-access-control-list:acls/acl[name='mounted']";
    auto make = [&](const std::string& set) {
        return build(schema, {
            {base + "/stelleri-ipfw:firewall-set", set},
            {acl + "/type", "ietf-access-control-list:ipv4-acl-type"},
            {acl + "/aces/ace[name='a']/actions/forwarding", "ietf-access-control-list:accept"},
        });
    };
    auto before = make("24");
    auto after = make("23");
    ASSERT_TRUE(before.has_value());
    ASSERT_TRUE(after.has_value());

    FirewallPlugin plugin;
    auto applied = plugin.apply(before, std::nullopt);
    if (!applied && applied.error().code == ENOPROTOOPT) {
        GTEST_SKIP() << "ipfw kernel module is not loaded";
    }
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    applied = plugin.apply(after, before);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto socket = kernel::IpfwSocket::open();
    ASSERT_TRUE(socket.has_value());
    EXPECT_EQ(countSetRules(*socket, 24), 0);
    EXPECT_EQ(countSetRules(*socket, 23), 2);
    EXPECT_TRUE(socket->deleteSet(23).has_value());
}


// Eth/mixed ACL rejection tests need no privilege: apply() plans
// (and rejects) before opening the ipfw socket, and the error
// message distinguishes a plan rejection from a socket failure.
// Building the candidate trees needs the match-on-eth/eth/mixed-*
// features advertised in SchemaContext.
void expectPlanFails(const std::vector<std::pair<std::string, std::string>>& leaves,
    const std::string& messagePart)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto candidate = build(schema, leaves);
    ASSERT_TRUE(candidate.has_value())
        << "candidate did not build (eth features advertised?)";
    FirewallPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(applied.has_value());
    EXPECT_NE(applied.error().message.find(messagePart), std::string::npos)
        << applied.error().message;
}

std::vector<std::pair<std::string, std::string>> aclLeaves(
    const std::string& type,
    const std::vector<std::pair<std::string, std::string>>& aceLeaves)
{
    const std::string acl = "/ietf-access-control-list:acls/acl[name='a']";
    std::vector<std::pair<std::string, std::string>> leaves = {
        {acl + "/type", "ietf-access-control-list:" + type},
        {acl + "/stelleri-ipfw:ipfw-set", "22"},
        {acl + "/aces/ace[name='e']/actions/forwarding",
            "ietf-access-control-list:accept"},
    };
    for (const auto& [path, value] : aceLeaves) {
        leaves.emplace_back(acl + "/aces/ace[name='e']/matches/" + path, value);
    }
    return leaves;
}

TEST(FirewallEth, RejectsEthInIpv4Acl)
{
    expectPlanFails(aclLeaves("ipv4-acl-type",
        {{"eth/source-mac-address", "02:00:00:00:00:01"}}),
        "eth matches in an ACL type without eth");
}

TEST(FirewallEth, RejectsIpAndL4InEthAcl)
{
    expectPlanFails(aclLeaves("eth-acl-type",
        {{"ipv4/source-ipv4-network", "192.0.2.0/24"}}),
        "ipv4 matches in an ACL type without ipv4");
    expectPlanFails(aclLeaves("eth-acl-type",
        {{"tcp/destination-port/port", "443"}}),
        "tcp matches in an eth ACL");
}

TEST(FirewallEth, RejectsMaskWithoutAddress)
{
    expectPlanFails(aclLeaves("eth-acl-type",
        {{"eth/source-mac-address-mask", "ff:ff:ff:00:00:00"}}),
        "without source-mac-address");
}

TEST(FirewallEth, RejectsWrongFamilyInMixed)
{
    expectPlanFails(aclLeaves("mixed-eth-ipv4-acl-type",
        {{"ipv6/source-ipv6-network", "2001:db8::/32"}}),
        "ipv6 matches in an ACL type without ipv6");
    expectPlanFails(aclLeaves("mixed-eth-ipv4-ipv6-acl-type",
        {{"ipv4/source-ipv4-network", "192.0.2.0/24"},
            {"ipv6/source-ipv6-network", "2001:db8::/32"}}),
        "both ipv4 and ipv6");
}

TEST(FirewallEth, RejectsContradictoryEtherType)
{
    expectPlanFails(aclLeaves("mixed-eth-ipv4-acl-type",
        {{"eth/ethertype", "arp"},
            {"ipv4/source-ipv4-network", "192.0.2.0/24"}}),
        "ethertype does not match");
}

TEST(FirewallEth, RejectsPipeInEthAcl)
{
    auto leaves = aclLeaves("eth-acl-type",
        {{"eth/ethertype", "lldp"}});
    leaves.emplace_back(
        "/ietf-access-control-list:acls/acl[name='a']/aces/ace[name='e']"
        "/actions/stelleri-ipfw:pipe", "3");
    expectPlanFails(leaves, "pipe/queue action in an eth ACL");
}

TEST(PrivilegedFirewall, AppliesEthAndMixedAcls)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string ethAcl = "/ietf-access-control-list:acls/acl[name='l2']";
    const std::string mixedAcl = "/ietf-access-control-list:acls/acl[name='mix']";
    auto candidate = build(schema, {
        {ethAcl + "/type", "ietf-access-control-list:eth-acl-type"},
        {ethAcl + "/stelleri-ipfw:ipfw-set", "21"},
        {ethAcl + "/aces/ace[name='arp']/matches/eth/ethertype", "arp"},
        {ethAcl + "/aces/ace[name='arp']/matches/eth/source-mac-address",
            "02:00:00:00:00:01"},
        {ethAcl + "/aces/ace[name='arp']/actions/forwarding",
            "ietf-access-control-list:accept"},
        {ethAcl + "/aces/ace[name='rest']/actions/forwarding",
            "ietf-access-control-list:drop"},
        {mixedAcl + "/type",
            "ietf-access-control-list:mixed-eth-ipv4-acl-type"},
        {mixedAcl + "/stelleri-ipfw:ipfw-set", "20"},
        {mixedAcl + "/aces/ace[name='web']/matches/eth/destination-mac-address",
            "02:00:00:00:00:02"},
        {mixedAcl + "/aces/ace[name='web']/matches/ipv4/destination-ipv4-network",
            "192.0.2.2/32"},
        {mixedAcl + "/aces/ace[name='web']/matches/tcp/destination-port/port",
            "443"},
        {mixedAcl + "/aces/ace[name='web']/actions/forwarding",
            "ietf-access-control-list:accept"},
        // Ethertype-only ACE in a mixed ACL: no O_IP4 may be added.
        {mixedAcl + "/aces/ace[name='lldp']/matches/eth/ethertype", "35020"},
        {mixedAcl + "/aces/ace[name='lldp']/actions/forwarding",
            "ietf-access-control-list:accept"},
    });
    ASSERT_TRUE(candidate.has_value())
        << "candidate did not build (eth features advertised?)";

    FirewallPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    if (!applied && applied.error().code == ENOPROTOOPT) {
        GTEST_SKIP() << "ipfw kernel module is not loaded";
    }
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto socket = kernel::IpfwSocket::open();
    ASSERT_TRUE(socket.has_value()) << socket.error().message;
    // Two ACEs per ACL, count + action rule each.
    EXPECT_EQ(countSetRules(*socket, 21), 4);
    EXPECT_EQ(countSetRules(*socket, 20), 4);
    auto rules = socket->listRules();
    ASSERT_TRUE(rules.has_value()) << rules.error().message;
    bool sawArp = false;
    bool sawLldp = false;
    for (const auto& rule : *rules) {
        if ((rule.set != 21 && rule.set != 20) || rule.number == 65535) {
            continue;
        }
        auto decoded = kernel::decodeIpfwRule(rule.words);
        ASSERT_TRUE(decoded.has_value());
        EXPECT_TRUE(decoded->layer2);
        sawArp = sawArp || decoded->etherType == std::optional<std::uint16_t>(0x0806);
        sawLldp = sawLldp || decoded->etherType == std::optional<std::uint16_t>(35020);
    }
    EXPECT_TRUE(sawArp);
    EXPECT_TRUE(sawLldp);
    EXPECT_TRUE(socket->deleteSet(21).has_value());
    EXPECT_TRUE(socket->deleteSet(20).has_value());
}

} // namespace
