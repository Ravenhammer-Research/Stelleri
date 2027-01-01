#include "kernel/Ipfw.hpp"

#include <format>
#include <gtest/gtest.h>

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>
#include <netinet/ip_dummynet.h>

#include <arpa/inet.h>

using namespace stelleri;
using namespace stelleri::kernel;

namespace {

Address v4(const char* text, std::uint8_t prefix)
{
    Address address;
    address.family = AF_INET;
    address.prefixLength = prefix;
    in_addr parsed{};
    EXPECT_EQ(inet_pton(AF_INET, text, &parsed), 1);
    std::memcpy(address.bytes.data(), &parsed, 4);
    return address;
}

Address v6(const char* text, std::uint8_t prefix)
{
    Address address;
    address.family = AF_INET6;
    address.prefixLength = prefix;
    in6_addr parsed{};
    EXPECT_EQ(inet_pton(AF_INET6, text, &parsed), 1);
    std::memcpy(address.bytes.data(), &parsed, 16);
    return address;
}

std::vector<std::uint8_t> opcodes(const EncodedRule& rule)
{
    std::vector<std::uint8_t> result;
    std::size_t offset = 0;
    while (offset < rule.words.size()) {
        const auto* insn = reinterpret_cast<const ipfw_insn*>(rule.words.data() + offset);
        result.push_back(insn->opcode);
        offset += F_LEN(insn);
    }
    return result;
}

} // namespace

TEST(IpfwEncoder, GuardRuleIsUnconditionalAccept)
{
    // The IpfwAllowGuard rule: no matches at all, so it accepts on
    // both the layer-3 and the Ethernet invocation, at the
    // earliest slot of the reserved set.
    IpfwRule rule;
    rule.number = kIpfwGuardRuleNumber;
    rule.set = kIpfwGuardSet;
    rule.action = IpfwAction::Accept;
    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;
    EXPECT_EQ(opcodes(*encoded), std::vector<std::uint8_t>{O_ACCEPT});
    EXPECT_EQ(encoded->actionOffset, 0);
    EXPECT_EQ(kIpfwGuardSet, 31);
    EXPECT_EQ(kIpfwGuardRuleNumber, 1u);
}

TEST(IpfwEncoder, BasicTcpRule)
{
    IpfwRule rule;
    rule.action = IpfwAction::Accept;
    rule.protocol = IPPROTO_TCP;
    rule.source = v4("192.0.2.0", 24);
    rule.destination = v4("198.51.100.1", 32);
    rule.sourcePort = std::pair<std::uint16_t, std::uint16_t>{1024, 65535};
    rule.destinationPort = std::pair<std::uint16_t, std::uint16_t>{443, 443};

    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;

    const auto ops = opcodes(*encoded);
    ASSERT_EQ(ops.size(), 7u);
    EXPECT_EQ(ops[0], O_IP4);
    EXPECT_EQ(ops[1], O_PROTO);
    EXPECT_EQ(ops[2], O_IP_SRC_MASK);
    EXPECT_EQ(ops[3], O_IP_DST_MASK);
    EXPECT_EQ(ops[4], O_IP_SRCPORT);
    EXPECT_EQ(ops[5], O_IP_DSTPORT);
    EXPECT_EQ(ops[6], O_ACCEPT);

    const auto* action = reinterpret_cast<const ipfw_insn*>(encoded->words.data() + encoded->actionOffset);
    EXPECT_EQ(action->opcode, O_ACCEPT);

    // Port instructions are host order: the kernel compares them
    // against the host-order port, so 443 must encode as 443, not
    // htons(443). Decode round-trips the same values.
    auto decoded = decodeIpfwRule(encoded->words);
    ASSERT_TRUE(decoded.has_value());
    ASSERT_TRUE(decoded->sourcePort.has_value());
    EXPECT_EQ(decoded->sourcePort->first, 1024);
    EXPECT_EQ(decoded->sourcePort->second, 65535);
    ASSERT_TRUE(decoded->destinationPort.has_value());
    EXPECT_EQ(decoded->destinationPort->first, 443);
    EXPECT_EQ(decoded->destinationPort->second, 443);
}

TEST(IpfwEncoder, DenyWithLog)
{
    IpfwRule rule;
    rule.action = IpfwAction::Deny;
    rule.log = true;
    rule.family = AF_INET6;
    rule.source = v6("2001:db8::", 32);

    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;

    const auto ops = opcodes(*encoded);
    ASSERT_EQ(ops.size(), 4u);
    EXPECT_EQ(ops[0], O_IP6);
    EXPECT_EQ(ops[1], O_IP6_SRC_MASK);
    EXPECT_EQ(ops[2], O_LOG);
    EXPECT_EQ(ops[3], O_DENY);

    const auto* action = reinterpret_cast<const ipfw_insn*>(encoded->words.data() + encoded->actionOffset);
    EXPECT_EQ(action->opcode, O_LOG);
}

TEST(IpfwEncoder, DirectionInstructions)
{
    IpfwRule rule;
    rule.family = AF_INET;
    rule.action = IpfwAction::Accept;

    rule.direction = IpfwDirection::Ingress;
    auto ingress = encodeIpfwRule(rule);
    ASSERT_TRUE(ingress.has_value()) << ingress.error().message;
    auto ingressOps = opcodes(*ingress);
    EXPECT_NE(std::find(ingressOps.begin(), ingressOps.end(), O_IN), ingressOps.end());
    // Direction is a body instruction: the action section starts after it.
    const auto* ingressAction = reinterpret_cast<const ipfw_insn*>(ingress->words.data() + ingress->actionOffset);
    EXPECT_EQ(ingressAction->opcode, O_ACCEPT);

    rule.direction = IpfwDirection::Egress;
    auto egress = encodeIpfwRule(rule);
    ASSERT_TRUE(egress.has_value()) << egress.error().message;
    auto egressOps = opcodes(*egress);
    // Bare egress is "not in": O_IN with F_NOT, never a bare O_XMIT.
    EXPECT_EQ(std::find(egressOps.begin(), egressOps.end(), O_XMIT), egressOps.end());
    auto decoded = decodeIpfwRule(egress->words);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->direction, IpfwDirection::Egress);
    const auto* egressAction = reinterpret_cast<const ipfw_insn*>(egress->words.data() + egress->actionOffset);
    EXPECT_EQ(egressAction->opcode, O_ACCEPT);
}

TEST(IpfwEncoder, RejectsPortsWithoutProtocol)
{
    IpfwRule rule;
    rule.destinationPort = std::pair<std::uint16_t, std::uint16_t>{80, 80};
    EXPECT_FALSE(encodeIpfwRule(rule).has_value());
}

TEST(IpfwEncoder, RejectsMixedFamilies)
{
    IpfwRule rule;
    rule.source = v4("192.0.2.1", 32);
    rule.destination = v6("2001:db8::1", 128);
    EXPECT_FALSE(encodeIpfwRule(rule).has_value());
}

TEST(IpfwEncoder, RejectsInvalidSet)
{
    IpfwRule rule;
    rule.set = 32;
    EXPECT_FALSE(encodeIpfwRule(rule).has_value());
}

TEST(IpfwEncoder, NatPipeQueueCountReject)
{
    IpfwRule rule;
    rule.family = AF_INET;
    rule.action = IpfwAction::Accept;
    rule.natInstance = 7;
    rule.pipe = 3;
    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;
    const auto ops = opcodes(*encoded);
    EXPECT_NE(std::find(ops.begin(), ops.end(), O_NAT), ops.end());
    EXPECT_NE(std::find(ops.begin(), ops.end(), O_PIPE), ops.end());
    auto decoded = decodeIpfwRule(encoded->words);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->natInstance, 7);
    EXPECT_EQ(decoded->pipe, 3);
    // nat/pipe are the rule's action opcodes; the encoder does not
    // also emit O_ACCEPT, so no forwarding action round-trips.
    EXPECT_EQ(decoded->action, std::nullopt);

    rule.pipe.reset();
    rule.queue = 9;
    encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value());
    EXPECT_NE(std::find(opcodes(*encoded).begin(), opcodes(*encoded).end(), O_QUEUE),
        opcodes(*encoded).end());

    rule.action = IpfwAction::Count;
    rule.natInstance.reset();
    rule.queue.reset();
    encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value());
    EXPECT_EQ(decodeIpfwRule(encoded->words)->action, IpfwAction::Count);

    rule.action = IpfwAction::Reject;
    encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value());
    EXPECT_EQ(decodeIpfwRule(encoded->words)->action, IpfwAction::Reject);
}

TEST(IpfwEncoder, NatPipeQueueValidation)
{
    IpfwRule rule;
    rule.family = AF_INET6;
    rule.natInstance = 1;
    EXPECT_FALSE(encodeIpfwRule(rule).has_value()); // NAT44 is IPv4 only

    rule.family = AF_INET;
    rule.natInstance = 0;
    EXPECT_FALSE(encodeIpfwRule(rule).has_value());
    rule.natInstance = 65535;
    EXPECT_FALSE(encodeIpfwRule(rule).has_value());
    rule.natInstance.reset();
    rule.pipe = 1;
    rule.queue = 2;
    EXPECT_FALSE(encodeIpfwRule(rule).has_value());
}

TEST(IpfwEncoder, Ipv6PortsAndSetBoundary)
{
    IpfwRule rule;
    rule.family = AF_INET6;
    rule.protocol = IPPROTO_UDP;
    rule.source = v6("2001:db8::", 32);
    rule.destinationPort = std::pair<std::uint16_t, std::uint16_t>{53, 53};
    rule.set = 31;
    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;
    const auto ops = opcodes(*encoded);
    EXPECT_NE(std::find(ops.begin(), ops.end(), O_IP6_SRC_MASK), ops.end());
    EXPECT_NE(std::find(ops.begin(), ops.end(), O_IP_DSTPORT), ops.end());
    rule.set = 32;
    EXPECT_FALSE(encodeIpfwRule(rule).has_value());
}

TEST(IpfwDecoder, InterfaceDirectionAndTruncation)
{
    IpfwRule rule;
    rule.family = AF_INET;
    rule.direction = IpfwDirection::Ingress;
    rule.interface = "em0";
    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value());
    auto decoded = decodeIpfwRule(encoded->words);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->direction, IpfwDirection::Ingress);
    EXPECT_EQ(decoded->interface, "em0");

    auto truncated = encoded->words;
    truncated.pop_back();
    EXPECT_FALSE(decodeIpfwRule(truncated).has_value());
}

TEST(DummynetEncoder, PipeLayout)
{
    DummynetPipe pipe;
    pipe.number = 3;
    pipe.bandwidth = 10000000;
    pipe.delayMs = 50;
    pipe.queueSize = 100;
    auto encoded = encodeDummynetPipe(pipe);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;
    // DN_CMD_CONFIG header + dn_sch + dn_link + dn_fs, each object
    // starting with a dn_id whose len walks to the next object.
    ASSERT_GE(encoded->size(), sizeof(dn_id) * 4);
    std::size_t offset = 0;
    std::vector<int> types;
    while (offset < encoded->size()) {
        dn_id oid{};
        std::memcpy(&oid, encoded->data() + offset, sizeof(oid));
        types.push_back(oid.type);
        ASSERT_GT(oid.len, 0);
        offset += oid.len;
    }
    EXPECT_EQ(offset, encoded->size());
    EXPECT_EQ(types, (std::vector<int>{DN_CMD_CONFIG, DN_SCH, DN_LINK, DN_FS}));

    pipe.number = 0;
    EXPECT_FALSE(encodeDummynetPipe(pipe).has_value());
    pipe.number = 65535;
    EXPECT_FALSE(encodeDummynetPipe(pipe).has_value());
    pipe.number = 3;
    pipe.delayMs = 10001;
    EXPECT_FALSE(encodeDummynetPipe(pipe).has_value());
}

TEST(DummynetEncoder, QueueAndDeleteLayout)
{
    DummynetQueue queue;
    queue.number = 9;
    queue.pipe = 3;
    queue.weight = 10;
    auto encoded = encodeDummynetQueue(queue);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;
    dn_id header{};
    std::memcpy(&header, encoded->data(), sizeof(header));
    EXPECT_EQ(header.type, DN_CMD_CONFIG);
    EXPECT_EQ(header.id, static_cast<std::uint32_t>(DN_API_VERSION));
    dn_fs fs{};
    std::memcpy(&fs, encoded->data() + sizeof(dn_id), sizeof(fs));
    EXPECT_EQ(fs.oid.type, DN_FS);
    EXPECT_EQ(fs.fs_nr, 9u);
    EXPECT_EQ(fs.sched_nr, 3u);
    EXPECT_EQ(fs.par[0], 10);

    queue.pipe = 0;
    EXPECT_FALSE(encodeDummynetQueue(queue).has_value());

    auto del = encodeDummynetDelete(true, 3);
    ASSERT_TRUE(del.has_value());
    std::memcpy(&header, del->data(), sizeof(header));
    EXPECT_EQ(header.type, DN_CMD_DELETE);
    EXPECT_EQ(header.subtype, DN_LINK);
    del = encodeDummynetDelete(false, 9);
    ASSERT_TRUE(del.has_value());
    std::memcpy(&header, del->data(), sizeof(header));
    EXPECT_EQ(header.subtype, DN_FS);
    EXPECT_FALSE(encodeDummynetDelete(true, 0).has_value());
}

TEST(IpfwEncoder, EthMacAndEtherType)
{
    IpfwRule rule;
    rule.action = IpfwAction::Deny;
    rule.destinationMac = MacMatch{MacAddress{{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}}};
    rule.sourceMac = MacMatch{MacAddress{{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}},
        MacAddress{{0xff, 0xff, 0xff, 0x00, 0x00, 0x00}}};
    rule.etherType = 0x0806; // arp

    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;
    const auto ops = opcodes(*encoded);
    ASSERT_EQ(ops.size(), 4u);
    EXPECT_EQ(ops[0], O_LAYER2);
    EXPECT_EQ(ops[1], O_MACADDR2);
    EXPECT_EQ(ops[2], O_MAC_TYPE);
    EXPECT_EQ(ops[3], O_DENY);
    // No O_IP4/O_IP6: a pure Ethernet rule matches non-IP frames.
    EXPECT_EQ(std::find(ops.begin(), ops.end(), O_IP4), ops.end());

    // ipfw_insn_mac addr/mask are dst[6] + src[6], pre-masked.
    const auto* mac = reinterpret_cast<const ipfw_insn_mac*>(encoded->words.data() + 1);
    EXPECT_EQ(mac->o.len, F_INSN_SIZE(ipfw_insn_mac));
    EXPECT_EQ(mac->addr[0], 0x00);
    EXPECT_EQ(mac->addr[5], 0x55);
    EXPECT_EQ(mac->mask[0], 0xff);
    EXPECT_EQ(mac->addr[6], 0x66);
    EXPECT_EQ(mac->addr[8], 0x88);
    EXPECT_EQ(mac->addr[9], 0x00); // masked off
    EXPECT_EQ(mac->mask[9], 0x00);

    // O_MAC_TYPE values are host order (kernel compares against
    // ntohs(ether_type)), like the port instructions.
    const auto* type = reinterpret_cast<const ipfw_insn_u16*>(
        encoded->words.data() + 1 + F_INSN_SIZE(ipfw_insn_mac));
    EXPECT_EQ(type->ports[0], 0x0806);
    EXPECT_EQ(type->ports[1], 0x0806);

    auto decoded = decodeIpfwRule(encoded->words);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_TRUE(decoded->layer2);
    EXPECT_EQ(decoded->etherType, 0x0806);
    ASSERT_TRUE(decoded->destinationMac.has_value());
    EXPECT_EQ(decoded->destinationMac->address.bytes[5], 0x55);
    ASSERT_TRUE(decoded->sourceMac.has_value());
    EXPECT_EQ(decoded->sourceMac->mask.bytes[3], 0x00);
    EXPECT_EQ(decoded->action, IpfwAction::Deny);
}

TEST(IpfwEncoder, EthOneSidedMacAndLayer2Only)
{
    IpfwRule rule;
    rule.sourceMac = MacMatch{MacAddress{{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}}};
    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;
    const auto* mac = reinterpret_cast<const ipfw_insn_mac*>(encoded->words.data() + 1);
    // Unmatched destination side is addr 0 mask 0 ("any").
    for (int i = 0; i < 6; ++i) {
        EXPECT_EQ(mac->addr[i], 0);
        EXPECT_EQ(mac->mask[i], 0);
    }
    EXPECT_EQ(mac->addr[11], 0x01);

    // layer2 alone (eth ACE with no header leaves) still emits
    // O_LAYER2 and nothing else before the action.
    IpfwRule bare;
    bare.layer2 = true;
    encoded = encodeIpfwRule(bare);
    ASSERT_TRUE(encoded.has_value());
    EXPECT_EQ(opcodes(*encoded),
        (std::vector<std::uint8_t>{O_LAYER2, O_ACCEPT}));
    auto decoded = decodeIpfwRule(encoded->words);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_TRUE(decoded->layer2);
    EXPECT_FALSE(decoded->sourceMac.has_value());
    EXPECT_FALSE(decoded->etherType.has_value());
}

TEST(IpfwEncoder, MixedEthIpv6)
{
    IpfwRule rule;
    rule.family = AF_INET6;
    rule.layer2 = true;
    rule.sourceMac = MacMatch{MacAddress{{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}}};
    rule.etherType = 0x86dd;
    rule.protocol = IPPROTO_TCP;
    rule.destination = v6("2001:db8::1", 128);
    rule.destinationPort = std::pair<std::uint16_t, std::uint16_t>{443, 443};
    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().message;
    const auto ops = opcodes(*encoded);
    EXPECT_EQ(ops.front(), O_LAYER2);
    EXPECT_NE(std::find(ops.begin(), ops.end(), O_IP6), ops.end());
    EXPECT_NE(std::find(ops.begin(), ops.end(), O_MACADDR2), ops.end());
    EXPECT_NE(std::find(ops.begin(), ops.end(), O_MAC_TYPE), ops.end());
    EXPECT_NE(std::find(ops.begin(), ops.end(), O_IP6_DST_MASK), ops.end());
    EXPECT_EQ(ops.back(), O_ACCEPT);
    const auto* action = reinterpret_cast<const ipfw_insn*>(
        encoded->words.data() + encoded->actionOffset);
    EXPECT_EQ(action->opcode, O_ACCEPT);
}

TEST(IpfwEncoder, EthValidation)
{
    IpfwRule rule;
    rule.layer2 = true;
    rule.natInstance = 7;
    EXPECT_FALSE(encodeIpfwRule(rule).has_value()); // NAT44 needs IPv4

    rule.natInstance.reset();
    rule.family = AF_INET6;
    rule.source = v4("192.0.2.1", 32);
    EXPECT_FALSE(encodeIpfwRule(rule).has_value()); // family mismatch

    rule.family = 0;
    rule.source.reset();
    rule.family = 99;
    EXPECT_FALSE(encodeIpfwRule(rule).has_value());
}

TEST(IpfwDecoder, TruncatedMac)
{
    IpfwRule rule;
    rule.destinationMac = MacMatch{MacAddress{{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}}};
    auto encoded = encodeIpfwRule(rule);
    ASSERT_TRUE(encoded.has_value());
    auto truncated = encoded->words;
    truncated.resize(3); // O_LAYER2 + partial O_MACADDR2
    EXPECT_FALSE(decodeIpfwRule(truncated).has_value());
}
