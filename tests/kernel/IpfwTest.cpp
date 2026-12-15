#include "kernel/Ipfw.hpp"

#include <gtest/gtest.h>

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>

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
    EXPECT_NE(std::find(egressOps.begin(), egressOps.end(), O_XMIT), egressOps.end());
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
