#include "core/SchemaContext.hpp"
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
#include <fstream>
#include <iterator>
#include <string>

using namespace stelleri;

namespace {

bool privileged()
{
    return std::getenv("STELLERI_PRIVILEGED_TESTS") && ::geteuid() == 0;
}

TEST(PrivilegedFirewall, AppliesMountedAcl)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string xml = R"(
<network-instances xmlns="urn:ietf:params:xml:ns:yang:ietf-network-instance">
  <network-instance>
    <name>red</name>
    <vrf-root>
      <acls xmlns="urn:ietf:params:xml:ns:yang:ietf-access-control-list">
        <acl>
          <name>mounted</name>
          <type xmlns:acl="urn:ietf:params:xml:ns:yang:ietf-access-control-list">acl:ipv4-acl-type</type>
          <aces>
            <ace>
              <name>allow-http</name>
              <matches>
                <ipv4>
                  <protocol>6</protocol>
                  <destination-ipv4-network>192.0.2.2/32</destination-ipv4-network>
                </ipv4>
              </matches>
              <actions>
                <forwarding xmlns:acl="urn:ietf:params:xml:ns:yang:ietf-access-control-list">acl:accept</forwarding>
              </actions>
            </ace>
          </aces>
        </acl>
      </acls>
    </vrf-root>
    <firewall-set xmlns="urn:stelleri:params:xml:ns:yang:stelleri">29</firewall-set>
  </network-instance>
</network-instances>)";

    auto candidate = schema.context().parseData(xml,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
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
    const auto count = std::count_if(rules->begin(), rules->end(), [](const kernel::IpfwRuleState& rule) {
        return rule.set == 29 && rule.number != 65535;
    });
    EXPECT_EQ(count, 1);

    EXPECT_TRUE(socket->deleteSet(29).has_value());
}

TEST(PrivilegedFirewall, AppliesAttachmentPointDirection)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string xml = R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>lo0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:softwareLoopback</type>
  </interface>
</interfaces>
<acls xmlns="urn:ietf:params:xml:ns:yang:ietf-access-control-list">
  <acl>
    <name>attached</name>
    <type xmlns:acl="urn:ietf:params:xml:ns:yang:ietf-access-control-list">acl:ipv4-acl-type</type>
    <ipfw-set xmlns="urn:stelleri:params:xml:ns:yang:stelleri">28</ipfw-set>
    <aces>
      <ace>
        <name>allow-tcp</name>
        <matches><ipv4><protocol>6</protocol></ipv4></matches>
        <actions><forwarding xmlns:acl="urn:ietf:params:xml:ns:yang:ietf-access-control-list">acl:accept</forwarding></actions>
      </ace>
    </aces>
  </acl>
  <attachment-points>
    <interface>
      <interface-id>lo0</interface-id>
      <ingress>
        <acl-sets>
          <acl-set><name>attached</name></acl-set>
        </acl-sets>
      </ingress>
    </interface>
  </attachment-points>
</acls>)";

    auto candidate = schema.context().parseData(xml,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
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
    for (const auto& rule : *rules) {
        if (rule.set != 28 || rule.number == 65535) {
            continue;
        }
        std::size_t offset = 0;
        while (offset < rule.words.size()) {
            const auto* insn = reinterpret_cast<const ipfw_insn*>(rule.words.data() + offset);
            if (insn->opcode == O_IN || insn->opcode == O_RECV) {
                hasIngress = true;
            }
            offset += F_LEN(insn);
        }
    }
    EXPECT_TRUE(hasIngress);

    EXPECT_TRUE(socket->deleteSet(28).has_value());
}

} // namespace

TEST(PrivilegedFirewall, AppliesAclExample)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

    SchemaContext schema(STELLERI_YANG_DIR);
    std::ifstream in(std::string(STELLERI_EXAMPLES_DIR) + "/firewall.xml");
    ASSERT_TRUE(in);
    const std::string xml((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    auto candidate = schema.context().parseData(xml,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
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
    const auto count = std::count_if(rules->begin(), rules->end(), [](const kernel::IpfwRuleState& rule) {
        return rule.set == 10 && rule.number != 65535;
    });
    EXPECT_EQ(count, 2);

    EXPECT_TRUE(socket->deleteSet(10).has_value());
}
