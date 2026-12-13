#include "core/Nacm.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <string>

using namespace netrepo;

namespace {

class NacmTest : public ::testing::Test {
protected:
    NacmTest()
        : schema(NETREPO_YANG_DIR)
    {
    }

    std::optional<libyang::DataNode> parse(const std::string& xml)
    {
        auto parsed = schema.context().parseData(xml,
            libyang::DataFormat::XML,
            libyang::ParseOptions::Strict,
            libyang::ValidationOptions::NoState);
        if (!parsed) {
            return std::nullopt;
        }
        // parseData returns the first top-level node of the whole implicit
        // tree, so narrow it to the nacm container.
        return parsed->findPath("/ietf-netconf-acm:nacm");
    }

    SchemaContext schema;
};

TEST_F(NacmTest, NoConfigurationUsesDefaults)
{
    NacmSubject alice{"alice", {}};
    auto allowed = Nacm::checkExec(std::nullopt, alice, "ietf-netconf", "get");
    ASSERT_TRUE(allowed.has_value());
    EXPECT_TRUE(*allowed);
}

TEST_F(NacmTest, RuleListGroupDeniesOneRpc)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <groups>
    <group><name>admins</name><user-name>alice</user-name></group>
  </groups>
  <rule-list>
    <name>r1</name>
    <group>admins</group>
    <rule>
      <name>no-get</name>
      <module-name>ietf-netconf</module-name>
      <rpc-name>get</rpc-name>
      <action>deny</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    NacmSubject alice{"alice", {}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "get"));
    // exec-default is permit.
    EXPECT_TRUE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "get-config"));
    EXPECT_TRUE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "edit-config"));
}

TEST_F(NacmTest, ExecDefaultDenyWithExplicitPermit)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <exec-default>deny</exec-default>
  <rule-list>
    <name>r1</name>
    <group>*</group>
    <rule>
      <name>allow-get</name>
      <module-name>ietf-netconf</module-name>
      <rpc-name>get</rpc-name>
      <action>permit</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    NacmSubject bob{"bob", {}};
    EXPECT_TRUE(*Nacm::checkExec(nacm, bob, "ietf-netconf", "get"));
    EXPECT_FALSE(*Nacm::checkExec(nacm, bob, "ietf-netconf", "get-config"));
}

TEST_F(NacmTest, ExternalGroupsOnlyWhenEnabled)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <enable-external-groups>true</enable-external-groups>
  <rule-list>
    <name>r1</name>
    <group>ops</group>
    <rule>
      <name>deny-all</name>
      <module-name>*</module-name>
      <rpc-name>*</rpc-name>
      <action>deny</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    NacmSubject carol{"carol", {"ops"}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, carol, "ietf-netconf", "get"));

    NacmSubject dave{"dave", {"ops"}};
    auto disabled = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <enable-external-groups>false</enable-external-groups>
  <rule-list>
    <name>r1</name>
    <group>ops</group>
    <rule><name>deny-all</name><module-name>*</module-name><rpc-name>*</rpc-name><action>deny</action></rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(disabled.has_value());
    EXPECT_TRUE(*Nacm::checkExec(disabled, dave, "ietf-netconf", "get"));
}

TEST_F(NacmTest, DisabledNacmPermitsEverything)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <enable-nacm>false</enable-nacm>
  <exec-default>deny</exec-default>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    NacmSubject alice{"alice", {}};
    EXPECT_TRUE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "get"));
}

TEST_F(NacmTest, AccessOperationsMustMatchExec)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <rule-list>
    <name>r1</name>
    <group>*</group>
    <rule>
      <name>read-only-deny</name>
      <module-name>*</module-name>
      <rpc-name>*</rpc-name>
      <access-operations>read</access-operations>
      <action>deny</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    NacmSubject alice{"alice", {}};
    // The rule is for read access, so exec is still permitted by default.
    EXPECT_TRUE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "get"));
}

} // namespace
