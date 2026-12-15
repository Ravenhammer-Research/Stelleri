#include "core/Nacm.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <string>

using namespace stelleri;

namespace {

class NacmTest : public ::testing::Test {
protected:
    NacmTest()
        : schema(STELLERI_YANG_DIR)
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

    std::optional<libyang::DataNode> parseInterfaces()
    {
        const std::string xml = R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>em0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
  </interface>
  <interface>
    <name>em1</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
  </interface>
</interfaces>)";
        auto parsed = schema.context().parseData(xml,
            libyang::DataFormat::XML,
            libyang::ParseOptions::Strict,
            libyang::ValidationOptions::NoState);
        if (!parsed) {
            return std::nullopt;
        }
        return parsed->findPath("/ietf-interfaces:interfaces");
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

TEST_F(NacmTest, DefaultsOnlyAreNotConfigured)
{
    auto nacm = parse(R"(<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm"/>)");
    ASSERT_TRUE(nacm.has_value());
    EXPECT_FALSE(Nacm::isConfigured(*nacm));
}

TEST_F(NacmTest, ReadRuleFiltersDataTree)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm" xmlns:if="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <rule-list>
    <name>r1</name>
    <group>*</group>
    <rule>
      <name>deny-em0</name>
      <module-name>ietf-interfaces</module-name>
      <path>/if:interfaces/if:interface[if:name='em0']</path>
      <access-operations>read</access-operations>
      <action>deny</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());
    ASSERT_TRUE(Nacm::isConfigured(*nacm));

    auto interfaces = parseInterfaces();
    ASSERT_TRUE(interfaces.has_value());

    NacmEvaluator evaluator(*nacm, NacmSubject{"alice", {}}, interfaces);
    auto em0 = interfaces->findPath("interface[name='em0']");
    auto em1 = interfaces->findPath("interface[name='em1']");
    ASSERT_TRUE(em0.has_value());
    ASSERT_TRUE(em1.has_value());
    EXPECT_FALSE(evaluator.check(NacmOperation::Read, *em0));
    EXPECT_TRUE(evaluator.check(NacmOperation::Read, *em1));

    auto filtered = Nacm::filterReadable(interfaces, *nacm, NacmSubject{"alice", {}});
    ASSERT_TRUE(filtered.has_value());
    const auto json = filtered->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings).value_or("");
    EXPECT_EQ(json.find("em0"), std::string::npos);
    EXPECT_NE(json.find("em1"), std::string::npos);
}

TEST_F(NacmTest, WriteRuleDeniesEdit)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm" xmlns:if="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <write-default>permit</write-default>
  <rule-list>
    <name>r1</name>
    <group>*</group>
    <rule>
      <name>deny-em0-write</name>
      <module-name>ietf-interfaces</module-name>
      <path>/if:interfaces/if:interface[if:name='em0']</path>
      <access-operations>update</access-operations>
      <action>deny</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    auto interfaces = parseInterfaces();
    ASSERT_TRUE(interfaces.has_value());

    auto denied = Nacm::checkWritable(*interfaces, *nacm, NacmSubject{"alice", {}});
    EXPECT_FALSE(denied.has_value());

    // Without em0 the same rules permit the write.
    auto em1 = interfaces->findPath("interface[name='em1']");
    ASSERT_TRUE(em1.has_value());
    auto allowed = Nacm::checkWritable(*em1, *nacm, NacmSubject{"alice", {}});
    EXPECT_TRUE(allowed.has_value()) << allowed.error().message;
}

TEST_F(NacmTest, WriteDefaultDenyAppliesWhenConfigured)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <rule-list>
    <name>unrelated</name>
    <group>*</group>
    <rule>
      <name>allow-netconf</name>
      <module-name>ietf-netconf</module-name>
      <rpc-name>get</rpc-name>
      <action>permit</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    auto interfaces = parseInterfaces();
    ASSERT_TRUE(interfaces.has_value());

    auto denied = Nacm::checkWritable(*interfaces, *nacm, NacmSubject{"alice", {}});
    EXPECT_FALSE(denied.has_value());
}

TEST_F(NacmTest, NotificationRule)
{
    const std::string notificationXml = R"(
<route-change xmlns="urn:stelleri:params:xml:ns:yang:stelleri">
  <event>added</event>
</route-change>)";
    auto notification = schema.context().parseOp(notificationXml,
        libyang::DataFormat::XML,
        libyang::OperationType::NotificationYang);
    ASSERT_TRUE(notification.tree.has_value());

    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <rule-list>
    <name>r1</name>
    <group>*</group>
    <rule>
      <name>deny-route-change</name>
      <module-name>stelleri</module-name>
      <notification-name>route-change</notification-name>
      <access-operations>exec</access-operations>
      <action>deny</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    NacmEvaluator denied(*nacm, NacmSubject{"alice", {}}, notification.tree);
    EXPECT_FALSE(denied.checkNotification(*notification.tree));

    auto permittedNacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <rule-list>
    <name>r1</name>
    <group>*</group>
    <rule>
      <name>allow-route-change</name>
      <module-name>stelleri</module-name>
      <notification-name>route-change</notification-name>
      <access-operations>exec</access-operations>
      <action>permit</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(permittedNacm.has_value());
    NacmEvaluator permitted(*permittedNacm, NacmSubject{"alice", {}}, notification.tree);
    EXPECT_TRUE(permitted.checkNotification(*notification.tree));
}

TEST_F(NacmTest, JsonEncodedNacm)
{
    const std::string json = R"({
      "ietf-netconf-acm:nacm": {
        "enable-nacm": true,
        "read-default": "permit",
        "write-default": "deny",
        "exec-default": "permit",
        "rule-list": [
          {
            "name": "deny-read-interfaces",
            "group": ["*"],
            "rule": [
              {
                "name": "deny-read",
                "module-name": "ietf-interfaces",
                "path": "/ietf-interfaces:interfaces",
                "access-operations": "read",
                "action": "deny"
              }
            ]
          }
        ]
      }
    })";
    auto parsed = schema.context().parseData(json,
        libyang::DataFormat::JSON,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
    ASSERT_TRUE(parsed.has_value());
    auto nacm = parsed->findPath("/ietf-netconf-acm:nacm");
    ASSERT_TRUE(nacm.has_value());

    NacmSubject alice{"alice", {}};
    auto allowed = Nacm::checkExec(nacm, alice, "ietf-netconf", "get");
    ASSERT_TRUE(allowed.has_value());
    EXPECT_TRUE(*allowed);
}

TEST_F(NacmTest, WheelGroupPermitsWriteByDefault)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <rule-list>
    <name>unrelated</name>
    <group>ops</group>
    <rule>
      <name>allow-netconf</name>
      <module-name>ietf-netconf</module-name>
      <rpc-name>get</rpc-name>
      <action>permit</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    auto interfaces = parseInterfaces();
    ASSERT_TRUE(interfaces.has_value());

    // write-default is deny, but the administrator group is covered by the
    // built-in default rule-list.
    NacmSubject root{"root", {"wheel"}};
    auto allowed = Nacm::checkWritable(*interfaces, *nacm, root);
    EXPECT_TRUE(allowed.has_value()) << allowed.error().message;

    NacmSubject alice{"alice", {}};
    EXPECT_FALSE(Nacm::checkWritable(*interfaces, *nacm, alice).has_value());
}

TEST_F(NacmTest, WheelGroupPermitsExecDespiteDefaultDeny)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <exec-default>deny</exec-default>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    NacmSubject root{"root", {"wheel"}};
    EXPECT_TRUE(*Nacm::checkExec(nacm, root, "ietf-netconf", "edit-config"));

    NacmSubject alice{"alice", {}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "edit-config"));
}

TEST_F(NacmTest, ExplicitDenyBeatsWheelDefault)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <rule-list>
    <name>admins</name>
    <group>wheel</group>
    <rule>
      <name>no-edit</name>
      <module-name>ietf-netconf</module-name>
      <rpc-name>edit-config</rpc-name>
      <action>deny</action>
    </rule>
  </rule-list>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    NacmSubject root{"root", {"wheel"}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, root, "ietf-netconf", "edit-config"));
}

TEST_F(NacmTest, WheelDefaultRequiresExternalGroups)
{
    auto nacm = parse(R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <enable-external-groups>false</enable-external-groups>
  <exec-default>deny</exec-default>
</nacm>)");
    ASSERT_TRUE(nacm.has_value());

    NacmSubject root{"root", {"wheel"}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, root, "ietf-netconf", "edit-config"));
}

} // namespace
