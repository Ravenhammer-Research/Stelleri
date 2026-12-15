#include "core/ModInfo.hpp"
#include "core/SchemaContext.hpp"
#include "netconf/ConfigChange.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

using namespace stelleri;

namespace {

class ConfigChangeTest : public ::testing::Test {
protected:
    ConfigChangeTest()
        : schema(STELLERI_YANG_DIR)
    {
    }

    std::optional<libyang::DataNode> parse(const std::string& xml)
    {
        auto parsed = schema.context().parseData(xml,
            libyang::DataFormat::XML,
            libyang::ParseOptions::Strict,
            libyang::ValidationOptions::NoState);
        EXPECT_TRUE(parsed.has_value());
        return parsed;
    }

    SchemaContext schema;
};

constexpr auto kInterfaceXml = R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>em0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
    <enabled>true</enabled>
  </interface>
</interfaces>)";

} // namespace

TEST_F(ConfigChangeTest, BuildsNotificationFromDiff)
{
    auto after = parse(kInterfaceXml);
    ASSERT_TRUE(after.has_value());

    ModInfo info(DatastoreType::Running);
    info.data() = after;
    ASSERT_TRUE(info.createDiffs(std::nullopt).has_value());

    auto xml = netconf::configChangeXml(schema.context(), info, "alice", 7);
    ASSERT_TRUE(xml.has_value());

    auto parsed = schema.context().parseOp(*xml,
        libyang::DataFormat::XML,
        libyang::OperationType::NotificationYang,
        libyang::ParseOptions::Strict);
    ASSERT_TRUE(parsed.tree.has_value());
    EXPECT_EQ(parsed.tree->path(), "/ietf-netconf-notifications:netconf-config-change");

    const auto json = parsed.tree->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings)
                          .value_or("");
    EXPECT_NE(json.find("alice"), std::string::npos);
    EXPECT_NE(json.find("\"session-id\": 7"), std::string::npos);
    EXPECT_NE(json.find("running"), std::string::npos);
    EXPECT_NE(json.find("/ietf-interfaces:interfaces"), std::string::npos);
    EXPECT_NE(json.find("\"create\""), std::string::npos);
}

TEST_F(ConfigChangeTest, NoDiffMeansNoNotification)
{
    auto data = parse(kInterfaceXml);
    ASSERT_TRUE(data.has_value());

    ModInfo info(DatastoreType::Running);
    info.data() = data;
    ASSERT_TRUE(info.createDiffs(data).has_value());
    EXPECT_FALSE(info.notifyDiff().has_value());
    EXPECT_FALSE(netconf::configChangeXml(schema.context(), info, "alice", 1).has_value());
}

TEST_F(ConfigChangeTest, DeleteAndModifyOperations)
{
    auto before = parse(kInterfaceXml);
    ASSERT_TRUE(before.has_value());
    auto after = parse(R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>em0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
    <enabled>false</enabled>
  </interface>
</interfaces>)");
    ASSERT_TRUE(after.has_value());

    ModInfo info(DatastoreType::Running);
    info.data() = after;
    ASSERT_TRUE(info.createDiffs(before).has_value());

    auto xml = netconf::configChangeXml(schema.context(), info, "bob", 2);
    ASSERT_TRUE(xml.has_value());
    EXPECT_NE(xml->find("replace"), std::string::npos);

    ModInfo deletion(DatastoreType::Running);
    deletion.data() = std::nullopt;
    ASSERT_TRUE(deletion.createDiffs(before).has_value());
    auto deleted = netconf::configChangeXml(schema.context(), deletion, "bob", 2);
    ASSERT_TRUE(deleted.has_value());
    EXPECT_NE(deleted->find("delete"), std::string::npos);
}
