#include "core/ModInfo.hpp"
#include "core/SchemaContext.hpp"
#include "netconf/ConfigChange.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <format>
#include <string>

using namespace stelleri;

namespace {

class ConfigChangeTest : public ::testing::Test {
protected:
    ConfigChangeTest()
        : schema(STELLERI_YANG_DIR)
    {
    }

    libyang::DataNode interfaceData(bool enabled)
    {
        auto root = schema.context().newPath(
            "/ietf-interfaces:interfaces/interface[name='em0']/type",
            "iana-if-type:ethernetCsmacd");
        root.newPath("/ietf-interfaces:interfaces/interface[name='em0']/enabled",
            enabled ? "true" : "false", libyang::CreationOptions::Update);
        return root.firstSibling();
    }

    static std::string print(const libyang::DataNode& node)
    {
        return node.printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings)
            .value_or(std::string{});
    }

    SchemaContext schema;
};

} // namespace

TEST_F(ConfigChangeTest, BuildsNotificationFromDiff)
{
    auto after = interfaceData(true);

    ModInfo info(DatastoreType::Running);
    info.data() = after;
    ASSERT_TRUE(info.createDiffs(std::nullopt).has_value());

    auto notification = netconf::configChangeNotification(schema.context(), info, "alice", 7);
    ASSERT_TRUE(notification.has_value());
    EXPECT_EQ(notification->path(), "/ietf-netconf-notifications:netconf-config-change");

    const auto json = print(*notification);
    EXPECT_NE(json.find("alice"), std::string::npos);
    EXPECT_NE(json.find("\"session-id\": 7"), std::string::npos);
    EXPECT_NE(json.find("running"), std::string::npos);
    EXPECT_NE(json.find("/ietf-interfaces:interfaces"), std::string::npos);
    EXPECT_NE(json.find("\"create\""), std::string::npos);
}

TEST_F(ConfigChangeTest, NoDiffMeansNoNotification)
{
    auto data = interfaceData(true);

    ModInfo info(DatastoreType::Running);
    info.data() = data;
    ASSERT_TRUE(info.createDiffs(data).has_value());
    EXPECT_FALSE(info.notifyDiff().has_value());
    EXPECT_FALSE(netconf::configChangeNotification(schema.context(), info, "alice", 1).has_value());
    EXPECT_FALSE(netconf::configChangeNotification(schema.context(), data, data, "alice", 1, "startup")
                     .has_value());
}

TEST_F(ConfigChangeTest, DeleteAndModifyOperations)
{
    auto before = interfaceData(true);
    auto after = interfaceData(false);

    ModInfo info(DatastoreType::Running);
    info.data() = after;
    ASSERT_TRUE(info.createDiffs(before).has_value());

    auto notification = netconf::configChangeNotification(schema.context(), info, "bob", 2);
    ASSERT_TRUE(notification.has_value());
    EXPECT_NE(print(*notification).find("replace"), std::string::npos);

    ModInfo deletion(DatastoreType::Running);
    deletion.data() = std::nullopt;
    ASSERT_TRUE(deletion.createDiffs(before).has_value());
    auto deleted = netconf::configChangeNotification(schema.context(), deletion, "bob", 2);
    ASSERT_TRUE(deleted.has_value());
    EXPECT_NE(print(*deleted).find("delete"), std::string::npos);
}

TEST_F(ConfigChangeTest, CopyConfigDatastoreIsNamed)
{
    auto before = interfaceData(true);
    auto notification = netconf::configChangeNotification(schema.context(),
        std::nullopt, before, "carol", 3, "startup");
    ASSERT_TRUE(notification.has_value());
    const auto json = print(*notification);
    EXPECT_NE(json.find("startup"), std::string::npos);
    EXPECT_NE(json.find("carol"), std::string::npos);
}
