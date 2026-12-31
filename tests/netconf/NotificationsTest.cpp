#include "core/SchemaContext.hpp"
#include "netconf/Notifications.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <format>
#include <string>
#include <vector>

using namespace stelleri;

namespace {

class NotificationsTest : public ::testing::Test {
protected:
    NotificationsTest()
        : schema(STELLERI_YANG_DIR)
    {
        // Implemented by NetconfServer::start() in production.
        try {
            schema.context().loadModule("ietf-subscribed-notifications", std::nullopt,
                std::vector<std::string>{"encode-xml", "replay", "subtree", "xpath"});
            schema.context().loadModule("ietf-yang-push", std::nullopt,
                std::vector<std::string>{"on-change"});
        } catch (const std::exception&) {
        }
    }

    libyang::DataNode interfaceData(bool enabled, bool withDescription = false)
    {
        auto root = schema.context().newPath(
            "/ietf-interfaces:interfaces/interface[name='em0']/type",
            "iana-if-type:ethernetCsmacd");
        root.newPath("/ietf-interfaces:interfaces/interface[name='em0']/enabled",
            enabled ? "true" : "false", libyang::CreationOptions::Update);
        if (withDescription) {
            root.newPath("/ietf-interfaces:interfaces/interface[name='em0']/description",
                "uplink", libyang::CreationOptions::Update);
        }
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

TEST_F(NotificationsTest, PushUpdateCarriesContents)
{
    auto contents = interfaceData(true);
    auto notification = netconf::pushUpdate(schema.context(), 42, contents, false);
    ASSERT_TRUE(notification.has_value());
    EXPECT_EQ(notification->path(), "/ietf-yang-push:push-update");
    const auto json = print(*notification);
    EXPECT_NE(json.find("\"id\": 42"), std::string::npos) << json;
    EXPECT_NE(json.find("em0"), std::string::npos) << json;
    EXPECT_EQ(json.find("incomplete-update"), std::string::npos);
}

TEST_F(NotificationsTest, PushUpdateIncompleteFlag)
{
    auto notification = netconf::pushUpdate(schema.context(), 1, std::nullopt, true);
    ASSERT_TRUE(notification.has_value());
    EXPECT_NE(print(*notification).find("incomplete-update"), std::string::npos);
}

TEST_F(NotificationsTest, DatastoreChangesCreateReplaceDelete)
{
    auto before = interfaceData(true);
    auto after = interfaceData(false, true);

    auto changes = netconf::datastoreChanges(before, after, {});
    ASSERT_EQ(changes.size(), 2u);
    bool sawReplace = false;
    bool sawCreate = false;
    for (const auto& change : changes) {
        if (change.operation == "replace") {
            sawReplace = true;
            EXPECT_NE(change.target.find("enabled"), std::string::npos);
            ASSERT_TRUE(change.value.has_value());
        }
        if (change.operation == "create") {
            sawCreate = true;
            EXPECT_NE(change.target.find("description"), std::string::npos);
        }
    }
    EXPECT_TRUE(sawReplace);
    EXPECT_TRUE(sawCreate);

    auto deletions = netconf::datastoreChanges(after, std::nullopt, {});
    ASSERT_EQ(deletions.size(), 1u);
    EXPECT_EQ(deletions[0].operation, "delete");
    EXPECT_FALSE(deletions[0].value.has_value());
}

TEST_F(NotificationsTest, DatastoreChangesHonorsExcludedChange)
{
    auto before = interfaceData(true);
    auto after = interfaceData(false, true);
    auto changes = netconf::datastoreChanges(before, after, {"replace"});
    ASSERT_EQ(changes.size(), 1u);
    EXPECT_EQ(changes[0].operation, "create");
}

TEST_F(NotificationsTest, PushChangeUpdateCarriesYangPatch)
{
    auto before = interfaceData(true);
    auto after = interfaceData(false);
    auto changes = netconf::datastoreChanges(before, after, {});
    auto notification = netconf::pushChangeUpdate(schema.context(), 9, changes, false);
    ASSERT_TRUE(notification.has_value());
    EXPECT_EQ(notification->path(), "/ietf-yang-push:push-change-update");
    const auto json = print(*notification);
    EXPECT_NE(json.find("\"id\": 9"), std::string::npos) << json;
    EXPECT_NE(json.find("yang-patch"), std::string::npos) << json;
    EXPECT_NE(json.find("replace"), std::string::npos) << json;
    EXPECT_NE(json.find("enabled"), std::string::npos) << json;
}

TEST_F(NotificationsTest, SubscriptionStateNotifications)
{
    auto terminated = netconf::subscriptionTerminated(schema.context(), 5, "no-such-subscription");
    ASSERT_TRUE(terminated.has_value());
    EXPECT_EQ(terminated->path(), "/ietf-subscribed-notifications:subscription-terminated");
    EXPECT_NE(print(*terminated).find("no-such-subscription"), std::string::npos);

    auto replay = netconf::replayCompleted(schema.context(), 5);
    ASSERT_TRUE(replay.has_value());
    EXPECT_EQ(replay->path(), "/ietf-subscribed-notifications:replay-completed");
}

TEST_F(NotificationsTest, SessionNotifications)
{
    auto start = netconf::sessionStart(schema.context(), "alice", 7, "127.0.0.1");
    ASSERT_TRUE(start.has_value());
    EXPECT_EQ(start->path(), "/ietf-netconf-notifications:netconf-session-start");
    EXPECT_NE(print(*start).find("alice"), std::string::npos);

    auto end = netconf::sessionEnd(schema.context(), "alice", 7, 3, "killed");
    ASSERT_TRUE(end.has_value());
    const auto json = print(*end);
    EXPECT_NE(json.find("killed"), std::string::npos);
    EXPECT_NE(json.find("\"killed-by\": 3"), std::string::npos) << json;
}
