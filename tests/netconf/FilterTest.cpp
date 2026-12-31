#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "netconf/Filter.hpp"
#include "netconf/Notifications.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <format>
#include <string>
#include <vector>

using namespace stelleri;

namespace {

/// The subscription modules are implemented by NetconfServer::start()
/// (core does not load them in SchemaContext yet); unit tests that
/// build subscription RPCs/notifications load them the same way.
void loadSubscriptionModules(SchemaContext& schema)
{
    try {
        schema.context().loadModule("ietf-subscribed-notifications", std::nullopt,
            std::vector<std::string>{"encode-xml", "replay", "subtree", "xpath"});
        schema.context().loadModule("ietf-yang-push", std::nullopt,
            std::vector<std::string>{"on-change"});
    } catch (const std::exception&) {
        // Already loaded by SchemaContext.
    }
}

libyang::DataNode interfaceData(libyang::Context& ctx)
{
    auto root = ctx.newPath("/ietf-interfaces:interfaces/interface[name='em0']/type",
        "iana-if-type:ethernetCsmacd");
    root.newPath("/ietf-interfaces:interfaces/interface[name='em0']/enabled", "true",
        libyang::CreationOptions::Update);
    root.newPath("/ietf-interfaces:interfaces/interface[name='em0']/description", "uplink",
        libyang::CreationOptions::Update);
    root.newPath("/ietf-interfaces:interfaces/interface[name='em1']/type",
        "iana-if-type:ethernetCsmacd", libyang::CreationOptions::Update);
    root.newPath("/ietf-interfaces:interfaces/interface[name='em1']/enabled", "false",
        libyang::CreationOptions::Update);
    return root.firstSibling();
}

/// A subtree filter tree, as it arrives inside the anyxml <filter>
/// or the anydata stream/datastore-subtree-filter.
libyang::DataNode subtreeFilter(libyang::Context& ctx,
    const std::string& interfaceName,
    bool withDescription)
{
    auto root = ctx.newPath(std::format("/ietf-interfaces:interfaces/interface[name='{}']", interfaceName));
    if (withDescription) {
        root.newPath(std::format("/ietf-interfaces:interfaces/interface[name='{}']/description", interfaceName));
    }
    return root.firstSibling();
}

std::string print(const std::optional<libyang::DataNode>& node)
{
    if (!node) {
        return {};
    }
    return node->printStr(libyang::DataFormat::JSON,
                        libyang::PrintFlags::Siblings | libyang::PrintFlags::WithDefaultsAll)
        .value_or(std::string{});
}

class FilterTest : public ::testing::Test {
protected:
    FilterTest()
        : schema(STELLERI_YANG_DIR)
    {
        loadSubscriptionModules(schema);
        data = interfaceData(schema.context());
    }

    SchemaContext schema;
    std::optional<libyang::DataNode> data;
};

TEST_F(FilterTest, SelectsOneInterfaceAndOneLeaf)
{
    ASSERT_TRUE(data.has_value());
    auto filter = subtreeFilter(schema.context(), "em0", true);

    auto result = netconf::applySubtreeFilter(data, filter, schema.context());
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->has_value());
    const auto json = print(*result);
    EXPECT_NE(json.find("em0"), std::string::npos) << json;
    EXPECT_NE(json.find("uplink"), std::string::npos) << json;
    EXPECT_EQ(json.find("em1"), std::string::npos);
    EXPECT_EQ(json.find("enabled"), std::string::npos);
}

TEST_F(FilterTest, SelectsInterfaceByKey)
{
    ASSERT_TRUE(data.has_value());
    auto filter = subtreeFilter(schema.context(), "em1", false);

    auto result = netconf::applySubtreeFilter(data, filter, schema.context());
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->has_value());
    const auto json = print(*result);
    EXPECT_NE(json.find("em1"), std::string::npos);
    EXPECT_EQ(json.find("em0"), std::string::npos);
    // Only the requested nodes are returned; other leaves are pruned.
    EXPECT_EQ(json.find("enabled"), std::string::npos);
}

TEST_F(FilterTest, ContainmentSelectsWholeSubtree)
{
    ASSERT_TRUE(data.has_value());
    auto filter = schema.context().newPath("/ietf-interfaces:interfaces");

    auto result = netconf::applySubtreeFilter(data, filter, schema.context());
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->has_value());
    const auto json = print(*result);
    EXPECT_NE(json.find("em0"), std::string::npos);
    EXPECT_NE(json.find("em1"), std::string::npos);
    EXPECT_NE(json.find("enabled"), std::string::npos);
}

TEST_F(FilterTest, EstablishSubscriptionXPathFilterIsParsed)
{
    auto rpc = schema.context().newPath(
        "/ietf-subscribed-notifications:establish-subscription/stream", "NETCONF");
    rpc.newPath("/ietf-subscribed-notifications:establish-subscription/stream-xpath-filter",
        "/ietf-netconf-notifications:netconf-config-change",
        libyang::CreationOptions::Update);
    auto spec = netconf::parseFilter(schema.context(), rpc);
    EXPECT_EQ(spec.xpath, "/ietf-netconf-notifications:netconf-config-change");
    EXPECT_FALSE(spec.subtree.has_value());
}

TEST_F(FilterTest, NotificationXPathValidation)
{
    EXPECT_TRUE(netconf::validateNotificationXPath(schema.context(),
        "/ietf-netconf-notifications:netconf-config-change")
                    .has_value());
    EXPECT_TRUE(netconf::validateNotificationXPath(schema.context(),
        "/ietf-yang-push:push-update")
                    .has_value());
    // A data node is not a notification; the deleted route-change
    // notification must not validate either.
    EXPECT_FALSE(netconf::validateNotificationXPath(schema.context(),
        "/ietf-interfaces:interfaces")
                     .has_value());
    EXPECT_FALSE(netconf::validateNotificationXPath(schema.context(),
        "/stelleri:route-change")
                     .has_value());
    EXPECT_FALSE(netconf::validateNotificationXPath(schema.context(), "///bad").has_value());
}

TEST_F(FilterTest, DatastoreXPathValidation)
{
    EXPECT_TRUE(netconf::validateDatastoreXPath(schema.context(),
        "/ietf-interfaces:interfaces/interface")
                    .has_value());
    EXPECT_FALSE(netconf::validateDatastoreXPath(schema.context(),
        "/ietf-netconf-notifications:netconf-config-change")
                     .has_value());
    EXPECT_FALSE(netconf::validateDatastoreXPath(schema.context(), "///bad").has_value());
}

TEST_F(FilterTest, NotificationSubtreeFilter)
{
    auto notification = netconf::sessionStart(schema.context(), "alice", 7, "127.0.0.1");
    ASSERT_TRUE(notification.has_value());

    auto matching = schema.context().newPath(
        "/ietf-netconf-notifications:netconf-session-start/username", "alice");
    netconf::FilterSpec spec;
    spec.subtree = matching.firstSibling();
    auto match = netconf::matchesFilter(*notification, spec, schema.context());
    ASSERT_TRUE(match.has_value());
    EXPECT_TRUE(*match);

    auto other = schema.context().newPath(
        "/ietf-netconf-notifications:netconf-session-start/username", "bob");
    netconf::FilterSpec otherSpec;
    otherSpec.subtree = other.firstSibling();
    auto otherMatch = netconf::matchesFilter(*notification, otherSpec, schema.context());
    ASSERT_TRUE(otherMatch.has_value());
    EXPECT_FALSE(*otherMatch);
}

TEST_F(FilterTest, NotificationXPathFilter)
{
    auto notification = netconf::sessionStart(schema.context(), "alice", 7, "127.0.0.1");
    ASSERT_TRUE(notification.has_value());

    netconf::FilterSpec subscribed;
    subscribed.xpath
        = "/ietf-netconf-notifications:netconf-session-start[ietf-netconf-notifications:username='alice']";
    auto subscribedMatch = netconf::matchesFilter(*notification, subscribed, schema.context());
    ASSERT_TRUE(subscribedMatch.has_value());
    EXPECT_TRUE(*subscribedMatch);

    netconf::FilterSpec other;
    other.xpath
        = "/ietf-netconf-notifications:netconf-session-start[ietf-netconf-notifications:username='bob']";
    auto otherMatch = netconf::matchesFilter(*notification, other, schema.context());
    ASSERT_TRUE(otherMatch.has_value());
    EXPECT_FALSE(*otherMatch);
}

TEST_F(FilterTest, XPathWildcardSelectsChildren)
{
    ASSERT_TRUE(data.has_value());
    auto result = netconf::applyXPathFilter(data, "/ietf-interfaces:*", schema.context());
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->has_value());
    const auto json = print(*result);
    EXPECT_NE(json.find("em0"), std::string::npos);
    EXPECT_NE(json.find("em1"), std::string::npos);
    EXPECT_EQ(json.find("nacm"), std::string::npos);
}

TEST_F(FilterTest, NoMatchingContentReturnsNothing)
{
    ASSERT_TRUE(data.has_value());
    auto filter = subtreeFilter(schema.context(), "does-not-exist", false);

    auto result = netconf::applySubtreeFilter(data, filter, schema.context());
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->has_value());
}

} // namespace
