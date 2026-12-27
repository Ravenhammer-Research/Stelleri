#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "core/YangUtils.hpp"
#include "netconf/Filter.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <string>

using namespace stelleri;

namespace {

constexpr auto kData = R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>em0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
    <enabled>true</enabled>
    <description>uplink</description>
  </interface>
  <interface>
    <name>em1</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
    <enabled>false</enabled>
  </interface>
</interfaces>
)";

std::optional<libyang::DataNode> parseFilter(SchemaContext& schema, const std::string& filter)
{
    const std::string rpc = R"(<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1">
      <get-config>
        <source><running/></source>
        )" + filter + R"(
      </get-config>
    </rpc>)";
    auto parsed = schema.context().parseOp(rpc, libyang::DataFormat::XML, libyang::OperationType::RpcNetconf);
    if (!parsed.op) {
        return std::nullopt;
    }
    return yang::child(*parsed.op, "filter");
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
        data = schema.context().parseData(std::string(kData),
            libyang::DataFormat::XML,
            libyang::ParseOptions::Strict,
            libyang::ValidationOptions::NoState);
    }

    std::optional<libyang::DataNode> parseNotification(const std::string& xml)
    {
        auto parsed = schema.context().parseOp(xml,
            libyang::DataFormat::XML,
            libyang::OperationType::NotificationYang);
        return parsed.tree;
    }

    std::optional<netconf::FilterSpec> parseSubscription(const std::string& filter)
    {
        const std::string rpc = R"(<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1">
          <create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0">
            )" + filter + R"(
          </create-subscription>
        </rpc>)";
        auto parsed = schema.context().parseOp(rpc,
            libyang::DataFormat::XML,
            libyang::OperationType::RpcNetconf,
            libyang::ParseOptions::Opaque);
        if (!parsed.op) {
            return std::nullopt;
        }
        return netconf::parseFilter(schema.context(), *parsed.op);
    }

    SchemaContext schema;
    std::optional<libyang::DataNode> data;
};

TEST_F(FilterTest, SelectsOneInterfaceAndOneLeaf)
{
    ASSERT_TRUE(data.has_value());
    auto filter = parseFilter(schema, R"(
        <filter type="subtree">
          <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
            <interface>
              <name>em0</name>
              <description/>
            </interface>
          </interfaces>
        </filter>)");
    ASSERT_TRUE(filter.has_value());

    auto result = netconf::applySubtreeFilter(data, *filter, schema.context());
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
    auto filter = parseFilter(schema, R"(
        <filter type="subtree">
          <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
            <interface>
              <name>em1</name>
            </interface>
          </interfaces>
        </filter>)");
    ASSERT_TRUE(filter.has_value());

    auto result = netconf::applySubtreeFilter(data, *filter, schema.context());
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
    auto filter = parseFilter(schema, R"(
        <filter type="subtree">
          <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>
        </filter>)");
    ASSERT_TRUE(filter.has_value());

    auto result = netconf::applySubtreeFilter(data, *filter, schema.context());
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->has_value());
    const auto json = print(*result);
    EXPECT_NE(json.find("em0"), std::string::npos);
    EXPECT_NE(json.find("em1"), std::string::npos);
    EXPECT_NE(json.find("enabled"), std::string::npos);
}

TEST_F(FilterTest, SubscriptionXPathAttributesArePreserved)
{
    auto subscribed = parseSubscription(R"(
        <filter type="xpath" select="/stelleri:route-change[stelleri:event='added']"
                xmlns:stelleri="urn:stelleri:params:xml:ns:yang:stelleri"/>)");
    ASSERT_TRUE(subscribed.has_value());
    EXPECT_EQ(subscribed->xpath, "/stelleri:route-change[event='added']");
    EXPECT_FALSE(subscribed->subtree.has_value());
}

TEST_F(FilterTest, NotificationXPathValidation)
{
    EXPECT_TRUE(netconf::validateNotificationXPath(schema.context(),
        "/stelleri:route-change[stelleri:event='added']")
                    .has_value());
    EXPECT_FALSE(netconf::validateNotificationXPath(schema.context(),
        "/stelleri:kernel-routes")
                     .has_value());
    EXPECT_FALSE(netconf::validateNotificationXPath(schema.context(), "///bad").has_value());
}

TEST_F(FilterTest, NotificationSubtreeFilter)
{
    const auto notification = parseNotification(R"(
<route-change xmlns="urn:stelleri:params:xml:ns:yang:stelleri">
  <event>added</event>
  <interface>em0</interface>
</route-change>)");
    ASSERT_TRUE(notification.has_value());

    auto subscribed = parseSubscription(R"(
        <filter type="subtree">
          <route-change xmlns="urn:stelleri:params:xml:ns:yang:stelleri">
            <event>added</event>
          </route-change>
        </filter>)");
    ASSERT_TRUE(subscribed.has_value());
    auto subMatch = netconf::matchesFilter(*notification, *subscribed, schema.context());
    ASSERT_TRUE(subMatch.has_value());
    EXPECT_TRUE(*subMatch);

    auto other = parseSubscription(R"(
        <filter type="subtree">
          <route-change xmlns="urn:stelleri:params:xml:ns:yang:stelleri">
            <event>deleted</event>
          </route-change>
        </filter>)");
    ASSERT_TRUE(other.has_value());
    auto otherMatch = netconf::matchesFilter(*notification, *other, schema.context());
    ASSERT_TRUE(otherMatch.has_value());
    EXPECT_FALSE(*otherMatch);

    auto ifaceMismatch = parseSubscription(R"(
        <filter type="subtree">
          <route-change xmlns="urn:stelleri:params:xml:ns:yang:stelleri">
            <interface>em1</interface>
          </route-change>
        </filter>)");
    ASSERT_TRUE(ifaceMismatch.has_value());
    auto ifaceMatch = netconf::matchesFilter(*notification, *ifaceMismatch, schema.context());
    ASSERT_TRUE(ifaceMatch.has_value());
    EXPECT_FALSE(*ifaceMatch);
}

TEST_F(FilterTest, NotificationXPathFilter)
{
    const auto notification = parseNotification(R"(
<route-change xmlns="urn:stelleri:params:xml:ns:yang:stelleri">
  <event>added</event>
</route-change>)");
    ASSERT_TRUE(notification.has_value());

    netconf::FilterSpec subscribed;
    subscribed.xpath = "/stelleri:route-change[stelleri:event='added']";
    auto subscribedMatch = netconf::matchesFilter(*notification, subscribed, schema.context());
    ASSERT_TRUE(subscribedMatch.has_value());
    EXPECT_TRUE(*subscribedMatch);

    netconf::FilterSpec other;
    other.xpath = "/stelleri:route-change[stelleri:event='deleted']";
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
    auto filter = parseFilter(schema, R"(
        <filter type="subtree">
          <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
            <interface>
              <name>does-not-exist</name>
            </interface>
          </interfaces>
        </filter>)");
    ASSERT_TRUE(filter.has_value());

    auto result = netconf::applySubtreeFilter(data, *filter, schema.context());
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->has_value());
}

} // namespace
