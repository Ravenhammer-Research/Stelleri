#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "netconf/Filter.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <string>

using namespace netrepo;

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
        : schema(NETREPO_YANG_DIR)
    {
        data = schema.context().parseData(std::string(kData),
            libyang::DataFormat::XML,
            libyang::ParseOptions::Strict,
            libyang::ValidationOptions::NoState);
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
    const auto json = print(result);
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
    const auto json = print(result);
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
    const auto json = print(result);
    EXPECT_NE(json.find("em0"), std::string::npos);
    EXPECT_NE(json.find("em1"), std::string::npos);
    EXPECT_NE(json.find("enabled"), std::string::npos);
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

    EXPECT_FALSE(netconf::applySubtreeFilter(data, *filter, schema.context()).has_value());
}

} // namespace
