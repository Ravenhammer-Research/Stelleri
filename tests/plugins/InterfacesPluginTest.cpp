#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/InterfacesPlugin.hpp"
#include "plugins/LocalYang.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <algorithm>
#include <optional>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

std::optional<libyang::DataNode> build(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = schema.context().newPath(path, value);
            if (!root) {
                return std::nullopt;
            }
        } else if (!root->newPath(path, value, libyang::CreationOptions::Update)) {
            return std::nullopt;
        }
    }
    return root;
}

} // namespace

TEST(InterfacesConfig, ParsesMediaAndCapabilities)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto parsed = build(schema, {
        {"/ietf-interfaces:interfaces/interface[name='lo0']/type",
            "iana-if-type:softwareLoopback"},
        {"/ietf-interfaces:interfaces/interface[name='lo0']/stelleri-interfaces:media",
            "autoselect"},
        {"/ietf-interfaces:interfaces/interface[name='lo0']/stelleri-interfaces:media-options",
            "full-duplex"},
        {"/ietf-interfaces:interfaces/interface[name='lo0']/stelleri-interfaces:capabilities",
            "rxcsum"},
    });
    ASSERT_TRUE(parsed.has_value());
    ASSERT_TRUE(parsed->newPath(
        "/ietf-interfaces:interfaces/interface[name='lo0']/stelleri-interfaces:capabilities",
        "-tso4"));

    auto iface = parsed->findPath("/ietf-interfaces:interfaces/interface[name='lo0']");
    ASSERT_TRUE(iface.has_value());
    EXPECT_EQ(localyang::value(*iface, "media"), "autoselect");
    const auto options = localyang::values(*iface, "media-options");
    ASSERT_EQ(options.size(), 1u);
    EXPECT_EQ(options[0], "full-duplex");
    auto capabilities = localyang::values(*iface, "capabilities");
    ASSERT_EQ(capabilities.size(), 2u);
    std::sort(capabilities.begin(), capabilities.end());
    EXPECT_EQ(capabilities[0], "-tso4");
    EXPECT_EQ(capabilities[1], "rxcsum");
}

TEST(InterfacesOperational, AddsKernelState)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto parsed = build(schema, {
        {"/ietf-interfaces:interfaces/interface[name='lo0']/type",
            "iana-if-type:softwareLoopback"},
    });
    ASSERT_TRUE(parsed.has_value());

    std::optional<libyang::DataNode> root = parsed;
    InterfacesPlugin plugin;
    auto res = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(res.has_value()) << res.error().message;

    auto iface = root->findPath("/ietf-interfaces:interfaces/interface[name='lo0']");
    ASSERT_TRUE(iface.has_value());
    EXPECT_TRUE(yang::child(*iface, "admin-status", "ietf-interfaces").has_value());
    EXPECT_TRUE(yang::child(*iface, "oper-status", "ietf-interfaces").has_value());
    EXPECT_TRUE(yang::child(*iface, "if-index", "ietf-interfaces").has_value());
    ASSERT_TRUE(yang::child(*iface, "statistics", "ietf-interfaces").has_value());
    EXPECT_TRUE(iface->findPath("ietf-interfaces:statistics/discontinuity-time").has_value());
    EXPECT_TRUE(iface->findPath("ietf-interfaces:statistics/in-octets").has_value());
    // Broadcast counters are not exposed by if_data and stay absent.
    EXPECT_FALSE(iface->findPath("ietf-interfaces:statistics/in-broadcast-pkts").has_value());
}

TEST(InterfacesApply, RejectsUnsupportedConfig)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    InterfacesPlugin plugin;
    auto apply = [&](const std::vector<std::pair<std::string, std::string>>& leaves) {
        auto tree = build(schema, leaves);
        EXPECT_TRUE(tree.has_value());
        return plugin.apply(tree, std::nullopt);
    };
    const std::string base = "/ietf-interfaces:interfaces/interface[name='lo0']";
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/link-up-down-trap-enable", "true"}}).has_value());
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/ietf-ip:ipv4/enabled", "false"}}).has_value());
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/ietf-ip:ipv4/forwarding", "true"}}).has_value());
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/ietf-ip:ipv6/dup-addr-detect-transmits", "3"}}).has_value());
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/ietf-ip:ipv6/autoconf/create-temporary-addresses", "true"}}).has_value());
    // Type/clone-type conflict and unknown clone driver.
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:ethernetCsmacd"},
        {base + "/stelleri-interfaces:clone-type", "bridge"}}).has_value());
    EXPECT_FALSE(apply({{"/ietf-interfaces:interfaces/interface[name='nosuch0']/type",
            "iana-if-type:other"},
        {"/ietf-interfaces:interfaces/interface[name='nosuch0']/stelleri-interfaces:clone-type",
            "nosuch"}}).has_value());
}
