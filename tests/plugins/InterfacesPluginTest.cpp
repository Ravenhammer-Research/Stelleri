#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/InterfacesPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <algorithm>

using namespace stelleri;

TEST(InterfacesConfig, ParsesMediaAndCapabilities)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string config = R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>lo0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:softwareLoopback</type>
    <media xmlns="urn:stelleri:params:xml:ns:yang:stelleri">autoselect</media>
    <media-options xmlns="urn:stelleri:params:xml:ns:yang:stelleri">full-duplex</media-options>
    <capabilities xmlns="urn:stelleri:params:xml:ns:yang:stelleri">rxcsum</capabilities>
    <capabilities xmlns="urn:stelleri:params:xml:ns:yang:stelleri">-tso4</capabilities>
  </interface>
</interfaces>)";

    auto parsed = schema.context().parseData(config,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
    ASSERT_TRUE(parsed.has_value());

    auto iface = parsed->findPath("/ietf-interfaces:interfaces/interface[name='lo0']");
    ASSERT_TRUE(iface.has_value());
    EXPECT_EQ(yang::value(*iface, "media", "stelleri"), "autoselect");

    const auto options = yang::values(*iface, "media-options", "stelleri");
    ASSERT_EQ(options.size(), 1u);
    EXPECT_EQ(options[0], "full-duplex");

    // Leaf-lists are system-ordered, so the values come back sorted.
    auto capabilities = yang::values(*iface, "capabilities", "stelleri");
    ASSERT_EQ(capabilities.size(), 2u);
    std::sort(capabilities.begin(), capabilities.end());
    EXPECT_EQ(capabilities[0], "-tso4");
    EXPECT_EQ(capabilities[1], "rxcsum");
}

TEST(InterfacesOperational, AddsKernelState)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string config = R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>lo0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:softwareLoopback</type>
  </interface>
</interfaces>)";

    auto parsed = schema.context().parseData(config,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
    ASSERT_TRUE(parsed.has_value());

    std::optional<libyang::DataNode> root = parsed;
    InterfacesPlugin plugin;
    auto res = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(res.has_value()) << res.error().message;

    auto iface = root->findPath("/ietf-interfaces:interfaces/interface[name='lo0']");
    ASSERT_TRUE(iface.has_value());
    EXPECT_TRUE(yang::child(*iface, "oper-status", "ietf-interfaces").has_value());
    EXPECT_TRUE(yang::child(*iface, "if-index", "ietf-interfaces").has_value());
    ASSERT_TRUE(yang::child(*iface, "statistics", "ietf-interfaces").has_value());
    EXPECT_TRUE(iface->findPath("ietf-interfaces:statistics/discontinuity-time").has_value());
    EXPECT_TRUE(iface->findPath("ietf-interfaces:statistics/in-octets").has_value());
}
