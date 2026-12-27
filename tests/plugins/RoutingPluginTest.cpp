#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/RoutingPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>

using namespace stelleri;

TEST(RoutingOperational, AddsStandardRibs)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    RoutingPlugin plugin;

    std::optional<libyang::DataNode> root;
    auto res = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_TRUE(root.has_value());

    auto rib = root->findPath(
        "/ietf-routing:routing/ribs/rib[name='fib0-ipv4']");
    ASSERT_TRUE(rib.has_value());
    EXPECT_EQ(yang::value(*rib, "address-family", "ietf-routing"),
        "ietf-routing:ipv4");
    EXPECT_EQ(yang::value(*rib, "fib", "stelleri-routing"), "0");
    auto routes = rib->findPath("ietf-routing:routes");
    ASSERT_TRUE(routes.has_value());
    EXPECT_TRUE(routes->child().has_value());
    // The deleted local container must not come back.
    EXPECT_FALSE(root->findPath("/stelleri:kernel-routes").has_value());
}
