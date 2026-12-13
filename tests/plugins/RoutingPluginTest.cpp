#include "core/SchemaContext.hpp"
#include "plugins/RoutingPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>

using namespace netrepo;

TEST(RoutingOperational, AddsKernelRoutes)
{
    SchemaContext schema(NETREPO_YANG_DIR);
    RoutingPlugin plugin;

    std::optional<libyang::DataNode> root;
    auto res = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_TRUE(root.has_value());

    auto routes = root->findPath("/netrepo:kernel-routes");
    ASSERT_TRUE(routes.has_value());
    EXPECT_TRUE(routes->child().has_value());
}
