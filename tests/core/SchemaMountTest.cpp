#include "SchemaMountSupport.hpp"
#include "core/SchemaContext.hpp"
#include "core/SchemaMount.hpp"
#include "core/YangUtils.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <format>
#include <string>

using namespace stelleri;

namespace {

std::optional<libyang::DataNode> buildWithMount(SchemaContext& schema,
    const std::optional<libyang::DataNode>& operational)
{
    // Mounted routing data below the shared-schema vrf-root mount
    // point, built as libyang data nodes under the provisioned
    // schema-mount operational data. No XML strings, no inline
    // fallback schema.
    OperationalScope scope(operational);
    const std::string route = "/ietf-network-instance:network-instances" "/network-instance[name='red']/vrf-root/ietf-routing:routing" "/control-plane-protocols/control-plane-protocol[type='ietf-routing:static']" "[name='static']/static-routes/ietf-ipv4-unicast-routing:ipv4" "/route[destination-prefix='198.51.100.0/24']/next-hop/next-hop-address";
    std::optional<libyang::DataNode> parsed;
    createPathAcrossMount(schema.context(), parsed, route, "192.0.2.1");
    libyang::validateAll(parsed, libyang::ValidationOptions::NoState);

    auto vrf = parsed->findPath("/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root");
    if (!vrf) {
        return std::nullopt;
    }
    bool found = false;
    for (auto node : vrf->childrenDfs()) {
        if (node.schema().name() == "route" && node.schema().module().name() == "ietf-ipv4-unicast-routing") {
            if (yang::value(node, "destination-prefix", "ietf-ipv4-unicast-routing") == "198.51.100.0/24") {
                found = true;
            }
        }
    }
    return found ? vrf : std::nullopt;
}

} // namespace

TEST(SchemaMount, SharedSchemaAcceptsMountedRoutingData)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto operational = test::mountOperational(schema);
    ASSERT_TRUE(createSharedMountContexts(schema.context(), operational).has_value());
    EXPECT_TRUE(buildWithMount(schema, operational).has_value());
}

TEST(SchemaMount, AbsentOperationalDataIsHardFailure)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    // No operational data in scope: building below a mount point
    // must fail, not fall back to an inline schema.
    EXPECT_THROW(buildWithMount(schema, std::nullopt), std::exception);
    // And shared contexts cannot be created from absent data.
    EXPECT_FALSE(createSharedMountContexts(schema.context(), std::nullopt).has_value());
}
