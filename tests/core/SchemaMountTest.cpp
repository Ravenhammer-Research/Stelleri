#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <string>

using namespace stelleri;

namespace {

std::optional<libyang::DataNode> buildWithMount()
{
    SchemaContext schema(STELLERI_YANG_DIR);
    // Mounted routing data below the inline vrf-root mount point,
    // built as libyang data nodes. No XML strings.
    const std::string route = "/ietf-network-instance:network-instances"
        "/network-instance[name='red']/vrf-root/ietf-routing:routing"
        "/control-plane-protocols/control-plane-protocol[type='ietf-routing:static']"
        "[name='static']/static-routes/ietf-ipv4-unicast-routing:ipv4"
        "/route[destination-prefix='198.51.100.0/24']/next-hop/next-hop-address";
    std::optional<libyang::DataNode> parsed
        = schema.context().newPath(route, "192.0.2.1").firstSibling();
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

TEST(SchemaMount, InlineAcceptsMountedRoutingData)
{
    EXPECT_TRUE(buildWithMount().has_value());
}
