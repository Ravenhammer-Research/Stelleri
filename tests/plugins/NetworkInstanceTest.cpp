#include "SchemaMountSupport.hpp"
#include "core/SchemaContext.hpp"
#include "core/SchemaMount.hpp"
#include "plugins/LocalYang.hpp"
#include "plugins/NetworkInstance.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <utility>
#include <format>
#include <vector>

using namespace stelleri;

namespace {

std::optional<libyang::DataNode> build(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    test::MountedScope scope(schema);
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        auto created = createPathAcrossMount(schema.context(), root, path,
            value.empty() ? std::nullopt
                          : std::optional<std::string>(value),
            libyang::CreationOptions::Update);
        if (!created) {
            return std::nullopt;
        }
    }
    return root;
}

} // namespace

TEST(NetworkInstance, FibMapping)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    // root-type is a mandatory choice in ietf-network-instance:
    // every instance carries a vrf-root/vsi-root/vv-root mount
    // point; the FIB number is the stelleri-fib:fib leaf.
    auto tree = build(schema, {
        {"/ietf-network-instance:network-instances/network-instance[name='red']/enabled", "true"},
        {"/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root/ietf-routing:routing/control-plane-protocols/control-plane-protocol[type='ietf-routing:static'][name='static-red']/type", "ietf-routing:static"},
        {"/ietf-network-instance:network-instances/network-instance[name='red']/stelleri-fib:fib", "10"},
        {"/ietf-network-instance:network-instances/network-instance[name='blue']/enabled", "true"},
        {"/ietf-network-instance:network-instances/network-instance[name='blue']/vrf-root/ietf-routing:routing/control-plane-protocols/control-plane-protocol[type='ietf-routing:static'][name='static-blue']/type", "ietf-routing:static"},
        {"/ietf-network-instance:network-instances/network-instance[name='off']/enabled", "false"},
        {"/ietf-network-instance:network-instances/network-instance[name='off']/vrf-root/ietf-routing:routing/control-plane-protocols/control-plane-protocol[type='ietf-routing:static'][name='static-off']/type", "ietf-routing:static"},
        {"/ietf-network-instance:network-instances/network-instance[name='off']/stelleri-fib:fib", "11"},
    });
    ASSERT_TRUE(tree.has_value());
    // The whole tree validates, mandatory root-type included,
    // under the provisioned schema-mount operational data.
    {
        test::MountedScope scope(schema);
        EXPECT_NO_THROW(libyang::validateAll(tree, libyang::ValidationOptions::NoState));
    }

    const auto map = networkInstanceFibs(tree);
    ASSERT_EQ(map.size(), 2u); // disabled instance excluded
    EXPECT_EQ(map.at("red"), 10u);
    EXPECT_EQ(map.at("blue"), 0u);

    const auto all = networkInstances(tree);
    ASSERT_EQ(all.size(), 3u);
    EXPECT_EQ(all[0].rootName, "vrf-root");
}

TEST(LocalYang, RootLayerChecks)
{
    EXPECT_TRUE(localyang::checkRootAllows("vv-root", true, "x").has_value());
    EXPECT_TRUE(localyang::checkRootAllows("vrf-root", true, "x").has_value());
    EXPECT_FALSE(localyang::checkRootAllows("vsi-root", true, "x").has_value());
    EXPECT_TRUE(localyang::checkRootAllows("vsi-root", false, "x").has_value());
}
