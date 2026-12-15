#include "core/SchemaContext.hpp"
#include "plugins/LldpPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>

using namespace stelleri;

namespace {

class LldpPluginTest : public ::testing::Test {
protected:
    SchemaContext schema{STELLERI_YANG_DIR};

    // Builds a candidate forest with the given leaves, returned as its
    // first top-level node.
    std::optional<libyang::DataNode> build(
        const std::vector<std::pair<std::string, std::string>>& leaves)
    {
        std::optional<libyang::DataNode> root;
        for (const auto& [path, value] : leaves) {
            std::optional<libyang::DataNode> node;
            if (!root) {
                node = schema.context().newPath(path, value);
                if (!node) {
                    return std::nullopt;
                }
                root = node;
            } else if (!root->newPath(path, value, libyang::CreationOptions::Update)) {
                return std::nullopt;
            }
        }
        return root;
    }
};

} // namespace

TEST_F(LldpPluginTest, DefaultsWithoutConfiguration)
{
    const auto settings = LldpPlugin::desiredSettings(std::nullopt);
    EXPECT_TRUE(settings.enabled);
    EXPECT_EQ(settings.helloTimer, 30);
    EXPECT_EQ(settings.ttl, 120);
    EXPECT_FALSE(settings.systemName.has_value());
    ASSERT_TRUE(settings.systemDescription.has_value());
    EXPECT_EQ(*settings.systemDescription, "Stelleri");
    EXPECT_FALSE(settings.ifacePattern.has_value());
}

TEST_F(LldpPluginTest, GlobalLeavesMapToSettings)
{
    auto tree = build({
        {"/openconfig-lldp:lldp/config/enabled", "false"},
        {"/openconfig-lldp:lldp/config/system-name", "lab1"},
        {"/openconfig-lldp:lldp/config/system-description", "Uplink switch"},
        {"/openconfig-lldp:lldp/config/hello-timer", "10"},
        {"/openconfig-lldp:lldp/config/ttl", "30"},
    });
    ASSERT_TRUE(tree.has_value());

    const auto settings = LldpPlugin::desiredSettings(tree);
    EXPECT_FALSE(settings.enabled);
    EXPECT_EQ(settings.helloTimer, 10);
    EXPECT_EQ(settings.ttl, 30);
    ASSERT_TRUE(settings.systemName.has_value());
    EXPECT_EQ(*settings.systemName, "lab1");
    ASSERT_TRUE(settings.systemDescription.has_value());
    EXPECT_EQ(*settings.systemDescription, "Uplink switch");
}

TEST_F(LldpPluginTest, InterfaceOverridesBecomePattern)
{
    auto tree = build({
        {"/openconfig-lldp:lldp/config/enabled", "true"},
        {"/openconfig-lldp:lldp/interfaces/interface[name='swp0']/config/name", "swp0"},
        {"/openconfig-lldp:lldp/interfaces/interface[name='swp0']/config/enabled", "false"},
        {"/openconfig-lldp:lldp/interfaces/interface[name='swp1']/config/name", "swp1"},
        {"/openconfig-lldp:lldp/interfaces/interface[name='swp1']/config/enabled", "true"},
    });
    ASSERT_TRUE(tree.has_value());

    const auto settings = LldpPlugin::desiredSettings(tree);
    ASSERT_TRUE(settings.ifacePattern.has_value());
    EXPECT_EQ(*settings.ifacePattern, "*,!swp0,!!swp1");
}
