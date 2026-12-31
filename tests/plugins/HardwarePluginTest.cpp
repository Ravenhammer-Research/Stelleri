#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/HardwarePlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <format>
#include <optional>

using namespace stelleri;

namespace {

std::vector<kernel::HardwareComponent> sampleInventory()
{
    kernel::HardwareComponent chassis;
    chassis.name = "chassis";
    chassis.hardwareClass = kernel::HardwareClass::Chassis;
    chassis.containsChild = {"memory", "cpu0", "em0"};

    kernel::HardwareComponent memory;
    memory.name = "memory";
    memory.hardwareClass = kernel::HardwareClass::Memory;
    memory.description = "17179869184 bytes of physical memory";
    memory.parent = "chassis";
    memory.parentRelPos = 0;

    kernel::HardwareComponent cpu;
    cpu.name = "cpu0";
    cpu.hardwareClass = kernel::HardwareClass::Cpu;
    cpu.description = "Example CPU @ 3.00GHz";
    cpu.parent = "chassis";
    cpu.parentRelPos = 0;

    kernel::HardwareComponent port;
    port.name = "em0";
    port.hardwareClass = kernel::HardwareClass::NetworkPort;
    port.description = "Intel(R) PRO/1000 Network Connection";
    port.parent = "chassis";
    port.parentRelPos = 0;

    return {chassis, memory, cpu, port};
}

class HardwarePluginTest : public ::testing::Test {
protected:
    HardwarePlugin::Backend backend()
    {
        HardwarePlugin::Backend backend;
        backend.inventory = [this] {
            return Result<std::vector<kernel::HardwareComponent>>(inventory);
        };
        backend.now = [this] { return now; };
        return backend;
    }

    std::optional<libyang::DataNode> build(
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

    std::optional<libyang::DataNode> component(
        const std::optional<libyang::DataNode>& root, const std::string& name)
    {
        return yang::subtree(root,
            std::format("/ietf-hardware:hardware/component[name='{}']", name));
    }

    SchemaContext schema{STELLERI_YANG_DIR};
    std::vector<kernel::HardwareComponent> inventory = sampleInventory();
    std::time_t now = 1767225600; // 2026-01-01T00:00:00Z
};

} // namespace

TEST_F(HardwarePluginTest, OperationalInventory)
{
    HardwarePlugin plugin(backend());
    std::optional<libyang::DataNode> root;
    ASSERT_TRUE(plugin.provideOperational(root, schema.context()).has_value());
    ASSERT_TRUE(root.has_value());

    auto hardware = yang::subtree(root, "/ietf-hardware:hardware");
    ASSERT_TRUE(hardware.has_value());
    EXPECT_EQ(yang::value(*hardware, "last-change", "ietf-hardware"),
        "2026-01-01T00:00:00Z");
    EXPECT_EQ(yang::children(*hardware, "component", "ietf-hardware").size(), 4u);

    auto chassis = component(root, "chassis");
    ASSERT_TRUE(chassis.has_value());
    EXPECT_EQ(yang::value(*chassis, "class", "ietf-hardware"),
        "iana-hardware:chassis");
    EXPECT_EQ(yang::values(*chassis, "contains-child", "ietf-hardware"),
        (std::vector<std::string>{"memory", "cpu0", "em0"}));

    auto memory = component(root, "memory");
    ASSERT_TRUE(memory.has_value());
    // iana-hardware has no memory identity; module is the mapping.
    EXPECT_EQ(yang::value(*memory, "class", "ietf-hardware"),
        "iana-hardware:module");
    EXPECT_EQ(yang::value(*memory, "parent", "ietf-hardware"), "chassis");

    auto port = component(root, "em0");
    ASSERT_TRUE(port.has_value());
    EXPECT_EQ(yang::value(*port, "class", "ietf-hardware"), "iana-hardware:port");
    EXPECT_EQ(yang::value(*port, "description", "ietf-hardware"),
        "Intel(R) PRO/1000 Network Connection");
    // Nothing derivable, so nothing invented.
    EXPECT_FALSE(yang::value(*port, "serial-num", "ietf-hardware").has_value());
    EXPECT_FALSE(yang::value(*port, "mfg-name", "ietf-hardware").has_value());
    EXPECT_FALSE(yang::value(*port, "model-name", "ietf-hardware").has_value());
}

TEST_F(HardwarePluginTest, StoredConfigReflectedForDetectedComponent)
{
    HardwarePlugin plugin(backend());
    auto tree = build({
        {"/ietf-hardware:hardware/component[name='em0']/class",
            "iana-hardware:port"},
        {"/ietf-hardware:hardware/component[name='em0']/alias", "uplink"},
        {"/ietf-hardware:hardware/component[name='em0']/asset-id", "A-123"},
        {"/ietf-hardware:hardware/component[name='em0']/uri",
            "https://example.com/assets/A-123"},
        // Undetected hardware: stored, absent from operational state.
        {"/ietf-hardware:hardware/component[name='igb0']/class",
            "iana-hardware:port"},
        {"/ietf-hardware:hardware/component[name='igb0']/alias", "spare"},
    });
    ASSERT_TRUE(tree.has_value());
    ASSERT_TRUE(plugin.apply(tree, std::nullopt).has_value());

    ASSERT_TRUE(plugin.provideOperational(tree, schema.context()).has_value());
    auto port = component(tree, "em0");
    ASSERT_TRUE(port.has_value());
    EXPECT_EQ(yang::value(*port, "alias", "ietf-hardware"), "uplink");
    EXPECT_EQ(yang::value(*port, "asset-id", "ietf-hardware"), "A-123");
    EXPECT_EQ(yang::values(*port, "uri", "ietf-hardware"),
        (std::vector<std::string>{"https://example.com/assets/A-123"}));
    EXPECT_EQ(yang::value(*port, "description", "ietf-hardware"),
        "Intel(R) PRO/1000 Network Connection");
    EXPECT_FALSE(component(tree, "igb0").has_value());
}

TEST_F(HardwarePluginTest, MismatchedConfigRejected)
{
    HardwarePlugin plugin(backend());

    auto tree = build({
        {"/ietf-hardware:hardware/component[name='em0']/class",
            "iana-hardware:cpu"},
        {"/ietf-hardware:hardware/component[name='em0']/alias", "uplink"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_FALSE(plugin.apply(tree, std::nullopt).has_value());

    tree = build({
        {"/ietf-hardware:hardware/component[name='cpu0']/class",
            "iana-hardware:cpu"},
        {"/ietf-hardware:hardware/component[name='cpu0']/parent-rel-pos", "3"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_FALSE(plugin.apply(tree, std::nullopt).has_value());

    // Matching class/parent/parent-rel-pos is accepted.
    tree = build({
        {"/ietf-hardware:hardware/component[name='cpu0']/class",
            "iana-hardware:cpu"},
        {"/ietf-hardware:hardware/component[name='cpu0']/parent", "chassis"},
        {"/ietf-hardware:hardware/component[name='cpu0']/parent-rel-pos", "0"},
        {"/ietf-hardware:hardware/component[name='cpu0']/alias", "core-0"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_TRUE(plugin.apply(tree, std::nullopt).has_value());
}

TEST_F(HardwarePluginTest, LastChangeTracksInventoryChanges)
{
    HardwarePlugin plugin(backend());
    std::optional<libyang::DataNode> root;
    ASSERT_TRUE(plugin.provideOperational(root, schema.context()).has_value());
    auto hardware = yang::subtree(root, "/ietf-hardware:hardware");
    ASSERT_TRUE(hardware.has_value());
    EXPECT_EQ(yang::value(*hardware, "last-change", "ietf-hardware"),
        "2026-01-01T00:00:00Z");

    // Same inventory an hour later: last-change does not move.
    now += 3600;
    root = std::nullopt;
    ASSERT_TRUE(plugin.provideOperational(root, schema.context()).has_value());
    hardware = yang::subtree(root, "/ietf-hardware:hardware");
    ASSERT_TRUE(hardware.has_value());
    EXPECT_EQ(yang::value(*hardware, "last-change", "ietf-hardware"),
        "2026-01-01T00:00:00Z");

    // A port disappears: last-change advances.
    inventory.pop_back();
    root = std::nullopt;
    ASSERT_TRUE(plugin.provideOperational(root, schema.context()).has_value());
    hardware = yang::subtree(root, "/ietf-hardware:hardware");
    ASSERT_TRUE(hardware.has_value());
    EXPECT_EQ(yang::value(*hardware, "last-change", "ietf-hardware"),
        "2026-01-01T01:00:00Z");
    EXPECT_FALSE(component(root, "em0").has_value());
}
