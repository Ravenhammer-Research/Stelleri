#include "kernel/Hardware.hpp"

#include <format>
#include <gtest/gtest.h>

using namespace stelleri::kernel;

namespace {

const HardwareComponent* find(const std::vector<HardwareComponent>& components,
    const std::string& name)
{
    for (const auto& component : components) {
        if (component.name == name) {
            return &component;
        }
    }
    return nullptr;
}

} // namespace

TEST(HardwareTest, AssembleFromDevinfoAndSysctls)
{
    HardwareFacts facts;
    facts.devices = {
        {"acpi0", "acpi", "ACPI system", ""},
        {"cpu10", "cpu", "", "acpi0"},
        {"cpu2", "cpu", "", "acpi0"},
        {"cpu0", "cpu", "", "acpi0"},
        {"em1", "em", "Intel(R) PRO/1000 Network Connection", "pci0"},
        {"em0", "em", "Intel(R) PRO/1000 Network Connection", "pci0"},
        {"igb0", "igb", "Intel(R) I350 Gigabit Network Connection", "pci0"},
        {"nvme0", "nvme", "Samsung SSD 980", "pci0"},
    };
    // vlan0 is a clone with no device; nvme0 is a device but not an
    // interface. Neither is a network port component.
    facts.interfaceNames = {"lo0", "em0", "em1", "vlan0"};
    facts.cpuCount = 3;
    facts.cpuModel = "Example CPU @ 3.00GHz";
    facts.physicalMemoryBytes = 17179869184ULL;

    const auto components = assembleHardwareInventory(facts);
    ASSERT_EQ(components.size(), 7u); // chassis, memory, 3 cpu, 2 ports

    const auto* chassis = find(components, "chassis");
    ASSERT_NE(chassis, nullptr);
    EXPECT_EQ(chassis->hardwareClass, HardwareClass::Chassis);
    EXPECT_FALSE(chassis->parent.has_value());
    EXPECT_EQ(chassis->containsChild,
        (std::vector<std::string>{"memory", "cpu0", "cpu2", "cpu10", "em0", "em1"}));

    const auto* cpu2 = find(components, "cpu2");
    ASSERT_NE(cpu2, nullptr);
    EXPECT_EQ(cpu2->hardwareClass, HardwareClass::Cpu);
    EXPECT_EQ(cpu2->description, "Example CPU @ 3.00GHz");
    EXPECT_EQ(cpu2->parent, "chassis");
    EXPECT_EQ(cpu2->parentRelPos, 1); // cpu0, cpu2, cpu10 in that order
    EXPECT_EQ(find(components, "cpu10")->parentRelPos, 2);

    const auto* memory = find(components, "memory");
    ASSERT_NE(memory, nullptr);
    EXPECT_EQ(memory->hardwareClass, HardwareClass::Memory);
    EXPECT_EQ(memory->description, "17179869184 bytes of physical memory");
    EXPECT_EQ(memory->parentRelPos, 0);

    const auto* em1 = find(components, "em1");
    ASSERT_NE(em1, nullptr);
    EXPECT_EQ(em1->hardwareClass, HardwareClass::NetworkPort);
    EXPECT_EQ(em1->description, "Intel(R) PRO/1000 Network Connection");
    EXPECT_EQ(em1->parentRelPos, 1);

    EXPECT_EQ(find(components, "igb0"), nullptr); // not an interface here
    EXPECT_EQ(find(components, "nvme0"), nullptr);
    EXPECT_EQ(find(components, "vlan0"), nullptr);
}

TEST(HardwareTest, CpuFallbackToSysctlCount)
{
    HardwareFacts facts; // no devinfo devices at all
    facts.interfaceNames = {"em0"};
    facts.cpuCount = 2;
    facts.cpuModel = "Example CPU";

    const auto components = assembleHardwareInventory(facts);
    ASSERT_EQ(components.size(), 3u); // chassis + cpu0 + cpu1, no memory, no port
    EXPECT_EQ(find(components, "cpu0")->description, "Example CPU");
    EXPECT_EQ(find(components, "cpu1")->parentRelPos, 1);
    // An interface name alone does not prove a physical port.
    EXPECT_EQ(find(components, "em0"), nullptr);
    EXPECT_EQ(find(components, "memory"), nullptr);
}

TEST(HardwareTest, EmptyFactsStillYieldChassis)
{
    const auto components = assembleHardwareInventory(HardwareFacts{});
    ASSERT_EQ(components.size(), 1u);
    EXPECT_EQ(components.front().name, "chassis");
    EXPECT_TRUE(components.front().containsChild.empty());
}

TEST(HardwareTest, DeviceDescriptionWinsOverCpuModel)
{
    HardwareFacts facts;
    facts.devices = {{"cpu0", "cpu", "ARM Cortex-A72", "acpi0"}};
    facts.cpuModel = "hw.model value";
    const auto components = assembleHardwareInventory(facts);
    EXPECT_EQ(find(components, "cpu0")->description, "ARM Cortex-A72");
}
