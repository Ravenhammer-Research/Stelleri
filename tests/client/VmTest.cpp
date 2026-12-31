#include "client/Netconf.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

bool hasLeaf(const std::vector<client::LeafEdit>& leaves,
    const std::string& path, const std::optional<std::string>& value,
    const std::string& operation = "merge")
{
    for (const auto& leaf : leaves) {
        if (leaf.path == path && leaf.value == value
            && leaf.operation == operation) {
            return true;
        }
    }
    return false;
}

} // namespace

TEST(VmClient, VmEditExpandsToLeafEdits)
{
    client::VmEdit vm;
    vm.name = "web";
    vm.fields = {{"memory-mib", "4096"},
        {"disk[name='root']/source", "zvol"},
        {"disk[name='root']/dataset", "tank/vm/web-disk0"},
        {"network[name='net0']/host-interface", "tap0"}};
    auto vmLeaves = client::vmLeafEdits({vm});
    ASSERT_TRUE(vmLeaves.has_value()) << vmLeaves.error().message;
    EXPECT_TRUE(hasLeaf(*vmLeaves,
        "/stelleri-vm:virtual-machines/virtual-machine[name='web']" "/disk[name='root']/dataset",
        "tank/vm/web-disk0"));
}

TEST(VmClient, ParseOperationalTree)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    std::optional<libyang::DataNode> root;
    const std::vector<std::pair<std::string, std::string>> leaves = {
        {"/stelleri-vm:virtual-machines/virtual-machine[name='db']" "/memory-mib",
            "8192"},
        {"/stelleri-vm:virtual-machines/virtual-machine[name='db']" "/state/supervisor",
            "unavailable"},
    };
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = schema.context().newPath(path, value);
        } else {
            root->newPath(path, value, libyang::CreationOptions::Update);
        }
    }
    ASSERT_TRUE(root.has_value());

    auto vms = client::parseVirtualMachines(*root);
    ASSERT_EQ(vms.size(), 1u);
    EXPECT_EQ(vms[0].memoryMib, 8192u);
    EXPECT_EQ(vms[0].supervisor, "unavailable");
}
