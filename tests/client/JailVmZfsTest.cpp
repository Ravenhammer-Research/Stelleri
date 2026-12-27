#include "client/Netconf.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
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

TEST(JailVmZfsClient, JailEditExpandsToLeafEdits)
{
    client::JailEdit edit;
    edit.name = "web";
    edit.fields = {{"path", "/srv/jails/web"}, {"vnet", "new"},
        {"mount[destination='/dev']/source", "/dev"}};
    edit.lists = {{"exec-start", {"/usr/sbin/sshd", "-D"}}};
    auto leaves = client::jailLeafEdits({edit});
    ASSERT_TRUE(leaves.has_value()) << leaves.error().message;
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-jail:jails/jail[name='web']"
        "/mount[destination='/dev']/source",
        "/dev"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-jail:jails/jail[name='web']/exec-start",
        "/usr/sbin/sshd"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-jail:jails/jail[name='web']/exec-start", "-D"));
}

TEST(JailVmZfsClient, UnknownFieldRejected)
{
    client::JailEdit edit;
    edit.name = "web";
    edit.fields = {{"shell-command", "rm -rf /"}};
    EXPECT_FALSE(client::jailLeafEdits({edit}).has_value());

    client::VmEdit vm;
    vm.name = "web";
    vm.fields = {{"disk[name='root']/shell", "x"}};
    EXPECT_FALSE(client::vmLeafEdits({vm}).has_value());

    client::ZfsPoolEdit pool;
    pool.name = "tank";
    pool.fields = {{"dataset[name='tank/x']/encryption-key", "secret"}};
    EXPECT_FALSE(client::zfsLeafEdits({pool}).has_value());
}

TEST(JailVmZfsClient, VmAndZfsEditsExpand)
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
        "/stelleri-vm:virtual-machines/virtual-machine[name='web']"
        "/disk[name='root']/dataset",
        "tank/vm/web-disk0"));

    client::ZfsPoolEdit pool;
    pool.name = "tank";
    pool.fields = {{"dataset[name='tank/jails/web']/mountpoint",
        "/srv/jails/web"}};
    pool.removeFields = {"snapshot[name='tank/jails/web@old']"};
    auto zfsLeaves = client::zfsLeafEdits({pool});
    ASSERT_TRUE(zfsLeaves.has_value()) << zfsLeaves.error().message;
    EXPECT_TRUE(hasLeaf(*zfsLeaves,
        "/stelleri-zfs:zfs/pool[name='tank']"
        "/dataset[name='tank/jails/web']/mountpoint",
        "/srv/jails/web"));
    EXPECT_TRUE(hasLeaf(*zfsLeaves,
        "/stelleri-zfs:zfs/pool[name='tank']"
        "/snapshot[name='tank/jails/web@old']",
        std::nullopt, "delete"));
}

TEST(JailVmZfsClient, ParseOperationalTrees)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    std::optional<libyang::DataNode> root;
    const std::vector<std::pair<std::string, std::string>> leaves = {
        {"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
        {"/stelleri-jail:jails/jail[name='web']/vnet", "new"},
        {"/stelleri-jail:jails/jail[name='web']/state/supervisor",
            "running"},
        {"/stelleri-jail:jails/jail[name='web']/state/jid", "7"},
        {"/stelleri-vm:virtual-machines/virtual-machine[name='db']"
         "/memory-mib",
            "8192"},
        {"/stelleri-vm:virtual-machines/virtual-machine[name='db']"
         "/state/supervisor",
            "unavailable"},
        {"/stelleri-zfs:zfs/pool[name='tank']/state/supervisor",
            "imported"},
        {"/stelleri-zfs:zfs/pool[name='tank']/state/health", "online"},
        {"/stelleri-zfs:zfs/pool[name='tank']"
         "/dataset[name='tank/jails/web']/mountpoint",
            "/srv/jails/web"},
    };
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = schema.context().newPath(path, value);
        } else {
            root->newPath(path, value, libyang::CreationOptions::Update);
        }
    }
    ASSERT_TRUE(root.has_value());

    auto jails = client::parseJails(*root);
    ASSERT_EQ(jails.size(), 1u);
    EXPECT_EQ(jails[0].name, "web");
    EXPECT_EQ(jails[0].supervisor, "running");
    EXPECT_EQ(jails[0].jid, 7);

    auto vms = client::parseVirtualMachines(*root);
    ASSERT_EQ(vms.size(), 1u);
    EXPECT_EQ(vms[0].memoryMib, 8192u);
    EXPECT_EQ(vms[0].supervisor, "unavailable");

    auto pools = client::parseZfsPools(*root);
    ASSERT_EQ(pools.size(), 1u);
    EXPECT_EQ(pools[0].health, "online");
    ASSERT_EQ(pools[0].datasets.size(), 1u);
    EXPECT_EQ(pools[0].datasets[0].mountpoint, "/srv/jails/web");
}
