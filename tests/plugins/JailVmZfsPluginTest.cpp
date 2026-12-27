#include "core/SchemaContext.hpp"
#include "plugins/JailPlugin.hpp"
#include "plugins/VmPlugin.hpp"
#include "plugins/VnetPlugin.hpp"
#include "plugins/ZfsPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

// Fake sparverius: records verbs, replies OK (status replies get
// a supervisor field). No socket, no supervisor, no jail/bhyve/
// ZFS anywhere -- matching the boundary (sparverius supervises,
// stelleri configures).
struct FakeSparverius {
    bool present = true;
    std::vector<kernel::SparveriusRequest> requests;

    sparverius_plugin::Backend backend()
    {
        sparverius_plugin::Backend backend;
        backend.socketPresent = [this] { return present; };
        backend.request = [this](const kernel::SparveriusRequest& request)
            -> Result<kernel::SparveriusReply> {
            requests.push_back(request);
            kernel::SparveriusReply reply;
            if (request.verb.ends_with("_STATUS")) {
                reply.fields["supervisor"]
                    = request.verb == "ZFS_POOL_STATUS" ? "imported"
                                                        : "running";
                reply.fields["health"] = "online";
            }
            return reply;
        };
        return backend;
    }

    std::vector<std::string> verbs() const
    {
        std::vector<std::string> result;
        for (const auto& request : requests) {
            result.push_back(request.verb);
        }
        return result;
    }

    std::optional<std::string> field(const std::string& verb,
        const std::string& key) const
    {
        for (const auto& request : requests) {
            if (request.verb != verb) {
                continue;
            }
            for (const auto& [name, value] : request.fields) {
                if (name == key) {
                    return value;
                }
            }
        }
        return std::nullopt;
    }
};

std::optional<libyang::DataNode> buildTree(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = schema.context().newPath(path, value);
        } else {
            root->newPath(path, value, libyang::CreationOptions::Update);
        }
    }
    return root;
}

} // namespace

TEST(JailPluginTest, EnsureSendsFullSpecAndRemoveForgets)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    JailPlugin::Backend backend;
    backend.sparverius = fake.backend();
    backend.findJail = [](const std::string&)
        -> Result<std::optional<kernel::JailInfo>> {
        return std::optional<kernel::JailInfo>{};
    };
    JailPlugin plugin(backend);

    auto candidate = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
            {"/stelleri-jail:jails/jail[name='web']/vnet", "new"},
            {"/stelleri-jail:jails/jail[name='web']/exec-start",
                "/usr/sbin/sshd"}});
    ASSERT_TRUE(plugin.apply(candidate, std::nullopt).has_value());
    EXPECT_EQ(fake.verbs(), std::vector<std::string>{"JAIL_ENSURE"});
    EXPECT_EQ(fake.field("JAIL_ENSURE", "name"), "web");
    EXPECT_EQ(fake.field("JAIL_ENSURE", "path"), "/srv/jails/web");
    EXPECT_EQ(fake.field("JAIL_ENSURE", "vnet"), "new");
    EXPECT_EQ(fake.field("JAIL_ENSURE", "exec-start.0"), "/usr/sbin/sshd");

    // Unchanged spec: no IPC at all.
    fake.requests.clear();
    ASSERT_TRUE(plugin.apply(candidate, candidate).has_value());
    EXPECT_TRUE(fake.requests.empty());

    // Removal forgets the definition; the root is never deleted.
    ASSERT_TRUE(plugin.apply(std::nullopt, candidate).has_value());
    EXPECT_EQ(fake.verbs(), std::vector<std::string>{"JAIL_REMOVE"});
}

TEST(JailPluginTest, AbsentSparveriusFailsPlainly)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    fake.present = false;
    JailPlugin::Backend backend;
    backend.sparverius = fake.backend();
    JailPlugin plugin(backend);
    auto candidate = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"}});
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("sparverius"),
        std::string::npos);
    EXPECT_TRUE(fake.requests.empty());
}

TEST(JailPluginTest, ValidationRejectsWrongStackAndCycles)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    JailPlugin::Backend backend;
    backend.sparverius = fake.backend();
    JailPlugin plugin(backend);

    auto wrongStack = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
            {"/stelleri-jail:jails/jail[name='web']/vnet", "new"},
            {"/stelleri-jail:jails/jail[name='web']/ip4-address",
                "192.0.2.2"}});
    EXPECT_FALSE(plugin.apply(wrongStack, std::nullopt).has_value());

    auto cycle = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='a']/path", "/srv/a"},
            {"/stelleri-jail:jails/jail[name='a']/depends", "b"},
            {"/stelleri-jail:jails/jail[name='b']/path", "/srv/b"},
            {"/stelleri-jail:jails/jail[name='b']/depends", "a"}});
    EXPECT_FALSE(plugin.apply(cycle, std::nullopt).has_value());
    EXPECT_TRUE(fake.requests.empty());
}

TEST(VmPluginTest, EnsureAndZvolTypeCheck)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    VmPlugin plugin(fake.backend());
    auto candidate = buildTree(schema,
        {{"/stelleri-vm:virtual-machines/virtual-machine[name='web']"
          "/memory-mib",
             "4096"},
            {"/stelleri-vm:virtual-machines/virtual-machine[name='web']"
             "/disk[name='root']/source",
                "zvol"},
            {"/stelleri-vm:virtual-machines/virtual-machine[name='web']"
             "/disk[name='root']/dataset",
                "tank/vm/web-disk0"},
            {"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/vm/"
             "web-disk0']/type",
                "volume"}});
    ASSERT_TRUE(plugin.apply(candidate, std::nullopt).has_value());
    EXPECT_EQ(fake.verbs(), std::vector<std::string>{"VM_ENSURE"});
    EXPECT_EQ(fake.field("VM_ENSURE", "disk.0.dataset"),
        "tank/vm/web-disk0");

    // Same VM, dataset now a filesystem: rejected before IPC.
    auto bad = buildTree(schema,
        {{"/stelleri-vm:virtual-machines/virtual-machine[name='web']"
          "/memory-mib",
             "4096"},
            {"/stelleri-vm:virtual-machines/virtual-machine[name='web']"
             "/disk[name='root']/source",
                "zvol"},
            {"/stelleri-vm:virtual-machines/virtual-machine[name='web']"
             "/disk[name='root']/dataset",
                "tank/vm/web-disk0"},
            {"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/vm/"
             "web-disk0']/type",
                "filesystem"}});
    fake.requests.clear();
    EXPECT_FALSE(plugin.apply(bad, std::nullopt).has_value());
    EXPECT_TRUE(fake.requests.empty());
}

TEST(ZfsPluginTest, CreateNeedsLayoutAndDestroyNeedsCommittedFlag)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    ZfsPlugin plugin(fake.backend());

    auto noLayout = buildTree(schema,
        {{"/stelleri-zfs:zfs/pool[name='tank']/create", "true"}});
    EXPECT_FALSE(plugin.apply(noLayout, std::nullopt).has_value());

    auto candidate = buildTree(schema,
        {{"/stelleri-zfs:zfs/pool[name='tank']/create", "true"},
            {"/stelleri-zfs:zfs/pool[name='tank']/vdev[name='data']/type",
                "mirror"},
            {"/stelleri-zfs:zfs/pool[name='tank']/vdev[name='data']"
             "/device",
                "ada0"},
            {"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/"
             "jails/web']/mountpoint",
                "/srv/jails/web"}});
    // One device in a mirror is rejected.
    EXPECT_FALSE(plugin.apply(candidate, std::nullopt).has_value());
    EXPECT_TRUE(fake.requests.empty());
}

TEST(ZfsPluginTest, RemovalForgetsUnlessDestroyCommitted)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    ZfsPlugin plugin(fake.backend());
    auto running = buildTree(schema,
        {{"/stelleri-zfs:zfs/pool[name='tank']/enabled", "true"},
            {"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/"
             "jails/web']/mountpoint",
                "/srv/jails/web"}});
    ASSERT_TRUE(plugin.apply(std::nullopt, running).has_value());
    EXPECT_EQ(fake.field("ZFS_DATASET_REMOVE", "destroy"), "false");
    EXPECT_EQ(fake.field("ZFS_POOL_REMOVE", "destroy"), "false");

    auto runningDestroy = buildTree(schema,
        {{"/stelleri-zfs:zfs/pool[name='tank']/destroy-on-remove",
            "true"}});
    fake.requests.clear();
    ASSERT_TRUE(plugin.apply(std::nullopt, runningDestroy).has_value());
    EXPECT_EQ(fake.field("ZFS_POOL_REMOVE", "destroy"), "true");
}

TEST(ZfsPluginTest, RollbackIsOneShotOnChange)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    ZfsPlugin plugin(fake.backend());
    auto before = buildTree(schema,
        {{"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/"
          "jails/web']/mountpoint",
            "/srv/jails/web"}});
    auto after = buildTree(schema,
        {{"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/"
          "jails/web']/rollback-snapshot",
            "before-upgrade"}});
    ASSERT_TRUE(plugin.apply(after, before).has_value());
    EXPECT_EQ(fake.field("ZFS_POOL_ENSURE", "rollback.0.dataset"),
        "tank/jails/web");
    EXPECT_EQ(fake.field("ZFS_POOL_ENSURE", "rollback.0.snapshot"),
        "before-upgrade");

    // Same value again: no rollback order, no IPC.
    fake.requests.clear();
    ASSERT_TRUE(plugin.apply(after, after).has_value());
    EXPECT_TRUE(fake.requests.empty());
}

TEST(VnetMountedTest, MountedTreeTranslatesToInJailOps)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto tree = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
            {"/stelleri-jail:jails/jail[name='web']/vnet", "new"},
            {"/stelleri-jail:jails/jail[name='web']"
             "/stelleri-vnet:vnet-root/ietf-interfaces:interfaces"
             "/interface[name='epair0b']/ietf-ip:ipv4"
             "/address[ip='10.0.0.2']/prefix-length",
                "24"},
            {"/stelleri-jail:jails/jail[name='web']"
             "/stelleri-vnet:vnet-root/ietf-routing:routing"
             "/control-plane-protocols"
             "/control-plane-protocol[type='ietf-routing:static']"
             "[name='static1']/static-routes"
             "/ietf-ipv4-unicast-routing:ipv4"
             "/route[destination-prefix='0.0.0.0/0']/next-hop"
             "/ietf-ipv4-unicast-routing:next-hop-address",
                "10.0.0.1"}});
    auto mounted = VnetPlugin::mountedConfig(tree);
    ASSERT_TRUE(mounted.has_value()) << mounted.error().message;
    ASSERT_EQ(mounted->count("web"), 1u);
    const auto& config = mounted->at("web");
    ASSERT_EQ(config.interfaces.size(), 1u);
    EXPECT_EQ(config.interfaces[0].name, "epair0b");
    ASSERT_EQ(config.interfaces[0].addresses.size(), 1u);
    EXPECT_EQ(config.interfaces[0].addresses[0].prefixLength, 24);
    ASSERT_EQ(config.routes.size(), 1u);
    ASSERT_TRUE(config.routes[0].gateway.has_value());
}

TEST(VnetMountedTest, MountedAclRejectedByName)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto tree = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
            {"/stelleri-jail:jails/jail[name='web']"
             "/stelleri-vnet:vnet-root"
             "/ietf-access-control-list:acls/acl[name='in']/type",
                "ietf-access-control-list:ipv4-acl-type"}});
    auto mounted = VnetPlugin::mountedConfig(tree);
    ASSERT_FALSE(mounted.has_value());
    EXPECT_NE(mounted.error().message.find("acls"), std::string::npos);
}
