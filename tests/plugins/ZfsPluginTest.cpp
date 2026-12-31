#include "core/SchemaContext.hpp"
#include "plugins/JailPlugin.hpp"
#include "plugins/VmPlugin.hpp"
#include "plugins/VnetPlugin.hpp"
#include "plugins/ZfsPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <format>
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
            {"/stelleri-zfs:zfs/pool[name='tank']/vdev[name='data']" "/device",
                "ada0"},
            {"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/" "jails/web']/mountpoint",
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
            {"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/" "jails/web']/mountpoint",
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
        {{"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/" "jails/web']/mountpoint",
            "/srv/jails/web"}});
    auto after = buildTree(schema,
        {{"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/" "jails/web']/rollback-snapshot",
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

