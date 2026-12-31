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

TEST(ZfsClient, ZfsEditExpandsToLeafEdits)
{
    client::ZfsPoolEdit pool;
    pool.name = "tank";
    pool.fields = {{"dataset[name='tank/jails/web']/mountpoint",
        "/srv/jails/web"}};
    pool.removeFields = {"snapshot[name='tank/jails/web@old']"};
    auto zfsLeaves = client::zfsLeafEdits({pool});
    ASSERT_TRUE(zfsLeaves.has_value()) << zfsLeaves.error().message;
    EXPECT_TRUE(hasLeaf(*zfsLeaves,
        "/stelleri-zfs:zfs/pool[name='tank']" "/dataset[name='tank/jails/web']/mountpoint",
        "/srv/jails/web"));
    EXPECT_TRUE(hasLeaf(*zfsLeaves,
        "/stelleri-zfs:zfs/pool[name='tank']" "/snapshot[name='tank/jails/web@old']",
        std::nullopt, "delete"));
}

TEST(ZfsClient, ParseOperationalTree)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    std::optional<libyang::DataNode> root;
    const std::vector<std::pair<std::string, std::string>> leaves = {
        {"/stelleri-zfs:zfs/pool[name='tank']/state/supervisor",
            "imported"},
        {"/stelleri-zfs:zfs/pool[name='tank']/state/health", "online"},
        {"/stelleri-zfs:zfs/pool[name='tank']" "/dataset[name='tank/jails/web']/mountpoint",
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

    auto pools = client::parseZfsPools(*root);
    ASSERT_EQ(pools.size(), 1u);
    EXPECT_EQ(pools[0].health, "online");
    ASSERT_EQ(pools[0].datasets.size(), 1u);
    EXPECT_EQ(pools[0].datasets[0].mountpoint, "/srv/jails/web");
}
