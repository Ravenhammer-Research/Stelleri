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

TEST(VmPluginTest, EnsureAndZvolTypeCheck)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    VmPlugin plugin(fake.backend());
    auto candidate = buildTree(schema,
        {{"/stelleri-vm:virtual-machines/virtual-machine[name='web']" "/memory-mib",
             "4096"},
            {"/stelleri-vm:virtual-machines/virtual-machine[name='web']" "/disk[name='root']/source",
                "zvol"},
            {"/stelleri-vm:virtual-machines/virtual-machine[name='web']" "/disk[name='root']/dataset",
                "tank/vm/web-disk0"},
            {"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/vm/" "web-disk0']/type",
                "volume"}});
    ASSERT_TRUE(plugin.apply(candidate, std::nullopt).has_value());
    EXPECT_EQ(fake.verbs(), std::vector<std::string>{"VM_ENSURE"});
    EXPECT_EQ(fake.field("VM_ENSURE", "disk.0.dataset"),
        "tank/vm/web-disk0");

    // Same VM, dataset now a filesystem: rejected before IPC.
    auto bad = buildTree(schema,
        {{"/stelleri-vm:virtual-machines/virtual-machine[name='web']" "/memory-mib",
             "4096"},
            {"/stelleri-vm:virtual-machines/virtual-machine[name='web']" "/disk[name='root']/source",
                "zvol"},
            {"/stelleri-vm:virtual-machines/virtual-machine[name='web']" "/disk[name='root']/dataset",
                "tank/vm/web-disk0"},
            {"/stelleri-zfs:zfs/pool[name='tank']/dataset[name='tank/vm/" "web-disk0']/type",
                "filesystem"}});
    fake.requests.clear();
    EXPECT_FALSE(plugin.apply(bad, std::nullopt).has_value());
    EXPECT_TRUE(fake.requests.empty());
}

