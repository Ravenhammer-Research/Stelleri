#include "core/SchemaContext.hpp"
#include "kernel/Interface.hpp"
#include "kernel/Jail.hpp"
#include "plugins/VnetPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <algorithm>
#include <cstdlib>
#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

using namespace stelleri;

namespace {

bool privileged()
{
    return ::geteuid() == 0;
}

std::optional<libyang::DataNode> build(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = schema.context().newPath(path, value);
        } else {
            root->newPath(path, value, libyang::CreationOptions::Update);
        }
        if (!root) {
            return std::nullopt;
        }
    }
    return root;
}

} // namespace

// Binds to a jail that already exists: stelleri never creates or
// removes jails (sparverius supervises them), and neither does
// this test. The operator/sparverius creates a vnet=new jail and
// names it in STELLERI_TEST_VNET_JAIL; the test loans an epair
// end into it, verifies host absence and in-jail presence, then
// reclaims and destroys the pair. The jail is left running.
TEST(PrivilegedVnet, EpairLoanAndReclaim)
{
    const char* jailName = std::getenv("STELLERI_TEST_VNET_JAIL");
    if (!jailName || !*jailName) {
        jailName = "stelleri_test_vnet";
    }
    auto jail = kernel::findJail(jailName);
    ASSERT_TRUE(jail.has_value()) << jail.error().message;
    ASSERT_TRUE(jail->has_value())
        << "jail " << jailName << " does not exist";
    ASSERT_TRUE((*jail)->vnet) << "jail " << jailName << " has no vnet";

    // Find an epair unit that is not in use.
    std::string pairName;
    for (int unit = 100; unit < 200; ++unit) {
        std::string candidate = std::format("epair{}", std::to_string(unit));
        if (!kernel::Interface::exists(std::format("{}a", candidate))
            && !kernel::Interface::exists(std::format("{}b", candidate))) {
            pairName = candidate;
            break;
        }
    }
    ASSERT_FALSE(pairName.empty()) << "no free epair unit in 100..199";

    SchemaContext schema{ STELLERI_YANG_DIR };
    VnetPlugin plugin;
    const std::string jailBase
        = std::format("/stelleri-vnet:vnet/jail[name='{}']", jailName);
    auto candidate = build(schema, {
        {std::format("{}/enabled", jailBase), "true" },
        { std::format("/stelleri-vnet:vnet/epair-pair[name='{}']/b-jail", pairName),
            jailName },
    });
    ASSERT_TRUE(candidate.has_value());

    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    // a-end stays on the host as the peer; b-end disappears into
    // the jail.
    EXPECT_TRUE(kernel::Interface::exists(std::format("{}a", pairName)));
    EXPECT_FALSE(kernel::Interface::exists(std::format("{}b", pairName)));
    auto inside = kernel::listJailInterfaces((*jail)->jid);
    ASSERT_TRUE(inside.has_value()) << inside.error().message;
    EXPECT_TRUE(std::find(inside->begin(), inside->end(), "lo0")
        != inside->end());
    EXPECT_TRUE(std::find(inside->begin(), inside->end(), std::format("{}b", pairName))
        != inside->end());

    // Removing the pair reclaims the b-end and destroys both ends.
    auto empty = build(schema, {
        {std::format("{}/enabled", jailBase), "true" },
    });
    ASSERT_TRUE(empty.has_value());
    auto removed = plugin.apply(empty, candidate);
    ASSERT_TRUE(removed.has_value()) << removed.error().message;
    EXPECT_FALSE(kernel::Interface::exists(std::format("{}a", pairName)));
    EXPECT_FALSE(kernel::Interface::exists(std::format("{}b", pairName)));
}
