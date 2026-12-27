#include "core/SchemaContext.hpp"
#include "kernel/Interface.hpp"
#include "kernel/Jail.hpp"
#include "plugins/VnetPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <algorithm>
#include <cstdlib>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

using namespace stelleri;

namespace {

bool privileged()
{
    return std::getenv("STELLERI_PRIVILEGED_TESTS") && ::geteuid() == 0;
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
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    const char* jailName = std::getenv("STELLERI_TEST_VNET_JAIL");
    if (!jailName || !*jailName) {
        GTEST_SKIP() << "set STELLERI_TEST_VNET_JAIL to an existing "
                        "vnet=new jail (created by sparverius, not "
                        "by this test)";
    }
    auto jail = kernel::findJail(jailName);
    ASSERT_TRUE(jail.has_value()) << jail.error().message;
    ASSERT_TRUE(jail->has_value())
        << "jail " << jailName << " does not exist";
    ASSERT_TRUE((*jail)->vnet) << "jail " << jailName << " has no vnet";

    // Find an epair unit that is not in use.
    std::string pairName;
    for (int unit = 100; unit < 200; ++unit) {
        std::string candidate = "epair" + std::to_string(unit);
        if (!kernel::Interface::exists(candidate + "a")
            && !kernel::Interface::exists(candidate + "b")) {
            pairName = candidate;
            break;
        }
    }
    ASSERT_FALSE(pairName.empty()) << "no free epair unit in 100..199";

    SchemaContext schema{ STELLERI_YANG_DIR };
    VnetPlugin plugin;
    const std::string jailBase
        = "/stelleri-vnet:vnet/jail[name='" + std::string(jailName) + "']";
    auto candidate = build(schema, {
        { jailBase + "/enabled", "true" },
        { "/stelleri-vnet:vnet/epair-pair[name='" + pairName + "']/b-jail",
            jailName },
    });
    ASSERT_TRUE(candidate.has_value());

    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    // a-end stays on the host as the peer; b-end disappears into
    // the jail.
    EXPECT_TRUE(kernel::Interface::exists(pairName + "a"));
    EXPECT_FALSE(kernel::Interface::exists(pairName + "b"));
    auto inside = kernel::listJailInterfaces((*jail)->jid);
    ASSERT_TRUE(inside.has_value()) << inside.error().message;
    EXPECT_TRUE(std::find(inside->begin(), inside->end(), "lo0")
        != inside->end());
    EXPECT_TRUE(std::find(inside->begin(), inside->end(), pairName + "b")
        != inside->end());

    // Removing the pair reclaims the b-end and destroys both ends.
    auto empty = build(schema, {
        { jailBase + "/enabled", "true" },
    });
    ASSERT_TRUE(empty.has_value());
    auto removed = plugin.apply(empty, candidate);
    ASSERT_TRUE(removed.has_value()) << removed.error().message;
    EXPECT_FALSE(kernel::Interface::exists(pairName + "a"));
    EXPECT_FALSE(kernel::Interface::exists(pairName + "b"));
}
