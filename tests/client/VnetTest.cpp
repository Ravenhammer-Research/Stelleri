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
        if (!root) {
            return std::nullopt;
        }
    }
    return root;
}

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

TEST(VnetClient, JailBindingEditExpandsToLeafEdits)
{
    client::VnetJailEdit edit;
    edit.name = "web";
    edit.enabled = true;
    edit.interfaces = { "igb1" };
    auto leaves = client::vnetLeafEdits({ edit }, {});
    ASSERT_TRUE(leaves.has_value()) << leaves.error().message;
    // Creating a binding is name + enabled + assignment; no jail
    // lifecycle leaf exists to set.
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-vnet:vnet/jail[name='web']/name", "web"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-vnet:vnet/jail[name='web']/enabled", "true"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-vnet:vnet/jail[name='web']/interfaces", "igb1"));
}

TEST(VnetClient, UnassignAndRemoveBinding)
{
    client::VnetJailEdit unassign;
    unassign.name = "web";
    unassign.removeInterfaces = { "igb1" };
    client::VnetJailEdit remove;
    remove.name = "old";
    remove.remove = true;
    auto leaves = client::vnetLeafEdits({ unassign, remove }, {});
    ASSERT_TRUE(leaves.has_value()) << leaves.error().message;
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-vnet:vnet/jail[name='web']/interfaces", "igb1",
        "delete"));
    EXPECT_TRUE(hasLeaf(*leaves, "/stelleri-vnet:vnet/jail[name='old']",
        std::nullopt, "delete"));
}

TEST(VnetClient, EpairPairWithBJailEnsuresBinding)
{
    client::EpairPairEdit edit;
    edit.name = "epair0";
    edit.bJail = "web";
    auto leaves = client::vnetLeafEdits({}, { edit });
    ASSERT_TRUE(leaves.has_value()) << leaves.error().message;
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-vnet:vnet/epair-pair[name='epair0']/name", "epair0"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-vnet:vnet/epair-pair[name='epair0']/b-jail", "web"));
    // The referenced binding entry is ensured in the same batch, so
    // pair + binding can be created together in either order.
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-vnet:vnet/jail[name='web']/name", "web"));
}

TEST(VnetClient, EpairRemoveFieldAndRemovePair)
{
    client::EpairPairEdit reclaim;
    reclaim.name = "epair0";
    reclaim.removeFields = { "b-jail" };
    client::EpairPairEdit remove;
    remove.name = "epair1";
    remove.remove = true;
    auto leaves = client::vnetLeafEdits({}, { reclaim, remove });
    ASSERT_TRUE(leaves.has_value()) << leaves.error().message;
    // No value: the placeholder comes from the running config.
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-vnet:vnet/epair-pair[name='epair0']/b-jail",
        std::nullopt, "delete"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-vnet:vnet/epair-pair[name='epair1']", std::nullopt,
        "delete"));
}

TEST(VnetClient, InvalidEditsRejected)
{
    client::VnetJailEdit badJail;
    badJail.name = "parent.child";
    EXPECT_FALSE(client::vnetLeafEdits({ badJail }, {}).has_value());

    client::EpairPairEdit badPair;
    badPair.name = "epair0a"; // an end, not a pair
    EXPECT_FALSE(client::vnetLeafEdits({}, { badPair }).has_value());

    client::EpairPairEdit badField;
    badField.name = "epair0";
    badField.removeFields = { "hostname" };
    EXPECT_FALSE(client::vnetLeafEdits({}, { badField }).has_value());
}

TEST(VnetClient, ParseOperationalJailsAndPairs)
{
    SchemaContext schema{ STELLERI_YANG_DIR };
    auto root = buildTree(schema, {
        { "/stelleri-vnet:vnet/jail[name='web']/enabled", "true" },
        { "/stelleri-vnet:vnet/jail[name='web']/interfaces", "igb1" },
        { "/stelleri-vnet:vnet/jail[name='web']/jail-state/jid", "7" },
        { "/stelleri-vnet:vnet/jail[name='web']/jail-state/vnet", "true" },
        { "/stelleri-vnet:vnet/jail[name='web']/jail-state/persist",
            "true" },
        { "/stelleri-vnet:vnet/jail[name='web']/jail-state/path",
            "/jails/web" },
        { "/stelleri-vnet:vnet/jail[name='web']/jail-state/hostname",
            "web.example" },
        { "/stelleri-vnet:vnet/jail[name='web']/jail-state/"
          "interfaces-present",
            "lo0" },
        { "/stelleri-vnet:vnet/jail[name='web']/jail-state/"
          "interfaces-present",
            "igb1" },
        { "/stelleri-vnet:vnet/jail[name='web']/jail-state/"
          "assigned-interface[name='igb1']/location",
            "jail" },
        { "/stelleri-vnet:vnet/jail[name='ghost']/enabled", "true" },
        { "/stelleri-vnet:vnet/epair-pair[name='epair0']/b-jail", "web" },
        { "/stelleri-vnet:vnet/epair-pair[name='epair0']/pair-state/"
          "a-interface",
            "epair0a" },
        { "/stelleri-vnet:vnet/epair-pair[name='epair0']/pair-state/"
          "b-interface",
            "epair0b" },
        { "/stelleri-vnet:vnet/epair-pair[name='epair0']/pair-state/"
          "a-location",
            "host" },
        { "/stelleri-vnet:vnet/epair-pair[name='epair0']/pair-state/"
          "b-location",
            "jail" },
    });
    ASSERT_TRUE(root.has_value());

    auto jails = client::parseVnetJails(*root);
    ASSERT_EQ(jails.size(), 2u);
    const client::VnetJail* web = nullptr;
    const client::VnetJail* ghost = nullptr;
    for (const auto& jail : jails) {
        if (jail.name == "web") {
            web = &jail;
        } else if (jail.name == "ghost") {
            ghost = &jail;
        }
    }
    ASSERT_NE(web, nullptr);
    EXPECT_TRUE(web->enabled);
    EXPECT_EQ(web->interfaces, (std::vector<std::string>{ "igb1" }));
    EXPECT_TRUE(web->present);
    ASSERT_TRUE(web->jid.has_value());
    EXPECT_EQ(*web->jid, 7);
    EXPECT_TRUE(web->vnet);
    EXPECT_TRUE(web->persist);
    EXPECT_EQ(web->path, "/jails/web");
    EXPECT_EQ(web->hostname, "web.example");
    EXPECT_EQ(web->interfacesPresent,
        (std::vector<std::string>{ "lo0", "igb1" }));
    ASSERT_EQ(web->assigned.size(), 1u);
    EXPECT_EQ(web->assigned[0].name, "igb1");
    EXPECT_EQ(web->assigned[0].location, "jail");

    // A binding naming a jail that does not exist: present=false,
    // no invented state.
    ASSERT_NE(ghost, nullptr);
    EXPECT_FALSE(ghost->present);
    EXPECT_FALSE(ghost->jid.has_value());

    auto pairs = client::parseEpairPairs(*root);
    ASSERT_EQ(pairs.size(), 1u);
    EXPECT_EQ(pairs[0].name, "epair0");
    EXPECT_EQ(pairs[0].aInterface, "epair0a");
    EXPECT_EQ(pairs[0].bInterface, "epair0b");
    EXPECT_EQ(pairs[0].aJail, "");
    EXPECT_EQ(pairs[0].bJail, "web");
    EXPECT_EQ(pairs[0].aLocation, "host");
    EXPECT_EQ(pairs[0].bLocation, "jail");
}
