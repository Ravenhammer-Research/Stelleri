#include "core/ModInfo.hpp"
#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

class ModInfoTest : public ::testing::Test {
protected:
    ModInfoTest()
        : schema(STELLERI_YANG_DIR)
    {
    }

    /// Build a data forest from path/value leaves. No XML strings.
    std::optional<libyang::DataNode> build(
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
        if (root) {
            root = root->firstSibling();
            libyang::validateAll(root, libyang::ValidationOptions::NoState);
        }
        return root;
    }

    std::optional<libyang::DataNode> interfaceConfig(const std::string& enabled)
    {
        return build({
            {"/ietf-interfaces:interfaces/interface[name='em0']/type",
                "iana-if-type:ethernetCsmacd"},
            {"/ietf-interfaces:interfaces/interface[name='em0']/enabled", enabled},
        });
    }

    SchemaContext schema;
};

} // namespace

TEST_F(ModInfoTest, CollectXpathAddsModulesAndStoresXpath)
{
    ModInfo info(DatastoreType::Running);
    auto res = info.collectXpath(schema.context(), "/ietf-interfaces:interfaces", DatastoreType::Running);
    ASSERT_TRUE(res.has_value()) << res.error().message;

    ASSERT_TRUE(info.contains("ietf-interfaces"));
    const auto* mod = info.find("ietf-interfaces");
    ASSERT_EQ(mod->xpaths.size(), 1u);
    EXPECT_EQ(mod->xpaths[0].xpath, "/ietf-interfaces:interfaces");
    EXPECT_TRUE(hasState(mod->state, ModInfoState::Req));
}

TEST_F(ModInfoTest, CollectXpathSkipsStateNodesForConventionalDatastore)
{
    // ietf-interfaces statistics are config false.
    ModInfo running(DatastoreType::Running);
    auto res = running.collectXpath(schema.context(),
        "/ietf-interfaces:interfaces/interface/statistics", DatastoreType::Running);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(running.contains("ietf-interfaces"));

    ModInfo operational(DatastoreType::Operational);
    res = operational.collectXpath(schema.context(),
        "/ietf-interfaces:interfaces/interface/statistics", DatastoreType::Operational);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(operational.contains("ietf-interfaces"));
}

TEST_F(ModInfoTest, CollectXpathRejectsInvalidExpression)
{
    ModInfo info(DatastoreType::Running);
    EXPECT_FALSE(info.collectXpath(schema.context(), "///not-xpath", DatastoreType::Running).has_value());
}

TEST_F(ModInfoTest, CollectXpathHonorsSessionChanges)
{
    ModInfo info(DatastoreType::Running);
    auto res = info.collectXpath(schema.context(), "/ietf-interfaces:interfaces", DatastoreType::Running,
        [](const std::string& module) { return module == "ietf-interfaces"; });
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_TRUE(info.contains("ietf-interfaces"));
    // The whole module is needed, so no XPath is stored.
    EXPECT_TRUE(info.find("ietf-interfaces")->xpaths.empty());
}

TEST_F(ModInfoTest, CollectDepsAddsImportsAndInverseImports)
{
    ModInfo info(DatastoreType::Running);
    info.add("ietf-interfaces");
    info.find("ietf-interfaces")->state |= ModInfoState::Req | ModInfoState::Changed;

    auto res = info.collectDeps(schema.context());
    ASSERT_TRUE(res.has_value()) << res.error().message;

    // ietf-ip imports ietf-interfaces, so it is an inverse dependency.
    ASSERT_TRUE(info.contains("ietf-ip"));
    EXPECT_TRUE(hasState(info.find("ietf-ip")->state, ModInfoState::InvDep));
    EXPECT_EQ(info.find("ietf-ip")->permission, ModInfoPermission::Read);
    EXPECT_FALSE(hasState(info.find("ietf-ip")->state, ModInfoState::Changed));
    // iana-if-type also imports ietf-interfaces.
    ASSERT_TRUE(info.contains("iana-if-type"));
    EXPECT_TRUE(hasState(info.find("iana-if-type")->state, ModInfoState::InvDep));
    // ietf-interfaces imports ietf-yang-types: a plain dependency.
    ASSERT_TRUE(info.contains("ietf-yang-types"));
    EXPECT_TRUE(hasState(info.find("ietf-yang-types")->state, ModInfoState::Dep));
    EXPECT_EQ(info.find("ietf-yang-types")->permission, ModInfoPermission::Read);
    // Transitive: ietf-inet-types is imported by the inverse dependency
    // ietf-ip, and ietf-ipv4-unicast-routing imports the inverse dependency
    // ietf-routing.
    ASSERT_TRUE(info.contains("ietf-inet-types"));
    EXPECT_TRUE(hasState(info.find("ietf-inet-types")->state, ModInfoState::Dep));
    ASSERT_TRUE(info.contains("ietf-ipv4-unicast-routing"));
    EXPECT_TRUE(hasState(info.find("ietf-ipv4-unicast-routing")->state, ModInfoState::InvDep));
}

TEST_F(ModInfoTest, CreateDiffsMarksChangedModules)
{
    auto before = interfaceConfig("true");
    ASSERT_TRUE(before.has_value());
auto after = interfaceConfig("false");
    ASSERT_TRUE(after.has_value());

    ModInfo info(DatastoreType::Running);
    info.add("ietf-interfaces");
    info.data() = after;

    auto res = info.createDiffs(before);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_TRUE(info.datastoreDiff().has_value());
    ASSERT_TRUE(info.notifyDiff().has_value());
    auto changed = info.diffAt(schema.context(), "/ietf-interfaces:interfaces");
    ASSERT_TRUE(changed.has_value()) << changed.error().message;
    EXPECT_TRUE(*changed);
    EXPECT_FALSE(info.diffAt(schema.context(), "/no-such-module:thing").has_value());
    EXPECT_TRUE(hasState(info.find("ietf-interfaces")->state, ModInfoState::Changed));

    // The same data produce no diff at all.
    ModInfo same(DatastoreType::Running);
    same.add("ietf-interfaces");
    same.data() = after;
    ASSERT_TRUE(same.createDiffs(after).has_value());
    EXPECT_FALSE(same.notifyDiff().has_value());
    auto unchanged = same.diffAt(schema.context(), "/ietf-interfaces:interfaces");
    ASSERT_TRUE(unchanged.has_value());
    EXPECT_FALSE(*unchanged);
}

TEST_F(ModInfoTest, CollectXpathRejectsMountedSchema)
{
    ModInfo info(DatastoreType::Running);
    auto res = info.collectXpath(schema.context(),
        "/ietf-network-instance:network-instances/network-instance/vrf-root/ietf-routing:routing",
        DatastoreType::Running);
    EXPECT_FALSE(res.has_value());
}

TEST_F(ModInfoTest, ConsolidateMarksOnlyChangedModulesAndPopulatesHandles)
{
    auto before = build({
        {"/ietf-interfaces:interfaces/interface[name='em0']/type",
            "iana-if-type:ethernetCsmacd"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4']/address-family",
            "ietf-ipv4-unicast-routing:ipv4-unicast"},
    });
    ASSERT_TRUE(before.has_value());
    auto after = build({
        {"/ietf-interfaces:interfaces/interface[name='em0']/type",
            "iana-if-type:ethernetCsmacd"},
        {"/ietf-interfaces:interfaces/interface[name='em0']/description", "uplink"},
        {"/ietf-interfaces:interfaces/interface[name='em0']/ietf-ip:ipv4" "/address[ip='192.0.2.1']/prefix-length",
            "24"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4']/address-family",
            "ietf-ipv4-unicast-routing:ipv4-unicast"},
    });
    ASSERT_TRUE(after.has_value());

    ModInfo info(DatastoreType::Running);
    info.add("ietf-routing");
    info.data() = after;
    ASSERT_TRUE(info.createDiffs(before).has_value());
    ASSERT_TRUE(info.consolidate(schema.context()).has_value());

    const auto* interfaces = info.find("ietf-interfaces");
    ASSERT_NE(interfaces, nullptr);
    EXPECT_TRUE(hasState(interfaces->state, ModInfoState::Req));
    EXPECT_TRUE(hasState(interfaces->state, ModInfoState::Changed));
    EXPECT_TRUE(hasState(interfaces->state, ModInfoState::Data));
    EXPECT_EQ(interfaces->permission, ModInfoPermission::Write);
    ASSERT_TRUE(interfaces->data.has_value());
    EXPECT_TRUE(interfaces->data->findPath(
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());

    // The augmenting module gets a handle with its ancestor chain.
    const auto* ip = info.find("ietf-ip");
    ASSERT_NE(ip, nullptr);
    EXPECT_TRUE(hasState(ip->state, ModInfoState::Changed));
    EXPECT_TRUE(hasState(ip->state, ModInfoState::Data));
    EXPECT_EQ(ip->permission, ModInfoPermission::Write);
    ASSERT_TRUE(ip->data.has_value());
    EXPECT_TRUE(ip->data->findPath(
        "/ietf-interfaces:interfaces/interface[name='em0']/ietf-ip:ipv4").has_value());

    // Collected earlier but unchanged: not marked changed, read-only, and
    // its handle still holds its data.
    const auto* routing = info.find("ietf-routing");
    ASSERT_NE(routing, nullptr);
    EXPECT_FALSE(hasState(routing->state, ModInfoState::Changed));
    EXPECT_NE(routing->permission, ModInfoPermission::Write);
    EXPECT_TRUE(routing->data.has_value());
}

