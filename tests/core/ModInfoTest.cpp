#include "core/ModInfo.hpp"
#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

using namespace stelleri;

namespace {

class ModInfoTest : public ::testing::Test {
protected:
    ModInfoTest()
        : schema(STELLERI_YANG_DIR)
    {
    }

    std::optional<libyang::DataNode> parse(const std::string& xml)
    {
        auto parsed = schema.context().parseData(xml,
            libyang::DataFormat::XML,
            libyang::ParseOptions::Strict,
            libyang::ValidationOptions::NoState);
        EXPECT_TRUE(parsed.has_value());
        return parsed;
    }

    SchemaContext schema;
};

constexpr auto kInterfaceConfig = R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>em0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
    <enabled>true</enabled>
  </interface>
</interfaces>)";

} // namespace

TEST_F(ModInfoTest, CollectEditAddsOwnerModule)
{
    auto edit = parse(kInterfaceConfig);
    ASSERT_TRUE(edit.has_value());

    ModInfo info(DatastoreType::Candidate);
    auto res = info.collectEdit(*edit);
    ASSERT_TRUE(res.has_value()) << res.error().message;

    ASSERT_TRUE(info.contains("ietf-interfaces"));
    EXPECT_TRUE(hasState(info.find("ietf-interfaces")->state, ModInfoState::Req));
    EXPECT_EQ(info.datastore(), DatastoreType::Candidate);
}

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

    // ietf-ip imports ietf-interfaces, so it depends on the changed module.
    ASSERT_TRUE(info.contains("ietf-ip"));
    // iana-if-type is imported by ietf-interfaces.
    ASSERT_TRUE(info.contains("iana-if-type"));
}

TEST_F(ModInfoTest, CreateDiffsMarksChangedModules)
{
    auto before = parse(kInterfaceConfig);
    ASSERT_TRUE(before.has_value());
    auto after = parse(R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>em0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
    <enabled>false</enabled>
  </interface>
</interfaces>)");
    ASSERT_TRUE(after.has_value());

    ModInfo info(DatastoreType::Running);
    info.add("ietf-interfaces");
    info.data() = after;

    auto res = info.createDiffs(before);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_TRUE(info.datastoreDiff().has_value());
    ASSERT_TRUE(info.notifyDiff().has_value());
    EXPECT_TRUE(info.diffAt("/ietf-interfaces:interfaces"));
    EXPECT_TRUE(hasState(info.find("ietf-interfaces")->state, ModInfoState::Changed));

    // The same data produce no diff at all.
    ModInfo same(DatastoreType::Running);
    same.add("ietf-interfaces");
    same.data() = after;
    ASSERT_TRUE(same.createDiffs(after).has_value());
    EXPECT_FALSE(same.datastoreDiff().has_value());
    EXPECT_FALSE(same.diffAt("/ietf-interfaces:interfaces"));
}
