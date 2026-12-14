#include "core/Datastore.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Collection.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <unistd.h>

#include <array>
#include <filesystem>
#include <stdexcept>
#include <optional>
#include <string>
#include <vector>

using namespace netrepo;

namespace {

class RecordingPlugin : public Plugin {
public:
    std::string name() const override { return "recording"; }
    std::vector<std::string> roots() const override { return {"/ietf-interfaces:interfaces"}; }

    Result<> apply(const std::optional<libyang::DataNode>& candidate,
        const std::optional<libyang::DataNode>& previous) override
    {
        ++applied;
        lastCandidate = candidate ? candidate->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings) : std::nullopt;
        if (failApply && candidate && candidate->findPath("/ietf-interfaces:interfaces")) {
            return fail("injected failure");
        }
        if (previous && previous->findPath("/ietf-interfaces:interfaces")) {
            ++rollbacks;
        }
        return {};
    }

    Result<> provideOperational(std::optional<libyang::DataNode>& root, libyang::Context&) override
    {
        if (!root) {
            return {};
        }
        auto interfaces = root->findPath("/ietf-interfaces:interfaces");
        if (!interfaces) {
            return {};
        }
        for (auto iface : interfaces->immediateChildren()) {
            if (iface.schema().name() == "interface" && !iface.findPath("ietf-interfaces:oper-status")) {
                iface.newPath("ietf-interfaces:oper-status", "up");
            }
        }
        return {};
    }

    int applied = 0;
    int rollbacks = 0;
    bool failApply = false;
    std::optional<std::string> lastCandidate;
};

constexpr auto kInterfaceEdit = R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>em0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
    <enabled>true</enabled>
    <description>uplink</description>
  </interface>
</interfaces>
)";

class DatastoreTest : public ::testing::Test {
protected:
    DatastoreTest()
        : schema(NETREPO_YANG_DIR)
        , pluginList{&plugin}
        , startupPath(std::filesystem::temp_directory_path() / ("netrepo-test-" + std::to_string(::getpid()) + ".json"))
        , operationalPath(std::filesystem::temp_directory_path()
              / ("netrepo-test-" + std::to_string(::getpid()) + "-operational.json"))
        , datastore(schema, pluginList, startupPath, false, operationalPath)
    {
        std::filesystem::remove(startupPath);
        std::filesystem::remove_all(operationalPath);
        auto res = datastore.loadStartup();
        if (!res) {
            throw std::runtime_error(res.error().message);
        }
    }

    ~DatastoreTest() override
    {
        std::filesystem::remove(startupPath);
        std::filesystem::remove_all(operationalPath);
    }

    SchemaContext schema;
    RecordingPlugin plugin;
    std::array<Plugin*, 1> pluginList;
    std::filesystem::path startupPath;
    std::filesystem::path operationalPath;
    Datastore datastore;
};

TEST_F(DatastoreTest, SchemaLoadsBundledModules)
{
    EXPECT_GE(schema.loadedModules().size(), 10u);
}

TEST_F(DatastoreTest, MergeEditCreatesCandidate)
{
    auto res = datastore.editConfig(1, kInterfaceEdit);
    ASSERT_TRUE(res.has_value()) << res.error().message;

    auto node = datastore.getConfig(DatastoreType::Candidate, "/ietf-interfaces:interfaces/interface[name='em0']");
    ASSERT_TRUE(node.has_value());

    const auto json = node->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings).value_or("");
    EXPECT_NE(json.find("\"em0\""), std::string::npos);
    EXPECT_NE(json.find("uplink"), std::string::npos);
}

TEST_F(DatastoreTest, CommitAppliesPluginAndUpdatesRunning)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    auto res = datastore.commit(1);
    ASSERT_TRUE(res.has_value()) << res.error().message;

    EXPECT_EQ(plugin.applied, 1);
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
}

TEST_F(DatastoreTest, FailedCommitKeepsRunning)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    plugin.failApply = true;
    auto res = datastore.commit(1);
    EXPECT_FALSE(res.has_value());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Candidate, "/ietf-interfaces:interfaces").has_value());
    // The failing plugin is rolled back as well as any earlier ones.
    EXPECT_EQ(plugin.rollbacks, 1);
}

TEST_F(DatastoreTest, DeleteEditRemovesNode)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    const auto deleteEdit = R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" nc:operation="delete">
    <name>em0</name>
  </interface>
</interfaces>
)";
    auto res = datastore.editConfig(1, deleteEdit);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Candidate, "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, OperationalDataIsMerged)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());

    auto data = datastore.getData("/ietf-interfaces:interfaces/interface[name='em0']");
    ASSERT_TRUE(data.has_value()) << data.error().message;
    ASSERT_TRUE(data->has_value());
    const auto json = (*data)->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings).value_or("");
    EXPECT_NE(json.find("oper-status"), std::string::npos);
    EXPECT_NE(json.find("\"up\""), std::string::npos);
}

TEST_F(DatastoreTest, CommitPersistsStartupWhenEnabled)
{
    Datastore persistent(schema, pluginList, startupPath, true, operationalPath);
    ASSERT_TRUE(persistent.loadStartup().has_value());
    ASSERT_TRUE(persistent.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(persistent.commit(1).has_value());

    Datastore reloaded(schema, pluginList, startupPath, false, operationalPath);
    ASSERT_TRUE(reloaded.loadStartup().has_value());
    EXPECT_TRUE(reloaded.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
}

TEST_F(DatastoreTest, ConfirmedCommitRollsBackOnTimeout)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 0; // expire before the next tick
    ASSERT_TRUE(datastore.commit(1, options).has_value());
    EXPECT_TRUE(datastore.hasPendingConfirmedCommit());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());

    auto ticked = datastore.tick();
    ASSERT_TRUE(ticked.has_value()) << ticked.error().message;
    EXPECT_TRUE(*ticked);

    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
    EXPECT_EQ(plugin.applied, 2); // initial apply + rollback reconcile
}

TEST_F(DatastoreTest, PlainCommitConfirmsPendingCommit)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 600;
    ASSERT_TRUE(datastore.commit(1, options).has_value());

    ASSERT_TRUE(datastore.commit(1).has_value());
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());

    auto ticked = datastore.tick();
    ASSERT_TRUE(ticked.has_value());
    EXPECT_FALSE(*ticked);
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
}

TEST_F(DatastoreTest, PersistentConfirmedCommitRequiresPersistId)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 600;
    options.persist = "token";
    ASSERT_TRUE(datastore.commit(1, options).has_value());

    EXPECT_FALSE(datastore.commit(1).has_value());

    CommitOptions wrong;
    wrong.persistId = "wrong";
    EXPECT_FALSE(datastore.commit(1, wrong).has_value());

    CommitOptions confirm;
    confirm.persistId = "token";
    EXPECT_TRUE(datastore.commit(1, confirm).has_value());
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
}

TEST_F(DatastoreTest, CancelCommitRollsBack)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 600;
    ASSERT_TRUE(datastore.commit(1, options).has_value());

    ASSERT_TRUE(datastore.cancelCommit(1).has_value());
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
}

TEST_F(DatastoreTest, SessionCloseDropsNonPersistentCommit)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 600;
    ASSERT_TRUE(datastore.commit(1, options).has_value());

    ASSERT_TRUE(datastore.sessionClosed(1).has_value());
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
}

TEST_F(DatastoreTest, OperationalDataRoundTrip)
{
    const std::string xml = R"(<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm"><denied-operations>7</denied-operations></nacm>)";
    ASSERT_TRUE(datastore.editData(1, xml).has_value());

    auto operational = datastore.getOperational("/ietf-netconf-acm:nacm/denied-operations");
    ASSERT_TRUE(operational.has_value()) << operational.error().message;
    ASSERT_TRUE(operational->has_value());
    auto operationalLeaf = (*operational)->findPath("ietf-netconf-acm:denied-operations");
    ASSERT_TRUE(operationalLeaf.has_value());
    EXPECT_EQ(operationalLeaf->asTerm().valueStr(), "7");

    // The legacy <get> view merges operational data.
    auto merged = datastore.getData("/ietf-netconf-acm:nacm/denied-operations");
    ASSERT_TRUE(merged.has_value()) << merged.error().message;
    ASSERT_TRUE(merged->has_value());
    auto mergedLeaf = (*merged)->findPath("ietf-netconf-acm:denied-operations");
    ASSERT_TRUE(mergedLeaf.has_value());
    EXPECT_EQ(mergedLeaf->asTerm().valueStr(), "7");

    // ... but it is not configuration.
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm/denied-operations").has_value());
}

TEST_F(DatastoreTest, OperationalDataPersists)
{
    const std::string xml = R"(<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm"><denied-operations>9</denied-operations></nacm>)";
    ASSERT_TRUE(datastore.editData(1, xml).has_value());
    ASSERT_TRUE(std::filesystem::exists(operationalPath));

    Datastore reloaded(schema, pluginList, startupPath, false, operationalPath);
    ASSERT_TRUE(reloaded.loadOperational().has_value());
    auto operational = reloaded.getOperational("/ietf-netconf-acm:nacm/denied-operations");
    ASSERT_TRUE(operational.has_value()) << operational.error().message;
    ASSERT_TRUE(operational->has_value());
    auto leaf = (*operational)->findPath("ietf-netconf-acm:denied-operations");
    ASSERT_TRUE(leaf.has_value());
    EXPECT_EQ(leaf->asTerm().valueStr(), "9");
}

TEST_F(DatastoreTest, LocksAreExclusive)
{
    ASSERT_TRUE(datastore.lock(1, DatastoreType::Candidate).has_value());
    EXPECT_FALSE(datastore.lock(2, DatastoreType::Candidate).has_value());
    EXPECT_TRUE(datastore.unlock(1, DatastoreType::Candidate).has_value());
    EXPECT_TRUE(datastore.lock(2, DatastoreType::Candidate).has_value());
}

TEST_F(DatastoreTest, EditRejectedWhenLockedByAnotherSession)
{
    ASSERT_TRUE(datastore.lock(1, DatastoreType::Candidate).has_value());
    EXPECT_FALSE(datastore.editConfig(2, kInterfaceEdit).has_value());
}

} // namespace
