#include "core/Datastore.hpp"
#include "core/Nacm.hpp"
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

using namespace stelleri;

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
        : schema(STELLERI_YANG_DIR)
        , pluginList{&plugin}
        , startupPath(std::filesystem::temp_directory_path() / ("stelleri-test-" + std::to_string(::getpid()) + ".json"))
        , operationalPath(std::filesystem::temp_directory_path()
              / ("stelleri-test-" + std::to_string(::getpid()) + "-operational.json"))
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
    // Running still holds only the loopback baseline, not the failed edit.
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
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

TEST_F(DatastoreTest, DeleteKeyLeafRemovesListEntry)
{
    auto& ctx = schema.context();
    auto create = ctx.newPath("/ietf-interfaces:interfaces/interface[name='em0']/type",
        "iana-if-type:ethernetCsmacd");
    ASSERT_TRUE(datastore.editConfig(1, create).has_value());

    auto del = ctx.newPath("/ietf-interfaces:interfaces/interface[name='em0']/name", "em0");
    auto nc = ctx.getModuleImplemented("ietf-netconf");
    ASSERT_TRUE(nc.has_value());
    del.newMeta(*nc, "operation", "delete");

    auto res = datastore.editConfig(1, del);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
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

TEST_F(DatastoreTest, LoadStartupAppliesPlugins)
{
    Datastore persistent(schema, pluginList, startupPath, true, operationalPath);
    ASSERT_TRUE(persistent.loadStartup().has_value());
    ASSERT_TRUE(persistent.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(persistent.commit(1).has_value());

    const int appliedBefore = plugin.applied;
    Datastore reloaded(schema, pluginList, startupPath, false, operationalPath);
    ASSERT_TRUE(reloaded.loadStartup().has_value());
    EXPECT_GT(plugin.applied, appliedBefore);
}

TEST_F(DatastoreTest, PersistedImplicitDefaultsStayImplicit)
{
    Datastore persistent(schema, pluginList, startupPath, true, operationalPath);
    ASSERT_TRUE(persistent.loadStartup().has_value());
    ASSERT_TRUE(persistent.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(persistent.commit(1).has_value());

    Datastore reloaded(schema, pluginList, startupPath, false, operationalPath);
    ASSERT_TRUE(reloaded.loadStartup().has_value());

    // Validation adds the NACM defaults to the tree; they must not be stored
    // as explicit configuration or NACM would become enforcing on reload.
    auto nacm = reloaded.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    ASSERT_TRUE(nacm.has_value());
    EXPECT_FALSE(Nacm::isConfigured(*nacm));

    // Explicit configuration in the same tree is still persisted.
    EXPECT_TRUE(reloaded.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, PersistedExplicitDefaultValueStaysExplicit)
{
    Datastore persistent(schema, pluginList, startupPath, true, operationalPath);
    ASSERT_TRUE(persistent.loadStartup().has_value());
    const auto nacmEdit = R"(
<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <write-default>deny</write-default>
</nacm>
)";
    ASSERT_TRUE(persistent.editConfig(1, nacmEdit).has_value());
    ASSERT_TRUE(persistent.commit(1).has_value());

    Datastore reloaded(schema, pluginList, startupPath, false, operationalPath);
    ASSERT_TRUE(reloaded.loadStartup().has_value());
    auto nacm = reloaded.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    ASSERT_TRUE(nacm.has_value());
    EXPECT_TRUE(Nacm::isConfigured(*nacm));
}

TEST_F(DatastoreTest, LldpGlobalConfigEdit)
{
    auto ctx = schema.context();
    std::optional<libyang::DataNode> root = ctx.newPath("/openconfig-lldp:lldp/config/enabled", "false");
    ASSERT_TRUE(root.has_value());
    root->newPath("/openconfig-lldp:lldp/config/system-name", "lab1");
    root->newPath("/openconfig-lldp:lldp/config/hello-timer", "10");
    const auto edit = root->printStr(libyang::DataFormat::XML,
        libyang::PrintFlags::Siblings).value_or("");
    auto res = datastore.editConfig(1, edit);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Candidate, "/openconfig-lldp:lldp").has_value());
}

TEST_F(DatastoreTest, LldpInterfaceConfigEdit)
{
    // The OpenConfig LLDP interface name is a leafref into the
    // openconfig-interfaces list, so the target entry is configured
    // alongside it for the edit to validate.
    auto ctx = schema.context();
    std::optional<libyang::DataNode> root = ctx.newPath(
        "/openconfig-lldp:lldp/interfaces/interface[name='swp0']/config/name", "swp0");
    ASSERT_TRUE(root.has_value());
    root->newPath("/openconfig-lldp:lldp/interfaces/interface[name='swp0']/config/enabled",
        "false");
    std::optional<libyang::DataNode> ocRoot = ctx.newPath(
        "/openconfig-interfaces:interfaces/interface[name='swp0']/config/name", "swp0");
    ocRoot->newPath("/openconfig-interfaces:interfaces/interface[name='swp0']/config/type",
        "iana-if-type:ethernetCsmacd");
    const auto edit = root->printStr(libyang::DataFormat::XML,
            libyang::PrintFlags::Siblings).value_or("")
        + ocRoot->printStr(libyang::DataFormat::XML, libyang::PrintFlags::Siblings).value_or("");
    auto res = datastore.editConfig(1, edit);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Candidate, "/openconfig-lldp:lldp").has_value());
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
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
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
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, ConfirmedCommitRejectsOtherSession)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 600;
    ASSERT_TRUE(datastore.commit(1, options).has_value());

    EXPECT_FALSE(datastore.cancelCommit(2).has_value());
    EXPECT_TRUE(datastore.hasPendingConfirmedCommit());

    CommitOptions confirm;
    EXPECT_FALSE(datastore.commit(2, confirm).has_value());
    EXPECT_TRUE(datastore.hasPendingConfirmedCommit());

    EXPECT_TRUE(datastore.commit(1, confirm).has_value());
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());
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
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, SessionCloseReleasesLocks)
{
    ASSERT_TRUE(datastore.lock(1, DatastoreType::Candidate).has_value());
    ASSERT_TRUE(datastore.lock(1, DatastoreType::Running).has_value());
    ASSERT_TRUE(datastore.lock(1, DatastoreType::Startup).has_value());
    ASSERT_TRUE(datastore.lock(1, DatastoreType::Operational).has_value());

    ASSERT_TRUE(datastore.sessionClosed(1).has_value());

    EXPECT_FALSE(datastore.lockOwner(DatastoreType::Candidate).has_value());
    EXPECT_FALSE(datastore.lockOwner(DatastoreType::Running).has_value());
    EXPECT_FALSE(datastore.lockOwner(DatastoreType::Startup).has_value());
    EXPECT_FALSE(datastore.lockOwner(DatastoreType::Operational).has_value());

    // A different session's lock must not be released.
    ASSERT_TRUE(datastore.lock(2, DatastoreType::Candidate).has_value());
    ASSERT_TRUE(datastore.sessionClosed(1).has_value());
    EXPECT_EQ(datastore.lockOwner(DatastoreType::Candidate), SessionId{2});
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

TEST_F(DatastoreTest, ChangeSubscriberReceivesChangeAndDone)
{
    std::vector<std::pair<ChangeEvent, bool>> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running, std::nullopt, 0, {},
        [&events](ChangeEvent event, const ModInfo& info) -> Result<> {
            events.emplace_back(event, info.notifyDiff().has_value());
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());

    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0].first, ChangeEvent::Change);
    EXPECT_TRUE(events[0].second);
    EXPECT_EQ(events[1].first, ChangeEvent::Done);
    EXPECT_TRUE(events[1].second);

    EXPECT_TRUE(datastore.unsubscribeModuleChange(*id).has_value());
    EXPECT_FALSE(datastore.unsubscribeModuleChange(*id).has_value());
}

TEST_F(DatastoreTest, ChangeSubscriberCanVetoCommit)
{
    std::vector<ChangeEvent> vetoing;
    std::vector<ChangeEvent> first;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running, std::nullopt, 10, {},
        [&first](ChangeEvent event, const ModInfo&) -> Result<> {
            first.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;
    auto second = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running, std::nullopt, 0, {},
        [&vetoing](ChangeEvent event, const ModInfo&) -> Result<> {
            vetoing.push_back(event);
            if (event == ChangeEvent::Change) {
                return fail("vetoed");
            }
            return {};
        });
    ASSERT_TRUE(second.has_value()) << second.error().message;

    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    auto res = datastore.commit(1);
    EXPECT_FALSE(res.has_value());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());

    // The subscriber that processed Change got Abort, the vetoing one did not.
    ASSERT_EQ(first.size(), 2u);
    EXPECT_EQ(first[0], ChangeEvent::Change);
    EXPECT_EQ(first[1], ChangeEvent::Abort);
    ASSERT_EQ(vetoing.size(), 1u);
    EXPECT_EQ(vetoing[0], ChangeEvent::Change);
}

TEST_F(DatastoreTest, DoneOnlySubscriberSkipsChange)
{
    std::vector<ChangeEvent> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running, std::nullopt, 0,
        ChangeSubscriptionOptions{.doneOnly = true},
        [&events](ChangeEvent event, const ModInfo&) -> Result<> {
            events.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());

    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0], ChangeEvent::Done);
}

TEST_F(DatastoreTest, UpdateSubscriberRunsFirst)
{
    std::vector<ChangeEvent> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running, std::nullopt, 0,
        ChangeSubscriptionOptions{.update = true},
        [&events](ChangeEvent event, const ModInfo&) -> Result<> {
            events.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());

    ASSERT_EQ(events.size(), 3u);
    EXPECT_EQ(events[0], ChangeEvent::Update);
    EXPECT_EQ(events[1], ChangeEvent::Change);
    EXPECT_EQ(events[2], ChangeEvent::Done);
}

TEST_F(DatastoreTest, ChangeSubscriberXPathFilter)
{
    int matched = 0;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']", 0, {},
        [&matched](ChangeEvent, const ModInfo&) -> Result<> {
            ++matched;
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    // A change of another interface does not match the filter.
    ASSERT_TRUE(datastore.editConfig(1, R"(
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>em1</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
  </interface>
</interfaces>)")
            .has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    EXPECT_EQ(matched, 0);

    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    EXPECT_EQ(matched, 2); // Change and Done
}

TEST_F(DatastoreTest, SubscriptionRejectsUnknownXPathModule)
{
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running,
        "/ietf-routing:routing", 0, {}, [](ChangeEvent, const ModInfo&) -> Result<> { return {}; });
    EXPECT_FALSE(id.has_value());
}

TEST_F(DatastoreTest, CommitNotificationSinkReceivesModInfo)
{
    int calls = 0;
    datastore.setCommitNotification([&calls](const ModInfo& info, SessionId session) {
        ++calls;
        EXPECT_EQ(session, 1u);
        EXPECT_EQ(info.datastore(), DatastoreType::Running);
        ASSERT_TRUE(info.notifyDiff().has_value());
        EXPECT_TRUE(info.notifyDiff()->findPath(
            "/ietf-interfaces:interfaces/interface[name='em0']")
                        .has_value());
        EXPECT_TRUE(info.diffAt("/ietf-interfaces:interfaces"));
    });

    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    EXPECT_EQ(calls, 1);

    // A commit without changes has no diff and sends nothing.
    ASSERT_TRUE(datastore.commit(1).has_value());
    EXPECT_EQ(calls, 1);

    datastore.setCommitNotification({});
}

TEST_F(DatastoreTest, RollingBackConfirmedCommitNotifiesSubscribers)
{
    std::vector<ChangeEvent> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running, std::nullopt, 0, {},
        [&events](ChangeEvent event, const ModInfo& info) -> Result<> {
            events.push_back(event);
            if (event == ChangeEvent::Done) {
                // The rollback diff deletes the interface again.
                EXPECT_TRUE(info.notifyDiff().has_value());
                auto meta = info.notifyDiff()->findPath(
                    "/ietf-interfaces:interfaces/interface[name='em0']");
                EXPECT_TRUE(meta.has_value());
            }
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 0;
    ASSERT_TRUE(datastore.commit(1, options).has_value());
    events.clear();

    auto ticked = datastore.tick();
    ASSERT_TRUE(ticked.has_value()) << ticked.error().message;
    ASSERT_TRUE(*ticked);

    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0], ChangeEvent::Done);
}

TEST_F(DatastoreTest, CopyConfigCopiesConfigAndEnforcesLock)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());

    ASSERT_TRUE(datastore.lock(2, DatastoreType::Startup).has_value());
    EXPECT_FALSE(datastore.copyConfig(1, DatastoreType::Running, DatastoreType::Startup).has_value());
    ASSERT_TRUE(datastore.unlock(2, DatastoreType::Startup).has_value());

    ASSERT_TRUE(datastore.copyConfig(1, DatastoreType::Running, DatastoreType::Startup).has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Startup,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, DiscardResetsCandidateToRunning)
{
    ASSERT_TRUE(datastore.editConfig(1, kInterfaceEdit).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    ASSERT_TRUE(datastore.editConfig(1, R"(<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface><name>em1</name><type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type></interface>
</interfaces>)").has_value());

    ASSERT_TRUE(datastore.discard(1).has_value());

    EXPECT_FALSE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em1']").has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, ValidateRejectsInvalidConfig)
{
    auto bad = datastore.editConfig(1, R"(<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface><name>em0</name></interface>
</interfaces>)");
    // edit-config may already reject; if accepted, validate must reject.
    if (bad) {
        EXPECT_FALSE(datastore.validate(DatastoreType::Candidate).has_value());
    }
}

} // namespace
