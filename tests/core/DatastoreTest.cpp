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
#include <fstream>
#include <stdexcept>
#include <optional>
#include <format>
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
        if (failRollback && !(candidate && candidate->findPath("/ietf-interfaces:interfaces"))) {
            return fail("injected rollback failure");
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
    bool failRollback = false;
    std::optional<std::string> lastCandidate;
};

/// Edit forests are built as libyang data nodes; no XML strings.
libyang::DataNode interfaceEdit(SchemaContext& schema, const std::string& name = "em0")
{
    auto& ctx = schema.context();
    const std::string base = std::format("/ietf-interfaces:interfaces/interface[name='{}']", name);
    auto root = ctx.newPath(std::format("{}/type", base), "iana-if-type:ethernetCsmacd");
    root.newPath(std::format("{}/enabled", base), "true", libyang::CreationOptions::Update);
    root.newPath(std::format("{}/description", base), "uplink", libyang::CreationOptions::Update);
    return root.firstSibling();
}

libyang::DataNode interfaceTypeEdit(SchemaContext& schema, const std::string& name)
{
    auto root = schema.context().newPath(
        std::format("/ietf-interfaces:interfaces/interface[name='{}']/type", name),
        "iana-if-type:ethernetCsmacd");
    return root.firstSibling();
}

/// An interface entry with only its key: no mandatory type leaf.
libyang::DataNode interfaceKeyOnlyEdit(SchemaContext& schema, const std::string& name)
{
    auto root = schema.context().newPath(
        std::format("/ietf-interfaces:interfaces/interface[name='{}']", name));
    return root.firstSibling();
}

libyang::DataNode nacmDeniedOperationsEdit(SchemaContext& schema, const std::string& value)
{
    auto root = schema.context().newPath(
        "/ietf-netconf-acm:nacm/denied-operations", value);
    // The NACM counters are mandatory config-false leaves; provide the
    // full set so sparse operational validation (Present) accepts the edit.
    root.newPath("/ietf-netconf-acm:nacm/denied-data-writes", "0",
        libyang::CreationOptions::Update);
    root.newPath("/ietf-netconf-acm:nacm/denied-notifications", "0",
        libyang::CreationOptions::Update);
    return root.firstSibling();
}

class DatastoreTest : public ::testing::Test {
protected:
    DatastoreTest()
        : schema(STELLERI_YANG_DIR)
        , pluginList{&plugin}
        , startupPath(std::filesystem::temp_directory_path() / std::format("stelleri-test-{}.json", ::getpid()))
        , operationalPath(std::filesystem::temp_directory_path()
              / std::format("stelleri-test-{}-operational.json", ::getpid()))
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
    const std::vector<std::string> expected{
        "ietf-yang-types", "ietf-inet-types", "ietf-datastores", "ietf-yang-library",
        "ietf-netconf", "ietf-netconf-acm", "ietf-netconf-monitoring", "ietf-netconf-nmda",
        "ietf-netconf-notifications", "ietf-netconf-with-defaults",
        // Keystore/truststore stack before its dependents.
        "ietf-crypto-types", "ietf-keystore", "ietf-truststore", "ietf-tls-common",
        "ietf-tls-server", "ietf-netconf-server",
        "ietf-interfaces",
        "ietf-ip", "ietf-routing", "ietf-routing-types", "ietf-ipv4-unicast-routing",
        "ietf-ipv6-unicast-routing", "ietf-network-instance", "ietf-yang-schema-mount",
        "ietf-access-control-list", "ietf-system", "ietf-hardware", "iana-hardware",
        "iana-if-type", "iana-routing-types",
        "openconfig-lldp-types", "openconfig-lldp", "openconfig-wifi-types",
        "stelleri-wireless", "stelleri-if-type", "stelleri-interfaces",
        "stelleri-routing", "stelleri-network-instance", "stelleri-ipfw",
        "stelleri-zfs", "stelleri-jail", "stelleri-vm", "stelleri-vnet",
        "ietf-subscribed-notifications",
        "ietf-yang-push", "ietf-system-capabilities", "ietf-notification-capabilities",
        "stelleri-sctp-server", "stelleri-netgraph", "stelleri-system",
    };
    EXPECT_EQ(schema.loadedModules(), expected);
}

TEST_F(DatastoreTest, MergeEditCreatesCandidate)
{
    auto res = datastore.editConfig(1, interfaceEdit(schema));
    ASSERT_TRUE(res.has_value()) << res.error().message;

    auto node = datastore.getConfig(DatastoreType::Candidate, "/ietf-interfaces:interfaces/interface[name='em0']");
    ASSERT_TRUE(node.has_value());

    const auto json = node->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings).value_or("");
    EXPECT_NE(json.find("\"em0\""), std::string::npos);
    EXPECT_NE(json.find("uplink"), std::string::npos);
}

TEST_F(DatastoreTest, CommitAppliesPluginAndUpdatesRunning)
{
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    auto res = datastore.commit(1);
    ASSERT_TRUE(res.has_value()) << res.error().message;

    EXPECT_EQ(plugin.applied, 1);
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
}

TEST_F(DatastoreTest, FailedCommitKeepsRunning)
{
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    auto deleteEdit = interfaceKeyOnlyEdit(schema, "em0");
    auto entry = deleteEdit.findPath("/ietf-interfaces:interfaces/interface[name='em0']");
    ASSERT_TRUE(entry.has_value());
    auto nc = schema.context().getModuleImplemented("ietf-netconf");
    ASSERT_TRUE(nc.has_value());
    entry->newMeta(*nc, "operation", "delete");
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
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(persistent.editConfig(1, interfaceEdit(schema)).has_value());
    ASSERT_TRUE(persistent.commit(1).has_value());

    Datastore reloaded(schema, pluginList, startupPath, false, operationalPath);
    ASSERT_TRUE(reloaded.loadStartup().has_value());
    EXPECT_TRUE(reloaded.getConfig(DatastoreType::Running, "/ietf-interfaces:interfaces").has_value());
}

TEST_F(DatastoreTest, LoadStartupAppliesPlugins)
{
    Datastore persistent(schema, pluginList, startupPath, true, operationalPath);
    ASSERT_TRUE(persistent.loadStartup().has_value());
    ASSERT_TRUE(persistent.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(persistent.editConfig(1, interfaceEdit(schema)).has_value());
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
    const auto nacmEdit = schema.context()
                              .newPath("/ietf-netconf-acm:nacm/write-default", "deny")
                              .firstSibling();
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
    auto res = datastore.editConfig(1, root->firstSibling());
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
    auto edit = root->firstSibling();
    edit.mergeWithSiblings(ocRoot->firstSibling());
    auto res = datastore.editConfig(1, edit);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Candidate, "/openconfig-lldp:lldp").has_value());
}

TEST_F(DatastoreTest, ConfirmedCommitRollsBackOnTimeout)
{
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    const auto edit = nacmDeniedOperationsEdit(schema, "7");
    ASSERT_TRUE(datastore.editData(1, edit).has_value());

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
    const auto edit = nacmDeniedOperationsEdit(schema, "9");
    ASSERT_TRUE(datastore.editData(1, edit).has_value());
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
    EXPECT_FALSE(datastore.editConfig(2, interfaceEdit(schema)).has_value());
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

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(datastore.editConfig(1, interfaceTypeEdit(schema, "em1")).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    EXPECT_EQ(matched, 0);

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    datastore.setCommitNotification([this, &calls](const ModInfo& info, SessionId session) {
        ++calls;
        EXPECT_EQ(session, 1u);
        EXPECT_EQ(info.datastore(), DatastoreType::Running);
        ASSERT_TRUE(info.notifyDiff().has_value());
        EXPECT_TRUE(info.notifyDiff()->findPath(
            "/ietf-interfaces:interfaces/interface[name='em0']")
                        .has_value());
        auto changed = info.diffAt(schema.context(), "/ietf-interfaces:interfaces");
        ASSERT_TRUE(changed.has_value());
        EXPECT_TRUE(*changed);
    });

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 0;
    ASSERT_TRUE(datastore.commit(1, options).has_value());
    events.clear();

    auto ticked = datastore.tick();
    ASSERT_TRUE(ticked.has_value()) << ticked.error().message;
    ASSERT_TRUE(*ticked);

    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0], ChangeEvent::Change);
    EXPECT_EQ(events[1], ChangeEvent::Done);
}

TEST_F(DatastoreTest, CopyConfigCopiesConfigAndEnforcesLock)
{
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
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
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    ASSERT_TRUE(datastore.editConfig(1, interfaceTypeEdit(schema, "em1")).has_value());

    ASSERT_TRUE(datastore.discard(1).has_value());

    EXPECT_FALSE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em1']").has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, ValidateRejectsInvalidConfig)
{
    auto bad = datastore.editConfig(1, interfaceKeyOnlyEdit(schema, "em0"));
    // edit-config may already reject; if accepted, validate must reject.
    if (bad) {
        EXPECT_FALSE(datastore.validate(DatastoreType::Candidate).has_value());
    }
}


TEST_F(DatastoreTest, CandidateSubscriberFiresOnEditAndDiscard)
{
    std::vector<ChangeEvent> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Candidate,
        std::nullopt, 0, ChangeSubscriptionOptions{.update = true},
        [&events](ChangeEvent event, const ModInfo& info) -> Result<> {
            EXPECT_EQ(info.datastore(), DatastoreType::Candidate);
            events.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    ASSERT_EQ(events.size(), 3u);
    EXPECT_EQ(events[0], ChangeEvent::Update);
    EXPECT_EQ(events[1], ChangeEvent::Change);
    EXPECT_EQ(events[2], ChangeEvent::Done);

    events.clear();
    ASSERT_TRUE(datastore.discard(1).has_value());
    ASSERT_EQ(events.size(), 3u);
    EXPECT_EQ(events[0], ChangeEvent::Update);
    EXPECT_EQ(events[1], ChangeEvent::Change);
    EXPECT_EQ(events[2], ChangeEvent::Done);
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, CandidateSubscriberCanVetoEditAndDiscard)
{
    std::vector<ChangeEvent> first;
    bool veto = true;
    auto high = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Candidate,
        std::nullopt, 10, {},
        [&first](ChangeEvent event, const ModInfo&) -> Result<> {
            first.push_back(event);
            return {};
        });
    ASSERT_TRUE(high.has_value());
    auto low = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Candidate,
        std::nullopt, 0, {},
        [&veto](ChangeEvent event, const ModInfo&) -> Result<> {
            if (veto && event == ChangeEvent::Change) {
                return fail("vetoed");
            }
            return {};
        });
    ASSERT_TRUE(low.has_value());

    EXPECT_FALSE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    ASSERT_EQ(first.size(), 2u);
    EXPECT_EQ(first[0], ChangeEvent::Change);
    EXPECT_EQ(first[1], ChangeEvent::Abort);

    veto = false;
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    veto = true;
    first.clear();
    EXPECT_FALSE(datastore.discard(1).has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    ASSERT_EQ(first.size(), 2u);
    EXPECT_EQ(first[1], ChangeEvent::Abort);
}

TEST_F(DatastoreTest, OperationalSubscriberFiresOnEditDataAndCanVeto)
{
    std::vector<ChangeEvent> events;
    bool veto = false;
    auto id = datastore.subscribeModuleChange("ietf-netconf-acm", DatastoreType::Operational,
        std::nullopt, 0, {},
        [&events, &veto](ChangeEvent event, const ModInfo& info) -> Result<> {
            EXPECT_EQ(info.datastore(), DatastoreType::Operational);
            events.push_back(event);
            if (veto && event == ChangeEvent::Change) {
                return fail("vetoed");
            }
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    const auto edit = nacmDeniedOperationsEdit(schema, "3");
    ASSERT_TRUE(datastore.editData(1, edit).has_value());
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0], ChangeEvent::Change);
    EXPECT_EQ(events[1], ChangeEvent::Done);

    veto = true;
    const auto edit2 = nacmDeniedOperationsEdit(schema, "4");
    EXPECT_FALSE(datastore.editData(1, edit2).has_value());
    auto operational = datastore.getOperational("/ietf-netconf-acm:nacm/denied-operations");
    ASSERT_TRUE(operational.has_value() && operational->has_value());
    auto leaf = (*operational)->findPath("ietf-netconf-acm:denied-operations");
    ASSERT_TRUE(leaf.has_value());
    EXPECT_EQ(leaf->asTerm().valueStr(), "3");
}

TEST_F(DatastoreTest, EditDataInvalidIsRejectedAndUnchanged)
{
    // interface/type is mandatory; operational validation must reject this
    // and leave the operational datastore untouched.
    const auto edit = interfaceKeyOnlyEdit(schema, "em0");
    EXPECT_FALSE(datastore.editData(1, edit).has_value());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Operational,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, StartupSubscriberFiresOnCopyAndCommitPersist)
{
    std::vector<ChangeEvent> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Startup,
        std::nullopt, 0, {},
        [&events](ChangeEvent event, const ModInfo& info) -> Result<> {
            EXPECT_EQ(info.datastore(), DatastoreType::Startup);
            events.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    // This datastore does not persist on commit, so startup is untouched.
    EXPECT_TRUE(events.empty());

    ASSERT_TRUE(datastore.copyConfig(1, DatastoreType::Running, DatastoreType::Startup).has_value());
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0], ChangeEvent::Change);
    EXPECT_EQ(events[1], ChangeEvent::Done);
    // The copy is persisted even though persistOnCommit is off.
    EXPECT_TRUE(std::filesystem::exists(startupPath));

    Datastore persistent(schema, pluginList, startupPath, true, operationalPath);
    std::vector<ChangeEvent> persistEvents;
    auto persistId = persistent.subscribeModuleChange("ietf-interfaces", DatastoreType::Startup,
        std::nullopt, 0, {},
        [&persistEvents](ChangeEvent event, const ModInfo&) -> Result<> {
            persistEvents.push_back(event);
            return {};
        });
    ASSERT_TRUE(persistId.has_value());
    ASSERT_TRUE(persistent.loadStartup().has_value());
    auto em1 = schema.context().newPath(
        "/ietf-interfaces:interfaces/interface[name='em1']/type", "iana-if-type:ethernetCsmacd");
    ASSERT_TRUE(persistent.editConfig(1, em1).has_value());
    ASSERT_TRUE(persistent.commit(1).has_value());
    ASSERT_EQ(persistEvents.size(), 2u);
    EXPECT_EQ(persistEvents[0], ChangeEvent::Change);
    EXPECT_EQ(persistEvents[1], ChangeEvent::Done);
}

TEST_F(DatastoreTest, CopyConfigToCandidateNotifiesAndReconcilesOnCommit)
{
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    const int appliedAfterCommit = plugin.applied;

    // Dirty the candidate, then copy running over it.
    auto em1 = schema.context().newPath(
        "/ietf-interfaces:interfaces/interface[name='em1']/type", "iana-if-type:ethernetCsmacd");
    ASSERT_TRUE(datastore.editConfig(1, em1).has_value());

    std::vector<ChangeEvent> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Candidate,
        std::nullopt, 0, {},
        [&events](ChangeEvent event, const ModInfo&) -> Result<> {
            events.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value());

    ASSERT_TRUE(datastore.copyConfig(1, DatastoreType::Running, DatastoreType::Candidate).has_value());
    EXPECT_EQ(plugin.applied, appliedAfterCommit); // no kernel change until commit
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em1']").has_value());
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0], ChangeEvent::Change);
    EXPECT_EQ(events[1], ChangeEvent::Done);

}

TEST_F(DatastoreTest, CopyConfigToRunningReconcilesAndNotifies)
{
    std::vector<ChangeEvent> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running,
        std::nullopt, 0, {},
        [&events](ChangeEvent event, const ModInfo&) -> Result<> {
            events.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value());
    int notifications = 0;
    datastore.setCommitNotification([&notifications](const ModInfo&, SessionId) {
        ++notifications;
    });

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    ASSERT_TRUE(datastore.copyConfig(1, DatastoreType::Candidate, DatastoreType::Running).has_value());
    EXPECT_EQ(plugin.applied, 1);
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    // The candidate is left untouched by a copy to running.
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0], ChangeEvent::Change);
    EXPECT_EQ(events[1], ChangeEvent::Done);
    EXPECT_EQ(notifications, 1);

    // Copying the empty startup over running removes the interface again.
    ASSERT_TRUE(datastore.copyConfig(1, DatastoreType::Startup, DatastoreType::Running).has_value());
    EXPECT_EQ(plugin.applied, 2);
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    EXPECT_EQ(notifications, 2);
    datastore.setCommitNotification({});
}

TEST_F(DatastoreTest, RollbackDeliversUpdateChangeDoneAndVetoRetainsPending)
{
    std::vector<ChangeEvent> events;
    bool veto = false;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running,
        std::nullopt, 0, ChangeSubscriptionOptions{.update = true},
        [&events, &veto](ChangeEvent event, const ModInfo&) -> Result<> {
            events.push_back(event);
            if (veto && event == ChangeEvent::Change) {
                return fail("vetoed");
            }
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 600;
    ASSERT_TRUE(datastore.commit(1, options).has_value());
    events.clear();

    veto = true;
    EXPECT_FALSE(datastore.cancelCommit(1).has_value());
    EXPECT_TRUE(datastore.hasPendingConfirmedCommit());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    // The vetoing subscriber itself does not receive Abort.
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0], ChangeEvent::Update);
    EXPECT_EQ(events[1], ChangeEvent::Change);

    veto = false;
    events.clear();
    ASSERT_TRUE(datastore.cancelCommit(1).has_value());
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());
    ASSERT_EQ(events.size(), 3u);
    EXPECT_EQ(events[0], ChangeEvent::Update);
    EXPECT_EQ(events[1], ChangeEvent::Change);
    EXPECT_EQ(events[2], ChangeEvent::Done);
}

TEST_F(DatastoreTest, RollbackPluginFailureRetainsPendingAndAborts)
{
    std::vector<ChangeEvent> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Running,
        std::nullopt, 0, {},
        [&events](ChangeEvent event, const ModInfo&) -> Result<> {
            events.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value());

    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 600;
    ASSERT_TRUE(datastore.commit(1, options).has_value());
    events.clear();

    plugin.failRollback = true;
    EXPECT_FALSE(datastore.cancelCommit(1).has_value());
    EXPECT_TRUE(datastore.hasPendingConfirmedCommit());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0], ChangeEvent::Change);
    EXPECT_EQ(events[1], ChangeEvent::Abort);

    plugin.failRollback = false;
    ASSERT_TRUE(datastore.cancelCommit(1).has_value());
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());
}

TEST_F(DatastoreTest, CommitPersistFailureKeepsCandidateAndAborts)
{
    const auto blocker = std::filesystem::temp_directory_path()
        / (std::format("stelleri-test-blocker-{}", std::to_string(::getpid())));
    std::filesystem::remove_all(blocker);
    {
        std::ofstream out(blocker);
        out << "not a directory";
    }
    Datastore persistent(schema, pluginList, blocker / "startup.json", true, operationalPath);
    ASSERT_TRUE(persistent.loadStartup().has_value());

    std::vector<ChangeEvent> events;
    auto id = persistent.subscribeModuleChange("ietf-interfaces", DatastoreType::Running,
        std::nullopt, 0, {},
        [&events](ChangeEvent event, const ModInfo&) -> Result<> {
            events.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value());

    ASSERT_TRUE(persistent.editConfig(1, interfaceEdit(schema)).has_value());
    EXPECT_FALSE(persistent.commit(1).has_value());
    EXPECT_FALSE(persistent.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    // The candidate is kept so the commit can be retried.
    EXPECT_TRUE(persistent.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0], ChangeEvent::Change);
    EXPECT_EQ(events[1], ChangeEvent::Abort);
    std::filesystem::remove(blocker);
}

TEST_F(DatastoreTest, LoadOperationalMalformedFileFailsAndKeepsPrevious)
{
    const auto edit = nacmDeniedOperationsEdit(schema, "5");
    ASSERT_TRUE(datastore.editData(1, edit).has_value());
    ASSERT_TRUE(std::filesystem::is_directory(operationalPath));
    {
        std::ofstream out(operationalPath / "ietf-netconf-acm.json", std::ios::trunc);
        out << "{not json";
    }
    EXPECT_FALSE(datastore.loadOperational().has_value());
    auto operational = datastore.getOperational("/ietf-netconf-acm:nacm/denied-operations");
    ASSERT_TRUE(operational.has_value() && operational->has_value());
    auto leaf = (*operational)->findPath("ietf-netconf-acm:denied-operations");
    ASSERT_TRUE(leaf.has_value());
    EXPECT_EQ(leaf->asTerm().valueStr(), "5");
}


TEST_F(DatastoreTest, DeleteConfigStartupRemovesTreeAndFileAndNotifies)
{
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    ASSERT_TRUE(datastore.copyConfig(1, DatastoreType::Running, DatastoreType::Startup).has_value());
    ASSERT_TRUE(std::filesystem::exists(startupPath));

    std::vector<ChangeEvent> events;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Startup,
        std::nullopt, 0, {},
        [&events](ChangeEvent event, const ModInfo& info) -> Result<> {
            EXPECT_EQ(info.datastore(), DatastoreType::Startup);
            events.push_back(event);
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    // The startup lock is honored.
    ASSERT_TRUE(datastore.lock(2, DatastoreType::Startup).has_value());
    EXPECT_FALSE(datastore.deleteConfig(1, DatastoreType::Startup).has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Startup,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    ASSERT_TRUE(datastore.unlock(2, DatastoreType::Startup).has_value());

    ASSERT_TRUE(datastore.deleteConfig(1, DatastoreType::Startup).has_value());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Startup,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    EXPECT_FALSE(std::filesystem::exists(startupPath));
    // Running and candidate are untouched: deletion takes effect at
    // the next boot/copy from startup, not immediately.
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0], ChangeEvent::Change);
    EXPECT_EQ(events[1], ChangeEvent::Done);

    // Deleting an already empty startup succeeds.
    EXPECT_TRUE(datastore.deleteConfig(1, DatastoreType::Startup).has_value());
}

TEST_F(DatastoreTest, DeleteConfigCandidateEmptiesAndRunningIsRejected)
{
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());

    // RFC 6241: the running datastore cannot be deleted, and the
    // operational datastore is not a configuration datastore.
    EXPECT_FALSE(datastore.deleteConfig(1, DatastoreType::Running).has_value());
    EXPECT_FALSE(datastore.deleteConfig(1, DatastoreType::Operational).has_value());

    ASSERT_TRUE(datastore.lock(2, DatastoreType::Candidate).has_value());
    EXPECT_FALSE(datastore.deleteConfig(1, DatastoreType::Candidate).has_value());
    ASSERT_TRUE(datastore.unlock(2, DatastoreType::Candidate).has_value());

    ASSERT_TRUE(datastore.deleteConfig(1, DatastoreType::Candidate).has_value());
    // Empty, not reset to running (that is discard).
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(DatastoreTest, DeleteConfigSubscriberCanVeto)
{
    ASSERT_TRUE(datastore.editConfig(1, interfaceEdit(schema)).has_value());
    ASSERT_TRUE(datastore.copyConfig(1, DatastoreType::Candidate, DatastoreType::Startup).has_value());

    bool veto = true;
    auto id = datastore.subscribeModuleChange("ietf-interfaces", DatastoreType::Startup,
        std::nullopt, 0, {},
        [&veto](ChangeEvent event, const ModInfo&) -> Result<> {
            if (veto && event == ChangeEvent::Change) {
                return fail("vetoed");
            }
            return {};
        });
    ASSERT_TRUE(id.has_value()) << id.error().message;

    EXPECT_FALSE(datastore.deleteConfig(1, DatastoreType::Startup).has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Startup,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    EXPECT_TRUE(std::filesystem::exists(startupPath));

    veto = false;
    EXPECT_TRUE(datastore.deleteConfig(1, DatastoreType::Startup).has_value());
    EXPECT_FALSE(std::filesystem::exists(startupPath));
}

} // namespace
