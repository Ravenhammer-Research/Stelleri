#include "core/Datastore.hpp"
#include "core/SchemaMount.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"
#include "core/YangLibrary.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <array>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <format>
#include <string>
#include <utility>
#include <unistd.h>

using namespace stelleri;

namespace {

class NoopPlugin : public Plugin {
public:
    std::string name() const override { return "noop"; }
    std::vector<std::string> roots() const override { return {}; }
    Result<> apply(const std::optional<libyang::DataNode>&, const std::optional<libyang::DataNode>&) override
    {
        return {};
    }
    Result<> provideOperational(std::optional<libyang::DataNode>&, libyang::Context&) override { return {}; }
};

/// Mounted routing edit, built as libyang data nodes under the
/// datastore's provisioned schema-mount operational data (the
/// server-side parse path; there is no inline fallback).
/// Constructed fresh at each edit: a node built before a
/// schema-mount context migration references the old contexts.
/// No XML strings.
libyang::DataNode sharedConfig(SchemaContext& schema,
    const std::optional<libyang::DataNode>& operational,
    const std::string& name = "red",
    const std::string& prefix = "198.51.100.0/24")
{
    OperationalScope scope(operational);
    const std::string route = std::format(
        "/ietf-network-instance:network-instances/network-instance[name='{}']/vrf-root/ietf-routing:routing/control-plane-protocols/control-plane-protocol[type='ietf-routing:static'][name='static-{}']/static-routes/ietf-ipv4-unicast-routing:ipv4/route[destination-prefix='{}']/next-hop/next-hop-address",
        name, name, prefix);
    std::optional<libyang::DataNode> tree;
    createPathAcrossMount(schema.context(), tree, route, "192.0.2.1");
    return *tree;
}

/// A schema-mount operational change: the vsi-root entry is
/// provisioned shared-schema at load, so flip its config leaf.
/// Any schema-mounts change invalidates the shared contexts.
libyang::DataNode changeMountData(SchemaContext& schema)
{
    auto root = schema.context().newPath(
        "/ietf-yang-schema-mount:schema-mounts" "/mount-point[module='ietf-network-instance'][label='vsi-root']/config",
        "false");
    return root.firstSibling();
}

/// Write one operational seed file from a data tree (libyang prints
/// the JSON; nothing is hand-assembled).
void writeSeedFile(const std::filesystem::path& path, const libyang::DataNode& tree)
{
    std::ofstream out(path);
    out << tree.firstSibling()
               .printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings)
               .value_or("");
}

/// Seed operational files: yang-library below the red vrf-root mount
/// point plus a shared mount-point entry.
void writeSeed(const std::filesystem::path& directory, SchemaContext& schema,
    const libyang::DataNode& yangLibrary)
{
    std::filesystem::create_directories(directory);
    // yang-library is mounted data; it cannot be inserted as a parent-context
    // child of vrf-root. Compose the seed from libyang-printed content.
    const auto ylJson = yangLibrary.firstSibling()
        .printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings | libyang::PrintFlags::Shrink)
        .value_or("{}");
    const std::string key = "\"ietf-yang-library:yang-library\":";
    const auto pos = ylJson.find(key);
    std::string inner = ylJson;
    if (pos != std::string::npos) {
        inner = ylJson.substr(pos);
        if (!inner.empty() && inner.front() == '{') inner.erase(inner.begin());
        if (!inner.empty() && inner.back() == '}') inner.pop_back();
    }
    std::ofstream inst(directory / "ietf-network-instance.json");
    inst << "{\"ietf-network-instance:network-instances\":{\"network-instance\":[{\"name\":\"red\",\"vrf-root\":{" << inner << "}}]}}";

    auto mounts = schema.context().newPath(
        "/ietf-yang-schema-mount:schema-mounts"
        "/mount-point[module='ietf-network-instance'][label='vrf-root']"
        "/shared-schema/parent-reference",
        "/ni:network-instances/ni:network-instance/ni:name");
    mounts.newPath("/ietf-yang-schema-mount:schema-mounts"
                   "/namespace[prefix='ni']/uri",
        "urn:ietf:params:xml:ns:yang:ietf-network-instance",
        libyang::CreationOptions::Update);
    writeSeedFile(directory / "ietf-yang-schema-mount.json", mounts.firstSibling());
}

std::filesystem::path seedOperational(SchemaContext& schema)
{
    auto yangLibrary = generateYangLibrary(schema.context());
    EXPECT_TRUE(yangLibrary.has_value());

    const auto directory = std::filesystem::temp_directory_path()
        / (std::format("stelleri-sm-oper-{}", std::to_string(::getpid())));
    std::filesystem::remove_all(directory);
    writeSeed(directory, schema, *yangLibrary);
    return directory;
}

bool containsMountedRoute(const std::optional<libyang::DataNode>& vrf)
{
    if (!vrf) {
        return false;
    }
    for (auto node : vrf->childrenDfs()) {
        if (node.schema().name() == "route" && node.schema().module().name() == "ietf-ipv4-unicast-routing") {
            return true;
        }
    }
    return false;
}

} // namespace

TEST(SchemaMountOperational, SharedMountComesFromOperationalData)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto directory = seedOperational(schema);

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    Datastore datastore(schema, plugins, directory / "startup.json", false, directory);

    auto loaded = datastore.loadOperational();
    ASSERT_TRUE(loaded.has_value()) << loaded.error().message;

    auto edited = datastore.editConfig(1, sharedConfig(schema, datastore.getConfig(DatastoreType::Operational)));
    ASSERT_TRUE(edited.has_value()) << edited.error().message;

    auto vrf = datastore.getConfig(DatastoreType::Candidate,
        "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root");
    EXPECT_TRUE(containsMountedRoute(vrf));

    std::filesystem::remove_all(directory);
}

TEST(SchemaMountOperational, AutoProvisionsNewInstance)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto directory = seedOperational(schema);

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    Datastore datastore(schema, plugins, directory / "startup.json", false, directory);

    ASSERT_TRUE(datastore.loadOperational().has_value());
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema, datastore.getConfig(DatastoreType::Operational))).has_value());

    auto blueConfig = sharedConfig(schema, datastore.getConfig(DatastoreType::Operational), "blue", "203.0.113.0/24");

    auto edited = datastore.editConfig(1, blueConfig);
    ASSERT_TRUE(edited.has_value()) << edited.error().message;

    auto blueVrf = datastore.getConfig(DatastoreType::Candidate,
        "/ietf-network-instance:network-instances/network-instance[name='blue']/vrf-root");
    EXPECT_TRUE(containsMountedRoute(blueVrf));

    std::filesystem::remove_all(directory);
}

TEST(SchemaMountOperational, RebuildsContextsOnOperationalChange)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto directory = seedOperational(schema);

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    Datastore datastore(schema, plugins, directory / "startup.json", false, directory);

    ASSERT_TRUE(datastore.loadOperational().has_value());

    auto edited = datastore.editData(1, changeMountData(schema));
    ASSERT_TRUE(edited.has_value()) << edited.error().message;

    // The shared vrf-root context was recreated and still serves configuration.
    auto configured = datastore.editConfig(1, sharedConfig(schema, datastore.getConfig(DatastoreType::Operational)));
    EXPECT_TRUE(configured.has_value()) << configured.error().message;

    std::filesystem::remove_all(directory);
}

TEST(SchemaMountOperational, MigratesContextsWithMountedData)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto directory = seedOperational(schema);

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    const auto startupPath = std::filesystem::temp_directory_path()
        / std::format("stelleri-sm-startup-{}.json", ::getpid());
    std::filesystem::remove(startupPath);
    Datastore datastore(schema, plugins, startupPath, true, directory);

    ASSERT_TRUE(datastore.loadOperational().has_value());
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema, datastore.getConfig(DatastoreType::Operational))).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());

    auto edited = datastore.editData(1, changeMountData(schema));
    ASSERT_TRUE(edited.has_value()) << edited.error().message;
    EXPECT_TRUE(datastore.hasPendingMountMigration());

    auto ticked = datastore.tick();
    ASSERT_TRUE(ticked.has_value()) << ticked.error().message;
    EXPECT_TRUE(*ticked);
    EXPECT_FALSE(datastore.hasPendingMountMigration());

    // Configuration parsed with the old contexts survived the migration in
    // running, candidate and the persisted startup file.
    for (const auto type : {DatastoreType::Running, DatastoreType::Candidate, DatastoreType::Startup}) {
        auto vrf = datastore.getConfig(type,
            "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root");
        EXPECT_TRUE(containsMountedRoute(vrf)) << toString(type);
    }

    auto operational = datastore.getOperational(
        "/ietf-yang-schema-mount:schema-mounts/mount-point[module='ietf-network-instance'][label='vsi-root']");
    ASSERT_TRUE(operational.has_value()) << operational.error().message;
    EXPECT_TRUE(operational->has_value());

    std::filesystem::remove(startupPath);
    std::filesystem::remove_all(directory);
}

TEST(SchemaMountOperational, AutoProvisionedYangLibraryIsPersisted)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto directory = seedOperational(schema);

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    Datastore datastore(schema, plugins, directory / "startup.json", false, directory);
    ASSERT_TRUE(datastore.loadOperational().has_value());
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema, datastore.getConfig(DatastoreType::Operational))).has_value());

    auto blueConfig = sharedConfig(schema, datastore.getConfig(DatastoreType::Operational), "blue", "203.0.113.0/24");
    ASSERT_TRUE(datastore.editConfig(1, blueConfig).has_value());

    // The provisioned yang-library is in the operational datastore, not
    // only in the ext-data copy the callback handed to libyang.
    auto operational = datastore.getOperational(
        "/ietf-network-instance:network-instances/network-instance[name='blue']"
        "/vrf-root/ietf-yang-library:yang-library");
    ASSERT_TRUE(operational.has_value()) << operational.error().message;
    EXPECT_TRUE(operational->has_value());

    std::ifstream in(directory / "ietf-network-instance.json");
    const std::string persisted((std::istreambuf_iterator<char>(in)),
        std::istreambuf_iterator<char>());
    EXPECT_NE(persisted.find("\"blue\""), std::string::npos);
    EXPECT_NE(persisted.find("yang-library"), std::string::npos);

    // A fresh context can build shared mount contexts from the persisted
    // operational data alone and parse the blue instance.
    SchemaContext reloadedSchema(STELLERI_YANG_DIR);
    Datastore reloaded(reloadedSchema, plugins, directory / "startup.json", false, directory);
    ASSERT_TRUE(reloaded.loadOperational().has_value());
    ASSERT_TRUE(reloaded.editConfig(1,
        sharedConfig(reloadedSchema, reloaded.getConfig(DatastoreType::Operational), "blue", "203.0.113.0/24")).has_value());
    auto blueVrf = reloaded.getConfig(DatastoreType::Candidate,
        "/ietf-network-instance:network-instances/network-instance[name='blue']/vrf-root");
    EXPECT_TRUE(containsMountedRoute(blueVrf));

    std::filesystem::remove_all(directory);
}

TEST(SchemaMountOperational, MigrationFailureRetainsPendingAndRetries)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto directory = seedOperational(schema);

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    const auto startupPath = std::filesystem::temp_directory_path()
        / std::format("stelleri-sm-startup-fail-{}.json", ::getpid());
    std::filesystem::remove(startupPath);
    Datastore datastore(schema, plugins, startupPath, true, directory);

    ASSERT_TRUE(datastore.loadOperational().has_value());
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema, datastore.getConfig(DatastoreType::Operational))).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    ASSERT_TRUE(datastore.editData(1, changeMountData(schema)).has_value());
    ASSERT_TRUE(datastore.hasPendingMountMigration());

    // Make persisting the migrated operational data fail.
    std::filesystem::remove_all(directory);
    {
        std::ofstream out(directory);
        out << "not a directory";
    }
    auto ticked = datastore.tick();
    EXPECT_FALSE(ticked.has_value());
    EXPECT_TRUE(datastore.hasPendingMountMigration());
    // Mutations are refused until the migration completes.
    bool refused = false;
    try {
        refused = !datastore.editConfig(1, sharedConfig(schema, datastore.getConfig(DatastoreType::Operational))).has_value();
    } catch (const std::exception&) {
        refused = true; // cannot even build mounted data mid-migration
    }
    EXPECT_TRUE(refused);

    std::filesystem::remove(directory);
    ticked = datastore.tick();
    ASSERT_TRUE(ticked.has_value()) << ticked.error().message;
    EXPECT_TRUE(*ticked);
    EXPECT_FALSE(datastore.hasPendingMountMigration());

    auto vrf = datastore.getConfig(DatastoreType::Running,
        "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root");
    EXPECT_TRUE(containsMountedRoute(vrf));
    auto operational = datastore.getOperational(
        "/ietf-yang-schema-mount:schema-mounts/mount-point[module='ietf-network-instance'][label='vsi-root']");
    ASSERT_TRUE(operational.has_value()) << operational.error().message;
    EXPECT_TRUE(operational->has_value());

    std::filesystem::remove(startupPath);
    std::filesystem::remove_all(directory);
}

TEST(SchemaMountOperational, ConfirmedCommitExpiryIsNotStarvedByMigration)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto directory = seedOperational(schema);

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    Datastore datastore(schema, plugins, directory / "startup.json", false, directory);

    ASSERT_TRUE(datastore.loadOperational().has_value());
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema, datastore.getConfig(DatastoreType::Operational))).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 0; // expire before the next tick
    ASSERT_TRUE(datastore.commit(1, options).has_value());
    ASSERT_TRUE(datastore.editData(1, changeMountData(schema)).has_value());
    ASSERT_TRUE(datastore.hasPendingMountMigration());
    ASSERT_TRUE(datastore.hasPendingConfirmedCommit());

    // Expiry runs before migration, and the migration snapshot is refreshed
    // so the migration cannot resurrect the rolled-back configuration.
    auto ticked = datastore.tick();
    ASSERT_TRUE(ticked.has_value()) << ticked.error().message;
    EXPECT_TRUE(*ticked);
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());
    EXPECT_TRUE(datastore.hasPendingMountMigration());
    EXPECT_FALSE(containsMountedRoute(datastore.getConfig(DatastoreType::Running,
        "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root")));

    ticked = datastore.tick();
    ASSERT_TRUE(ticked.has_value()) << ticked.error().message;
    EXPECT_TRUE(*ticked);
    EXPECT_FALSE(datastore.hasPendingMountMigration());
    EXPECT_FALSE(containsMountedRoute(datastore.getConfig(DatastoreType::Running,
        "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root")));
    EXPECT_FALSE(containsMountedRoute(datastore.getConfig(DatastoreType::Candidate,
        "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root")));

    std::filesystem::remove_all(directory);
}

TEST(SchemaMountOperational, SharedContextCreationFailurePropagates)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto yangLibrary = generateYangLibrary(schema.context());
    ASSERT_TRUE(yangLibrary.has_value());
    // Rename one module entry in the generated yang-library tree so
    // shared-context creation fails on the unknown module.
    bool renamed = false;
    for (auto node : yangLibrary->childrenDfs()) {
        if (node.schema().name() == "name" && node.isTerm()
            && node.asTerm().valueStr() == "ietf-yang-types") {
            node.asTerm().changeValue("no-such-module");
            renamed = true;
            break;
        }
    }
    ASSERT_TRUE(renamed);

    const auto directory = std::filesystem::temp_directory_path()
        / (std::format("stelleri-sm-broken-{}", std::to_string(::getpid())));
    std::filesystem::remove_all(directory);
    writeSeed(directory, schema, *yangLibrary);

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    Datastore datastore(schema, plugins, directory / "startup.json", false, directory);
    auto loaded = datastore.loadOperational();
    EXPECT_FALSE(loaded.has_value());
    // The previous (empty) operational data stays installed.
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Operational,
        "/ietf-yang-schema-mount:schema-mounts").has_value());

    std::filesystem::remove_all(directory);
}

TEST(SchemaMountOperational, FreshDatastoreProvisionsBeforeStartupParse)
{
    // No operational seed at all: loadOperational provisions
    // schema-mounts (shared-schema, parent-reference, namespace)
    // and creates shared contexts, then a mounted startup
    // configuration parses and its instance yang-library is
    // provisioned and persisted.
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto directory = std::filesystem::temp_directory_path()
        / ("stelleri-sm-fresh-" + std::to_string(::getpid()));
    std::filesystem::remove_all(directory);
    std::filesystem::create_directories(directory);
    const auto startupPath = directory / "startup.json";

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    {
        Datastore datastore(schema, plugins, startupPath, true, directory / "operational");
        ASSERT_TRUE(datastore.loadOperational().has_value());
        auto mounts = datastore.getConfig(DatastoreType::Operational,
            "/ietf-yang-schema-mount:schema-mounts"
            "/mount-point[module='ietf-network-instance'][label='vrf-root']"
            "/shared-schema/parent-reference");
        ASSERT_TRUE(mounts.has_value());
        ASSERT_TRUE(datastore.editConfig(1,
            sharedConfig(schema, datastore.getConfig(DatastoreType::Operational))).has_value());
        ASSERT_TRUE(datastore.commit(1).has_value());
    }

    // Restart from the persisted startup + operational data alone.
    SchemaContext reloadedSchema(STELLERI_YANG_DIR);
    Datastore reloaded(reloadedSchema, plugins, startupPath, true, directory / "operational");
    auto loaded = reloaded.loadOperational();
    ASSERT_TRUE(loaded.has_value()) << loaded.error().message;
    loaded = reloaded.loadStartup();
    ASSERT_TRUE(loaded.has_value()) << loaded.error().message;
    auto vrf = reloaded.getConfig(DatastoreType::Running,
        "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root");
    EXPECT_TRUE(containsMountedRoute(vrf));
    auto yangLibrary = reloaded.getConfig(DatastoreType::Operational,
        "/ietf-network-instance:network-instances/network-instance[name='red']"
        "/vrf-root/ietf-yang-library:yang-library/content-id");
    EXPECT_TRUE(yangLibrary.has_value());

    std::filesystem::remove_all(directory);
}

TEST(SchemaMountOperational, IdenticalContentIdAcrossInstances)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto directory = seedOperational(schema);

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    Datastore datastore(schema, plugins, directory / "startup.json", false, directory);
    ASSERT_TRUE(datastore.loadOperational().has_value());
    ASSERT_TRUE(datastore.editConfig(1,
        sharedConfig(schema, datastore.getConfig(DatastoreType::Operational))).has_value());
    ASSERT_TRUE(datastore.editConfig(1,
        sharedConfig(schema, datastore.getConfig(DatastoreType::Operational),
            "blue", "203.0.113.0/24")).has_value());

    auto contentId = [&datastore](const char* name) {
        auto node = datastore.getConfig(DatastoreType::Operational,
            std::string("/ietf-network-instance:network-instances/network-instance[name='")
                + name + "']/vrf-root/ietf-yang-library:yang-library/content-id");
        if (!node) {
            return std::string{};
        }
        for (auto child : node->childrenDfs()) {
            if (child.schema().name() == "content-id" && child.isTerm()) {
                return child.asTerm().valueStr();
            }
        }
        return std::string{};
    };
    const auto red = contentId("red");
    const auto blue = contentId("blue");
    EXPECT_FALSE(red.empty());
    EXPECT_EQ(red, blue);

    std::filesystem::remove_all(directory);
}
