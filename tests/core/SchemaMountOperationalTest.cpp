#include "core/Datastore.hpp"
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

/// Mounted routing edit, built as libyang data nodes. Constructed
/// fresh at each edit: a node built before a schema-mount context
/// migration references the old contexts. No XML strings.
libyang::DataNode sharedConfig(SchemaContext& schema,
    const std::string& name = "red",
    const std::string& prefix = "198.51.100.0/24")
{
    const std::string route = "/ietf-network-instance:network-instances"
        "/network-instance[name='" + name + "']/vrf-root/ietf-routing:routing"
        "/control-plane-protocols/control-plane-protocol[type='ietf-routing:static']"
        "[name='static-" + name + "']/static-routes/ietf-ipv4-unicast-routing:ipv4"
        "/route[destination-prefix='" + prefix + "']/next-hop/next-hop-address";
    return schema.context().newPath(route, "192.0.2.1").firstSibling();
}

libyang::DataNode addVsiMount(SchemaContext& schema)
{
    auto root = schema.context().newPath(
        "/ietf-yang-schema-mount:schema-mounts"
        "/mount-point[module='ietf-network-instance'][label='vsi-root']/inline");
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
    auto instances = schema.context().newPath(
        "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root");
    auto vrf = instances.findPath(
        "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root");
    EXPECT_TRUE(vrf.has_value());
    vrf->insertChild(yangLibrary.duplicate(libyang::DuplicationOptions::Recursive));
    writeSeedFile(directory / "ietf-network-instance.json", instances);

    auto mounts = schema.context().newPath(
        "/ietf-yang-schema-mount:schema-mounts"
        "/mount-point[module='ietf-network-instance'][label='vrf-root']/shared-schema");
    writeSeedFile(directory / "ietf-yang-schema-mount.json", mounts);
}

std::filesystem::path seedOperational(SchemaContext& schema)
{
    auto yangLibrary = generateYangLibrary(schema.context());
    EXPECT_TRUE(yangLibrary.has_value());

    const auto directory = std::filesystem::temp_directory_path()
        / ("stelleri-sm-oper-" + std::to_string(::getpid()));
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

    auto edited = datastore.editConfig(1, sharedConfig(schema));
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
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema)).has_value());

    auto blueConfig = sharedConfig(schema, "blue", "203.0.113.0/24");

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

    auto edited = datastore.editData(1, addVsiMount(schema));
    ASSERT_TRUE(edited.has_value()) << edited.error().message;

    // The shared vrf-root context was recreated and still serves configuration.
    auto configured = datastore.editConfig(1, sharedConfig(schema));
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
        / ("stelleri-sm-startup-" + std::to_string(::getpid()) + ".json");
    std::filesystem::remove(startupPath);
    Datastore datastore(schema, plugins, startupPath, true, directory);

    ASSERT_TRUE(datastore.loadOperational().has_value());
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema)).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());

    auto edited = datastore.editData(1, addVsiMount(schema));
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
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema)).has_value());

    auto blueConfig = sharedConfig(schema, "blue", "203.0.113.0/24");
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
        sharedConfig(reloadedSchema, "blue", "203.0.113.0/24")).has_value());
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
        / ("stelleri-sm-startup-fail-" + std::to_string(::getpid()) + ".json");
    std::filesystem::remove(startupPath);
    Datastore datastore(schema, plugins, startupPath, true, directory);

    ASSERT_TRUE(datastore.loadOperational().has_value());
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema)).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());
    ASSERT_TRUE(datastore.editData(1, addVsiMount(schema)).has_value());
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
        refused = !datastore.editConfig(1, sharedConfig(schema)).has_value();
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
    ASSERT_TRUE(datastore.editConfig(1, sharedConfig(schema)).has_value());
    CommitOptions options;
    options.confirmed = true;
    options.confirmTimeout = 0; // expire before the next tick
    ASSERT_TRUE(datastore.commit(1, options).has_value());
    ASSERT_TRUE(datastore.editData(1, addVsiMount(schema)).has_value());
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
        / ("stelleri-sm-broken-" + std::to_string(::getpid()));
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
