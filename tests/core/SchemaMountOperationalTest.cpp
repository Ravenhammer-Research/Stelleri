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
#include <cstring>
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

constexpr auto kSharedConfig = R"(<network-instances xmlns="urn:ietf:params:xml:ns:yang:ietf-network-instance">
  <network-instance>
    <name>red</name>
    <vrf-root>
      <routing xmlns="urn:ietf:params:xml:ns:yang:ietf-routing">
        <control-plane-protocols>
          <control-plane-protocol>
            <type xmlns:rt="urn:ietf:params:xml:ns:yang:ietf-routing">rt:static</type>
            <name>static-red</name>
            <static-routes>
              <ipv4 xmlns="urn:ietf:params:xml:ns:yang:ietf-ipv4-unicast-routing">
                <route>
                  <destination-prefix>198.51.100.0/24</destination-prefix>
                  <next-hop><next-hop-address>192.0.2.1</next-hop-address></next-hop>
                </route>
              </ipv4>
            </static-routes>
          </control-plane-protocol>
        </control-plane-protocols>
      </routing>
    </vrf-root>
  </network-instance>
</network-instances>)";

constexpr auto kAddVsiMount = R"(<schema-mounts xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-schema-mount">
  <mount-point>
    <module>ietf-network-instance</module>
    <label>vsi-root</label>
    <inline/>
  </mount-point>
</schema-mounts>)";

/// Test fixture data: yang-library below the mount point plus a shared
/// mount-point entry. Production code never assembles this.
std::filesystem::path seedOperational(SchemaContext& schema)
{
    auto yangLibrary = generateYangLibrary(schema.context());
    EXPECT_TRUE(yangLibrary.has_value());
    const auto yangLibraryJson = yangLibrary->printStr(libyang::DataFormat::JSON,
        libyang::PrintFlags::Siblings)
                                     .value_or("");

    const auto directory = std::filesystem::temp_directory_path()
        / ("stelleri-sm-oper-" + std::to_string(::getpid()));
    std::filesystem::remove_all(directory);
    std::filesystem::create_directories(directory);

    {
        std::ofstream out(directory / "ietf-network-instance.json");
        out << R"({"ietf-network-instance:network-instances":{"network-instance":[{"name":"red","vrf-root":)"
            << yangLibraryJson << "}]}}";
    }
    {
        std::ofstream out(directory / "ietf-yang-schema-mount.json");
        out << R"({"ietf-yang-schema-mount:schema-mounts":{"mount-point":[{"module":"ietf-network-instance","label":"vrf-root","shared-schema":{}}]}})";
    }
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

    auto edited = datastore.editConfig(1, kSharedConfig);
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
    ASSERT_TRUE(datastore.editConfig(1, kSharedConfig).has_value());

    std::string blueConfig = kSharedConfig;
    for (const auto& [from, to] : {std::pair{"red", "blue"}, std::pair{"198.51.100.0/24", "203.0.113.0/24"}}) {
        for (auto pos = blueConfig.find(from); pos != std::string::npos; pos = blueConfig.find(from, pos + std::strlen(to))) {
            blueConfig.replace(pos, std::strlen(from), to);
        }
    }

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

    auto edited = datastore.editData(1, kAddVsiMount);
    ASSERT_TRUE(edited.has_value()) << edited.error().message;

    // The shared vrf-root context was recreated and still serves configuration.
    auto configured = datastore.editConfig(1, kSharedConfig);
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
    ASSERT_TRUE(datastore.editConfig(1, kSharedConfig).has_value());
    ASSERT_TRUE(datastore.commit(1).has_value());

    auto edited = datastore.editData(1, kAddVsiMount);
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
