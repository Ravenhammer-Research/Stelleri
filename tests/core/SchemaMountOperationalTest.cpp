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
#include <optional>
#include <string>
#include <unistd.h>

using namespace netrepo;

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

} // namespace

TEST(SchemaMountOperational, SharedMountComesFromOperationalData)
{
    SchemaContext schema(NETREPO_YANG_DIR);

    // Test fixture data: yang-library below the mount point plus a shared
    // mount-point entry. Production code never assembles this.
    auto yangLibrary = generateYangLibrary(schema.context());
    ASSERT_TRUE(yangLibrary.has_value());
    const auto yangLibraryJson = yangLibrary->printStr(libyang::DataFormat::JSON,
        libyang::PrintFlags::Siblings)
                                     .value_or("");
    ASSERT_FALSE(yangLibraryJson.empty());

    const auto directory = std::filesystem::temp_directory_path()
        / ("netrepo-sm-oper-" + std::to_string(::getpid()));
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

    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    const auto startup = directory / "startup.json";
    Datastore datastore(schema, plugins, startup, false, directory);

    auto loaded = datastore.loadOperational();
    ASSERT_TRUE(loaded.has_value()) << loaded.error().message;

    auto edited = datastore.editConfig(1, kSharedConfig);
    ASSERT_TRUE(edited.has_value()) << edited.error().message;

    auto vrf = datastore.getConfig(DatastoreType::Candidate,
        "/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root");
    ASSERT_TRUE(vrf.has_value());

    bool found = false;
    for (auto node : vrf->childrenDfs()) {
        if (node.schema().name() == "route" && node.schema().module().name() == "ietf-ipv4-unicast-routing") {
            found = true;
        }
    }
    EXPECT_TRUE(found);

    std::filesystem::remove_all(directory);
}
