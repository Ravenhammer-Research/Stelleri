#include "core/Datastore.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <array>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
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

class ExamplesTest : public ::testing::TestWithParam<const char*> {
};

TEST_P(ExamplesTest, EditsAndCommits)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    NoopPlugin plugin;
    std::array<Plugin*, 1> plugins{&plugin};
    const auto startup = std::filesystem::temp_directory_path()
        / ("stelleri-example-" + std::to_string(::getpid()) + "-" + GetParam() + ".json");
    std::filesystem::remove(startup);

    Datastore datastore(schema, plugins, startup, false);
    ASSERT_TRUE(datastore.loadStartup().has_value());

    std::ifstream in(std::filesystem::path(STELLERI_EXAMPLES_DIR) / GetParam());
    ASSERT_TRUE(in);
    const std::string xml((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    auto edited = datastore.editConfig(1, xml);
    EXPECT_TRUE(edited.has_value()) << (edited ? "" : edited.error().message);
    if (edited) {
        auto committed = datastore.commit(1);
        EXPECT_TRUE(committed.has_value()) << (committed ? "" : committed.error().message);
    }

    std::filesystem::remove(startup);
}

INSTANTIATE_TEST_SUITE_P(Files,
    ExamplesTest,
    ::testing::Values("interfaces.xml", "network-instance.xml", "routing.xml", "firewall.xml", "vrf.xml", "vrf-mounted.xml"));

} // namespace
