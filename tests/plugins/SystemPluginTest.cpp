#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/SystemPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <format>
#include <optional>
#include <sstream>

using namespace stelleri;

namespace {

class SystemPluginTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        dir = std::filesystem::temp_directory_path()
            / (std::format("stelleri-system-plugin-test-{}", std::to_string(::getpid())));
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir / "zoneinfo" / "America");
        std::filesystem::create_directories(dir / "db");
        paths.localtime = dir / "localtime";
        paths.zoneinfoDb = dir / "db" / "zoneinfo";
        paths.zoneinfoDir = dir / "zoneinfo";
        write(paths.zoneinfoDir / "America" / "Los_Angeles", "TZif-fake-zone-data");
        write(paths.zoneinfoDir / "UTC", "TZif-utc-zone-data");
        write(paths.localtime, "TZif-utc-zone-data");
        write(paths.zoneinfoDb, "UTC\n");
        daemonBackend.applyDnsForwarders = [this](const std::vector<std::string>& servers) {
            dnsForwarders = servers;
            return Result<>{};
        };
        daemonBackend.readDnsForwarders = [this] {
            return Result<std::vector<std::string>>(dnsForwarders);
        };
        daemonBackend.applyNtpSources = [this](const std::vector<kernel::NtpServer>& servers) {
            ntpSources = servers;
            return Result<>{};
        };
        daemonBackend.readNtpSources = [this] {
            std::vector<kernel::ChronySource> sources;
            for (const auto& server : ntpSources) {
                sources.push_back(kernel::ChronySource{server.address, server.address,
                    server.associationType == "peer" ? "peer" : "server", server.prefer});
            }
            return Result<std::vector<kernel::ChronySource>>(sources);
        };
        daemonBackend.applyGpsDevices = [this](
                                            const std::vector<std::string>& desired,
                                            const std::vector<std::string>& previous) {
            gpsReconciles.emplace_back(desired, previous);
            return Result<>{};
        };
        daemonBackend.readGpsFix = [] {
            return Result<kernel::GpsFix>(kernel::GpsFix{3, "/dev/cuaU0",
                "2026-12-27T20:00:00Z", 47.6062, -122.3321, 56.5, 0.0, 0.0});
        };

        hostnameBackend.get = [this] { return Result<std::string>(currentHostname); };
        hostnameBackend.set = [this](const std::string& name) {
            currentHostname = name;
            return Result<>{};
        };
    }

    void TearDown() override { std::filesystem::remove_all(dir); }

    static void write(const std::filesystem::path& path, const std::string& content)
    {
        std::ofstream out(path, std::ios::binary);
        out << content;
    }

    static std::string read(const std::filesystem::path& path)
    {
        std::ifstream in(path, std::ios::binary);
        std::ostringstream content;
        content << in.rdbuf();
        return content.str();
    }

    std::optional<libyang::DataNode> build(
        const std::vector<std::pair<std::string, std::string>>& leaves)
    {
        std::optional<libyang::DataNode> root;
        for (const auto& [path, value] : leaves) {
            if (!root) {
                root = schema.context().newPath(path, value);
                if (!root) {
                    return std::nullopt;
                }
            } else if (!root->newPath(path, value, libyang::CreationOptions::Update)) {
                return std::nullopt;
            }
        }
        return root;
    }

    SchemaContext schema{STELLERI_YANG_DIR};
    std::filesystem::path dir;
    kernel::SystemPaths paths;
    std::string currentHostname{"baseline-host"};
    SystemPlugin::HostnameBackend hostnameBackend;
    SystemPlugin::DaemonBackend daemonBackend;
    std::vector<std::string> dnsForwarders{"192.0.2.1"};
    std::vector<kernel::NtpServer> ntpSources{{"192.0.2.10", "server", false, false}};
    std::vector<std::pair<std::vector<std::string>,
        std::vector<std::string>>>
        gpsReconciles;
};

} // namespace

TEST_F(SystemPluginTest, DesiredSettingsExtraction)
{
    auto tree = build({
        {"/ietf-system:system/hostname", "lab1.example.com"},
        {"/ietf-system:system/contact", "ops@example.com"},
        {"/ietf-system:system/location", "rack 4"},
        {"/ietf-system:system/clock/timezone-name", "America/Los_Angeles"},
        {"/ietf-system:system/dns-resolver/search", "example.com"},
        {"/ietf-system:system/dns-resolver/server[name='primary']/udp-and-tcp/address",
            "192.0.2.53"},
        {"/ietf-system:system/dns-resolver/options/timeout", "3"},
        {"/ietf-system:system/ntp/server[name='pool']/udp/address",
            "0.freebsd.pool.ntp.org"},
        {"/ietf-system:system/ntp/server[name='pool']/association-type", "pool"},
        {"/ietf-system:system/ntp/server[name='pool']/iburst", "true"},
    });
    ASSERT_TRUE(tree.has_value());

    const auto settings = SystemPlugin::desiredSettings(tree);
    EXPECT_EQ(settings.hostname, "lab1.example.com");
    EXPECT_EQ(settings.contact, "ops@example.com");
    EXPECT_EQ(settings.location, "rack 4");
    EXPECT_EQ(settings.timezoneName, "America/Los_Angeles");
    EXPECT_FALSE(settings.timezoneUtcOffsetPresent);
    ASSERT_TRUE(settings.dns.has_value());
    EXPECT_EQ(settings.dns->search, (std::vector<std::string>{"example.com"}));
    EXPECT_EQ(settings.dns->servers, (std::vector<std::string>{"192.0.2.53"}));
    EXPECT_EQ(settings.dns->timeoutSeconds, 3);
    ASSERT_TRUE(settings.ntpServers.has_value());
    ASSERT_EQ(settings.ntpServers->size(), 1u);
    EXPECT_EQ(settings.ntpServers->front().address, "0.freebsd.pool.ntp.org");
    EXPECT_EQ(settings.ntpServers->front().associationType, "pool");
    EXPECT_TRUE(settings.ntpServers->front().iburst);
    EXPECT_TRUE(settings.ntpEnabled);
    EXPECT_FALSE(settings.authenticationPresent);
    EXPECT_FALSE(settings.radiusPresent);
}

TEST_F(SystemPluginTest, ApplyAndRemovalReconcilesDaemons)
{
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);
    auto tree = build({
        {"/ietf-system:system/hostname", "lab1.example.com"},
        {"/ietf-system:system/clock/timezone-name", "America/Los_Angeles"},
        {"/ietf-system:system/dns-resolver/server[name='primary']/udp-and-tcp/address",
            "192.0.2.53"},
        {"/ietf-system:system/ntp/server[name='pool']/udp/address",
            "0.freebsd.pool.ntp.org"},
        {"/ietf-system:system/ntp/server[name='pool']/association-type", "pool"},
        {"/ietf-system:system/ntp/server[name='pool']/iburst", "true"},
    });
    ASSERT_TRUE(tree.has_value());
    ASSERT_TRUE(plugin.apply(tree, std::nullopt).has_value());
    EXPECT_EQ(currentHostname, "lab1.example.com");
    EXPECT_EQ(read(paths.zoneinfoDb), "America/Los_Angeles\n");
    EXPECT_EQ(read(paths.localtime), "TZif-fake-zone-data");
    EXPECT_EQ(dnsForwarders, (std::vector<std::string>{"192.0.2.53"}));
    ASSERT_EQ(ntpSources.size(), 1u);
    EXPECT_EQ(ntpSources.front().address, "0.freebsd.pool.ntp.org");
    EXPECT_EQ(ntpSources.front().associationType, "pool");
    EXPECT_TRUE(ntpSources.front().iburst);

    // Removing the whole /system tree restores hostname/timezone
    // baselines and reconciles the daemons back to empty (they
    // are started with no sources/forwarders of their own).
    ASSERT_TRUE(plugin.apply(std::nullopt, tree).has_value());
    EXPECT_EQ(currentHostname, "baseline-host");
    EXPECT_EQ(read(paths.zoneinfoDb), "UTC\n");
    EXPECT_EQ(read(paths.localtime), "TZif-utc-zone-data");
    EXPECT_TRUE(dnsForwarders.empty());
    EXPECT_TRUE(ntpSources.empty());
}

TEST_F(SystemPluginTest, HostnameRemovalWithEmptyBaseline)
{
    // A host with no hostname: setting one works, removing it must
    // not fail trying to restore the empty baseline (sethostname
    // cannot unset); the current name is left in place.
    currentHostname.clear();
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);
    auto tree = build({
        {"/ietf-system:system/hostname", "lab1.example.com"},
    });
    ASSERT_TRUE(tree.has_value());
    ASSERT_TRUE(plugin.apply(tree, std::nullopt).has_value());
    EXPECT_EQ(currentHostname, "lab1.example.com");
    ASSERT_TRUE(plugin.apply(std::nullopt, tree).has_value());
    EXPECT_EQ(currentHostname, "lab1.example.com");
}

TEST_F(SystemPluginTest, UnconfiguredDomainsAreLeftAlone)
{
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);
    auto tree = build({
        {"/ietf-system:system/contact", "ops@example.com"},
    });
    ASSERT_TRUE(tree.has_value());
    ASSERT_TRUE(plugin.apply(tree, std::nullopt).has_value());
    EXPECT_EQ(currentHostname, "baseline-host");
    EXPECT_EQ(dnsForwarders, (std::vector<std::string>{"192.0.2.1"}));
    ASSERT_EQ(ntpSources.size(), 1u);
    EXPECT_EQ(read(paths.zoneinfoDb), "UTC\n");
}

TEST_F(SystemPluginTest, ExplicitRejects)
{
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);

    auto tree = build({
        {"/ietf-system:system/clock/timezone-utc-offset", "-480"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_FALSE(plugin.apply(tree, std::nullopt).has_value());

    // Stub-resolver options have no unbound equivalent and
    // stelleri does not manage resolv.conf: rejected plainly.
    tree = build({
        {"/ietf-system:system/dns-resolver/search", "example.com"},
        {"/ietf-system:system/dns-resolver/server[name='a']/udp-and-tcp/address", "192.0.2.1"},
    });
    ASSERT_TRUE(tree.has_value());
    auto rejected = plugin.apply(tree, std::nullopt);
    ASSERT_FALSE(rejected.has_value());
    EXPECT_NE(rejected.error().message.find("resolv.conf"), std::string::npos);

    tree = build({
        {"/ietf-system:system/dns-resolver/options/timeout", "3"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_FALSE(plugin.apply(tree, std::nullopt).has_value());

    tree = build({
        {"/ietf-system:system/clock/timezone-name", "America/Nowhere"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_FALSE(plugin.apply(tree, std::nullopt).has_value());

    // Nothing was touched by the rejected applies.
    EXPECT_EQ(currentHostname, "baseline-host");
    EXPECT_EQ(dnsForwarders, (std::vector<std::string>{"192.0.2.1"}));
    EXPECT_EQ(read(paths.zoneinfoDb), "UTC\n");
}

TEST_F(SystemPluginTest, NtpDisabledReconcilesToNoSources)
{
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);
    auto tree = build({
        {"/ietf-system:system/ntp/enabled", "false"},
        {"/ietf-system:system/ntp/server[name='a']/udp/address", "192.0.2.10"},
    });
    ASSERT_TRUE(tree.has_value());
    ASSERT_TRUE(plugin.apply(tree, std::nullopt).has_value());
    EXPECT_TRUE(ntpSources.empty());
}

TEST_F(SystemPluginTest, OperationalStateFromHost)
{
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);
    std::optional<libyang::DataNode> root;
    ASSERT_TRUE(plugin.provideOperational(root, schema.context()).has_value());
    ASSERT_TRUE(root.has_value());

    auto system = yang::subtree(root, "/ietf-system:system");
    ASSERT_TRUE(system.has_value());
    EXPECT_EQ(yang::value(*system, "hostname", "ietf-system"), "baseline-host");
    auto clock = yang::child(*system, "clock", "ietf-system");
    ASSERT_TRUE(clock.has_value());
    EXPECT_EQ(yang::value(*clock, "timezone-name", "ietf-system"), "UTC");

    auto dns = yang::child(*system, "dns-resolver", "ietf-system");
    ASSERT_TRUE(dns.has_value());
    auto dnsServers = yang::children(*dns, "server", "ietf-system");
    ASSERT_EQ(dnsServers.size(), 1u);
    auto transport = yang::child(dnsServers.front(), "udp-and-tcp", "ietf-system");
    ASSERT_TRUE(transport.has_value());
    EXPECT_EQ(yang::value(*transport, "address", "ietf-system"), "192.0.2.1");

    auto ntp = yang::child(*system, "ntp", "ietf-system");
    ASSERT_TRUE(ntp.has_value());
    auto ntpServers = yang::children(*ntp, "server", "ietf-system");
    ASSERT_EQ(ntpServers.size(), 1u);
    EXPECT_EQ(yang::value(ntpServers.front(), "name", "ietf-system"), "server:192.0.2.10");
    EXPECT_EQ(yang::value(ntpServers.front(), "association-type", "ietf-system"), "server");

    auto state = yang::subtree(root, "/ietf-system:system-state");
    ASSERT_TRUE(state.has_value());
    auto platform = yang::child(*state, "platform", "ietf-system");
    ASSERT_TRUE(platform.has_value());
    EXPECT_TRUE(yang::value(*platform, "os-name", "ietf-system").has_value());
    EXPECT_TRUE(yang::value(*platform, "machine", "ietf-system").has_value());
    auto stateClock = yang::child(*state, "clock", "ietf-system");
    ASSERT_TRUE(stateClock.has_value());
    EXPECT_TRUE(yang::value(*stateClock, "current-datetime", "ietf-system").has_value());
}

TEST_F(SystemPluginTest, RestartShutdownRefusedWithoutSparveriusSocket)
{
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);
    EXPECT_FALSE(plugin.sparveriusSocketPath().has_value());
    auto restart = plugin.requestRestart("paige", 1);
    ASSERT_FALSE(restart.has_value());
    EXPECT_NE(restart.error().message.find("no sparverius control socket"),
        std::string::npos)
        << restart.error().message;
    EXPECT_FALSE(plugin.requestShutdown("paige", 1).has_value());

    // Configured but absent (sparverius not running / no IPC yet):
    // still a plain refusal, never a local reboot.
    plugin.setSparveriusSocketPath((dir / "control.sock").string());
    auto absent = plugin.requestShutdown("paige", 1);
    ASSERT_FALSE(absent.has_value());
    EXPECT_NE(absent.error().message.find("does not exist"), std::string::npos)
        << absent.error().message;
}

TEST_F(SystemPluginTest, GpsDevicesReconcileDesiredAgainstPool)
{
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);
    auto tree = build({
        {"/ietf-system:system/stelleri-system:gps/device[name='gps0']/path",
            "/dev/cuaU0"},
    });
    ASSERT_TRUE(tree.has_value());
    // Unchanged desired set still reconciles (gpsd restart
    // empties the pool; the backend plans against the pool).
    ASSERT_TRUE(plugin.apply(tree, tree).has_value());
    ASSERT_EQ(gpsReconciles.size(), 1u);
    EXPECT_EQ(gpsReconciles.front().first,
        (std::vector<std::string>{"/dev/cuaU0"}));
    EXPECT_EQ(gpsReconciles.front().second,
        (std::vector<std::string>{"/dev/cuaU0"}));
    // Removing the gps container reconciles to an empty pool.
    ASSERT_TRUE(plugin.apply(std::nullopt, tree).has_value());
    ASSERT_EQ(gpsReconciles.size(), 2u);
    EXPECT_TRUE(gpsReconciles.back().first.empty());
    EXPECT_EQ(gpsReconciles.back().second,
        (std::vector<std::string>{"/dev/cuaU0"}));
}

TEST_F(SystemPluginTest, PoolMembersReportedOnceWithIburst)
{
    daemonBackend.readNtpSources = [] {
        std::vector<kernel::ChronySource> sources;
        for (const char* address : { "192.0.2.21", "192.0.2.22" }) {
            kernel::ChronySource source;
            source.name = "0.freebsd.pool.ntp.org";
            source.address = address;
            source.associationType = "pool";
            source.iburst = true;
            sources.push_back(source);
        }
        return Result<std::vector<kernel::ChronySource>>(sources);
    };
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);
    std::optional<libyang::DataNode> root;
    ASSERT_TRUE(plugin.provideOperational(root, schema.context()).has_value());
    auto system = yang::subtree(root, "/ietf-system:system");
    ASSERT_TRUE(system.has_value());
    auto ntp = yang::child(*system, "ntp", "ietf-system");
    ASSERT_TRUE(ntp.has_value());
    auto servers = yang::children(*ntp, "server", "ietf-system");
    ASSERT_EQ(servers.size(), 1u);
    EXPECT_EQ(yang::value(servers.front(), "association-type", "ietf-system"),
        "pool");
    EXPECT_EQ(yang::value(servers.front(), "iburst", "ietf-system"), "true");
}

TEST_F(SystemPluginTest, ServerAndPoolSameAddressRejected)
{
    SystemPlugin plugin(paths, hostnameBackend, std::nullopt, daemonBackend);
    auto tree = build({
        { "/ietf-system:system/ntp/server[name='a']/udp/address",
            "0.freebsd.pool.ntp.org" },
        { "/ietf-system:system/ntp/server[name='a']/association-type",
            "server" },
        { "/ietf-system:system/ntp/server[name='b']/udp/address",
            "0.freebsd.pool.ntp.org" },
        { "/ietf-system:system/ntp/server[name='b']/association-type",
            "pool" },
    });
    ASSERT_TRUE(tree.has_value());
    auto rejected = plugin.apply(tree, std::nullopt);
    ASSERT_FALSE(rejected.has_value());
    EXPECT_NE(rejected.error().message.find("both server and pool"),
        std::string::npos);
}
