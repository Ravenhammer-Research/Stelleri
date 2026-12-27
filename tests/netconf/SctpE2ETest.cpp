#include "client/Netconf.hpp"
#include "core/Datastore.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"
#include "daemon/Options.hpp"
#include "netconf/Server.hpp"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <filesystem>
#include <memory>
#include <netinet/in.h>
#include <netinet/sctp.h>
#include <optional>
#include <stdexcept>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace stelleri;

namespace {

class NullPlugin : public Plugin {
public:
    std::string name() const override { return "null"; }
    std::vector<std::string> roots() const override { return {"/ietf-interfaces:interfaces"}; }
    Result<> apply(const std::optional<libyang::DataNode>&, const std::optional<libyang::DataNode>&) override
    {
        return {};
    }
    Result<> provideOperational(std::optional<libyang::DataNode>&, libyang::Context&) override { return {}; }
};

class SctpE2ETest : public ::testing::Test {
protected:
    explicit SctpE2ETest(bool pam = false)
        : schema(STELLERI_YANG_DIR)
        , socketPath(std::filesystem::temp_directory_path()
              / ("stelleri-sctp-" + std::to_string(::getpid()) + ".sock"))
        , startupPath(std::filesystem::temp_directory_path()
              / ("stelleri-sctp-" + std::to_string(::getpid()) + ".json"))
        , operationalPath(std::filesystem::temp_directory_path()
              / ("stelleri-sctp-" + std::to_string(::getpid()) + "-operational.json"))
        , pluginList{&plugin}
        , datastore(schema, pluginList, startupPath, false, operationalPath)
    {
        // Skip (via `available`) when the SCTP kernel module is not loaded.
        const int probe = ::socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
        available = probe >= 0;
        if (probe >= 0) {
            ::close(probe);
        }
        if (!available) {
            return;
        }

        std::filesystem::remove(socketPath);
        std::filesystem::remove(startupPath);
        std::filesystem::remove_all(operationalPath);

        const std::filesystem::path dir = std::filesystem::path(STELLERI_TEST_DATA_DIR) / "dtls";
        NetconfOptions options;
        options.unixSocketPath = socketPath.string();
        SctpEndpointConfig endpoint;
        endpoint.address = "127.0.0.1";

        std::uint16_t chosen = 0;
        const int portProbe = ::socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
        if (portProbe >= 0) {
            sockaddr_in bindAddr{};
            bindAddr.sin_family = AF_INET;
            bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bindAddr.sin_port = 0;
            if (::bind(portProbe, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) == 0) {
                sockaddr_in bound{};
                socklen_t len = sizeof(bound);
                if (::getsockname(portProbe, reinterpret_cast<sockaddr*>(&bound), &len) == 0) {
                    chosen = ntohs(bound.sin_port);
                }
            }
            ::close(portProbe);
        }
        endpoint.port = chosen == 0 ? static_cast<std::uint16_t>(116513 % 60000 + (::getpid() % 1000)) : chosen;
        endpoint.certPath = (dir / "server.crt").string();
        endpoint.keyPath = (dir / "server.key").string();
        endpoint.caPath = (dir / "ca.crt").string();
        if (pam) {
            endpoint.pamService = "login";
        }
        port = endpoint.port;
        options.sctpEndpoints.push_back(endpoint);
        server = std::make_unique<NetconfServer>(schema, datastore, options);
        auto started = server->start();
        if (!started) {
            throw std::runtime_error(started.error().message);
        }
        auto loaded = datastore.loadStartup();
        if (!loaded) {
            throw std::runtime_error(loaded.error().message);
        }
        worker = std::thread([this] {
            while (!stop) {
                [[maybe_unused]] auto unused_1 =server->runOnce(20);
            }
        });
    }

    ~SctpE2ETest() override
    {
        stop = true;
        if (worker.joinable()) {
            worker.join();
        }
        if (server) {
            server->stop();
        }
        std::filesystem::remove(socketPath);
        std::filesystem::remove(startupPath);
        std::filesystem::remove_all(operationalPath);
    }

    SchemaContext schema;
    NullPlugin plugin;
    std::filesystem::path socketPath;
    std::filesystem::path startupPath;
    std::filesystem::path operationalPath;
    std::array<Plugin*, 1> pluginList;
    Datastore datastore;
    std::unique_ptr<NetconfServer> server;
    std::atomic<bool> stop{false};
    std::thread worker;
    std::uint16_t port{0};
    bool available{false};
};

class SctpDtlsTest : public SctpE2ETest {
protected:
    SctpDtlsTest() : SctpE2ETest(false) {}
};

class SctpDtlsPamTest : public SctpE2ETest {
protected:
    SctpDtlsPamTest() : SctpE2ETest(true) {}
};

} // namespace

TEST_F(SctpDtlsTest, ConnectsOverDtls)
{
    if (!available) {
        GTEST_SKIP() << "SCTP kernel module not loaded";
    }
    const std::filesystem::path dir = std::filesystem::path(STELLERI_TEST_DATA_DIR) / "dtls";
    auto client = stelleri::client::NetconfSession::connectSctpDtls(
        "127.0.0.1", port,
        (dir / "client.crt").string(), (dir / "client.key").string(),
        (dir / "ca.crt").string(), STELLERI_YANG_DIR, "tester", "");
    ASSERT_TRUE(client.has_value()) << (client ? "" : client.error().message);
    auto interfaces = client->interfaces();
    ASSERT_TRUE(interfaces.has_value());
}

TEST_F(SctpDtlsPamTest, WrongPasswordIsRejected)
{
    if (!available) {
        GTEST_SKIP() << "SCTP kernel module not loaded";
    }
    const std::filesystem::path dir = std::filesystem::path(STELLERI_TEST_DATA_DIR) / "dtls";
    auto client = stelleri::client::NetconfSession::connectSctpDtls(
        "127.0.0.1", port,
        (dir / "client.crt").string(), (dir / "client.key").string(),
        (dir / "ca.crt").string(), STELLERI_YANG_DIR, "tester", "wrong-password");
    EXPECT_FALSE(client.has_value());
}

TEST(DaemonOptions, ParsesSctpTargets)
{
    std::string error;
    auto options = daemon::parseOptions(
        {"--sctp", "127.0.0.1:6513", "--sctp", "[2001:db8::1]:6513",
            "--dtls-cert", "cert.pem", "--dtls-key", "key.pem",
            "--dtls-ca", "ca.pem", "--sctp-pam", "login"},
        "/yang", error);
    ASSERT_TRUE(options.has_value()) << error;
    ASSERT_EQ(options->netconfOptions.sctpEndpoints.size(), 2u);
    EXPECT_EQ(options->netconfOptions.sctpEndpoints[0].address, "127.0.0.1");
    EXPECT_EQ(options->netconfOptions.sctpEndpoints[0].port, 6513);
    EXPECT_EQ(options->netconfOptions.sctpEndpoints[1].address, "2001:db8::1");
    ASSERT_TRUE(options->netconfOptions.sctpEndpoints[0].certPath.has_value());
    EXPECT_EQ(*options->netconfOptions.sctpEndpoints[0].pamService, "login");
}

TEST(DaemonOptions, SparveriusSocket)
{
    std::string error;
    auto defaults = daemon::parseOptions({}, "/yang", error);
    ASSERT_TRUE(defaults.has_value()) << error;
    ASSERT_TRUE(defaults->netconfOptions.sparveriusSocketPath.has_value());
    EXPECT_EQ(*defaults->netconfOptions.sparveriusSocketPath,
        "/var/run/sparverius/control.sock");

    auto custom = daemon::parseOptions(
        {"--sparverius-socket", "/tmp/control.sock"}, "/yang", error);
    ASSERT_TRUE(custom.has_value()) << error;
    EXPECT_EQ(*custom->netconfOptions.sparveriusSocketPath, "/tmp/control.sock");

    auto disabled = daemon::parseOptions({"--no-sparverius-socket"}, "/yang", error);
    ASSERT_TRUE(disabled.has_value()) << error;
    EXPECT_FALSE(disabled->netconfOptions.sparveriusSocketPath.has_value());

    EXPECT_FALSE(daemon::parseOptions({"--sparverius-socket"}, "/yang", error).has_value());
    EXPECT_FALSE(daemon::parseOptions({"--sparverius-socket", ""}, "/yang", error).has_value());
}

TEST(DaemonOptions, RejectsBadSctpTargets)
{
    for (const auto& bad : {"127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536",
             "127.0.0.1:abc", "[2001:db8::1]6513", ":6513", "[::1]:-1"}) {
        std::string error;
        EXPECT_FALSE(daemon::parseOptions({"--sctp", bad}, "/yang", error).has_value())
            << bad;
    }
    // There is no plain-SCTP or SSH flag to parse.
    std::string error;
    EXPECT_FALSE(daemon::parseOptions({"--sctp-plain", "127.0.0.1:6513"}, "/yang", error)
                     .has_value());
    EXPECT_FALSE(daemon::parseOptions({"--ssh", "830"}, "/yang", error).has_value());
}

TEST_F(SctpDtlsTest, CertificateMustNameUsername)
{
    if (!available) {
        GTEST_SKIP() << "SCTP kernel module not loaded";
    }
    // The test client certificate names "tester" (CN/SAN); claiming
    // another username inside the tunnel is rejected.
    const std::filesystem::path dir = std::filesystem::path(STELLERI_TEST_DATA_DIR) / "dtls";
    auto client = stelleri::client::NetconfSession::connectSctpDtls(
        "127.0.0.1", port,
        (dir / "client.crt").string(), (dir / "client.key").string(),
        (dir / "ca.crt").string(), STELLERI_YANG_DIR, "alice", "");
    EXPECT_FALSE(client.has_value());
}
