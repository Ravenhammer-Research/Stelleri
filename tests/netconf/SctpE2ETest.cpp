#include "client/Netconf.hpp"
#include "core/Datastore.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"
#include "netconf/Server.hpp"

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <filesystem>
#include <memory>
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
    explicit SctpE2ETest(bool dtls, bool pam = false)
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

        NetconfOptions options;
        options.unixSocketPath = socketPath.string();
        options.sctpAddress = "127.0.0.1";
        options.sctpPort = dtls ? 11831 : 11830;
        options.sctpDtls = dtls;
        if (dtls) {
            const std::filesystem::path dir = std::filesystem::path(STELLERI_TEST_DATA_DIR) / "dtls";
            options.dtlsCertPath = (dir / "server.crt").string();
            options.dtlsKeyPath = (dir / "server.key").string();
            options.dtlsCaPath = (dir / "ca.crt").string();
            if (pam) {
                options.pamService = "login";
            }
        }
        port = options.sctpPort;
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
                (void)server->runOnce(20);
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

class SctpPlainTest : public SctpE2ETest {
protected:
    SctpPlainTest() : SctpE2ETest(false) {}
};

class SctpDtlsTest : public SctpE2ETest {
protected:
    SctpDtlsTest() : SctpE2ETest(true) {}
};

class SctpDtlsPamTest : public SctpE2ETest {
protected:
    SctpDtlsPamTest() : SctpE2ETest(true, true) {}
};

} // namespace

TEST_F(SctpPlainTest, ConnectsOverSctp)
{
    if (!available) {
        GTEST_SKIP() << "SCTP kernel module not loaded";
    }
    auto client = stelleri::client::NetconfSession::connectSctp(
        "127.0.0.1", port, STELLERI_YANG_DIR, "tester");
    ASSERT_TRUE(client.has_value()) << (client ? "" : client.error().message);
    auto interfaces = client->interfaces();
    ASSERT_TRUE(interfaces.has_value());
}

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
