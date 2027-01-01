#include "client/Netconf.hpp"
#include "core/Datastore.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"
#include "daemon/Options.hpp"
#include "kernel/Module.hpp"
#include "netconf/Keystore.hpp"
#include "netconf/Server.hpp"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <memory>
#include <netinet/in.h>
#include <netinet/sctp.h>
#include <format>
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
              / std::format("stelleri-sctp-{}.sock", ::getpid()))
        , startupPath(std::filesystem::temp_directory_path()
              / std::format("stelleri-sctp-{}.json", ::getpid()))
        , operationalPath(std::filesystem::temp_directory_path()
              / std::format("stelleri-sctp-{}-operational.json", ::getpid()))
        , pluginList{&plugin}
        , datastore(schema, pluginList, startupPath, false, operationalPath)
    {
        // Load the SCTP kernel module on demand (server does the
        // same); no skipping when it was merely unloaded.
        auto sctpLoaded = kernel::ensureModule("sctp");
        if (!sctpLoaded) {
            throw std::runtime_error(sctpLoaded.error().message);
        }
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

/// Build a configuration forest from path/value leaves (empty value
/// creates the container). No XML strings.
std::optional<libyang::DataNode> buildForest(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = value.empty() ? schema.context().newPath(path)
                                 : schema.context().newPath(path, value);
        } else if (value.empty()) {
            root->newPath(path);
        } else {
            root->newPath(path, value, libyang::CreationOptions::Update);
        }
    }
    if (root) {
        root = root->firstSibling();
    }
    return root;
}

std::string sctpEndpoint(const std::string& name)
{
    return std::format("/ietf-netconf-server:netconf-server/listen/endpoints/endpoint[name='{}']/stelleri-sctp-server:sctp", name);
}

/// PEM body (base64 DER) of a tests/data/dtls fixture: Keystore
/// parses material with OpenSSL, so inline leaves carry real
/// certificates/keys.
std::string pemBody(const char* file)
{
    std::ifstream in(std::filesystem::path(STELLERI_TEST_DATA_DIR)
        / "dtls" / file);
    std::string body;
    for (std::string line; std::getline(in, line);) {
        if (!line.starts_with("-----")) {
            body += line;
        }
    }
    return body;
}

/// Inline server identity + pinned EE client certificate leaves for
/// one endpoint; certData varies the resolved material digest.
std::vector<std::pair<std::string, std::string>> inlineTlsLeaves(
    const std::string& sctp, const std::string& certData)
{
    const std::string identity = std::format("{}/tls-server-parameters/server-identity/certificate/inline-definition", sctp);
    return {
        {std::format("{}/public-key-format", identity),
            "ietf-crypto-types:subject-public-key-info-format"},
        {std::format("{}/public-key", identity), pemBody("server-rsa.key")},
        {std::format("{}/private-key-format", identity),
            "ietf-crypto-types:rsa-private-key-format"},
        {std::format("{}/cleartext-private-key", identity),
            pemBody("server-rsa.key")},
        {std::format("{}/cert-data", identity), certData},
        {std::format("{}/tls-server-parameters/client-authentication/ee-certs/inline-definition/certificate[name='pinned']/name", sctp),
            "pinned"},
        {std::format("{}/tls-server-parameters/client-authentication/ee-certs/inline-definition/certificate[name='pinned']/cert-data", sctp),
            pemBody("client.crt")},
    };
}

std::vector<std::pair<std::string, std::string>> bindLeaves(
    const std::string& name, const std::string& address)
{
    const std::string sctp = sctpEndpoint(name);
    return {
        {std::format("/ietf-netconf-server:netconf-server/listen/endpoints/endpoint[name='{}']/name", name),
            name},
        {std::format("{}/sctp-server-parameters/local-bind[local-address='{}']/local-address", sctp, address),
            address},
    };
}

} // namespace

TEST_F(SctpDtlsTest, ConnectsOverDtls)
{
    if (!available) {
        ASSERT_TRUE(available) << "SCTP socket unavailable after ensureModule";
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

TEST(DtlsEndpointValidation, NoEndpointIsValid)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    EXPECT_TRUE(netconf::validateDtlsEndpoints(std::nullopt, false, {})
                    .has_value());
}

TEST(DtlsEndpointValidation, MissingLocalBindRejected)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string sctp = sctpEndpoint("dtls1");
    auto leaves = inlineTlsLeaves(sctp, pemBody("server.crt"));
    leaves.insert(leaves.begin(),
        {"/ietf-netconf-server:netconf-server/listen/endpoints" "/endpoint[name='dtls1']/name",
            "dtls1"});
    auto config = buildForest(schema, leaves);
    ASSERT_TRUE(config.has_value());
    auto valid = netconf::validateDtlsEndpoints(config, true, {});
    ASSERT_FALSE(valid.has_value());
    EXPECT_NE(valid.error().message.find("dtls1"), std::string::npos);
    EXPECT_NE(valid.error().message.find("local-bind"), std::string::npos);
}

TEST(DtlsEndpointValidation, NoTlsParametersNeedsBootstrapMatch)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto config = buildForest(schema, bindLeaves("dtls1", "127.0.0.1"));
    ASSERT_TRUE(config.has_value());

    // No bootstrap endpoint: the endpoint would silently not serve.
    auto valid = netconf::validateDtlsEndpoints(config, true, {});
    ASSERT_FALSE(valid.has_value());
    EXPECT_NE(valid.error().message.find("tls-server-parameters"),
        std::string::npos);

    // Same-named bootstrap endpoint: migration state, accepted.
    const netconf::DtlsBootstrapEndpoint bootstrap{"dtls1",
        "cert.pem", "key.pem", "ca.pem", std::nullopt};
    EXPECT_TRUE(netconf::validateDtlsEndpoints(config, true, {bootstrap})
                    .has_value());
    // A sole bootstrap endpoint matches under any name.
    const netconf::DtlsBootstrapEndpoint sole{"other",
        "cert.pem", "key.pem", "ca.pem", std::nullopt};
    EXPECT_TRUE(netconf::validateDtlsEndpoints(config, true, {sole})
                    .has_value());
    // Two bootstrap endpoints, neither named dtls1: no match.
    const netconf::DtlsBootstrapEndpoint second{"second",
        "cert.pem", "key.pem", "ca.pem", std::nullopt};
    EXPECT_FALSE(netconf::validateDtlsEndpoints(config, true,
                     {sole, second})
                     .has_value());
}

TEST(DtlsEndpointValidation, EmptyTlsParametersRejected)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string sctp = sctpEndpoint("dtls1");
    auto leaves = bindLeaves("dtls1", "127.0.0.1");
    leaves.emplace_back(std::format("{}/tls-server-parameters", sctp), "");
    auto config = buildForest(schema, leaves);
    ASSERT_TRUE(config.has_value());

    auto valid = netconf::validateDtlsEndpoints(config, true, {});
    ASSERT_FALSE(valid.has_value());
    EXPECT_NE(valid.error().message.find("server-identity"),
        std::string::npos);

    // Without a material directory the error names the flag instead.
    auto noDir = netconf::validateDtlsEndpoints(config, false, {});
    ASSERT_FALSE(noDir.has_value());
    EXPECT_NE(noDir.error().message.find("--dtls-material-dir"),
        std::string::npos);
}

TEST(DtlsEndpointValidation, InlineTlsParametersAccepted)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string sctp = sctpEndpoint("dtls1");
    auto leaves = bindLeaves("dtls1", "127.0.0.1");
    auto tls = inlineTlsLeaves(sctp, pemBody("server.crt"));
    leaves.insert(leaves.end(), tls.begin(), tls.end());
    auto config = buildForest(schema, leaves);
    ASSERT_TRUE(config.has_value());
    auto valid = netconf::validateDtlsEndpoints(config, true, {});
    EXPECT_TRUE(valid.has_value())
        << (valid ? "" : valid.error().message);
}

TEST(DtlsEndpointValidation, DuplicateBindRejected)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto leaves = bindLeaves("dtls1", "127.0.0.1");
    auto second = bindLeaves("dtls2", "127.0.0.1");
    leaves.insert(leaves.end(), second.begin(), second.end());
    auto config = buildForest(schema, leaves);
    ASSERT_TRUE(config.has_value());
    const netconf::DtlsBootstrapEndpoint bootstrap{"dtls1",
        "cert.pem", "key.pem", "ca.pem", std::nullopt};
    auto valid = netconf::validateDtlsEndpoints(config, true, {bootstrap});
    ASSERT_FALSE(valid.has_value());
    EXPECT_NE(valid.error().message.find("already bound"),
        std::string::npos);
}

TEST(DtlsEndpointValidation, DifferingMaterialAccepted)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto leaves = bindLeaves("dtls1", "127.0.0.1");
    auto tls1 = inlineTlsLeaves(sctpEndpoint("dtls1"), pemBody("server.crt"));
    leaves.insert(leaves.end(), tls1.begin(), tls1.end());
    auto second = bindLeaves("dtls2", "127.0.0.2");
    leaves.insert(leaves.end(), second.begin(), second.end());
    auto tls2 = inlineTlsLeaves(sctpEndpoint("dtls2"), pemBody("ca.crt"));
    leaves.insert(leaves.end(), tls2.begin(), tls2.end());
    auto config = buildForest(schema, leaves);
    ASSERT_TRUE(config.has_value());
    // Per-listener parameters: differing material/PAM per
    // endpoint is supported now, not a commit error.
    auto valid = netconf::validateDtlsEndpoints(config, true, {});
    EXPECT_TRUE(valid.has_value())
        << (valid ? "" : valid.error().message);
}

TEST(DtlsEndpointValidation, CertToNameEntriesValidated)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string sctp = sctpEndpoint("dtls1");
const std::string map = std::format("{}/netconf-server-parameters/client-identity-mappings/cert-to-name[id='1']", sctp);
    auto leaves = bindLeaves("dtls1", "127.0.0.1");
    auto tls = inlineTlsLeaves(sctp, pemBody("server.crt"));
    leaves.insert(leaves.end(), tls.begin(), tls.end());
    leaves.emplace_back(std::format("{}/id", map), "1");
    leaves.emplace_back(std::format("{}/map-type", map),
        "ietf-x509-cert-to-name:specified");
    leaves.emplace_back(std::format("{}/name", map), "tester");
    leaves.emplace_back(std::format("{}/fingerprint", map), "04:aa:bb:cc");
    auto config = buildForest(schema, leaves);
    ASSERT_TRUE(config.has_value());
    EXPECT_TRUE(netconf::validateDtlsEndpoints(config, true, {})
                    .has_value());

    // Bad fingerprint form is rejected (libyang pattern or
    // endpoint validation may catch it).
    leaves.back().second = "not-hex";
    try {
        config = buildForest(schema, leaves);
        ASSERT_TRUE(config.has_value());
        auto valid = netconf::validateDtlsEndpoints(config, true, {});
        ASSERT_FALSE(valid.has_value());
        EXPECT_NE(valid.error().message.find("fingerprint"),
            std::string::npos);
    } catch (const std::exception& e) {
        // Rejected at node construction by the YANG pattern constraint.
        EXPECT_NE(std::string(e.what()).find("fingerprint"),
            std::string::npos);
    }
}

TEST_F(SctpDtlsPamTest, WrongPasswordIsRejected)
{
    if (!available) {
        ASSERT_TRUE(available) << "SCTP socket unavailable after ensureModule";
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
        ASSERT_TRUE(available) << "SCTP socket unavailable after ensureModule";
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

TEST(SctpPerEndpointAccept, CertToNameOfAcceptedListenerApplies)
{
    // Two listeners with differing per-endpoint parameters: the
    // first accepts the test client (certificate names "tester"),
    // the second maps every certificate to "alice", so the same
    // client claiming "tester" must be rejected there. This only
    // works if the libnetconf2 accept dispatch passes the
    // bind-registry entry it accepted from to
    // nc_accept_dtls_session_ex(); with the legacy global
    // parameter set both listeners would behave the same.
    ASSERT_TRUE(kernel::ensureModule("sctp").has_value());
    const int probe = ::socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    ASSERT_GE(probe, 0) << "SCTP socket unavailable after ensureModule";
    ::close(probe);

    // Two distinct free ports, probed while both sockets are held.
    std::array<int, 2> probes{-1, -1};
    std::array<std::uint16_t, 2> ports{0, 0};
    for (std::size_t i = 0; i < probes.size(); ++i) {
        probes[i] = ::socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
        ASSERT_GE(probes[i], 0);
        sockaddr_in bindAddr{};
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bindAddr.sin_port = 0;
        ASSERT_EQ(::bind(probes[i],
                      reinterpret_cast<sockaddr*>(&bindAddr),
                      sizeof(bindAddr)),
            0);
        sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        ASSERT_EQ(::getsockname(probes[i],
                      reinterpret_cast<sockaddr*>(&bound), &len),
            0);
        ports[i] = ntohs(bound.sin_port);
    }
    for (const int fd : probes) {
        ::close(fd);
    }
    ASSERT_NE(ports[0], ports[1]);

    SchemaContext schema(STELLERI_YANG_DIR);
    NullPlugin plugin;
    std::array<Plugin*, 1> pluginList{&plugin};
    const auto socketPath = std::filesystem::temp_directory_path()
        / std::format("stelleri-sctp-per-endpoint-{}.sock", ::getpid());
    const auto startupPath = std::filesystem::temp_directory_path()
        / std::format("stelleri-sctp-per-endpoint-{}.json", ::getpid());
    const auto operationalPath = std::filesystem::temp_directory_path()
        / std::format("stelleri-sctp-per-endpoint-{}-operational.json", ::getpid());
    std::filesystem::remove(socketPath);
    std::filesystem::remove(startupPath);
    std::filesystem::remove_all(operationalPath);
    Datastore datastore(schema, pluginList, startupPath, false,
        operationalPath);

    const std::filesystem::path dir
        = std::filesystem::path(STELLERI_TEST_DATA_DIR) / "dtls";
    NetconfOptions options;
    options.unixSocketPath = socketPath.string();
    options.idleTimeoutSeconds = 2;
    for (std::size_t i = 0; i < ports.size(); ++i) {
        SctpEndpointConfig endpoint;
        endpoint.name = std::format("dtls{}", std::to_string(i + 1));
        endpoint.address = "127.0.0.1";
        endpoint.port = ports[i];
        endpoint.certPath = (dir / "server.crt").string();
        endpoint.keyPath = (dir / "server.key").string();
        endpoint.caPath = (dir / "ca.crt").string();
        if (i == 1) {
            CertToNameEntry map;
            map.mapType = "specified";
            map.name = "alice";
            endpoint.certToName.push_back(map);
        }
        options.sctpEndpoints.push_back(endpoint);
    }
    NetconfServer server(schema, datastore, options);
    ASSERT_TRUE(server.start().has_value());
    ASSERT_TRUE(datastore.loadStartup().has_value());
    // Startup endpoint validation runs at load, not only at the
    // next commit.
    EXPECT_TRUE(server.validateStartupEndpoints().has_value());

    std::atomic<bool> stop{false};
    std::thread worker([&] {
        while (!stop) {
            [[maybe_unused]] auto unused = server.runOnce(20);
        }
    });
    const auto connect = [&](std::uint16_t port) {
        return stelleri::client::NetconfSession::connectSctpDtls(
            "127.0.0.1", port, (dir / "client.crt").string(),
            (dir / "client.key").string(), (dir / "ca.crt").string(),
            STELLERI_YANG_DIR, "tester", "");
    };
    {
        auto accepted = connect(ports[0]);
        EXPECT_TRUE(accepted.has_value())
            << (accepted ? "" : accepted.error().message);
    }
    {
        auto rejected = connect(ports[1]);
        EXPECT_FALSE(rejected.has_value());
    }
    // The first listener still serves after the rejection.
    {
        auto again = connect(ports[0]);
        EXPECT_TRUE(again.has_value())
            << (again ? "" : again.error().message);
    }
    // Let the server process the client close-session before stopping.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    stop = true;
    worker.join();
    server.stop();
    std::filesystem::remove(socketPath);
    std::filesystem::remove(startupPath);
    std::filesystem::remove_all(operationalPath);
}

TEST(SctpBootstrapEndpoint, SurvivesEmptyNetconfServerContainerInStartup)
{
    // Regression: any commit materializes an empty
    // ietf-netconf-server container in startup.json. On restart
    // that empty container must not make the configured tree
    // authoritative with zero endpoints and drop the bootstrap
    // --sctp listener.
    ASSERT_TRUE(kernel::ensureModule("sctp").has_value());
    const int probe = ::socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    ASSERT_GE(probe, 0) << "SCTP socket unavailable after ensureModule";
    sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port = 0;
    ASSERT_EQ(::bind(probe, reinterpret_cast<sockaddr*>(&bindAddr),
                  sizeof(bindAddr)),
        0);
    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    ASSERT_EQ(::getsockname(probe, reinterpret_cast<sockaddr*>(&bound), &len),
        0);
    const std::uint16_t port = ntohs(bound.sin_port);
    ::close(probe);

    SchemaContext schema(STELLERI_YANG_DIR);
    NullPlugin plugin;
    std::array<Plugin*, 1> pluginList{&plugin};
    const auto socketPath = std::filesystem::temp_directory_path()
        / std::format("stelleri-sctp-bootstrap-{}.sock", ::getpid());
    const auto startupPath = std::filesystem::temp_directory_path()
        / std::format("stelleri-sctp-bootstrap-{}.json", ::getpid());
    const auto operationalPath = std::filesystem::temp_directory_path()
        / std::format("stelleri-sctp-bootstrap-{}-operational.json",
            ::getpid());
    std::filesystem::remove(socketPath);
    std::filesystem::remove_all(operationalPath);
    {
        std::ofstream startup(startupPath);
        startup << "{\"ietf-netconf-server:netconf-server\":{}}\n";
    }
    Datastore datastore(schema, pluginList, startupPath, false,
        operationalPath);

    const std::filesystem::path dir
        = std::filesystem::path(STELLERI_TEST_DATA_DIR) / "dtls";
    NetconfOptions options;
    options.unixSocketPath = socketPath.string();
    SctpEndpointConfig endpoint;
    endpoint.address = "127.0.0.1";
    endpoint.port = port;
    endpoint.certPath = (dir / "server.crt").string();
    endpoint.keyPath = (dir / "server.key").string();
    endpoint.caPath = (dir / "ca.crt").string();
    options.sctpEndpoints.push_back(endpoint);
    NetconfServer server(schema, datastore, options);
    ASSERT_TRUE(server.start().has_value());
    ASSERT_TRUE(datastore.loadStartup().has_value());

    std::atomic<bool> stop{false};
    std::thread worker([&] {
        while (!stop) {
            [[maybe_unused]] auto unused = server.runOnce(20);
        }
    });
    {
        auto client = stelleri::client::NetconfSession::connectSctpDtls(
            "127.0.0.1", port, (dir / "client.crt").string(),
            (dir / "client.key").string(), (dir / "ca.crt").string(),
            STELLERI_YANG_DIR, "tester", "");
        EXPECT_TRUE(client.has_value())
            << (client ? "" : client.error().message);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    stop = true;
    worker.join();
    server.stop();
    std::filesystem::remove(socketPath);
    std::filesystem::remove(startupPath);
    std::filesystem::remove_all(operationalPath);
}
