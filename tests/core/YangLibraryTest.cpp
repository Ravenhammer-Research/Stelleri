#include "core/SchemaContext.hpp"
#include "core/YangLibrary.hpp"
#include "netconf/Keystore.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/Module.hpp>

#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <format>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

TEST(YangLibrary, DependencyOrder)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto order = dependencyOrder(schema.context(),
        {"ietf-ipv4-unicast-routing", "ietf-routing", "ietf-interfaces", "ietf-ip"});
    ASSERT_TRUE(order.has_value());
    ASSERT_EQ(order->size(), 4u);

    auto indexOf = [&order](const std::string& name) {
        return std::find(order->begin(), order->end(), name) - order->begin();
    };
    EXPECT_LT(indexOf("ietf-interfaces"), indexOf("ietf-routing"));
    EXPECT_LT(indexOf("ietf-interfaces"), indexOf("ietf-ip"));
    EXPECT_LT(indexOf("ietf-routing"), indexOf("ietf-ipv4-unicast-routing"));
}

TEST(YangLibrary, GeneratesSupportedDatastores)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto yangLibrary = generateYangLibrary(schema.context());
    ASSERT_TRUE(yangLibrary.has_value());

    for (const char* datastore : {"running", "candidate", "startup", "operational"}) {
        const std::string path = std::format("/ietf-yang-library:yang-library/datastore[name='ietf-datastores:{}']", datastore);
        EXPECT_TRUE(yangLibrary->findPath(path).has_value()) << datastore;
    }
    EXPECT_TRUE(yangLibrary->findPath("/ietf-yang-library:yang-library/content-id").has_value());
}

TEST(YangLibrary, ContentIdIsStableModuleSetHash)
{
    // The content-id is a hash of the module set (names, revisions,
    // features), not a per-context counter: regenerating in the
    // same context and in a fresh context yields the identical id,
    // which shared-schema mount instances require.
    SchemaContext schema(STELLERI_YANG_DIR);
    auto first = generateYangLibrary(schema.context());
    auto second = generateYangLibrary(schema.context());
    ASSERT_TRUE(first.has_value() && second.has_value());
    auto contentId = [](const libyang::DataNode& tree) {
        auto node = tree.findPath("/ietf-yang-library:yang-library/content-id");
        return node && node->isTerm() ? node->asTerm().valueStr() : std::string{};
    };
    EXPECT_FALSE(contentId(*first).empty());
    EXPECT_EQ(contentId(*first), contentId(*second));

    SchemaContext fresh(STELLERI_YANG_DIR);
    auto regenerated = generateYangLibrary(fresh.context());
    ASSERT_TRUE(regenerated.has_value());
    EXPECT_EQ(contentId(*first), contentId(*regenerated));
}

TEST(YangLibrary, LocationsAreRealModuleFiles)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto yangLibrary = generateYangLibrary(schema.context());
    ASSERT_TRUE(yangLibrary.has_value());

    // Every module loaded from the bundled yang directory names
    // its real file; the canonical ietf/ copy wins for modules
    // duplicated in libyang/ or libnetconf2/.
    auto locationOf = [&yangLibrary](const char* module) {
        // location is a leaf-list: findPath would demand a
        // predicate, so walk the entry's children instead.
        for (const char* list : {"module", "import-only-module"}) {
            auto entry = yangLibrary->findPath(
                std::string("/ietf-yang-library:yang-library/module-set[name='complete']/")
                + list + "[name='" + module + "']");
            if (!entry) {
                continue;
            }
            for (auto child : entry->immediateChildren()) {
                if (child.schema().name() == "location" && child.isTerm()) {
                    return child.asTerm().valueStr();
                }
            }
        }
        return std::string{};
    };
    const auto networkInstance = locationOf("ietf-network-instance");
    EXPECT_NE(networkInstance.find("file://"), std::string::npos);
    EXPECT_NE(networkInstance.find("/ietf/ietf-network-instance@"), std::string::npos)
        << networkInstance;
    const auto yangLibraryLocation = locationOf("ietf-yang-library");
    EXPECT_NE(yangLibraryLocation.find("/ietf/ietf-yang-library@"), std::string::npos)
        << yangLibraryLocation;
    const auto fib = locationOf("stelleri-fib");
    EXPECT_NE(fib.find("/stelleri-fib@"), std::string::npos) << fib;
}

namespace {

// Real key material from tests/data/dtls (Keystore.cpp parses it
// with OpenSSL, so synthetic DER no longer passes): the PEM body
// is the base64 DER the YANG binary leaves carry.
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

std::string certB64() { return pemBody("server.crt"); }
std::string cmsB64() { return pemBody("certs.p7b.pem"); }
std::string keyB64() { return pemBody("server.key"); }
std::string rsaKeyB64() { return pemBody("server-rsa.key"); }
std::string ecKeyB64() { return pemBody("ec-traditional.key"); }

// DER bytes of a fixture, via its PEM body decoded by hand is
// overkill; the tests below pass base64 to the YANG leaves and
// decode only where the C++ API takes DER, using libyang's
// binary handling through a one-leaf tree is also overkill, so
// decode with a tiny table (test-only).
std::string derOf(const std::string& base64)
{
    static constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    int value = 0;
    int bits = -8;
    for (const char ch : base64) {
        if (ch == '=') {
            break;
        }
        const char* pos = std::strchr(table, ch);
        if (pos == nullptr) {
            continue;
        }
        value = (value << 6) | static_cast<int>(pos - table);
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<char>((value >> bits) & 0xff));
            bits -= 8;
        }
    }
    return out;
}

std::optional<libyang::DataNode> buildForest(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = schema.context().newPath(path, value);
        } else {
            root->newPath(path, value, libyang::CreationOptions::Update);
        }
    }
    if (root) {
        root = root->firstSibling();
    }
    return root;
}

std::string readFile(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

std::size_t countOccurrences(const std::string& text, const std::string& needle)
{
    std::size_t count = 0;
    for (std::size_t pos = text.find(needle); pos != std::string::npos;
         pos = text.find(needle, pos + needle.size())) {
        ++count;
    }
    return count;
}

} // namespace

TEST(Keystore, ModulesRegisteredImplementedBeforeDependents)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto& loaded = schema.loadedModules();
    auto indexOf = [&loaded](const std::string& name) {
        return std::find(loaded.begin(), loaded.end(), name) - loaded.begin();
    };
    for (const char* name : {"ietf-crypto-types", "ietf-keystore",
             "ietf-truststore", "ietf-tls-common", "ietf-tls-server",
             "ietf-netconf-server"}) {
        auto module = schema.context().getModuleLatest(name);
        ASSERT_TRUE(module.has_value()) << name;
        EXPECT_TRUE(module->implemented()) << name;
        EXPECT_LT(indexOf(name), indexOf("stelleri-wireless")) << name;
        EXPECT_LT(indexOf(name), indexOf("stelleri-sctp-server")) << name;
    }
    EXPECT_LT(indexOf("ietf-crypto-types"), indexOf("ietf-keystore"));
    EXPECT_LT(indexOf("ietf-keystore"), indexOf("ietf-tls-server"));
    EXPECT_LT(indexOf("ietf-truststore"), indexOf("ietf-tls-server"));
    EXPECT_LT(indexOf("ietf-tls-server"), indexOf("ietf-netconf-server"));
}

TEST(Keystore, CertificatePemFromCmsAndRawDer)
{
    // Raw DER certificate.
    auto raw = netconf::certificatePemFromCertData(derOf(certB64()));
    ASSERT_TRUE(raw.has_value()) << raw.error().message;
    EXPECT_EQ(countOccurrences(*raw, "-----BEGIN CERTIFICATE-----"), 1U);

    // CMS degenerate SignedData holding server + CA certificates:
    // both are extracted.
    auto cms = netconf::certificatePemFromCertData(derOf(cmsB64()));
    ASSERT_TRUE(cms.has_value()) << cms.error().message;
    EXPECT_EQ(countOccurrences(*cms, "-----BEGIN CERTIFICATE-----"), 2U);

    EXPECT_FALSE(netconf::certificatePemFromCertData("not der").has_value());
    EXPECT_FALSE(netconf::certificatePemFromCertData("").has_value());
}

TEST(Keystore, PrivateKeyPemLabels)
{
    auto rsa = netconf::privateKeyPem(derOf(rsaKeyB64()),
        "ietf-crypto-types:rsa-private-key-format");
    ASSERT_TRUE(rsa.has_value()) << rsa.error().message;
    EXPECT_NE(rsa->find("-----BEGIN RSA PRIVATE KEY-----"),
        std::string::npos);
    auto ec = netconf::privateKeyPem(derOf(ecKeyB64()),
        "ec-private-key-format");
    ASSERT_TRUE(ec.has_value()) << ec.error().message;
    EXPECT_NE(ec->find("-----BEGIN EC PRIVATE KEY-----"),
        std::string::npos);
    auto pkcs8 = netconf::privateKeyPem(derOf(keyB64()),
        "ietf-crypto-types:one-asymmetric-key-format");
    ASSERT_TRUE(pkcs8.has_value()) << pkcs8.error().message;
    EXPECT_NE(pkcs8->find("-----BEGIN PRIVATE KEY-----"),
        std::string::npos);
    // A PKCS#8 key is not a PKCS#1 RSA key, and vice versa the
    // format identity is checked against the actual encoding.
    EXPECT_FALSE(netconf::privateKeyPem(derOf(keyB64()),
                     "ietf-crypto-types:rsa-private-key-format")
                     .has_value());
    EXPECT_FALSE(netconf::privateKeyPem(derOf(keyB64()),
                     "ssh-public-key-format")
                     .has_value());
    EXPECT_FALSE(netconf::privateKeyPem("junk",
                     "ietf-crypto-types:rsa-private-key-format")
                     .has_value());
}

TEST(Keystore, DtlsMaterialFromKeystoreAndTruststore)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string asym
        = "/ietf-keystore:keystore/asymmetric-keys" "/asymmetric-key[name='dtls-key']";
    const std::string bag
        = "/ietf-truststore:truststore/certificate-bags" "/certificate-bag[name='clients']";
    const std::string endpoint
        = "/ietf-netconf-server:netconf-server/listen/endpoints/endpoint[name='dtls']";
    const std::string sctp = std::format("{}/stelleri-sctp-server:sctp", endpoint);
    auto tree = buildForest(schema, {
        {std::format("{}/name", asym), "dtls-key"},
        {std::format("{}/public-key-format", asym),
            "ietf-crypto-types:subject-public-key-info-format"},
        {std::format("{}/public-key", asym), keyB64()},
        {std::format("{}/private-key-format", asym),
            "ietf-crypto-types:one-asymmetric-key-format"},
        {std::format("{}/cleartext-private-key", asym), keyB64()},
        {std::format("{}/certificates/certificate[name='server']/name", asym), "server"},
        {std::format("{}/certificates/certificate[name='server']/cert-data", asym),
            cmsB64()},
        {std::format("{}/name", bag), "clients"},
        {std::format("{}/certificate[name='ca']/name", bag), "ca"},
        {std::format("{}/certificate[name='ca']/cert-data", bag), certB64()},
        {std::format("{}/name", endpoint), "dtls"},
        {std::format("{}/sctp-server-parameters/local-bind[local-address='::']/local-address", sctp),
            "::"},
        {std::format("{}/tls-server-parameters/server-identity/certificate/central-keystore-reference/asymmetric-key", sctp),
            "dtls-key"},
        {std::format("{}/tls-server-parameters/server-identity/certificate/central-keystore-reference/certificate", sctp),
            "server"},
        {std::format("{}/tls-server-parameters/client-authentication/ca-certs/central-truststore-reference", sctp),
            "clients"},
    });
    ASSERT_TRUE(tree.has_value());
    // The whole forest validates: keystore/truststore leafrefs,
    // the sctp-dtls augment and the tls-server groupings resolve.
    EXPECT_NO_THROW(libyang::validateAll(tree,
        libyang::ValidationOptions::NoState));

    auto tlsParams = tree->findPath(std::format("{}/tls-server-parameters", sctp));
    ASSERT_TRUE(tlsParams.has_value());
    const auto dir = std::filesystem::temp_directory_path()
        / (std::format("stelleri-keystore-test-{}", std::to_string(::getpid())));
    std::filesystem::remove_all(dir);
    auto material = netconf::materializeDtlsMaterial(tree, *tlsParams,
        dir, "dtls");
    ASSERT_TRUE(material.has_value()) << material.error().message;
    // Server cert-data was CMS holding two certificates.
    EXPECT_EQ(countOccurrences(readFile(material->certPath),
                  "-----BEGIN CERTIFICATE-----"),
        2U);
    EXPECT_NE(readFile(material->keyPath).find("BEGIN PRIVATE KEY"),
        std::string::npos);
    EXPECT_EQ(countOccurrences(readFile(material->caPath),
                  "-----BEGIN CERTIFICATE-----"),
        1U);
    EXPECT_FALSE(material->digest.empty());
    // Key file is owner-only, material directory too.
    EXPECT_EQ(std::filesystem::status(material->keyPath).permissions(),
        std::filesystem::perms::owner_read
            | std::filesystem::perms::owner_write);
    EXPECT_EQ(std::filesystem::status(dir).permissions(),
        std::filesystem::perms::owner_all);
    std::filesystem::remove_all(dir);
}

TEST(Keystore, DtlsMaterialInlineAndUnresolvable)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string endpoint
        = "/ietf-netconf-server:netconf-server/listen/endpoints/endpoint[name='dtls']";
    const std::string sctp = std::format("{}/stelleri-sctp-server:sctp", endpoint);
    const std::string identity = std::format("{}/tls-server-parameters/server-identity/certificate/inline-definition", sctp);
    auto tree = buildForest(schema, {
        {std::format("{}/name", endpoint), "dtls"},
        {std::format("{}/sctp-server-parameters/local-bind[local-address='::']/local-address", sctp),
            "::"},
        {std::format("{}/public-key-format", identity),
            "ietf-crypto-types:subject-public-key-info-format"},
        {std::format("{}/public-key", identity), keyB64()},
        {std::format("{}/private-key-format", identity),
            "ietf-crypto-types:rsa-private-key-format"},
        {std::format("{}/cleartext-private-key", identity), rsaKeyB64()},
        {std::format("{}/cert-data", identity), certB64()},
        {std::format("{}/tls-server-parameters/client-authentication/ee-certs/inline-definition/certificate[name='pinned']/name", sctp),
            "pinned"},
        {std::format("{}/tls-server-parameters/client-authentication/ee-certs/inline-definition/certificate[name='pinned']/cert-data", sctp),
            certB64()},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_NO_THROW(libyang::validateAll(tree,
        libyang::ValidationOptions::NoState));
    auto tlsParams = tree->findPath(std::format("{}/tls-server-parameters", sctp));
    ASSERT_TRUE(tlsParams.has_value());
    const auto dir = std::filesystem::temp_directory_path()
        / (std::format("stelleri-keystore-inline-test-{}", std::to_string(::getpid())));
    std::filesystem::remove_all(dir);
    auto material = netconf::materializeDtlsMaterial(tree, *tlsParams,
        dir, "dtls");
    ASSERT_TRUE(material.has_value()) << material.error().message;
    EXPECT_NE(readFile(material->keyPath).find("BEGIN RSA PRIVATE KEY"),
        std::string::npos);
    std::filesystem::remove_all(dir);

    // A central reference to a missing key is an error naming it,
    // never substituted material. (Validation rejects the
    // dangling leafref too; resolution must fail closed on its
    // own for unvalidated trees.)
    auto dangling = buildForest(schema, {
        {std::format("{}/name", endpoint), "dtls"},
        {std::format("{}/tls-server-parameters/server-identity/certificate/central-keystore-reference/asymmetric-key", sctp),
            "no-such-key"},
        {std::format("{}/tls-server-parameters/server-identity/certificate/central-keystore-reference/certificate", sctp),
            "server"},
        {std::format("{}/tls-server-parameters/client-authentication/ca-certs/central-truststore-reference", sctp),
            "clients"},
    });
    ASSERT_TRUE(dangling.has_value());
    EXPECT_THROW(libyang::validateAll(dangling,
                     libyang::ValidationOptions::NoState),
        std::exception);
    auto danglingParams = dangling->findPath(
std::format("{}/tls-server-parameters", sctp));
    ASSERT_TRUE(danglingParams.has_value());
    auto failed = netconf::materializeDtlsMaterial(dangling,
        *danglingParams, dir, "dtls");
    ASSERT_FALSE(failed.has_value());
    EXPECT_NE(failed.error().message.find("no-such-key"),
        std::string::npos);
    std::filesystem::remove_all(dir);
}
