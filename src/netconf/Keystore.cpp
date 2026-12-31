#include "netconf/Keystore.hpp"

#include "core/YangUtils.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cctype>
#include <cerrno>
#include <cstring>
#include <format>
#include <fstream>
#include <memory>
#include <sstream>
#include <system_error>
#include <vector>

namespace stelleri::netconf {
namespace {

// Grouping-instantiated nodes (ietf-crypto-types / ietf-keystore /
// ietf-truststore groupings used inside ietf-tls-server) are
// matched by name within a known parent: the names are unique in
// each context, and this avoids depending on which module libyang
// attributes an expanded grouping node to.
std::optional<libyang::DataNode> child(const libyang::DataNode& parent,
    const char* name)
{
    return yang::child(parent, name);
}

std::optional<std::string> leaf(const libyang::DataNode& parent,
    const char* name)
{
    return yang::value(parent, name);
}

// All cryptographic encoding/parsing goes through OpenSSL:
// base64 (BIO), PEM/DER certificates and keys (X509/EVP_PKEY),
// CMS degenerate SignedData cert-data (CMS_ContentInfo), and the
// material change digest (SHA-256 via EVP).

template <typename T, auto Free>
using Unique = std::unique_ptr<T, decltype([](T* ptr) { Free(ptr); })>;

std::string openSslError(const char* what)
{
    const unsigned long error = ERR_get_error();
    if (error == 0) {
        return what;
    }
    char buffer[256] = {};
    ERR_error_string_n(error, buffer, sizeof(buffer));
    return std::format("{}: {}", what, buffer);
}

std::optional<std::string> base64Decode(const std::string& text)
{
    // Whitespace is not significant in the YANG binary encoding.
    std::string compact;
    for (const char ch : text) {
        if (ch != '\n' && ch != ' ' && ch != '\t' && ch != '\r') {
            compact.push_back(ch);
        }
    }
    if (compact.empty() || compact.size() % 4 != 0) {
        return std::nullopt;
    }
    Unique<BIO, BIO_free_all> bio(BIO_new_mem_buf(compact.data(),
        static_cast<int>(compact.size())));
    Unique<BIO, BIO_free> b64(BIO_new(BIO_f_base64()));
    if (!bio || !b64) {
        return std::nullopt;
    }
    BIO_set_flags(b64.get(), BIO_FLAGS_BASE64_NO_NL);
    BIO_push(b64.get(), bio.release());
    std::string out(compact.size() / 4 * 3, '\0');
    const int decoded = BIO_read(b64.get(), out.data(),
        static_cast<int>(out.size()));
    if (decoded <= 0) {
        ERR_clear_error();
        return std::nullopt;
    }
    out.resize(static_cast<std::size_t>(decoded));
    // BIO_read stops at the first invalid character without
    // reporting it; re-encoding must reproduce the input exactly
    // or the input was not valid base64.
    Unique<BIO, BIO_free_all> mem(BIO_new(BIO_s_mem()));
    Unique<BIO, BIO_free> enc(BIO_new(BIO_f_base64()));
    if (!mem || !enc) {
        return std::nullopt;
    }
    BIO_set_flags(enc.get(), BIO_FLAGS_BASE64_NO_NL);
    BIO_push(enc.get(), mem.release());
    if (BIO_write(enc.get(), out.data(), static_cast<int>(out.size())) <= 0
        || BIO_flush(enc.get()) != 1) {
        ERR_clear_error();
        return std::nullopt;
    }
    char* encoded = nullptr;
    const long encodedSize = BIO_get_mem_data(enc.get(), &encoded);
    if (encodedSize < 0
        || compact != std::string(encoded, static_cast<std::size_t>(encodedSize))) {
        ERR_clear_error();
        return std::nullopt;
    }
    return out;
}

Result<std::string> pemOfX509(X509* cert)
{
    Unique<BIO, BIO_free_all> bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_X509(bio.get(), cert) != 1) {
        return fail(openSslError("cannot PEM-encode certificate"));
    }
    char* data = nullptr;
    const long size = BIO_get_mem_data(bio.get(), &data);
    if (size <= 0) {
        return fail("cannot PEM-encode certificate");
    }
    return std::string(data, static_cast<std::size_t>(size));
}

std::string digestOf(const std::string& a, const std::string& b,
    const std::string& c)
{
    // SHA-256 over the resolved material; change detection for
    // endpoint rotation, not a stored credential.
    Unique<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new());
    unsigned char digest[EVP_MAX_MD_SIZE] = {};
    unsigned int digestSize = 0;
    if (!ctx
        || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        ERR_clear_error();
        return {};
    }
    for (const auto* part : {&a, &b, &c}) {
        const unsigned char separator = 0xff;
        if (EVP_DigestUpdate(ctx.get(), part->data(), part->size()) != 1
            || EVP_DigestUpdate(ctx.get(), &separator, 1) != 1) {
            ERR_clear_error();
            return {};
        }
    }
    if (EVP_DigestFinal_ex(ctx.get(), digest, &digestSize) != 1) {
        ERR_clear_error();
        return {};
    }
    std::string out;
    for (unsigned int i = 0; i < digestSize; ++i) {
        out += std::format("{:02x}", digest[i]);
    }
    return out;
}

std::string fileStem(const std::string& endpointName)
{
    std::string stem;
    for (const char ch : endpointName) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
            || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-'
            || ch == '_';
        stem.push_back(ok ? ch : '_');
    }
    if (stem.empty() || stem == "." || stem == "..") {
        stem = "endpoint";
    }
    // Sanitized names can collide ("a/b" vs "a_b"); the digest of
    // the original name keeps endpoints' material apart.
    return std::format("{}-{}", stem, digestOf(endpointName, "", "").substr(0, 8));
}

Result<> writeFileIfChanged(const std::filesystem::path& path,
    const std::string& content, mode_t mode)
{
    {
        std::ifstream existing(path, std::ios::binary);
        if (existing) {
            std::ostringstream buffer;
            buffer << existing.rdbuf();
            if (buffer.str() == content) {
                return {};
            }
        }
    }
    const std::filesystem::path tmp = std::format("{}.tmp", path.string());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        return fail(std::format("cannot write DTLS material file {}: {}",
            tmp.string(), std::strerror(errno)));
    }
    std::size_t written = 0;
    while (written < content.size()) {
        const ssize_t n = ::write(fd, content.data() + written,
            content.size() - written);
        if (n <= 0) {
            const int error = errno;
            ::close(fd);
            ::unlink(tmp.c_str());
            return fail(std::format("cannot write DTLS material file {}: {}",
                tmp.string(), std::strerror(error)));
        }
        written += static_cast<std::size_t>(n);
    }
    if (::fchmod(fd, mode) != 0 || ::close(fd) != 0) {
        const int error = errno;
        ::unlink(tmp.c_str());
        return fail(std::format("cannot finish DTLS material file {}: {}",
            tmp.string(), std::strerror(error)));
    }
    std::error_code error;
    std::filesystem::rename(tmp, path, error);
    if (error) {
        ::unlink(tmp.c_str());
        return fail(std::format("cannot install DTLS material file {}: {}",
            path.string(), error.message()));
    }
    return {};
}

/// Binary leaf (base64 in the tree) as raw bytes.
Result<std::string> binaryLeaf(const libyang::DataNode& parent,
    const char* name, const std::string& what)
{
    auto text = leaf(parent, name);
    if (!text) {
        return fail(std::format("{}: missing '{}'", what, name));
    }
    auto decoded = base64Decode(*text);
    if (!decoded || decoded->empty()) {
        return fail(std::format("{}: '{}' is not valid base64 binary", what, name));
    }
    return *decoded;
}

Result<std::string> certDataPem(const libyang::DataNode& parent,
    const std::string& what)
{
    auto der = binaryLeaf(parent, "cert-data", what);
    if (!der) {
        return std::unexpected(der.error());
    }
    auto pem = certificatePemFromCertData(*der);
    if (!pem) {
        return fail(std::format("{}: {}", what, pem.error().message));
    }
    return *pem;
}

/// Cleartext private key PEM from a node carrying the
/// ietf-crypto-types private-key grouping leaves.
Result<std::string> privateKeyPemFrom(const libyang::DataNode& node,
    const std::string& what)
{
    if (child(node, "hidden-private-key")
        || child(node, "encrypted-private-key")) {
        return fail(std::format(
            "{}: hidden/encrypted private keys are not resolved; configure a cleartext-private-key", what));
    }
    auto formatName = leaf(node, "private-key-format");
    if (!formatName) {
        return fail(std::format("{}: missing 'private-key-format'", what));
    }
    auto der = binaryLeaf(node, "cleartext-private-key", what);
    if (!der) {
        return std::unexpected(der.error());
    }
    auto pem = privateKeyPem(*der, *formatName);
    if (!pem) {
        return fail(std::format("{}: {}", what, pem.error().message));
    }
    return *pem;
}

std::optional<libyang::DataNode> keystoreAsymmetricKey(
    const std::optional<libyang::DataNode>& config, const std::string& name)
{
    auto keystore = yang::subtree(config, "/ietf-keystore:keystore");
    if (!keystore) {
        return std::nullopt;
    }
    auto keys = child(*keystore, "asymmetric-keys");
    if (!keys) {
        return std::nullopt;
    }
    for (auto key : yang::children(*keys, "asymmetric-key")) {
        if (leaf(key, "name").value_or("") == name) {
            return key;
        }
    }
    return std::nullopt;
}

Result<std::string> truststoreBagPem(
    const std::optional<libyang::DataNode>& config,
    const std::string& bagName, const std::string& what)
{
    auto truststore = yang::subtree(config, "/ietf-truststore:truststore");
    auto bags = truststore ? child(*truststore, "certificate-bags")
                           : std::nullopt;
    if (!bags) {
        return fail(std::format("{}: no ietf-truststore certificate bags configured", what));
    }
    for (auto bag : yang::children(*bags, "certificate-bag")) {
        if (leaf(bag, "name").value_or("") != bagName) {
            continue;
        }
        std::string pem;
        for (auto cert : yang::children(bag, "certificate")) {
            auto one = certDataPem(cert,
                std::format("{} truststore certificate '{}'",
                    what, leaf(cert, "name").value_or("?")));
            if (!one) {
                return std::unexpected(one.error());
            }
            pem.append(*one);
        }
        if (pem.empty()) {
            return fail(std::format("{}: truststore certificate bag '{}' holds no certificates",
                what, bagName));
        }
        return pem;
    }
    return fail(std::format("{}: truststore certificate bag '{}' not found", what, bagName));
}

/// One ca-certs / ee-certs container (inline-or-truststore certs).
Result<std::string> clientCertsPem(
    const std::optional<libyang::DataNode>& config,
    const libyang::DataNode& container, const std::string& what)
{
    if (auto ref = leaf(container, "central-truststore-reference")) {
        return truststoreBagPem(config, *ref, what);
    }
    if (auto inlineDef = child(container, "inline-definition")) {
        std::string pem;
        for (auto cert : yang::children(*inlineDef, "certificate")) {
            auto one = certDataPem(cert,
                std::format("{} inline certificate '{}'",
                    what, leaf(cert, "name").value_or("?")));
            if (!one) {
                return std::unexpected(one.error());
            }
            pem.append(*one);
        }
        if (pem.empty()) {
            return fail(std::format("{}: inline-definition holds no certificates", what));
        }
        return pem;
    }
    return fail(std::format(
        "{}: neither inline-definition nor central-truststore-reference is configured", what));
}

} // namespace

Result<std::string> certificatePemFromCertData(const std::string& der)
{
    const auto* bytes = reinterpret_cast<const unsigned char*>(der.data());
    const auto size = static_cast<long>(der.size());

    // Bare X.509 certificate (RFC 5280).
    {
        const unsigned char* cursor = bytes;
        Unique<X509, X509_free> cert(d2i_X509(nullptr, &cursor, size));
        if (cert && cursor == bytes + der.size()) {
            return pemOfX509(cert.get());
        }
        ERR_clear_error();
    }

    // CMS degenerate SignedData (RFC 5652 Section 5.2): the
    // ietf-crypto-types cert-data encoding for certificate chains.
    const unsigned char* cursor = bytes;
    Unique<CMS_ContentInfo, CMS_ContentInfo_free> cms(
        d2i_CMS_ContentInfo(nullptr, &cursor, size));
    if (!cms || cursor != bytes + der.size()) {
        return fail(openSslError(
            "cert-data is neither an X.509 certificate nor CMS SignedData"));
    }
    if (OBJ_obj2nid(CMS_get0_type(cms.get())) != NID_pkcs7_signed) {
        return fail("cert-data CMS content type is not signedData");
    }
    const std::unique_ptr<STACK_OF(X509), decltype([](STACK_OF(X509)* stack) {
        sk_X509_pop_free(stack, X509_free);
    })> certs(CMS_get1_certs(cms.get()));
    if (!certs || sk_X509_num(certs.get()) == 0) {
        return fail("cert-data CMS SignedData holds no certificates");
    }
    std::string pem;
    for (int i = 0; i < sk_X509_num(certs.get()); ++i) {
        auto one = pemOfX509(sk_X509_value(certs.get(), i));
        if (!one) {
            return std::unexpected(one.error());
        }
        pem.append(*one);
    }
    return pem;
}

Result<std::string> privateKeyPem(const std::string& der,
    const std::string& formatIdentity)
{
    const std::string format = yang::identitySuffix(formatIdentity);
    const auto* bytes = reinterpret_cast<const unsigned char*>(der.data());
    const auto size = static_cast<long>(der.size());
    const unsigned char* cursor = bytes;

    Unique<BIO, BIO_free_all> bio(BIO_new(BIO_s_mem()));
    if (!bio) {
        return fail(openSslError("cannot PEM-encode private key"));
    }
    int written = 0;
    if (format == "rsa-private-key-format") {
        // PKCS#1 RSAPrivateKey.
        Unique<RSA, RSA_free> rsa(d2i_RSAPrivateKey(nullptr, &cursor, size));
        if (!rsa || cursor != bytes + der.size()) {
            return fail(openSslError(
                "cleartext-private-key is not a PKCS#1 RSA private key"));
        }
        written = PEM_write_bio_RSAPrivateKey(bio.get(), rsa.get(),
            nullptr, nullptr, 0, nullptr, nullptr);
    } else if (format == "ec-private-key-format") {
        // SEC 1 ECPrivateKey.
        Unique<EC_KEY, EC_KEY_free> ec(d2i_ECPrivateKey(nullptr, &cursor, size));
        if (!ec || cursor != bytes + der.size()) {
            return fail(openSslError(
                "cleartext-private-key is not a SEC 1 EC private key"));
        }
        written = PEM_write_bio_ECPrivateKey(bio.get(), ec.get(),
            nullptr, nullptr, 0, nullptr, nullptr);
    } else if (format == "one-asymmetric-key-format") {
        // PKCS#8 OneAsymmetricKey.
        Unique<EVP_PKEY, EVP_PKEY_free> key(
            d2i_PrivateKey(EVP_PKEY_NONE, nullptr, &cursor, size));
        if (!key || cursor != bytes + der.size()) {
            return fail(openSslError(
                "cleartext-private-key is not a PKCS#8 private key"));
        }
        written = PEM_write_bio_PrivateKey(bio.get(), key.get(),
            nullptr, nullptr, 0, nullptr, nullptr);
    } else {
        return fail(std::format("unsupported private-key-format '{}'", formatIdentity));
    }
    if (written != 1) {
        return fail(openSslError("cannot PEM-encode private key"));
    }
    char* data = nullptr;
    const long pemSize = BIO_get_mem_data(bio.get(), &data);
    if (pemSize <= 0) {
        return fail("cannot PEM-encode private key");
    }
    return std::string(data, static_cast<std::size_t>(pemSize));
}

namespace {

/// PEM bodies resolved from tls-server-parameters, before any file
/// is written. Validation resolves without materializing, so a
/// candidate that is never committed leaves no key file behind.
struct ResolvedDtlsMaterial {
    std::string certPem;
    std::string keyPem;
    std::string caPem;
    std::string digest;
};

Result<ResolvedDtlsMaterial> resolveDtlsMaterial(
    const std::optional<libyang::DataNode>& config,
    const libyang::DataNode& tlsServerParameters,
    const std::string& endpointName)
{
    const std::string what = std::format("DTLS endpoint '{}'", endpointName);

    auto identity = child(tlsServerParameters, "server-identity");
    if (!identity) {
        return fail(std::format("{}: no server-identity configured", what));
    }
    auto certificate = child(*identity, "certificate");
    if (!certificate) {
        return fail(std::format(
            "{}: only the certificate server-identity case is resolved (no raw-private-key or PSK identity)", what));
    }

    std::string certPem;
    std::string keyPem;
    if (auto inlineDef = child(*certificate, "inline-definition")) {
        auto cert = certDataPem(*inlineDef, std::format("{} inline server identity", what));
        if (!cert) {
            return std::unexpected(cert.error());
        }
        certPem = *cert;
        auto key = privateKeyPemFrom(*inlineDef,
            std::format("{} inline server identity", what));
        if (!key) {
            return std::unexpected(key.error());
        }
        keyPem = *key;
    } else if (auto ref = child(*certificate, "central-keystore-reference")) {
        auto keyName = leaf(*ref, "asymmetric-key");
        auto certName = leaf(*ref, "certificate");
        if (!keyName || !certName) {
            return fail(std::format(
                "{}: central-keystore-reference needs both asymmetric-key and certificate", what));
        }
        auto key = keystoreAsymmetricKey(config, *keyName);
        if (!key) {
            return fail(std::format("{}: ietf-keystore asymmetric key '{}' not found", what, *keyName));
        }
        auto keyResult = privateKeyPemFrom(*key,
            std::format("{} keystore key '{}'", what, *keyName));
        if (!keyResult) {
            return std::unexpected(keyResult.error());
        }
        keyPem = *keyResult;
        auto certificates = child(*key, "certificates");
        bool found = false;
        if (certificates) {
            for (auto cert : yang::children(*certificates, "certificate")) {
                if (leaf(cert, "name").value_or("") != *certName) {
                    continue;
                }
                auto certResult = certDataPem(cert,
                    std::format("{} keystore certificate '{}'", what, *certName));
                if (!certResult) {
                    return std::unexpected(certResult.error());
                }
                certPem = *certResult;
                found = true;
                break;
            }
        }
        if (!found) {
            return fail(std::format(
                "{}: certificate '{}' not found on ietf-keystore asymmetric key '{}'",
                what, *certName, *keyName));
        }
    } else {
        return fail(std::format(
            "{}: server identity has neither inline-definition nor central-keystore-reference", what));
    }

    auto clientAuth = child(tlsServerParameters, "client-authentication");
    if (!clientAuth) {
        return fail(std::format(
            "{}: no client-authentication configured; DTLS client certificates are mandatory", what));
    }
    std::string caPem;
    for (const char* name : {"ca-certs", "ee-certs"}) {
        if (auto container = child(*clientAuth, name)) {
            auto pem = clientCertsPem(config, *container,
                std::format("{} {}", what, name));
            if (!pem) {
                return std::unexpected(pem.error());
            }
            caPem.append(*pem);
        }
    }
    if (caPem.empty()) {
        return fail(std::format(
            "{}: client-authentication has neither ca-certs nor ee-certs", what));
    }

    return ResolvedDtlsMaterial{certPem, keyPem, caPem,
        digestOf(certPem, keyPem, caPem)};
}

} // namespace

Result<DtlsMaterialPaths> materializeDtlsMaterial(
    const std::optional<libyang::DataNode>& config,
    const libyang::DataNode& tlsServerParameters,
    const std::filesystem::path& dir,
    const std::string& endpointName)
{
    const std::string what = std::format("DTLS endpoint '{}'", endpointName);
    auto resolved = resolveDtlsMaterial(config, tlsServerParameters, endpointName);
    if (!resolved) {
        return std::unexpected(resolved.error());
    }
    const std::string& certPem = resolved->certPem;
    const std::string& keyPem = resolved->keyPem;
    const std::string& caPem = resolved->caPem;

    std::error_code error;
    std::filesystem::create_directories(dir, error);
    if (error) {
        return fail(std::format("{}: cannot create DTLS material directory {}: {}",
            what, dir.string(), error.message()));
    }
    std::filesystem::permissions(dir,
        std::filesystem::perms::owner_all,
        std::filesystem::perm_options::replace, error);
    if (error) {
        return fail(std::format("{}: cannot restrict DTLS material directory {}: {}",
            what, dir.string(), error.message()));
    }

    const std::string stem = fileStem(endpointName);
    DtlsMaterialPaths paths;
    paths.certPath = (dir / std::format("{}-cert.pem", stem)).string();
    paths.keyPath = (dir / std::format("{}-key.pem", stem)).string();
    paths.caPath = (dir / std::format("{}-ca.pem", stem)).string();
    paths.digest = resolved->digest;
    if (auto res = writeFileIfChanged(paths.certPath, certPem, 0644); !res) {
        return std::unexpected(res.error());
    }
    if (auto res = writeFileIfChanged(paths.keyPath, keyPem, 0600); !res) {
        return std::unexpected(res.error());
    }
    if (auto res = writeFileIfChanged(paths.caPath, caPem, 0644); !res) {
        return std::unexpected(res.error());
    }
    return paths;
}

Result<> validateDtlsEndpoints(
    const std::optional<libyang::DataNode>& config,
    bool hasMaterialDir,
    const std::vector<DtlsBootstrapEndpoint>& bootstrap)
{
    auto netconfServer = yang::subtree(config,
        "/ietf-netconf-server:netconf-server");
    if (!netconfServer) {
        return {};
    }
    auto listen = yang::child(*netconfServer, "listen", "ietf-netconf-server");
    auto endpointsNode = listen
        ? yang::child(*listen, "endpoints", "ietf-netconf-server")
        : std::nullopt;
    if (!endpointsNode) {
        return {};
    }

    // Per-endpoint material/PAM/cert-to-name is supported
    // (nc_server_add_sctp_listener_ex); endpoints may differ.
    std::vector<std::pair<std::string, std::string>> bound; // key, endpoint

    for (auto endpointNode :
        yang::children(*endpointsNode, "endpoint", "ietf-netconf-server")) {
        auto sctp = yang::child(endpointNode, "sctp", "stelleri-sctp-server");
        if (!sctp) {
            continue; // ssh/tls/unix cases are never served
        }
        const std::string name = yang::value(endpointNode, "name",
                                     "ietf-netconf-server")
                                     .value_or("stelleri-sctp");
        const std::string what = std::format("DTLS endpoint '{}'", name);

        auto params = yang::child(*sctp, "sctp-server-parameters",
            "stelleri-sctp-server");
        std::vector<std::string> binds;
        if (params) {
            for (auto bind :
                yang::children(*params, "local-bind", "stelleri-sctp-server")) {
                const auto address = yang::value(bind, "local-address",
                    "stelleri-sctp-server");
                if (!address) {
                    continue;
                }
                const auto port = yang::u16(bind, "local-port",
                                      "stelleri-sctp-server")
                                      .value_or(6513);
                binds.push_back(std::format("{}:{}", *address, port));
                for (const auto& extra : yang::values(bind,
                         "additional-local-address", "stelleri-sctp-server")) {
                    binds.push_back(std::format("{}:{}", extra, port));
                }
            }
        }
        if (binds.empty()) {
            return fail(std::format(
                "{}: no sctp-server-parameters/local-bind configured; name the local address (and port) to listen on",
                what));
        }
        for (const auto& key : binds) {
            for (const auto& [boundKey, boundEndpoint] : bound) {
                if (boundKey == key) {
                    return fail(std::format(
                        "{}: local-bind {} is already bound by DTLS endpoint '{}'",
                        what, key, boundEndpoint));
                }
            }
            bound.emplace_back(key, name);
        }

        if (auto tlsParams = yang::child(*sctp, "tls-server-parameters",
                "stelleri-sctp-server")) {
            if (!hasMaterialDir) {
                return fail(std::format(
                    "{}: tls-server-parameters are configured but no DTLS material directory is configured (--dtls-material-dir); the endpoint cannot serve",
                    what));
            }
            auto resolved = resolveDtlsMaterial(config, *tlsParams, name);
            if (!resolved) {
                return std::unexpected(resolved.error());
            }
            (void)resolved;
        } else {
            // Migration path: bootstrap --dtls-* material of the
            // same-named (or sole) bootstrap endpoint. Without a
            // match the endpoint would silently not serve, so say
            // so at commit time instead.
            const DtlsBootstrapEndpoint* match = nullptr;
            for (const auto& candidate : bootstrap) {
                if (candidate.name == name || bootstrap.size() == 1) {
                    match = &candidate;
                    break;
                }
            }
            if (!match || !match->certPath || !match->keyPath || !match->caPath) {
                return fail(std::format(
                    "{}: no tls-server-parameters configured and no bootstrap --sctp/--dtls-* endpoint named '{}' to take certificate material from; configure tls-server-parameters (server-identity and client-authentication) or remove the endpoint",
                    what, name));
            }
        }
        // cert-to-name entries must be usable: known map-type,
        // name exactly for specified, fingerprint in
        // tls-fingerprint hex form when present.
        if (auto params = yang::child(*sctp, "netconf-server-parameters",
                "stelleri-sctp-server")) {
            if (auto mappings = yang::child(*params,
                    "client-identity-mappings", "ietf-netconf-server")) {
                for (auto entry : yang::children(*mappings,
                         "cert-to-name", "ietf-netconf-server")) {
                    const auto mapType = yang::identitySuffix(
                        yang::value(entry, "map-type",
                            "ietf-netconf-server").value_or(""));
                    const auto nameLeaf = yang::value(entry, "name",
                        "ietf-netconf-server");
                    const auto fingerprint = yang::value(entry,
                        "fingerprint", "ietf-netconf-server");
                    const bool known = mapType == "specified"
                        || mapType == "san-rfc822-name"
                        || mapType == "san-dns-name"
                        || mapType == "san-ip-address"
                        || mapType == "san-any"
                        || mapType == "common-name";
                    if (!known) {
                        return fail(std::format(
                            "{}: cert-to-name map-type '{}' is not an ietf-x509-cert-to-name identity",
                            what, mapType));
                    }
                    if ((mapType == "specified") != nameLeaf.has_value()) {
                        return fail(std::format(
                            "{}: cert-to-name name is required exactly for map-type specified", what));
                    }
                    if (fingerprint) {
                        const auto& fp = *fingerprint;
                        bool ok = fp.size() >= 5 && (fp.size() % 3) == 2;
                        for (std::size_t i = 0; ok && i < fp.size(); ++i) {
                            ok = (i % 3 == 2) ? fp[i] == ':'
                                : std::isxdigit(
                                      static_cast<unsigned char>(fp[i])) != 0;
                        }
                        if (!ok) {
                            return fail(std::format(
                                "{}: cert-to-name fingerprint is not in tls-fingerprint hex form", what));
                        }
                    }
                }
            }
        }
    }
    return {};
}

} // namespace stelleri::netconf
