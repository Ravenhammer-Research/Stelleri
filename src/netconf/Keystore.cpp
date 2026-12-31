#include "netconf/Keystore.hpp"

#include "core/YangUtils.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <format>
#include <fstream>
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

std::optional<std::string> base64Decode(const std::string& text)
{
    static constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    int value = 0;
    int bits = -8;
    for (const char ch : text) {
        if (ch == '=') {
            break;
        }
        const char* pos = std::strchr(table, ch);
        if (pos == nullptr) {
            if (ch == '\n' || ch == ' ' || ch == '\t' || ch == '\r') {
                continue;
            }
            return std::nullopt;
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

std::string base64Encode(const std::string& data)
{
    static constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    std::size_t i = 0;
    while (i + 3 <= data.size()) {
        const auto n = (static_cast<std::uint32_t>(
                            static_cast<unsigned char>(data[i]))
                           << 16)
            | (static_cast<std::uint32_t>(
                   static_cast<unsigned char>(data[i + 1]))
                << 8)
            | static_cast<std::uint32_t>(
                  static_cast<unsigned char>(data[i + 2]));
        out.push_back(table[(n >> 18) & 0x3f]);
        out.push_back(table[(n >> 12) & 0x3f]);
        out.push_back(table[(n >> 6) & 0x3f]);
        out.push_back(table[n & 0x3f]);
        i += 3;
    }
    if (i < data.size()) {
        std::uint32_t n = static_cast<std::uint32_t>(
                              static_cast<unsigned char>(data[i]))
            << 16;
        if (i + 1 < data.size()) {
            n |= static_cast<std::uint32_t>(
                     static_cast<unsigned char>(data[i + 1]))
                << 8;
        }
        out.push_back(table[(n >> 18) & 0x3f]);
        out.push_back(table[(n >> 12) & 0x3f]);
        out.push_back(i + 1 < data.size() ? table[(n >> 6) & 0x3f] : '=');
        out.push_back('=');
    }
    return out;
}

std::string pemEncode(const char* label, const std::string& der)
{
    const std::string body = base64Encode(der);
    std::string out = "-----BEGIN ";
    out += label;
    out += "-----\n";
    for (std::size_t i = 0; i < body.size(); i += 64) {
        out += body.substr(i, 64);
        out += '\n';
    }
    out += "-----END ";
    out += label;
    out += "-----\n";
    return out;
}

// Minimal DER TLV walker: enough to find the certificates inside
// a CMS degenerate SignedData (RFC 5652 Section 5.2) without
// linking OpenSSL into stelleri-netconf for this alone. Only
// single-byte tags occur in ContentInfo/SignedData/Certificate.
struct Tlv {
    std::uint8_t tag = 0;
    std::size_t headerSize = 0;
    std::size_t length = 0; // content length
    std::size_t total() const { return headerSize + length; }
};

std::optional<Tlv> parseTlv(const std::string& der, std::size_t offset)
{
    if (offset + 2 > der.size()) {
        return std::nullopt;
    }
    Tlv tlv;
    tlv.tag = static_cast<std::uint8_t>(der[offset]);
    if ((tlv.tag & 0x1f) == 0x1f) {
        return std::nullopt; // multi-byte tag: not in these structures
    }
    const auto firstLength = static_cast<std::uint8_t>(der[offset + 1]);
    if (firstLength < 0x80) {
        tlv.headerSize = 2;
        tlv.length = firstLength;
    } else {
        const std::size_t lengthBytes = firstLength & 0x7f;
        if (lengthBytes == 0 || lengthBytes > 4
            || offset + 2 + lengthBytes > der.size()) {
            return std::nullopt; // indefinite form is not DER
        }
        tlv.headerSize = 2 + lengthBytes;
        tlv.length = 0;
        for (std::size_t i = 0; i < lengthBytes; ++i) {
            tlv.length = (tlv.length << 8)
                | static_cast<std::uint8_t>(der[offset + 2 + i]);
        }
    }
    if (offset + tlv.total() > der.size()) {
        return std::nullopt;
    }
    return tlv;
}

/// Children TLV offsets inside a constructed value's content.
std::optional<std::vector<std::size_t>> childOffsets(
    const std::string& der, std::size_t offset, const Tlv& parent)
{
    std::vector<std::size_t> offsets;
    std::size_t pos = offset + parent.headerSize;
    const std::size_t end = offset + parent.total();
    while (pos < end) {
        auto childTlv = parseTlv(der, pos);
        if (!childTlv || pos + childTlv->total() > end) {
            return std::nullopt;
        }
        offsets.push_back(pos);
        pos += childTlv->total();
    }
    if (pos != end) {
        return std::nullopt;
    }
    return offsets;
}

std::string digestOf(const std::string& a, const std::string& b,
    const std::string& c)
{
    // FNV-1a; change detection only, not a security boundary.
    std::uint64_t hash = 1469598103934665603ULL;
    for (const auto* part : {&a, &b, &c}) {
        for (const char ch : *part) {
            hash ^= static_cast<unsigned char>(ch);
            hash *= 1099511628211ULL;
        }
        hash ^= 0xff;
        hash *= 1099511628211ULL;
    }
    char buffer[32] = {};
    std::snprintf(buffer, sizeof(buffer), "%016llx",
        static_cast<unsigned long long>(hash));
    return buffer;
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
    auto outer = parseTlv(der, 0);
    if (!outer || outer->tag != 0x30 || outer->total() != der.size()) {
        return fail("cert-data is not a single DER SEQUENCE");
    }
    auto children = childOffsets(der, 0, *outer);
    if (!children || children->empty()) {
        return fail("cert-data DER does not parse");
    }
    const std::size_t first = (*children)[0];
    auto firstTlv = parseTlv(der, first);
    if (!firstTlv || firstTlv->tag != 0x06) {
        // Bare X.509 certificate: SEQUENCE { tbsCertificate SEQUENCE, ... }.
        return pemEncode("CERTIFICATE", der);
    }
    // ContentInfo: SEQUENCE { contentType OID, [0] EXPLICIT content }.
    static constexpr std::array<std::uint8_t, 9> kSignedDataOid{
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02};
    const std::string oid = der.substr(first + firstTlv->headerSize,
        firstTlv->length);
    if (oid.size() != kSignedDataOid.size()
        || std::memcmp(oid.data(), kSignedDataOid.data(), oid.size()) != 0) {
        return fail("cert-data CMS content type is not signedData");
    }
    if (children->size() != 2) {
        return fail("cert-data CMS ContentInfo is malformed");
    }
    const std::size_t explicitOffset = (*children)[1];
    auto explicitTlv = parseTlv(der, explicitOffset);
    if (!explicitTlv || explicitTlv->tag != 0xa0) {
        return fail("cert-data CMS content is not [0] EXPLICIT");
    }
    auto signedDataOffsets = childOffsets(der, explicitOffset, *explicitTlv);
    if (!signedDataOffsets || signedDataOffsets->size() != 1) {
        return fail("cert-data CMS SignedData is malformed");
    }
    const std::size_t signedDataOffset = (*signedDataOffsets)[0];
    auto signedData = parseTlv(der, signedDataOffset);
    if (!signedData || signedData->tag != 0x30) {
        return fail("cert-data CMS SignedData is not a SEQUENCE");
    }
    auto parts = childOffsets(der, signedDataOffset, *signedData);
    if (!parts) {
        return fail("cert-data CMS SignedData does not parse");
    }
    // SignedData ::= SEQUENCE { version, digestAlgorithms SET,
    //   encapContentInfo, certificates [0] IMPLICIT OPTIONAL,
    //   crls [1] IMPLICIT OPTIONAL, signerInfos SET }
    std::string pem;
    for (const std::size_t partOffset : *parts) {
        auto part = parseTlv(der, partOffset);
        if (!part || part->tag != 0xa0) {
            continue;
        }
        auto certOffsets = childOffsets(der, partOffset, *part);
        if (!certOffsets) {
            return fail("cert-data CMS certificate set does not parse");
        }
        for (const std::size_t certOffset : *certOffsets) {
            auto cert = parseTlv(der, certOffset);
            if (!cert) {
                return fail("cert-data CMS certificate does not parse");
            }
            if (cert->tag != 0x30) {
                continue; // attribute certificate choice; not an X.509 cert
            }
            pem += pemEncode("CERTIFICATE",
                der.substr(certOffset, cert->total()));
        }
    }
    if (pem.empty()) {
        return fail("cert-data CMS SignedData holds no certificates");
    }
    return pem;
}

Result<std::string> privateKeyPem(const std::string& der,
    const std::string& formatIdentity)
{
    const std::string format = yang::identitySuffix(formatIdentity);
    const char* label = nullptr;
    if (format == "rsa-private-key-format") {
        label = "RSA PRIVATE KEY";
    } else if (format == "ec-private-key-format") {
        label = "EC PRIVATE KEY";
    } else if (format == "one-asymmetric-key-format") {
        label = "PRIVATE KEY"; // PKCS#8 OneAsymmetricKey
    } else {
        return fail(std::format("unsupported private-key-format '{}'", formatIdentity));
    }
    auto outer = parseTlv(der, 0);
    if (!outer || outer->tag != 0x30 || outer->total() != der.size()) {
        return fail("cleartext-private-key is not a single DER SEQUENCE");
    }
    return pemEncode(label, der);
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
