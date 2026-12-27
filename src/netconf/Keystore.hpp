#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <filesystem>
#include <optional>
#include <string>

namespace stelleri::netconf {

/// PEM files materialized from ietf-keystore / ietf-truststore /
/// inline ietf-tls-server definitions, for libnetconf2's
/// path-based DTLS listener API (nc_server_sctp_set_dtls_params).
struct DtlsMaterialPaths {
    std::string certPath;
    std::string keyPath;
    std::string caPath;
    /// Digest of the three PEM bodies, so a key/cert rotation that
    /// keeps the same file paths is still detected as a change.
    std::string digest;
};

/// Resolve one endpoint's tls-server-parameters (the
/// ietf-tls-server grouping instantiated by stelleri-sctp-server)
/// against the full configuration tree `config` -- the central
/// keystore/truststore are top-level siblings of
/// ietf-netconf-server, so a netconf-server subtree alone cannot
/// resolve the references -- and write the server certificate
/// chain, private key and client CA/EE certificates as PEM files
/// under `dir` (created 0700; the key file is 0600; files are
/// only rewritten when their content changes).
///
/// Server identity: the certificate case only, inline-definition
/// or central-keystore-reference (asymmetric key + named
/// certificate). Client authentication: ca-certs and/or ee-certs,
/// each inline-definition or central-truststore-reference to a
/// certificate bag; both are combined into the CA file.
///
/// cert-data values are the RFC 9640 CMS degenerate SignedData
/// form; the certificates are extracted from it. A bare DER
/// X.509 certificate is also accepted. Private keys must be
/// cleartext (hidden/encrypted keys are an error, never a silent
/// fallback), in rsa/ec/one-asymmetric (PKCS#8) format.
///
/// Any missing or unresolvable piece is an error naming it. The
/// caller decides about bootstrap fallback; this function never
/// substitutes other material.
Result<DtlsMaterialPaths> materializeDtlsMaterial(
    const std::optional<libyang::DataNode>& config,
    const libyang::DataNode& tlsServerParameters,
    const std::filesystem::path& dir,
    const std::string& endpointName);

/// PEM for one cert-data value: CMS degenerate SignedData
/// (extracting every certificate, in order) or a bare DER X.509
/// certificate. Exposed for tests.
Result<std::string> certificatePemFromCertData(const std::string& der);

/// PEM for a cleartext private key in the named
/// ietf-crypto-types format identity (with or without module
/// prefix). Exposed for tests.
Result<std::string> privateKeyPem(const std::string& der,
    const std::string& formatIdentity);

} // namespace stelleri::netconf
