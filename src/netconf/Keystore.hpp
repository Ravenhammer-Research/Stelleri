#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <filesystem>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::netconf {

  /// PEM files materialized from ietf-keystore / ietf-truststore /
  /// inline ietf-tls-server definitions, for libnetconf2's
  /// path-based per-listener DTLS API
  /// (nc_server_add_sctp_listener_ex).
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

  /// One bootstrap DTLS endpoint (daemon --sctp/--dtls-* flags), for
  /// validating a configured endpoint that has no
  /// tls-server-parameters yet: such an endpoint is served from the
  /// bootstrap material of the same-named (or sole) bootstrap
  /// endpoint, as a migration path to configured material.
  struct DtlsBootstrapEndpoint {
    std::string name;
    std::optional<std::string> certPath;
    std::optional<std::string> keyPath;
    std::optional<std::string> caPath;
    std::optional<std::string> pamService;
  };

  /// Validate every configured sctp-dtls endpoint in `config` (a full
  /// configuration tree, keystore/truststore included) the way the
  /// listener refresh will resolve it, without writing any material:
  /// an endpoint must name at least one local-bind; tls-server-
  /// parameters, when present, must resolve against the
  /// keystore/truststore (and a material directory must be
  /// configured); without tls-server-parameters a bootstrap endpoint
  /// must match by name (or be the sole bootstrap endpoint); no two
  /// endpoints may bind the same address/port; endpoints may carry differing material/PAM/cert-to-name
  /// (per-listener parameters in the libnetconf2 delta); cert-to-name
  /// entries are checked for a known map-type, name exactly for
  /// specified, and tls-fingerprint form. The error names the
  /// endpoint and the fix.
  /// Non-SCTP endpoints are ignored (never served). This is the
  /// commit/validate-time check; edit-config to candidate is not
  /// checked, so an endpoint and its keystore material can be built
  /// up over several edits.
  Result<> validateDtlsEndpoints(
    const std::optional<libyang::DataNode>& config,
    bool hasMaterialDir,
    const std::vector<DtlsBootstrapEndpoint>& bootstrap);

  /// PEM for one cert-data value: CMS degenerate SignedData
  /// (extracting every certificate, in order) or a bare DER X.509
  /// certificate. Exposed for tests.
  Result<std::string> certificatePemFromCertData(const std::string& der);

  /// PEM for a cleartext private key in the named
  /// ietf-crypto-types format identity (with or without module
  /// prefix). Exposed for tests.
  Result<std::string> privateKeyPem(
    const std::string& der, const std::string& formatIdentity);

} // namespace stelleri::netconf
