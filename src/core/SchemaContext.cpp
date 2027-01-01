#include "core/SchemaContext.hpp"

#include "core/SchemaMount.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/Module.hpp>
#include <libnetconf2/server_config.h>

#include <array>
#include <stdexcept>
#include <string_view>
#include <format>
#include <vector>

namespace stelleri {

  namespace {

    // ly_ctx_new() loads libyang's internal modules (ietf-yang-semver,
    // ietf-yang-library-semver, ...) from the search path given at
    // creation time only; directories added afterwards with
    // ly_ctx_set_searchdir() are too late for them. The creation
    // search path is a PATH_SEPARATOR (':') separated list, so pass
    // every bundled directory up front, in canonical order.
    std::filesystem::path yangSearchPath(const std::filesystem::path& yangDir)
    {
      std::string path;
      for (const auto* subdirectory :
        {"ietf", "iana", "libnetconf2", "openconfig", "", "libyang"}) {
        if (!path.empty()) {
          path += ':';
        }
        path += (yangDir / subdirectory).string();
      }
      return path;
    }

    constexpr std::array kModules{
      "ietf-yang-types",
      "ietf-inet-types",
      "ietf-datastores",
      "ietf-yang-library",
      "ietf-netconf",
      "ietf-netconf-acm",
      "ietf-netconf-monitoring",
      "ietf-netconf-nmda",
      "ietf-netconf-notifications",
      "ietf-netconf-with-defaults",
      // Keystore/truststore stack (RFC 9640/9641/9642, RFC 9645)
      // before every dependent: stelleri-wireless leafrefs into the
      // central keystore, and stelleri-sctp-server augments
      // ietf-netconf-server using the ietf-tls-server groupings,
      // whose inline-or-keystore/truststore choices only exist when
      // these modules and features are registered here. Loading
      // ietf-netconf-server also pulls its tcp/ssh imports in as
      // import-only modules; only tls-listen stays enabled among the
      // listen features (the gated listen container has to exist for
      // the unix-socket endpoint; see featuresFor).
      "ietf-crypto-types",
      "ietf-keystore",
      "ietf-truststore",
      "ietf-tls-common",
      "ietf-tls-server",
      "ietf-netconf-server",
      "ietf-interfaces",
      "ietf-ip",
      "ietf-routing",
      "ietf-routing-types",
      "ietf-ipv4-unicast-routing",
      "ietf-ipv6-unicast-routing",
      "ietf-network-instance",
      "ietf-yang-schema-mount",
      "ietf-access-control-list",
      "ietf-system",
      "ietf-hardware",
      "iana-hardware",
      "iana-if-type",
      "iana-routing-types",
      // openconfig-lldp's suppress-tlv-advertisement leaf-list holds
      // identityrefs into openconfig-lldp-types, so that module must be
      // implemented (not just imported) for its identities to resolve in
      // JSON/path identityref values.
      "openconfig-lldp-types",
      "openconfig-lldp",
      "openconfig-wifi-types",
      "stelleri-wireless",
      "stelleri-if-type",
      "stelleri-interfaces",
      "stelleri-routing",
      "stelleri-fib",
      "stelleri-ipfw",
      // ZFS before jail/vm (both leafref datasets), jail before
      // vnet (vnet-root augments the jail list).
      "stelleri-zfs",
      "stelleri-jail",
      "stelleri-vm",
      "stelleri-vnet",
      "ietf-subscribed-notifications",
      "ietf-yang-push",
      "ietf-system-capabilities",
      "ietf-notification-capabilities",
      "stelleri-sctp-server",
      "stelleri-netgraph",
      "stelleri-system",
    };

    std::vector<std::string> featuresFor(std::string_view module)
    {
      if (module == "ietf-netconf") {
        return {"candidate", "startup", "validate", "xpath",
          "confirmed-commit", "writable-running"};
      }
      if (module == "ietf-netconf-nmda") {
        return {"origin", "with-defaults"};
      }
      if (module == "ietf-crypto-types") {
        // Only cleartext key material is resolved (wireless
        // symmetric secrets, DTLS private keys). Hidden/encrypted
        // keys, encrypted/cleartext passwords, CSR generation and
        // certificate-expiration notifications are not implemented
        // and must not be advertised. one-asymmetric-key-format
        // (PKCS#8) private keys materialize to PEM; the
        // one-symmetric-key-format (OneSymmetricKey) identity is
        // not unwrapped -- wireless secrets are raw octet strings.
        return {"cleartext-symmetric-keys", "cleartext-private-keys",
          "one-asymmetric-key-format"};
      }
      if (module == "ietf-keystore") {
        // Central keystore with both key kinds, plus the inline
        // definitions the ietf-tls-server groupings offer for the
        // DTLS server identity. Encrypted keys inside it are
        // gated by the ietf-crypto-types features above.
        return {"central-keystore-supported", "inline-definitions-supported",
          "asymmetric-keys", "symmetric-keys"};
      }
      if (module == "ietf-truststore") {
        // Central truststore certificate bags (DTLS client CA /
        // pinned EE certificates), plus inline definitions.
        // public-keys is not advertised: raw-public-key client
        // authentication is not resolved.
        return {"central-truststore-supported", "inline-definitions-supported",
          "certificates"};
      }
      if (module == "ietf-tls-common") {
        // DTLS 1.2 is the floor the libnetconf2 delta enforces.
        // hello-params (cipher suites, versions) is not passed to
        // the listener, so it is not advertised: configuring it
        // must fail validation, not be silently ignored.
        return {"tls12"};
      }
      if (module == "ietf-tls-server") {
        // X.509 server identity + mandatory X.509 client
        // authentication, exactly the DTLS-over-SCTP transport.
        // Raw public keys, TLS 1.2/1.3 PSK identities and
        // keepalives are not implemented.
        return {"server-ident-x509-cert", "client-auth-supported",
          "client-auth-x509-cert"};
      }
      if (module == "ietf-netconf-server") {
        // The central container exists so the stelleri-sctp-server
        // augment has somewhere to land. tls-listen must stay on: the
        // listen container is gated by "ssh-listen or tls-listen", and
        // the libnetconf2 unix-socket endpoint (the one transport
        // always served) is augmented under listen/endpoints. ssh-listen
        // and both call-home features stay off: those transports are
        // never served, and endpoint config for them must fail
        // validation, not be silently ignored.
        return {"central-netconf-server-supported", "tls-listen"};
      }
      if (module == "ietf-interfaces") {
        return {"if-mib"};
      }
      if (module == "ietf-routing") {
        return {"multiple-ribs"};
      }
      if (module == "ietf-access-control-list") {
        return {"ipv4", "ipv6", "match-on-ipv4", "match-on-ipv6",
          "match-on-tcp", "match-on-udp", "match-on-icmp", "match-on-eth",
          "eth", "mixed-eth-ipv4", "mixed-eth-ipv6", "mixed-eth-ipv4-ipv6",
          "acl-aggregate-stats", "interface-attachment"};
      }
      if (module == "ietf-system") {
        // Hostname/timezone/DNS/NTP are implemented by SystemPlugin.
        // authentication/local-users/radius are deliberately not
        // advertised: no password-database management from stellerid.
        // ntp-udp-port/dns-udp-tcp-port neither: chronyd command
        // socket / unbound control socket have no per-server port
        // in the implemented reconcile.
        return {"timezone-name", "ntp"};
      }
      if (module == "ietf-hardware") {
        // HardwarePlugin populates the component list from devinfo
        // and hw.* sysctls. entity-mib, hardware-state and
        // hardware-sensor are not advertised: no ENTITY-MIB, and no
        // admin/oper state or sensor readings are derivable.
        return {};
      }
      if (module == "ietf-subscribed-notifications") {
        // Dynamic subscriptions only: no configured subscriptions,
        // no JSON encoding, no DSCP/QoS (features not implemented).
        return {"encode-xml", "replay", "subtree", "xpath"};
      }
      if (module == "ietf-yang-push") {
        return {"on-change"};
      }
      if (module == "stelleri-sctp-server") {
        return {"sctp-listen"};
      }
      if (module == "stelleri-ipfw") {
        // NAT44 instances and dummynet pipes/queues are configured by
        // FirewallPlugin from /stelleri-ipfw:ipfw; the action leaves
        // compile to O_NAT/O_PIPE/O_QUEUE.
        return {"ipfw-nat", "ipfw-dummynet"};
      }
      return {};
    }

  } // namespace

  SchemaContext::SchemaContext(std::filesystem::path yangDir)
    : m_context(
        yangSearchPath(yangDir), libyang::ContextOptions::DisableSearchCwd)
  {
    // Search-directory order is the duplicate-module resolution rule:
    // several modules exist in more than one bundled directory
    // (ietf-yang-library, ietf-yang-schema-mount, ietf-datastores,
    // ietf-inet-types and ietf-yang-types in ietf/ and libyang/;
    // ietf-netconf-acm and ietf-netconf-monitoring in ietf/ and
    // libnetconf2/; iana-crypt-hash in iana/ and libnetconf2/).
    // The ietf/ and iana/ copies are canonical (yang/README.md), so
    // they come first and libyang/ -- only needed for libyang's own
    // modules -- comes last (yangSearchPath above). The yang-library
    // locations generated from this context then name the canonical
    // files, and the mounted-schema context loads exactly those.
    installSchemaMountCallback(m_context);

    // libnetconf2's server-configuration module set loads first, before
    // any stelleri module: nc_server_config_load_modules() replaces each
    // covered module's enabled features with libnetconf2's own fixed
    // lists (ietf-keystore without "symmetric-keys", ietf-crypto-types
    // without "cleartext-symmetric-keys", ietf-netconf-server with every
    // listen feature, ...). Running it after the kModules loop would
    // disable the keystore/truststore subtrees that stelleri-wireless
    // and ietf-tls-server leafref into and fail the whole reload. The
    // loop below then reloads every module it covers with featuresFor(),
    // so stelleri's curated features win in the end; modules libnetconf2
    // loads beyond kModules (ssh/tcp/iana/x509-cert-to-name/
    // libnetconf2-netconf-server) keep its own features.
    ly_ctx* rawContext = retrieveContext(m_context);
    if (nc_server_config_load_modules(&rawContext) != 0) {
      throw std::runtime_error(
        "cannot load NETCONF server configuration modules");
    }

    m_loaded.reserve(kModules.size());
    for (const auto* name : kModules) {
      m_context.loadModule(name, std::nullopt, featuresFor(name));
      m_loaded.emplace_back(name);
    }

    // loadModule() alone does not implement the module, and the ipv4/ipv6
    // augments into ietf-interfaces only resolve once ietf-ip is
    // implemented. Do it here, before any data trees exist in this context
    // (implementing a module afterwards invalidates schema pointers).
    if (auto ipModule = m_context.getModuleLatest("ietf-ip");
      ipModule && !ipModule->implemented()) {
      ipModule->setImplemented();
    }
    // Subscription/SCTP modules likewise: their notifications, RPCs
    // and operational trees must exist before any data trees do.
    // libnetconf2-netconf-server implemented here, not in
    // NetconfServer::start(): implementing a module after a
    // yang-library was generated changes the module set (and its
    // content-id), and a seeded/persisted yang-library would then
    // mismatch the provisioned one at shared-schema mount time.
    // loadModule with the feature, not setImplemented: the module
    // is already implemented by nc_server_config_load_modules(),
    // and setImplemented() on an implemented module does not
    // enable features.
    m_context.loadModule("libnetconf2-netconf-server", std::nullopt,
      std::vector<std::string>{"unix-socket-path"});
    if (auto module = m_context.getModuleLatest("libnetconf2-netconf-server");
      module && !module->implemented()) {
      module->setImplemented({"unix-socket-path"});
    }
    for (const auto* name :
      {"ietf-subscribed-notifications", "ietf-yang-patch", "ietf-yang-push",
        "ietf-system-capabilities", "ietf-notification-capabilities",
        "ietf-system", "ietf-hardware", "iana-hardware",
        "openconfig-lldp-types",
        // Keystore/truststore/tls/netconf-server before the
        // modules that leafref/augment into them, so the
        // central containers and the sctp-dtls transport case
        // exist in data trees.
        "ietf-crypto-types", "ietf-keystore", "ietf-truststore",
        "ietf-tls-common", "ietf-tls-server", "ietf-netconf-server",
        "stelleri-sctp-server", "openconfig-wifi-types", "stelleri-wireless",
        "stelleri-netgraph", "stelleri-zfs", "stelleri-jail", "stelleri-vm",
        "stelleri-vnet", "stelleri-system"}) {
      if (auto module = m_context.getModuleLatest(name);
        module && !module->implemented()) {
        module->setImplemented();
      }
    }
  }

} // namespace stelleri
