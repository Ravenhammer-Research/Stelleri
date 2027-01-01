#include "netconf/Server.hpp"

#include "core/SchemaMount.hpp"
#include "core/YangUtils.hpp"
#include "kernel/Module.hpp"
#include "kernel/System.hpp"
#include "kernel/Wireless.hpp"
#include "netconf/ConfigChange.hpp"
#include "netconf/Filter.hpp"
#include "netconf/Keystore.hpp"
#include "netconf/Notifications.hpp"

#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Module.hpp>
#include <libyang-cpp/SchemaNode.hpp>

#include <libyang/libyang.h>
#include <nc_server.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <optional>
#include <pwd.h>
#include <security/pam_appl.h>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

// libnetconf2 DTLS-over-SCTP delta public API
// (docs/libnetconf2-sctp-delta.md). These declarations belong in
// the delta's nc_server.h; they are repeated here because the
// subtree snapshot stelleri builds against does not carry the
// updated header yet. Keep in sync with session_p.h.
extern "C" {
  struct nc_sctp_cert_to_name {
    const char* fingerprint;
    const char* map_type;
    const char* name;
  };
  int nc_server_remove_sctp_listener(
    const char* address, std::uint16_t port, NC_TRANSPORT_IMPL ti);
  int nc_server_add_sctp_listener_ex(const char* const* addresses,
    std::size_t address_count,
    std::uint16_t port,
    NC_TRANSPORT_IMPL ti,
    const char* endpt_name,
    const char* cert_path,
    const char* key_path,
    const char* ca_path,
    const char* pam_service,
    const nc_sctp_cert_to_name* maps,
    std::size_t map_count,
    std::uint16_t outbound_streams,
    std::uint16_t inbound_streams);
}

namespace stelleri {

  NetconfServer* NetconfServer::s_instance = nullptr;

  namespace {

    std::optional<DatastoreType> datastoreFrom(
      const std::optional<libyang::DataNode>& container)
    {
      if (!container) {
        return std::nullopt;
      }
      for (auto node : container->immediateChildren()) {
        const auto name = node.schema().name();
        if (name == "running") {
          return DatastoreType::Running;
        }
        if (name == "candidate") {
          return DatastoreType::Candidate;
        }
        if (name == "startup") {
          return DatastoreType::Startup;
        }
        if (name == "operational") {
          return DatastoreType::Operational;
        }
      }
      return std::nullopt;
    }

    std::optional<DatastoreType> datastoreFromIdentity(
      const std::string& identity)
    {
      const auto name = yang::identitySuffix(identity);
      if (name == "running") {
        return DatastoreType::Running;
      }
      if (name == "candidate") {
        return DatastoreType::Candidate;
      }
      if (name == "startup") {
        return DatastoreType::Startup;
      }
      if (name == "operational") {
        return DatastoreType::Operational;
      }
      return std::nullopt;
    }

    NC_WD_MODE withDefaults(const libyang::DataNode& rpc)
    {
      const auto value = yang::value(rpc, "with-defaults");
      if (!value) {
        return NC_WD_EXPLICIT;
      }
      if (*value == "report-all") {
        return NC_WD_ALL;
      }
      if (*value == "report-all-tagged") {
        return NC_WD_ALL_TAG;
      }
      if (*value == "trim") {
        return NC_WD_TRIM;
      }
      return NC_WD_EXPLICIT;
    }

    lyd_node* duplicateSiblings(const std::optional<libyang::DataNode>& tree)
    {
      if (!tree) {
        return nullptr;
      }
      lyd_node* duplicate = nullptr;
      if (lyd_dup_siblings(getRawNode(*tree), nullptr, LYD_DUP_RECURSIVE,
            &duplicate) != LY_SUCCESS) {
        return nullptr;
      }
      return duplicate;
    }

    nc_server_reply* errorReply(const ly_ctx* ctx,
      const std::string& message,
      NC_ERR tag = NC_ERR_OP_FAILED)
    {
      lyd_node* error = nullptr;
      // These tags carry an error-type argument even though the public header
      // only documents it for operation-failed.
      if (tag == NC_ERR_OP_FAILED || tag == NC_ERR_ACCESS_DENIED ||
        tag == NC_ERR_OP_NOT_SUPPORTED || tag == NC_ERR_INVALID_VALUE) {
        error = nc_err(ctx, tag, NC_ERR_TYPE_APP);
      } else {
        error = nc_err(ctx, tag);
      }
      if (error) {
        nc_err_set_msg(error, message.c_str(), "en");
      }
      return nc_server_reply_err(error);
    }

    /// Build an rpc-reply from the original RPC with the data in the output
    /// "data" node. This is the only place that needs the libyang C API for
    /// replies: libyang-cpp does not expose creation of RPC output anyxml nodes.
    nc_server_reply* dataReply(const ly_ctx* ctx,
      lyd_node* rpcRaw,
      const std::optional<libyang::DataNode>& data,
      NC_WD_MODE wd)
    {
      lyd_node* reply = nullptr;
      if (lyd_dup_single(rpcRaw, nullptr, 0, &reply) != LY_SUCCESS) {
        return errorReply(ctx, "cannot duplicate RPC for the reply");
      }

      lyd_node* dataTree = duplicateSiblings(data);
      if (lyd_new_any(reply, nullptr, "data", dataTree, nullptr, 0,
            LYD_NEW_ANY_USE_VALUE | LYD_NEW_VAL_OUTPUT, nullptr) !=
        LY_SUCCESS) {
        lyd_free_siblings(reply);
        lyd_free_siblings(dataTree);
        return errorReply(ctx, "cannot build rpc-reply data node");
      }

      return nc_server_reply_data(reply, wd, NC_PARAMTYPE_FREE);
    }

    /// Reply carrying one output leaf (establish-subscription id and
    /// optional replay-start-time-revision).
    nc_server_reply* outputReply(const ly_ctx* ctx,
      lyd_node* rpcRaw,
      const std::vector<std::pair<std::string, std::string>>& leaves)
    {
      lyd_node* reply = nullptr;
      if (lyd_dup_single(rpcRaw, nullptr, 0, &reply) != LY_SUCCESS) {
        return errorReply(ctx, "cannot duplicate RPC for the reply");
      }
      for (const auto& [name, value] : leaves) {
        lyd_node* leaf = nullptr;
        if (lyd_new_term(reply, nullptr, name.c_str(), value.c_str(),
              LYD_NEW_VAL_OUTPUT, &leaf) != LY_SUCCESS) {
          lyd_free_siblings(reply);
          return errorReply(ctx, "cannot build rpc-reply output node");
        }
      }
      return nc_server_reply_data(reply, NC_WD_EXPLICIT, NC_PARAMTYPE_FREE);
    }

    nc_server_notif* makeNotification(
      const libyang::DataNode& tree, std::time_t timestamp)
    {
      lyd_node* duplicate = nullptr;
      if (lyd_dup_single(getRawNode(tree), nullptr, LYD_DUP_RECURSIVE,
            &duplicate) != LY_SUCCESS) {
        return nullptr;
      }
      const auto text = netconf::formatDateTime(timestamp);
      char* eventTime = ::strdup(text.c_str());
      auto* notification =
        nc_server_notif_new(duplicate, eventTime, NC_PARAMTYPE_FREE);
      if (!notification) {
        lyd_free_siblings(duplicate);
        free(eventTime);
      }
      return notification;
    }

    std::optional<std::string> operationMeta(const libyang::DataNode& node)
    {
      for (auto meta : node.meta()) {
        if (meta.name() == "operation") {
          return meta.valueStr();
        }
      }
      return std::nullopt;
    }

  } // namespace

  NetconfServer::NetconfServer(
    SchemaContext& schema, Datastore& datastore, NetconfOptions options)
    : m_schema(schema)
    , m_datastore(datastore)
    , m_options(std::move(options))
  {
    // Running changes emit netconf-config-change: the datastore invokes
    // this from successful transactions (commit, copy-config to running).
    m_datastore.setCommitNotification(
      [this](const ModInfo& info, SessionId session) {
        if (auto notification =
              netconf::configChangeNotification(m_schema.context(), info,
                usernameForSession(session), session, "running")) {
          sendNotification(*notification);
        }
      });
  }

  NetconfServer::~NetconfServer()
  {
    stop();
  }

  Result<> NetconfServer::start()
  {
    if (m_started) {
      return {};
    }
    // The session context doubles as the server configuration context: SSH
    // authentication checks ietf-ssh-server features in the session context.
    // Its modules (ietf-netconf-server and the keystore/truststore/ssh/tcp
    // stack) were loaded by SchemaContext before the stelleri modules:
    // nc_server_config_load_modules() replaces per-module features with
    // libnetconf2's fixed lists, so it must not run again here — reloading
    // ietf-keystore without "symmetric-keys" would disable the subtrees
    // stelleri-wireless and ietf-tls-server leafref into. nc_server_init_ctx()
    // is deliberately not called: it would enable every ietf-netconf feature
    // and advertise capabilities we do not implement.
    ly_ctx* serverCtx = retrieveContext(m_schema.context());
    if (auto netconfServer =
          m_schema.context().getModuleLatest("libnetconf2-netconf-server")) {
      netconfServer->setImplemented({"unix-socket-path"});
    }
    // RFC 8639/8641/9196 subscription modules and the SCTP transport
    // augment are loaded/implemented by SchemaContext; loading again
    // here is a no-op safeguard for contexts built another way.
    // Features are exactly what is implemented: no configured
    // subscriptions, no JSON encoding, no DSCP/QoS.
    try {
      m_schema.context().loadModule("ietf-subscribed-notifications",
        std::nullopt,
        std::vector<std::string>{"encode-xml", "replay", "subtree", "xpath"});
      m_schema.context().loadModule(
        "ietf-yang-push", std::nullopt, std::vector<std::string>{"on-change"});
      m_schema.context().loadModule(
        "ietf-system-capabilities", std::nullopt, std::vector<std::string>{});
      m_schema.context().loadModule("ietf-notification-capabilities",
        std::nullopt, std::vector<std::string>{});
      m_schema.context().loadModule("stelleri-sctp-server", std::nullopt,
        std::vector<std::string>{"sctp-listen"});
      for (const auto* name : {"ietf-subscribed-notifications",
             "ietf-yang-push", "ietf-system-capabilities",
             "ietf-notification-capabilities", "stelleri-sctp-server"}) {
        if (auto module = m_schema.context().getModuleLatest(name)) {
          module->setImplemented();
        }
      }
    } catch (const std::exception& e) {
      return fail(std::format(
        "cannot load subscription/SCTP YANG modules: {}", e.what()));
    }
    if (nc_server_init() != 0) {
      return fail("cannot initialize libnetconf2");
    }

    if (!m_options.sctpEndpoints.empty()) {
      // DTLS-over-SCTP needs the kernel SCTP stack; load it on
      // demand like every other kernel facility stelleri uses,
      // instead of failing (or tests skipping) when unloaded.
      if (auto loaded = kernel::ensureModule("sctp"); !loaded) {
        return loaded;
      }
    }
    for (const auto& endpoint : m_options.sctpEndpoints) {
      // Plain SCTP does not exist here: an endpoint without DTLS
      // certificate material is a configuration error, never a
      // fallback to unencrypted NETCONF.
      auto checkPath = [](const std::optional<std::string>& path,
                         const char* name) -> Result<> {
        if (!path || path->empty()) {
          return fail(std::format("{} is required for DTLS-over-SCTP", name));
        }
        if (!std::filesystem::exists(*path)) {
          return fail(std::format("{} does not exist: {}", name, *path));
        }
        return {};
      };
      if (auto res = checkPath(endpoint.certPath, "DTLS certificate"); !res) {
        return res;
      }
      if (auto res = checkPath(endpoint.keyPath, "DTLS private key"); !res) {
        return res;
      }
      if (auto res = checkPath(endpoint.caPath, "DTLS CA certificate"); !res) {
        return res;
      }
      if (endpoint.address.empty() || endpoint.port == 0 ||
        endpoint.outboundStreams == 0 || endpoint.inboundStreams == 0) {
        return fail(
          std::format("invalid DTLS-over-SCTP endpoint '{}'", endpoint.name));
      }
    }

    lyd_node* config = nullptr;
    if (!m_options.unixSocketPath) {
      // Network listeners are deferred until their addresses exist, so the
      // UNIX socket is the only endpoint that can serve from startup.
      return fail(
        "no NETCONF endpoint configured (a UNIX socket is required at startup)");
    }
    {
      const std::filesystem::path socketPath(*m_options.unixSocketPath);
      if (nc_server_set_unix_socket_dir(socketPath.parent_path().c_str()) !=
          0 ||
        nc_server_config_add_unix_socket(serverCtx, "stelleri-unix",
          socketPath.filename().c_str(), "0660", nullptr, nullptr,
          &config) != 0) {
        lyd_free_all(config);
        return fail("cannot configure the NETCONF UNIX socket endpoint");
      }
      // No unix user-mapping: libnetconf2 then requires the
      // requested username to equal the peer uid's passwd name
      // for every user, including the daemon's own. A "*" mapping
      // for the daemon user (the old behaviour) let a root client
      // assert any username, defeating peer-credential identity.
    }
    if (lyd_new_implicit_tree(config, LYD_IMPLICIT_NO_STATE, nullptr) !=
      LY_SUCCESS) {
      lyd_free_all(config);
      return fail(
        "cannot add implicit nodes to the NETCONF server configuration");
    }
    if (nc_server_config_setup_data(config) != 0) {
      lyd_free_all(config);
      return fail("cannot apply the NETCONF server configuration");
    }
    lyd_free_all(config);

    m_poll = nc_ps_new();
    if (!m_poll) {
      return fail("cannot create the NETCONF poll session");
    }
    // RFC 8640: a publisher that does not support RFC 5277
    // create-subscription MUST NOT advertise the notification:1.0
    // capability. Dynamic subscriptions are indicated by the
    // ietf-subscribed-notifications/ietf-yang-push modules in the
    // hello/yang-library instead.
    if (nc_server_set_capab_withdefaults(
          NC_WD_EXPLICIT, NC_WD_ALL | NC_WD_ALL_TAG | NC_WD_TRIM) != 0) {
      return fail("cannot configure the with-defaults capability");
    }

    s_instance = this;
    nc_set_global_rpc_clb(&NetconfServer::rpcTrampoline);
    m_started = true;
    return {};
  }

  std::vector<SctpEndpointConfig> NetconfServer::effectiveSctpEndpoints()
  {
    // The full running tree, not just the netconf-server subtree:
    // tls-server-parameters reference the central ietf-keystore /
    // ietf-truststore, which are top-level siblings.
    auto running = m_datastore.getConfig(DatastoreType::Running);
    auto netconfServer =
      yang::subtree(running, "/ietf-netconf-server:netconf-server");
    if (!netconfServer) {
      return m_options.sctpEndpoints;
    }
    // A configured netconf-server tree is authoritative for the
    // endpoint list, certificate material included; bootstrap
    // --sctp/--dtls-* flags serve only until one exists.
    std::vector<SctpEndpointConfig> endpoints;
    auto listen = yang::child(*netconfServer, "listen", "ietf-netconf-server");
    auto endpointsNode = listen
      ? yang::child(*listen, "endpoints", "ietf-netconf-server")
      : std::nullopt;
    if (!endpointsNode ||
      yang::children(*endpointsNode, "endpoint", "ietf-netconf-server")
        .empty()) {
      // No configured endpoint entries: an empty netconf-server
      // container (materialized in startup.json by any commit)
      // is not an endpoint configuration, so the bootstrap
      // --sctp endpoints keep serving across restarts. The
      // configured tree becomes authoritative only once it
      // actually lists endpoints.
      return m_options.sctpEndpoints;
    }
    for (auto endpointNode :
      yang::children(*endpointsNode, "endpoint", "ietf-netconf-server")) {
      auto sctp = yang::child(endpointNode, "sctp", "stelleri-sctp-server");
      if (!sctp) {
        continue; // ssh/tls/unix cases are never served by stellerid
      }
      SctpEndpointConfig endpoint;
      endpoint.name = yang::value(endpointNode, "name", "ietf-netconf-server")
                        .value_or(endpoint.name);
      if (auto tlsParams = yang::child(
            *sctp, "tls-server-parameters", "stelleri-sctp-server")) {
        // Configured material must resolve as configured. On
        // failure the endpoint keeps no certificate paths and
        // does not serve; bootstrap paths are not substituted
        // for material the operator configured but that does
        // not resolve (that would silently serve a stale
        // identity after a botched rotation).
        if (!m_options.dtlsMaterialDir) {
          std::fprintf(stderr,
            "stellerid: warning: DTLS endpoint '%s' has "
            "tls-server-parameters but no DTLS material "
            "directory is configured (--dtls-material-dir)\n",
            endpoint.name.c_str());
        } else if (auto material = netconf::materializeDtlsMaterial(running,
                     *tlsParams, *m_options.dtlsMaterialDir, endpoint.name);
          material) {
          endpoint.certPath = material->certPath;
          endpoint.keyPath = material->keyPath;
          endpoint.caPath = material->caPath;
          endpoint.materialDigest = material->digest;
        } else {
          std::fprintf(stderr, "stellerid: warning: %s\n",
            material.error().message.c_str());
        }
      } else {
        // No tls-server-parameters: bootstrap certificate
        // paths from a same-named (or the sole) --sctp
        // endpoint, as before keystore resolution existed.
        // This is a migration path, not a steady state: warn
        // once per endpoint so the operator knows configured
        // material has not replaced the bootstrap flags yet.
        // Commit-time validation rejects the endpoint outright
        // when no bootstrap endpoint matches.
        for (const auto& bootstrap : m_options.sctpEndpoints) {
          if (bootstrap.name == endpoint.name ||
            m_options.sctpEndpoints.size() == 1) {
            endpoint.certPath = bootstrap.certPath;
            endpoint.keyPath = bootstrap.keyPath;
            endpoint.caPath = bootstrap.caPath;
            endpoint.pamService = bootstrap.pamService;
            if (!yang::child(
                  *sctp, "sctp-server-parameters", "stelleri-sctp-server")) {
              // No configured bind either: keep listening
              // where the bootstrap endpoint listened
              // instead of silently moving to ::6513.
              endpoint.address = bootstrap.address;
              endpoint.port = bootstrap.port;
              endpoint.additionalAddresses = bootstrap.additionalAddresses;
              endpoint.outboundStreams = bootstrap.outboundStreams;
              endpoint.inboundStreams = bootstrap.inboundStreams;
            }
            if (m_warnedBootstrapEndpoints.insert(endpoint.name).second) {
              std::fprintf(stderr,
                "stellerid: warning: DTLS endpoint '%s' has no "
                "tls-server-parameters; serving bootstrap "
                "--dtls-* material from endpoint '%s' until "
                "tls-server-parameters are configured\n",
                endpoint.name.c_str(), bootstrap.name.c_str());
            }
            break;
          }
        }
      }
      if (auto params = yang::child(
            *sctp, "sctp-server-parameters", "stelleri-sctp-server")) {
        bool first = true;
        for (auto bind :
          yang::children(*params, "local-bind", "stelleri-sctp-server")) {
          const auto address =
            yang::value(bind, "local-address", "stelleri-sctp-server");
          const auto port =
            yang::u16(bind, "local-port", "stelleri-sctp-server");
          if (!address) {
            continue;
          }
          if (first) {
            endpoint.address = *address;
            endpoint.port = port.value_or(endpoint.port);
            first = false;
          } else {
            endpoint.additionalAddresses.push_back(*address);
          }
          for (const auto& extra : yang::values(
                 bind, "additional-local-address", "stelleri-sctp-server")) {
            endpoint.additionalAddresses.push_back(extra);
          }
        }
        endpoint.outboundStreams =
          yang::u16(*params, "outbound-streams", "stelleri-sctp-server")
            .value_or(endpoint.outboundStreams);
        endpoint.inboundStreams =
          yang::u16(*params, "inbound-streams", "stelleri-sctp-server")
            .value_or(endpoint.inboundStreams);
      }
      if (auto pam =
            yang::value(*sctp, "pam-service", "stelleri-sctp-server")) {
        endpoint.pamService = *pam;
      }
      // ietf-x509-cert-to-name mapping (RFC 7407) under the
      // standard netconf-server-parameters grouping, in
      // configured order (list key id; libyang keeps
      // user-ordered list order).
      if (auto params = yang::child(
            *sctp, "netconf-server-parameters", "stelleri-sctp-server")) {
        if (auto mappings = yang::child(
              *params, "client-identity-mappings", "ietf-netconf-server")) {
          for (auto entry :
            yang::children(*mappings, "cert-to-name", "ietf-netconf-server")) {
            CertToNameEntry map;
            map.fingerprint =
              yang::value(entry, "fingerprint", "ietf-netconf-server");
            map.mapType = yang::identitySuffix(
              yang::value(entry, "map-type", "ietf-netconf-server")
                .value_or(""));
            map.name = yang::value(entry, "name", "ietf-netconf-server");
            endpoint.certToName.push_back(std::move(map));
          }
        }
      }
      endpoints.push_back(std::move(endpoint));
    }
    return endpoints;
  }

  Result<> NetconfServer::validateSctpEndpoints(
    const std::optional<libyang::DataNode>& config) const
  {
    std::vector<netconf::DtlsBootstrapEndpoint> bootstrap;
    bootstrap.reserve(m_options.sctpEndpoints.size());
    for (const auto& endpoint : m_options.sctpEndpoints) {
      bootstrap.push_back(
        netconf::DtlsBootstrapEndpoint{endpoint.name, endpoint.certPath,
          endpoint.keyPath, endpoint.caPath, endpoint.pamService});
    }
    return netconf::validateDtlsEndpoints(
      config, m_options.dtlsMaterialDir.has_value(), bootstrap);
  }

  Result<> NetconfServer::validateStartupEndpoints()
  {
    return validateSctpEndpoints(
      m_datastore.getConfig(DatastoreType::Running));
  }

  namespace {

    /// Everything a listener registration depends on, as one comparable
    /// string: a change re-registers the listener.
    std::string endpointSignature(const SctpEndpointConfig& endpoint)
    {
      std::string signature =
        std::format("{}:{}", endpoint.address, endpoint.port);
      for (const auto& address : endpoint.additionalAddresses) {
        signature.append(std::format(",{}", address));
      }
      signature.append(std::format("|{}/{}|{}|{}|{}|{}|{}",
        endpoint.outboundStreams, endpoint.inboundStreams,
        endpoint.certPath.value_or(""), endpoint.keyPath.value_or(""),
        endpoint.caPath.value_or(""), endpoint.materialDigest,
        endpoint.pamService.value_or("")));
      for (const auto& entry : endpoint.certToName) {
        signature.append(
          std::format("|map:{}:{}:{}", entry.fingerprint.value_or(""),
            entry.mapType, entry.name.value_or("")));
      }
      return signature;
    }

    bool hasMaterial(const SctpEndpointConfig& endpoint)
    {
      return endpoint.certPath && endpoint.keyPath && endpoint.caPath;
    }

  } // namespace

  void NetconfServer::startNetworkListeners()
  {
    if (!m_started || m_networkListenersBound) {
      return;
    }
    const auto endpoints = effectiveSctpEndpoints();
    // The listen address is provided by stelleri itself, so binding can fail
    // right after startup; retry from runOnce at most every few seconds.
    // Unbinding a removed listener is not throttled: a transport the
    // configuration no longer offers must stop accepting at once.
    const auto now = std::chrono::steady_clock::now();
    const bool throttled =
      m_lastNetworkAttempt != std::chrono::steady_clock::time_point{} &&
      now - m_lastNetworkAttempt < std::chrono::seconds(5);

    // Desired listeners: one per endpoint whose material resolved,
    // registered with that endpoint's own certificate material,
    // PAM service, cert-to-name mapping, multihoming addresses
    // (sctp_bindx on one socket) and INIT stream counts
    // (nc_server_add_sctp_listener_ex). Endpoints whose material
    // did not resolve do not bind: they cannot serve an identity
    // they do not have.
    std::map<std::string, const SctpEndpointConfig*> desired;
    for (const auto& endpoint : endpoints) {
      if (hasMaterial(endpoint)) {
        desired[endpoint.name] = &endpoint;
      } else {
        std::fprintf(stderr,
          "stellerid: warning: DTLS endpoint '%s' material did not "
          "resolve; not binding it\n",
          endpoint.name.c_str());
      }
    }

    bool allBound = true;
    for (auto it = m_boundSctpListeners.begin();
      it != m_boundSctpListeners.end();) {
      const auto want = desired.find(it->first);
      if (want != desired.end() &&
        it->second.signature == endpointSignature(*want->second)) {
        ++it;
        continue;
      }
      // Removed endpoint, or one whose registration changed:
      // unbind first (a changed endpoint re-registers below).
      if (nc_server_remove_sctp_listener(it->second.address.c_str(),
            it->second.port, NC_TI_SCTP_DTLS) != 0) {
        std::fprintf(stderr,
          "stellerid: warning: cannot unbind the DTLS-over-SCTP listener for endpoint '%s', will retry\n",
          it->first.c_str());
        allBound = false;
        ++it;
        continue;
      }
      it = m_boundSctpListeners.erase(it);
    }

    // No legacy global parameter set is configured: every listener
    // above is registered with nc_server_add_sctp_listener_ex()
    // and the libnetconf2 accept dispatch passes a snapshot of
    // the bind-registry entry it accepted from to
    // nc_accept_dtls_session_ex(), so endpoints with differing
    // certificate material/PAM/cert-to-name each serve their own
    // identity (docs/libnetconf2-sctp-delta.md).

    if (throttled) {
      m_networkListenersBound =
        allBound && m_boundSctpListeners.size() == desired.size();
      return;
    }
    m_lastNetworkAttempt = now;

    for (const auto& [name, endpoint] : desired) {
      if (m_boundSctpListeners.contains(name)) {
        continue;
      }
      std::vector<std::string> addresses{endpoint->address};
      addresses.insert(addresses.end(), endpoint->additionalAddresses.begin(),
        endpoint->additionalAddresses.end());
      std::vector<const char*> addressPtrs;
      for (const auto& address : addresses) {
        addressPtrs.push_back(address.c_str());
      }
      std::vector<nc_sctp_cert_to_name> maps;
      for (const auto& entry : endpoint->certToName) {
        maps.push_back(nc_sctp_cert_to_name{
          entry.fingerprint ? entry.fingerprint->c_str() : nullptr,
          entry.mapType.c_str(), entry.name ? entry.name->c_str() : nullptr});
      }
      // NC_TI_SCTP_DTLS is the only SCTP transport ever
      // registered; there is no plain-SCTP listener to fall
      // back to.
      if (nc_server_add_sctp_listener_ex(addressPtrs.data(),
            addressPtrs.size(), endpoint->port, NC_TI_SCTP_DTLS,
            "stelleri-unix", endpoint->certPath->c_str(),
            endpoint->keyPath->c_str(), endpoint->caPath->c_str(),
            endpoint->pamService ? endpoint->pamService->c_str() : nullptr,
            maps.empty() ? nullptr : maps.data(), maps.size(),
            endpoint->outboundStreams, endpoint->inboundStreams) != 0) {
        std::fprintf(stderr,
          "stellerid: warning: cannot bind the DTLS-over-SCTP listener for endpoint '%s' on %s:%u yet, will retry\n",
          name.c_str(), endpoint->address.c_str(), endpoint->port);
        allBound = false;
        continue;
      }
      m_boundSctpListeners[name] = BoundSctpListener{
        endpoint->address, endpoint->port, endpointSignature(*endpoint)};
    }
    m_networkListenersBound =
      allBound && m_boundSctpListeners.size() == desired.size();
  }

  void NetconfServer::refreshNetworkListeners()
  {
    if (!m_started) {
      return;
    }
    m_networkListenersBound = false;
    m_lastNetworkAttempt = {};
    startNetworkListeners();
  }

  void NetconfServer::stop()
  {
    m_subscriptions.clear();
    m_sessions.clear();
    m_lastActivity.clear();
    m_boundSctpListeners.clear();
    m_networkListenersBound = false;
    m_lastNetworkAttempt = {};
    if (m_poll) {
      nc_ps_clear(m_poll, 1, nullptr);
      nc_ps_free(m_poll);
      m_poll = nullptr;
    }
    if (m_started) {
      nc_set_global_rpc_clb(nullptr);
      nc_server_destroy();
      m_started = false;
    }
    if (s_instance == this) {
      s_instance = nullptr;
    }
  }

  namespace {

    // PAM account check for an already-authenticated UNIX peer:
    // pam_acct_mgmt only, no conversation/password (the user is
    // logged in; peer credentials proved who they are). Any PAM
    // prompt is refused by the null conversation.
    bool pamAccountOk(const std::string& service, const std::string& user)
    {
      // Fail closed on a missing service file: OpenPAM otherwise
      // falls back to the "other" service, which permits.
      if (service.empty() ||
        service.find('/') != std::string::npos ||
        !std::filesystem::exists(
          std::filesystem::path("/etc/pam.d") / service)) {
        return false;
      }
      pam_conv conv{};
      conv.conv = [](int, const struct pam_message**,
                      struct pam_response**, void*) -> int {
        return PAM_CONV_ERR;
      };
      pam_handle_t* pamh = nullptr;
      if (::pam_start(service.c_str(), user.c_str(), &conv, &pamh) !=
        PAM_SUCCESS) {
        return false;
      }
      const int rc = ::pam_acct_mgmt(pamh, 0);
      ::pam_end(pamh, rc);
      return rc == PAM_SUCCESS;
    }

  } // namespace

  NacmSubject NetconfServer::subjectForSession(nc_session* session) const
  {
    const std::string user =
      nc_session_get_username(session) ? nc_session_get_username(session) : "";
    switch (nc_session_get_ti(session)) {
      case NC_TI_UNIX:
        // Username is peer-derived: libnetconf2 gets the peer uid
        // from the socket (unsock_get_uid) and rejects a requested
        // username that is not the peer uid's passwd name, unless
        // a configured user-mapping allows it. Groups are the
        // system groups of that user (Nacm::subjectForUser).
        return Nacm::subjectForUser(user);
      case NC_TI_SCTP_DTLS:
        // The verified client certificate names the username sent
        // inside the DTLS tunnel (SAN, or CN when no name SAN), and
        // a configured PAM service additionally checks a password.
        // The username is authenticated, so system groups apply.
        // Plain SCTP would have no such binding, which is one more
        // reason it is rejected at accept time and never offered.
        return Nacm::subjectForUser(user);
      default:
        {
          // Unreachable: runOnce refuses every other transport.
          NacmSubject subject;
          subject.user = user;
          return subject;
        }
    }
  }

  void NetconfServer::dropSessionSubscriptions(std::uint32_t sessionId)
  {
    bool had = false;
    for (auto it = m_subscriptions.begin(); it != m_subscriptions.end();) {
      if (it->second.sessionId == sessionId) {
        had = true;
        it = m_subscriptions.erase(it);
      } else {
        ++it;
      }
    }
    if (had) {
      if (const auto it = m_sessions.find(sessionId); it != m_sessions.end()) {
        // One notif-status count per session, however many
        // subscriptions it held (see establish).
        nc_session_dec_notif_status(it->second);
      }
    }
  }

  Result<> NetconfServer::runOnce(int timeoutMs)
  {
    if (!m_started) {
      return fail("NETCONF server is not running");
    }

    startNetworkListeners();

    nc_session* session = nullptr;
    const auto accepted =
      nc_accept(0, retrieveContext(m_schema.context()), &session);
    switch (accepted) {
      case NC_MSG_HELLO:
        {
          // Only the UNIX socket and DTLS-over-SCTP are ever served.
          // Anything else (SSH, TLS, plain SCTP, fd) is refused here
          // even if a future libnetconf2 config enables it, so an
          // unauthenticated transport can never reach NACM subject
          // resolution.
          const auto ti = nc_session_get_ti(session);
          if (ti != NC_TI_UNIX && ti != NC_TI_SCTP_DTLS) {
            nc_session_set_status(session, NC_STATUS_INVALID);
            nc_session_free(session, nullptr);
            break;
          }
          if (ti == NC_TI_UNIX && m_options.unixPamService) {
            const std::string user = nc_session_get_username(session)
              ? nc_session_get_username(session)
              : "";
            if (!pamAccountOk(*m_options.unixPamService, user)) {
              nc_session_set_status(session, NC_STATUS_INVALID);
              nc_session_free(session, nullptr);
              break;
            }
          }
          if (m_options.maxSessions &&
            m_sessions.size() >= m_options.maxSessions) {
            nc_session_set_status(session, NC_STATUS_INVALID);
            nc_session_free(session, nullptr);
            break;
          }
          if (nc_ps_add_session(m_poll, session) != 0) {
            nc_session_free(session, nullptr);
            return fail("cannot add NETCONF session to the poll set");
          }
          m_sessions[nc_session_get_id(session)] = session;
          m_lastActivity[nc_session_get_id(session)] =
            std::chrono::steady_clock::now();
          if (auto notification = netconf::sessionStart(m_schema.context(),
                nc_session_get_username(session)
                  ? nc_session_get_username(session)
                  : "",
                nc_session_get_id(session),
                nc_session_get_host(session) ? nc_session_get_host(session)
                                             : "")) {
            sendNotification(*notification);
          }
          break;
        }
      case NC_MSG_WOULDBLOCK: break;
      case NC_MSG_BAD_HELLO:
      case NC_MSG_ERROR:
        // Keep serving established sessions.
        break;
      default: break;
    }

    session = nullptr;
    const auto polled = nc_ps_poll(m_poll, timeoutMs, &session);
    if (polled & NC_PSPOLL_ERROR) {
      return fail("NETCONF poll failed");
    }
    if (session && (polled & (NC_PSPOLL_RPC | NC_PSPOLL_BAD_RPC))) {
      m_lastActivity[nc_session_get_id(session)] =
        std::chrono::steady_clock::now();
    }

    if ((polled & NC_PSPOLL_SESSION_TERM) && session) {
      const auto id = nc_session_get_id(session);
      const std::string user = nc_session_get_username(session)
        ? nc_session_get_username(session)
        : "";
      [[maybe_unused]] auto closed = m_datastore.sessionClosed(id);
      dropSessionSubscriptions(id);
      m_sessions.erase(id);
      m_lastActivity.erase(id);
      nc_session_free(session, nullptr);
      if (auto notification = netconf::sessionEnd(
            m_schema.context(), user, id, std::nullopt, "dropped")) {
        sendNotification(*notification);
      }
    }

    checkIdleTimeout();
    serviceSubscriptions();
    flushPendingNotifications();

    // nc_ps_poll returns immediately when there is nothing to wait for.
    if (polled & (NC_PSPOLL_NOSESSIONS | NC_PSPOLL_TIMEOUT)) {
      std::this_thread::sleep_for(
        std::chrono::milliseconds(std::clamp(timeoutMs, 1, 50)));
    }
    return {};
  }

  std::string NetconfServer::usernameForSession(std::uint32_t sessionId) const
  {
    const auto it = m_sessions.find(sessionId);
    if (it == m_sessions.end() || !it->second) {
      return {};
    }
    return nc_session_get_username(it->second)
      ? nc_session_get_username(it->second)
      : "";
  }

  void NetconfServer::checkIdleTimeout()
  {
    if (!m_options.idleTimeoutSeconds) {
      return;
    }
    const auto now = std::chrono::steady_clock::now();
    for (auto it = m_lastActivity.begin(); it != m_lastActivity.end();) {
      if (now - it->second >=
        std::chrono::seconds(m_options.idleTimeoutSeconds)) {
        const auto id = it->first;
        if (const auto session = m_sessions.find(id);
          session != m_sessions.end()) {
          nc_session_set_status(session->second, NC_STATUS_INVALID);
          [[maybe_unused]] auto closed = m_datastore.sessionClosed(id);
          dropSessionSubscriptions(id);
        }
        it = m_lastActivity.erase(it);
      } else {
        ++it;
      }
    }
  }

  void NetconfServer::deliverToSession(std::uint32_t sessionId,
    const libyang::DataNode& notification,
    std::time_t timestamp)
  {
    const auto it = m_sessions.find(sessionId);
    if (it == m_sessions.end() ||
      nc_session_get_status(it->second) != NC_STATUS_RUNNING) {
      return;
    }
    auto* wire = makeNotification(notification, timestamp);
    if (!wire) {
      return;
    }
    nc_server_notif_send(it->second, wire, 0);
    nc_server_notif_free(wire);
  }

  bool NetconfServer::maySendStream(const Subscription& subscription,
    const libyang::DataNode& notification,
    std::time_t timestamp,
    const std::optional<libyang::DataNode>& nacm)
  {
    if (subscription.stopTime && timestamp > *subscription.stopTime) {
      return false;
    }
    auto matches = netconf::matchesFilter(
      notification, subscription.filter, m_schema.context());
    if (!matches || !*matches) {
      return false;
    }
    if (nacm && Nacm::isConfigured(*nacm)) {
      NacmEvaluator evaluator(*nacm, subscription.subject, notification);
      if (!evaluator.checkNotification(notification)) {
        return false;
      }
    }
    return true;
  }

  void NetconfServer::sendNotification(const libyang::DataNode& notification)
  {
    const auto now = std::time(nullptr);
    m_notificationLog.record(now, notification);
    // Queue for delivery after the current RPC round: a notification sent
    // ahead of the reply it belongs to (e.g. netconf-config-change during
    // commit) breaks clients whose receive loop expects the reply next.
    // runOnce() flushes the queue after polling.
    m_pendingDeliveries.push_back({std::nullopt, notification, now});
  }

  void NetconfServer::deliverLater(std::uint32_t sessionId,
    const libyang::DataNode& notification,
    std::time_t timestamp)
  {
    m_pendingDeliveries.push_back({sessionId, notification, timestamp});
  }

  void NetconfServer::flushPendingNotifications()
  {
    auto pending = std::move(m_pendingDeliveries);
    m_pendingDeliveries.clear();
    if (pending.empty()) {
      return;
    }
    const auto nacm =
      m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    for (auto& delivery : pending) {
      if (delivery.sessionId) {
        deliverToSession(
          *delivery.sessionId, delivery.notification, delivery.timestamp);
        continue;
      }
      for (auto& [id, subscription] : m_subscriptions) {
        [[maybe_unused]] const auto subscriptionId = id;
        if (subscription.target != Subscription::Target::Stream) {
          continue;
        }
        if (!maySendStream(
              subscription, delivery.notification, delivery.timestamp, nacm)) {
          ++subscription.excludedEventRecords;
          continue;
        }
        deliverToSession(
          subscription.sessionId, delivery.notification, delivery.timestamp);
        ++subscription.sentEventRecords;
      }
    }
  }

  void NetconfServer::replaySubscription(Subscription& subscription)
  {
    if (!subscription.replayStartTime) {
      return;
    }
    const auto entries = m_notificationLog.replay(
      *subscription.replayStartTime, subscription.stopTime);
    const auto nacm =
      m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    for (const auto& entry : entries) {
      if (!maySendStream(subscription, entry.tree, entry.timestamp, nacm)) {
        ++subscription.excludedEventRecords;
        continue;
      }
      deliverLater(subscription.sessionId, entry.tree, entry.timestamp);
      ++subscription.sentEventRecords;
    }
    if (auto completed =
          netconf::replayCompleted(m_schema.context(), subscription.id)) {
      deliverLater(subscription.sessionId, *completed, std::time(nullptr));
    }
  }

  void NetconfServer::terminateSubscription(
    std::uint32_t id, const std::string& reason, bool notifyOwner)
  {
    const auto it = m_subscriptions.find(id);
    if (it == m_subscriptions.end()) {
      return;
    }
    const auto sessionId = it->second.sessionId;
    m_subscriptions.erase(it);
    const bool sessionStillSubscribed = std::any_of(m_subscriptions.begin(),
      m_subscriptions.end(), [sessionId](const auto& entry) {
        return entry.second.sessionId == sessionId;
      });
    if (notifyOwner) {
      if (auto notification =
            netconf::subscriptionTerminated(m_schema.context(), id, reason)) {
        deliverLater(sessionId, *notification, std::time(nullptr));
      }
    }
    if (!sessionStillSubscribed) {
      if (const auto session = m_sessions.find(sessionId);
        session != m_sessions.end()) {
        nc_session_dec_notif_status(session->second);
      }
    }
  }

  std::optional<libyang::DataNode> NetconfServer::pushSnapshot(
    const Subscription& subscription, bool& incomplete)
  {
    incomplete = false;
    std::optional<libyang::DataNode> data;
    if (subscription.datastore == DatastoreType::Operational) {
      auto merged = m_datastore.getData();
      if (!merged) {
        return std::nullopt;
      }
      data = *merged;
      if (auto state = serverOperationalState()) {
        if (data) {
          data->mergeWithSiblings(*state);
          data = data->firstSibling();
        } else {
          data = state;
        }
      }
    } else {
      data = m_datastore.getConfig(subscription.datastore);
    }

    auto filtered =
      netconf::applyFilter(data, subscription.filter, m_schema.context());
    if (!filtered) {
      return std::nullopt;
    }
    const auto nacm =
      m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    if (!nacm || !Nacm::isConfigured(*nacm) || !*filtered) {
      return *filtered;
    }
    auto readable =
      Nacm::filterReadable(*filtered, *nacm, subscription.subject);
    // Anything NACM removed makes the update incomplete for this
    // subscriber (RFC 8641 incomplete-update).
    const auto before = (*filtered)->printStr(
      libyang::DataFormat::JSON, libyang::PrintFlags::Siblings);
    const auto after = readable
      ? readable->printStr(
          libyang::DataFormat::JSON, libyang::PrintFlags::Siblings)
      : std::optional<std::string>{};
    incomplete = before != after;
    return readable;
  }

  void NetconfServer::sendPushUpdate(Subscription& subscription)
  {
    bool incomplete = false;
    auto snapshot = pushSnapshot(subscription, incomplete);
    subscription.lastSnapshot = snapshot
      ? std::optional(snapshot->duplicateWithSiblings(
          libyang::DuplicationOptions::Recursive))
      : std::nullopt;
    subscription.snapshotBaselined = true;
    subscription.lastSent = std::chrono::steady_clock::now();
    if (auto notification = netconf::pushUpdate(
          m_schema.context(), subscription.id, snapshot, incomplete)) {
      deliverLater(subscription.sessionId, *notification, std::time(nullptr));
      ++subscription.sentEventRecords;
    }
  }

  void NetconfServer::sendPushChange(Subscription& subscription)
  {
    bool incomplete = false;
    auto snapshot = pushSnapshot(subscription, incomplete);
    auto changes = netconf::datastoreChanges(
      subscription.lastSnapshot, snapshot, subscription.excludedChange);
    if (changes.empty()) {
      subscription.lastSnapshot = snapshot
        ? std::optional(snapshot->duplicateWithSiblings(
            libyang::DuplicationOptions::Recursive))
        : std::nullopt;
      subscription.snapshotBaselined = true;
      return;
    }
    if (auto notification = netconf::pushChangeUpdate(
          m_schema.context(), subscription.id, changes, incomplete)) {
      deliverLater(subscription.sessionId, *notification, std::time(nullptr));
      subscription.lastSnapshot = snapshot
        ? std::optional(snapshot->duplicateWithSiblings(
            libyang::DuplicationOptions::Recursive))
        : std::nullopt;
      subscription.snapshotBaselined = true;
      subscription.lastSent = std::chrono::steady_clock::now();
      ++subscription.sentEventRecords;
    }
  }

  void NetconfServer::serviceSubscriptions()
  {
    const auto now = std::chrono::steady_clock::now();
    const auto wallNow = std::time(nullptr);

    std::vector<std::uint32_t> expired;
    for (const auto& [id, subscription] : m_subscriptions) {
      if (subscription.stopTime && wallNow > *subscription.stopTime) {
        expired.push_back(id);
      }
    }
    for (const auto id : expired) {
      // Dynamic subscriptions have no subscription-completed (that
      // notification is gated by the 'configured' feature, which
      // is not implemented); stop-time expiry terminates.
      terminateSubscription(id, "no-such-subscription", true);
    }

    for (auto& [id, subscription] : m_subscriptions) {
      [[maybe_unused]] const auto subscriptionId = id;
      if (subscription.target != Subscription::Target::Datastore) {
        continue;
      }
      if (subscription.periodic && now >= subscription.nextPeriodic) {
        sendPushUpdate(subscription);
        const auto period = std::chrono::milliseconds(
          static_cast<std::int64_t>(subscription.periodCentiseconds) * 10);
        subscription.nextPeriodic = now + period;
      } else if (subscription.onChange) {
        if (!subscription.snapshotBaselined) {
          if (subscription.syncOnStart) {
            sendPushUpdate(subscription);
          } else {
            bool incomplete = false;
            auto snapshot = pushSnapshot(subscription, incomplete);
            subscription.lastSnapshot = snapshot
              ? std::optional(snapshot->duplicateWithSiblings(
                  libyang::DuplicationOptions::Recursive))
              : std::nullopt;
            subscription.snapshotBaselined = true;
          }
          continue;
        }
        const auto dampening = std::chrono::milliseconds(
          static_cast<std::int64_t>(subscription.dampeningCentiseconds) * 10);
        const bool dampeningElapsed =
          subscription.lastSent == std::chrono::steady_clock::time_point{} ||
          now - subscription.lastSent >= dampening;
        // On-change is evaluated by snapshot diff on every
        // runOnce (the daemon loop period bounds latency), and
        // immediately after an operational-change hint. There is
        // no core change feed for operational/candidate/startup
        // yet, so polling the filtered snapshot is the honest
        // mechanism; dampening coalesces bursts.
        if (dampeningElapsed) {
          sendPushChange(subscription);
        }
      }
    }
    m_operationalChanged = false;
  }

  Result<> NetconfServer::checkWriteAccess(const libyang::DataNode& edit,
    const std::optional<libyang::DataNode>& current,
    nc_session* session)
  {
    auto nacm =
      m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    if (!nacm || !Nacm::isConfigured(*nacm)) {
      return {};
    }
    const auto subject = subjectForSession(session);
    if (auto res = Nacm::checkWritable(edit, *nacm, subject); !res) {
      return res;
    }
    if (!current) {
      return {};
    }
    // Descendant deny vs parent delete: checkWritable only sees the
    // nodes present in the edit. Deleting (or removing/replacing) a
    // container also deletes every descendant currently in the
    // datastore, so each of those needs delete permission too; a
    // rule denying a descendant must block the parent delete.
    NacmEvaluator evaluator(*nacm, subject, current);
    std::vector<libyang::DataNode> stack;
    for (auto sibling : edit.siblings()) {
      stack.push_back(sibling);
    }
    while (!stack.empty()) {
      auto node = stack.back();
      stack.pop_back();
      const auto operation = operationMeta(node).value_or("");
      if (operation == "delete" || operation == "remove" ||
        operation == "replace") {
        if (auto existing = current->findPath(node.path())) {
          for (auto descendant : existing->childrenDfs()) {
            if (!evaluator.check(NacmOperation::Delete, descendant)) {
              return fail(
                std::format("NACM denies delete access to {} (via parent {})",
                  descendant.path(), node.path()));
            }
          }
        }
      }
      for (auto child : node.immediateChildren()) {
        stack.push_back(child);
      }
    }
    return {};
  }

  Result<> NetconfServer::checkReadAccess(
    const std::optional<libyang::DataNode>& data, nc_session* session)
  {
    auto nacm =
      m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    if (!nacm || !Nacm::isConfigured(*nacm) || !data) {
      return {};
    }
    auto readable =
      Nacm::filterReadable(data, *nacm, subjectForSession(session));
    const auto before =
      data->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings);
    const auto after = readable
      ? readable->printStr(
          libyang::DataFormat::JSON, libyang::PrintFlags::Siblings)
      : std::optional<std::string>{};
    if (before != after) {
      return fail("NACM denies read access to part of the source datastore");
    }
    return {};
  }

  Result<> NetconfServer::checkDeleteAccess(
    const std::optional<libyang::DataNode>& data, nc_session* session)
  {
    auto nacm =
      m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    if (!nacm || !Nacm::isConfigured(*nacm) || !data) {
      return {};
    }
    NacmEvaluator evaluator(*nacm, subjectForSession(session), data);
    for (auto sibling : data->siblings()) {
      if (!evaluator.check(NacmOperation::Delete, sibling)) {
        return fail(
          std::format("NACM denies delete access to {}", sibling.path()));
      }
      for (auto descendant : sibling.childrenDfs()) {
        if (!evaluator.check(NacmOperation::Delete, descendant)) {
          return fail(std::format(
            "NACM denies delete access to {} (delete-config deletes the whole datastore)",
            descendant.path()));
        }
      }
    }
    return {};
  }

  Result<> NetconfServer::checkDefaultDenyAllExec(
    const std::string& module, const std::string& name, nc_session* session)
  {
    auto nacm =
      m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    if (!nacm || !Nacm::isConfigured(*nacm)) {
      return {};
    }
    if (!yang::boolean(*nacm, "enable-nacm", "ietf-netconf-acm")
          .value_or(true)) {
      return {};
    }
    // The subject's NACM groups, mirroring Nacm's groupsFor (which
    // is not exported): configured groups naming the user, plus the
    // transport's system groups when enable-external-groups is on.
    const auto subject = subjectForSession(session);
    std::set<std::string> groups;
    if (auto groupsContainer =
          yang::child(*nacm, "groups", "ietf-netconf-acm")) {
      for (auto group :
        yang::children(*groupsContainer, "group", "ietf-netconf-acm")) {
        const auto groupName = yang::value(group, "name", "ietf-netconf-acm");
        if (!groupName) {
          continue;
        }
        for (auto user :
          yang::children(group, "user-name", "ietf-netconf-acm")) {
          if (user.asTerm().valueStr() == subject.user) {
            groups.insert(*groupName);
            break;
          }
        }
      }
    }
    if (yang::boolean(*nacm, "enable-external-groups", "ietf-netconf-acm")
          .value_or(true)) {
      groups.insert(
        subject.transportGroups.begin(), subject.transportGroups.end());
    }

    // First matching rule decides, as in Nacm::checkExec, but no
    // match is a denial here: nacm:default-deny-all (RFC 8341)
    // overrides exec-default and the built-in wheel rule.
    for (auto ruleList :
      yang::children(*nacm, "rule-list", "ietf-netconf-acm")) {
      bool groupMatches = false;
      for (auto group :
        yang::children(ruleList, "group", "ietf-netconf-acm")) {
        const auto groupName = group.asTerm().valueStr();
        if (groupName == "*" || groups.contains(groupName)) {
          groupMatches = true;
          break;
        }
      }
      if (!groupMatches) {
        continue;
      }
      for (auto rule : yang::children(ruleList, "rule", "ietf-netconf-acm")) {
        const auto moduleName =
          yang::value(rule, "module-name", "ietf-netconf-acm").value_or("*");
        if (moduleName != "*" && moduleName != module) {
          continue;
        }
        const auto rpcName = yang::value(rule, "rpc-name", "ietf-netconf-acm");
        if (!rpcName || (*rpcName != "*" && *rpcName != name)) {
          continue;
        }
        const auto operations =
          yang::value(rule, "access-operations", "ietf-netconf-acm");
        if (operations && *operations != "*") {
          bool exec = false;
          std::istringstream stream(*operations);
          for (std::string token; stream >> token;) {
            exec = exec || token == "exec";
          }
          if (!exec) {
            continue;
          }
        }
        if (yang::value(rule, "action", "ietf-netconf-acm").value_or("deny") ==
          "permit") {
          return {};
        }
        return fail(
          std::format("access denied by NACM for {}:{}", module, name));
      }
    }
    return fail(std::format(
      "access denied by NACM for {}:{} (nacm:default-deny-all: an explicit permit rule is required)",
      module, name));
  }

  std::optional<libyang::DataNode> NetconfServer::filterRead(
    const std::optional<libyang::DataNode>& data, nc_session* session)
  {
    if (!data) {
      return std::nullopt;
    }
    auto nacm =
      m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    if (!nacm || !Nacm::isConfigured(*nacm)) {
      return data;
    }
    try {
      return Nacm::filterReadable(data, *nacm, subjectForSession(session));
    } catch (const std::exception&) {
      return std::nullopt;
    }
  }

  std::optional<libyang::DataNode> NetconfServer::serverOperationalState()
  {
    try {
      auto& ctx = m_schema.context();
      auto streams = ctx.newPath(
        "/ietf-subscribed-notifications:streams/stream[name='NETCONF']");
      auto stream = streams.findPath(
        "/ietf-subscribed-notifications:streams/stream[name='NETCONF']");
      if (!stream) {
        return std::nullopt;
      }
      stream->newPath("description",
        "NETCONF notifications (ietf-netconf-notifications base events)",
        libyang::CreationOptions::Update);
      stream->newPath(
        "replay-support", std::nullopt, libyang::CreationOptions::Update);
      stream->newPath("replay-log-creation-time",
        netconf::formatDateTime(m_notificationLog.creationTime()),
        libyang::CreationOptions::Update);
      if (auto aged = m_notificationLog.agedTime()) {
        stream->newPath("replay-log-aged-time", netconf::formatDateTime(*aged),
          libyang::CreationOptions::Update);
      }
      auto root = streams.firstSibling();

      if (!m_subscriptions.empty()) {
        auto subscriptions =
          ctx.newPath("/ietf-subscribed-notifications:subscriptions");
        for (const auto& [id, subscription] : m_subscriptions) {
          const auto base = std::format("subscription[id='{}']", id);
          subscriptions.newPath(
            std::format("{}/ietf-subscribed-notifications:stop-time", base),
            subscription.stopTime
              ? netconf::formatDateTime(*subscription.stopTime)
              : netconf::formatDateTime(std::time(nullptr) + 31536000),
            libyang::CreationOptions::Update);
          auto entry = subscriptions.findPath(base);
          if (!entry) {
            continue;
          }
          if (!subscription.stopTime) {
            if (auto stop = yang::child(
                  *entry, "stop-time", "ietf-subscribed-notifications")) {
              stop->unlink();
            }
          }
          if (subscription.target == Subscription::Target::Stream) {
            entry->newPath("ietf-subscribed-notifications:stream",
              subscription.stream, libyang::CreationOptions::Update);
            if (!subscription.filter.xpath.empty()) {
              entry->newPath(
                "ietf-subscribed-notifications:stream-xpath-filter",
                subscription.filter.xpath, libyang::CreationOptions::Update);
            }
          } else {
            entry->newPath("ietf-yang-push:datastore",
              std::format("ietf-datastores:{}",
                (subscription.datastore == DatastoreType::Operational
                    ? "operational"
                    : subscription.datastore == DatastoreType::Running
                    ? "running"
                    : subscription.datastore == DatastoreType::Candidate
                    ? "candidate"
                    : "startup")),
              libyang::CreationOptions::Update);
            if (!subscription.filter.xpath.empty()) {
              entry->newPath("ietf-yang-push:datastore-xpath-filter",
                subscription.filter.xpath, libyang::CreationOptions::Update);
            }
            if (subscription.periodic) {
              entry->newPath("ietf-yang-push:periodic/period",
                std::to_string(subscription.periodCentiseconds),
                libyang::CreationOptions::Update);
            }
            if (subscription.onChange) {
              entry->newPath("ietf-yang-push:on-change/dampening-period",
                std::to_string(subscription.dampeningCentiseconds),
                libyang::CreationOptions::Update);
              entry->newPath("ietf-yang-push:on-change/sync-on-start",
                subscription.syncOnStart ? "true" : "false",
                libyang::CreationOptions::Update);
            }
          }
          entry->newPath(
            "receivers/receiver[name='dynamic']/sent-event-records",
            std::to_string(subscription.sentEventRecords),
            libyang::CreationOptions::Update);
          entry->newPath(
            "receivers/receiver[name='dynamic']/excluded-event-records",
            std::to_string(subscription.excludedEventRecords),
            libyang::CreationOptions::Update);
        }
        root.mergeWithSiblings(subscriptions.firstSibling());
        root = root.firstSibling();
      }

      // RFC 9196 capabilities: what this publisher actually does.
      auto capabilities =
        ctx.newPath("/ietf-system-capabilities:system-capabilities");
      for (const auto* datastore :
        {"running", "candidate", "startup", "operational"}) {
        const auto entry = std::format(
          "datastore-capabilities[datastore='ietf-datastores:{}']", datastore);
        try {
          capabilities.newPath(entry);
        } catch (const std::exception&) {
        }
        try {
          const auto base = std::format(
            "{}/ietf-notification-capabilities:subscription-capabilities/",
            entry);
          capabilities.newPath(
            std::format("{}periodic-notifications-supported", base),
            "config-changes state-changes", libyang::CreationOptions::Update);
          capabilities.newPath(std::format("{}minimum-update-period", base),
            "1", libyang::CreationOptions::Update);
          capabilities.newPath(std::format("{}on-change-supported", base),
            "config-changes state-changes", libyang::CreationOptions::Update);
          capabilities.newPath(std::format("{}minimum-dampening-period", base),
            "0", libyang::CreationOptions::Update);
          for (const auto* change : {"create", "delete", "replace"}) {
            capabilities.newPath(
              std::format("{}supported-excluded-change-type", base), change,
              libyang::CreationOptions::Update);
          }
        } catch (const std::exception&) {
          // Best-effort: keep the base datastore-capabilities entry.
        }
      }
      root.mergeWithSiblings(capabilities.firstSibling());
      return root.firstSibling();
    } catch (const std::exception&) {
      return std::nullopt;
    }
  }

  namespace {

    /// Serialize an anyxml/anydata RPC payload node and parse it back as
    /// a data forest. This is libyang's own serialization at the RPC
    /// boundary (the payload arrives as an opaque anyxml value), not
    /// hand-assembled XML; all checks and edits then operate on data
    /// nodes.
    std::optional<libyang::DataNode> anydataForest(libyang::Context& ctx,
      const libyang::DataNode& node,
      const std::optional<libyang::DataNode>& operational,
      bool allowState = false)
    {
      // lyd_any_value_str prints the anydata child tree with
      // LYD_PRINT_SIBLINGS only, which drops default-flagged empty
      // non-presence containers -- an empty <vrf-root/> in an
      // edit-config would vanish here and the mandatory root-type
      // choice would then fail in the datastore. Print the child
      // tree ourselves with LYD_PRINT_EMPTY_CONT so explicit empty
      // containers survive; fall back to lyd_any_value_str for a
      // string-valued anydata.
      char* text = nullptr;
      const auto* any =
        reinterpret_cast<const lyd_node_any*>(getRawNode(node));
      const LY_ERR printed = any->child
        ? lyd_print_mem(&text, any->child, LYD_XML,
            LYD_PRINT_SIBLINGS | LYD_PRINT_EMPTY_CONT)
        : lyd_any_value_str(getRawNode(node), LYD_XML, &text);
      if (printed != LY_SUCCESS || !text) {
        return std::nullopt;
      }
      std::string xml(text);
      free(text);
      if (xml.empty()) {
        return std::nullopt;
      }
      try {
        // Mounted edit data parses against the operational
        // datastore's schema-mount data; there is no fallback schema.
        OperationalScope scope(operational);
        auto parseOpts = libyang::ParseOptions::ParseOnly;
        auto validOpts = libyang::ValidationOptions::NoState;
        if (!allowState) {
          parseOpts = parseOpts | libyang::ParseOptions::NoState;
        }
        return ctx.parseData(
          xml, libyang::DataFormat::XML, parseOpts, validOpts);
      } catch (const std::exception&) {
        return std::nullopt;
      }
    }

    struct SubscriptionRequest {
      bool hasStream = false;
      bool hasDatastore = false;
      Subscription subscription;
      std::string error;
    };

    /// Parse the subscription-policy inputs shared by
    /// establish-subscription and modify-subscription.
    SubscriptionRequest parseSubscriptionRequest(
      libyang::Context& ctx, const libyang::DataNode& rpc)
    {
      SubscriptionRequest request;
      auto& subscription = request.subscription;

      if (auto encoding =
            yang::value(rpc, "encoding", "ietf-subscribed-notifications")) {
        if (yang::identitySuffix(*encoding) != "encode-xml") {
          request.error = std::format(
            "encoding '{}' is not supported (encode-xml only)", *encoding);
          return request;
        }
      }
      if (yang::value(
            rpc, "stream-filter-name", "ietf-subscribed-notifications") ||
        yang::value(rpc, "selection-filter-ref", "ietf-yang-push")) {
        request.error =
          "configured filters are not supported; use an in-subscription filter";
        return request;
      }

      if (auto stream =
            yang::value(rpc, "stream", "ietf-subscribed-notifications")) {
        request.hasStream = true;
        subscription.target = Subscription::Target::Stream;
        subscription.stream = *stream;
        if (*stream != "NETCONF") {
          request.error = std::format(
            "stream '{}' is not available (only NETCONF)", *stream);
          return request;
        }
        subscription.filter = netconf::parseFilter(ctx, rpc);
        if (subscription.filter.subtree) {
          subscription.filter.subtree = subscription.filter.subtree->duplicate(
            libyang::DuplicationOptions::Recursive);
        }
        if (!subscription.filter.xpath.empty()) {
          if (auto valid = netconf::validateNotificationXPath(
                ctx, subscription.filter.xpath);
            !valid) {
            request.error = valid.error().message;
            return request;
          }
        }
        if (auto replay = yang::value(
              rpc, "replay-start-time", "ietf-subscribed-notifications")) {
          auto parsed = netconf::parseDateTime(*replay);
          if (!parsed || *parsed >= std::time(nullptr)) {
            request.error =
              std::format("invalid replay-start-time '{}'", *replay);
            return request;
          }
          subscription.replayStartTime = *parsed;
        }
      }

      if (auto datastore = yang::value(rpc, "datastore", "ietf-yang-push")) {
        request.hasDatastore = true;
        subscription.target = Subscription::Target::Datastore;
        auto type = datastoreFromIdentity(*datastore);
        if (!type) {
          request.error =
            std::format("datastore '{}' is not supported", *datastore);
          return request;
        }
        subscription.datastore = *type;
        subscription.filter = netconf::parseFilter(ctx, rpc);
        if (subscription.filter.subtree) {
          subscription.filter.subtree = subscription.filter.subtree->duplicate(
            libyang::DuplicationOptions::Recursive);
        }
        if (!subscription.filter.xpath.empty()) {
          if (auto valid = netconf::validateDatastoreXPath(
                ctx, subscription.filter.xpath);
            !valid) {
            request.error = valid.error().message;
            return request;
          }
        }
        if (auto periodic = yang::child(rpc, "periodic", "ietf-yang-push")) {
          subscription.periodic = true;
          subscription.periodCentiseconds =
            yang::u32(*periodic, "period", "ietf-yang-push").value_or(0);
          if (subscription.periodCentiseconds == 0) {
            request.error = "periodic period must be at least 1 centisecond";
            return request;
          }
          if (auto anchor =
                yang::value(*periodic, "anchor-time", "ietf-yang-push")) {
            auto parsed = netconf::parseDateTime(*anchor);
            if (!parsed) {
              request.error = std::format("invalid anchor-time '{}'", *anchor);
              return request;
            }
            subscription.anchorTime = *parsed;
          }
        }
        if (auto onChange = yang::child(rpc, "on-change", "ietf-yang-push")) {
          subscription.onChange = true;
          subscription.dampeningCentiseconds =
            yang::u32(*onChange, "dampening-period", "ietf-yang-push")
              .value_or(0);
          subscription.syncOnStart =
            yang::boolean(*onChange, "sync-on-start", "ietf-yang-push")
              .value_or(true);
          subscription.excludedChange =
            yang::values(*onChange, "excluded-change", "ietf-yang-push");
        }
        if (subscription.periodic == subscription.onChange) {
          request.error =
            "a datastore subscription needs exactly one of periodic or on-change";
          return request;
        }
      }

      if (auto stop =
            yang::value(rpc, "stop-time", "ietf-subscribed-notifications")) {
        auto parsed = netconf::parseDateTime(*stop);
        if (!parsed) {
          request.error = std::format("invalid stop-time '{}'", *stop);
          return request;
        }
        subscription.stopTime = *parsed;
      }
      return request;
    }

  } // namespace

  nc_server_reply* NetconfServer::rpcTrampoline(
    lyd_node* rpc, nc_session* session)
  {
    if (!s_instance) {
      return nullptr;
    }
    return s_instance->handleRpc(rpc, session);
  }

  nc_server_reply* NetconfServer::handleRpc(
    lyd_node* rpcRaw, nc_session* session)
  {
    auto rpc = libyang::wrapUnmanagedRawNode(rpcRaw);
    const auto name = rpc.schema().name();
    const auto module = rpc.schema().module().name();
    const auto sessionId = nc_session_get_id(session);
    const auto* ctx = nc_session_get_ctx(session);

    const auto subject = subjectForSession(session);
    const auto nacmData =
      m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    auto permitted = Nacm::checkExec(nacmData, subject, module, name);
    if (!permitted) {
      return errorReply(ctx,
        std::format("NACM evaluation failed: {}", permitted.error().message));
    }
    if (!*permitted) {
      return errorReply(ctx,
        std::format("access denied by NACM for {}:{}", module, name),
        NC_ERR_ACCESS_DENIED);
    }

    if (module == "ietf-netconf") {
      if (name == "get") {
        return handleGet(rpcRaw, rpc, session, true);
      }
      if (name == "get-config") {
        return handleGetConfig(rpcRaw, rpc, session);
      }
      if (name == "edit-config") {
        return handleEditConfig(rpc, session);
      }
      if (name == "commit") {
        // Re-check write access at commit time against the actual
        // candidate diff: NACM may have changed since edit-config,
        // and the candidate may have been populated by
        // copy-config. This is the server-side boundary for the
        // Datastore C++ API, which itself takes no subject.
        auto candidate = m_datastore.getConfig(DatastoreType::Candidate);
        auto running = m_datastore.getConfig(DatastoreType::Running);
        if (candidate) {
          auto changes = netconf::datastoreChanges(running, candidate, {});
          std::optional<libyang::DataNode> edit;
          for (const auto& change : changes) {
            auto node = change.value;
            if (!node) {
              try {
                node = m_schema.context().newPath(change.target);
              } catch (const std::exception&) {
                continue;
              }
            }
            // Rebuild a top-level tree for the changed node. The
            // change may be a detached deep fragment (no data parent,
            // but deep schema path), which cannot be merged directly.
            // A typed leaf needs its value: newPath without one is
            // an empty value and throws (found by setting fib to its
            // default 0 and committing, which killed the daemon).
            std::optional<libyang::DataNode> dup;
            try {
              dup = !node->schema().parent()
                ? node->duplicateWithSiblings(
                    libyang::DuplicationOptions::Recursive)
                : node->isTerm()
                ? m_schema.context().newPath(
                    change.target, node->asTerm().valueStr())
                : m_schema.context().newPath(change.target);
            } catch (const std::exception& e) {
              return errorReply(ctx,
                std::format("cannot evaluate commit access for {}: {}",
                  change.target, e.what()),
                NC_ERR_INVALID_VALUE);
            }
            auto top = *dup;
            while (auto p = top.parent()) {
              top = std::move(*p);
            }
            if (!edit) {
              edit = std::move(top);
            } else {
              edit = edit->firstSibling();
              edit->mergeWithSiblings(std::move(top));
            }
          }
          if (edit) {
            if (auto access = checkWriteAccess(*edit, running, session);
              !access) {
              return errorReply(
                ctx, access.error().message, NC_ERR_ACCESS_DENIED);
            }
          }
        }
        // A configured sctp-dtls endpoint whose
        // tls-server-parameters do not resolve must fail the
        // commit with the reason, not commit and then silently
        // never bind (or keep serving the previous identity).
        // The candidate is left unchanged for the operator to fix.
        if (auto valid = validateSctpEndpoints(candidate); !valid) {
          return errorReply(ctx, valid.error().message, NC_ERR_INVALID_VALUE);
        }
        // getConfig returns shared views of the stored trees, and
        // commit() validates the candidate tree in place, which
        // requires it to be uniquely owned. Release the views so
        // they do not alias the tree being validated.
        candidate = std::nullopt;
        running = std::nullopt;
        CommitOptions options;
        options.confirmed = yang::child(rpc, "confirmed").has_value();
        options.confirmTimeout =
          yang::u32(rpc, "confirm-timeout").value_or(600);
        options.persist = yang::value(rpc, "persist");
        options.persistId = yang::value(rpc, "persist-id");
        const bool wasPending = m_datastore.hasPendingConfirmedCommit();
        auto res = m_datastore.commit(sessionId, options);
        if (!res) {
          return errorReply(ctx, res.error().message);
        }
        if (options.confirmed || wasPending) {
          try {
            auto notification = m_schema.context().newPath(
              "/ietf-netconf-notifications:netconf-confirmed-commit");
            notification.newPath("username", usernameForSession(sessionId),
              libyang::CreationOptions::Update);
            notification.newPath("session-id", std::to_string(sessionId),
              libyang::CreationOptions::Update);
            notification.newPath("confirm-event",
              options.confirmed ? (wasPending ? "extend" : "start")
                                : "complete",
              libyang::CreationOptions::Update);
            if (options.confirmed) {
              notification.newPath("timeout",
                std::to_string(options.confirmTimeout),
                libyang::CreationOptions::Update);
            }
            sendNotification(notification);
          } catch (const std::exception&) {
          }
        }
        return nc_server_reply_ok();
      }
      if (name == "cancel-commit") {
        auto res =
          m_datastore.cancelCommit(sessionId, yang::value(rpc, "persist-id"));
        if (!res) {
          return errorReply(ctx, res.error().message);
        }
        try {
          auto notification = m_schema.context().newPath(
            "/ietf-netconf-notifications:netconf-confirmed-commit");
          notification.newPath("username", usernameForSession(sessionId),
            libyang::CreationOptions::Update);
          notification.newPath("session-id", std::to_string(sessionId),
            libyang::CreationOptions::Update);
          notification.newPath(
            "confirm-event", "cancel", libyang::CreationOptions::Update);
          sendNotification(notification);
        } catch (const std::exception&) {
        }
        return nc_server_reply_ok();
      }
      if (name == "discard-changes") {
        auto res = m_datastore.discard(sessionId);
        if (!res) {
          return errorReply(ctx, res.error().message);
        }
        return nc_server_reply_ok();
      }
      if (name == "lock" || name == "unlock") {
        return handleLock(rpc, sessionId, name == "lock");
      }
      if (name == "copy-config") {
        return handleCopyConfig(rpc, session);
      }
      if (name == "delete-config") {
        return handleDeleteConfig(rpc, session);
      }
      if (name == "validate") {
        auto source = datastoreFrom(yang::child(rpc, "source"));
        if (!source) {
          return errorReply(ctx, "missing validate source");
        }
        auto res = m_datastore.validate(*source);
        if (!res) {
          return errorReply(ctx, res.error().message);
        }
        if (*source != DatastoreType::Operational) {
          if (auto valid =
                validateSctpEndpoints(m_datastore.getConfig(*source));
            !valid) {
            return errorReply(
              ctx, valid.error().message, NC_ERR_INVALID_VALUE);
          }
        }
        return nc_server_reply_ok();
      }
      if (name == "kill-session") {
        auto id = yang::u32(rpc, "session-id");
        if (!id) {
          return errorReply(ctx, "kill-session is missing session-id");
        }
        if (*id == sessionId) {
          return errorReply(
            ctx, "cannot kill the current session", NC_ERR_INVALID_VALUE);
        }
        const auto it = m_sessions.find(*id);
        if (it == m_sessions.end()) {
          return errorReply(ctx, std::format("session {} does not exist", *id),
            NC_ERR_INVALID_VALUE);
        }
        const std::string victim = usernameForSession(*id);
        nc_session_set_status(it->second, NC_STATUS_INVALID);
        [[maybe_unused]] auto closed = m_datastore.sessionClosed(*id);
        dropSessionSubscriptions(*id);
        m_lastActivity.erase(*id);
        // The session object is reaped by the poll loop.
        if (auto notification = netconf::sessionEnd(
              m_schema.context(), victim, *id, sessionId, "killed")) {
          sendNotification(*notification);
        }
        return nc_server_reply_ok();
      }
      if (name == "close-session") {
        if (auto notification = netconf::sessionEnd(m_schema.context(),
              usernameForSession(sessionId), sessionId, std::nullopt,
              "closed")) {
          sendNotification(*notification);
        }
        return nc_clb_default_close_session(rpcRaw, session);
      }
    }
    if (module == "ietf-netconf-monitoring" && name == "get-schema") {
      return nc_clb_default_get_schema(rpcRaw, session);
    }
    if (module == "ietf-netconf-nmda") {
      if (name == "get-data") {
        return handleGet(rpcRaw, rpc, session, false);
      }
      if (name == "edit-data") {
        return handleEditData(rpc, session);
      }
    }
    if (module == "ietf-subscribed-notifications") {
      if (name == "establish-subscription") {
        return handleEstablishSubscription(rpcRaw, rpc, session);
      }
      if (name == "modify-subscription") {
        return handleModifySubscription(rpc, session);
      }
      if (name == "delete-subscription") {
        return handleDeleteSubscription(rpc, session, false);
      }
      if (name == "kill-subscription") {
        return handleDeleteSubscription(rpc, session, true);
      }
    }
    if (module == "ietf-yang-push" && name == "resync-subscription") {
      return handleResyncSubscription(rpc, session);
    }
    if (module == "ietf-system") {
      if (name == "set-current-datetime") {
        // RFC 7317: fail with error-app-tag ntp-active when NTP is
        // enabled. errorReply() has no app-tag setter (libnetconf2
        // exposes none here), so the tag is named in the message.
        auto system =
          m_datastore.getConfig(DatastoreType::Running, "/ietf-system:system");
        if (system) {
          if (auto ntp = yang::child(*system, "ntp", "ietf-system"); ntp &&
            yang::boolean(*ntp, "enabled", "ietf-system").value_or(true)) {
            return errorReply(ctx,
              "ntp-active: system clock is disciplined by NTP "
              "(/ietf-system:system/ntp is configured)");
          }
        }
        auto value = yang::value(rpc, "current-datetime", "ietf-system");
        if (!value) {
          return errorReply(ctx,
            "set-current-datetime is missing current-datetime",
            NC_ERR_INVALID_VALUE);
        }
        auto res = kernel::setCurrentDateTime(*value);
        return res ? nc_server_reply_ok()
                   : errorReply(ctx, res.error().message);
      }
      if (name == "system-restart" || name == "system-shutdown") {
        return handleSystemPower(name, session);
      }
    }
    if (module == "stelleri-wireless" &&
      (name == "wireless-scan" || name == "wps-push-button" ||
        name == "wps-pin" || name == "dpp-bootstrap-qr-code")) {
      // Scan triggers radio activity and reveals nearby networks;
      // WPS/DPP enrolment installs credentials. All four are
      // treated as nacm:default-deny-all, like system-restart:
      // when NACM is configured only an explicit permit rule
      // allows them (the generic exec check above, exec-default
      // and the built-in wheel rule do not). The YANG module
      // carries no nacm extension stating this yet.
      if (auto access = checkDefaultDenyAllExec(module, name, session);
        !access) {
        return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
      }
      const auto interface = yang::value(rpc, "interface", module);
      if (!interface || interface->empty()) {
        return errorReply(ctx, std::format("{} is missing interface", name),
          NC_ERR_INVALID_VALUE);
      }
      const auto kernelError = [ctx](const Error& error) {
        return errorReply(ctx, error.message,
          error.code == EINVAL ? NC_ERR_INVALID_VALUE : NC_ERR_OP_FAILED);
      };
      if (name == "wireless-scan") {
        int timeoutSeconds = 15;
        if (const auto timeout = yang::value(rpc, "timeout", module)) {
          timeoutSeconds = std::stoi(*timeout);
        }
        auto results = kernel::triggerWirelessScan(*interface, timeoutSeconds);
        if (!results) {
          return kernelError(results.error());
        }
        // Output list scan-result[bssid]; fields the scan
        // source did not report stay absent, as in the
        // operational scan-result list.
        lyd_node* reply = nullptr;
        if (lyd_dup_single(rpcRaw, nullptr, 0, &reply) != LY_SUCCESS) {
          return errorReply(ctx, "cannot duplicate RPC for the reply");
        }
        std::set<std::string> seen;
        for (const auto& result : *results) {
          if (result.bssid.empty() || !seen.insert(result.bssid).second) {
            continue; // list key: one entry per BSSID
          }
          const std::string keys = std::format("[bssid='{}']", result.bssid);
          lyd_node* entry = nullptr;
          if (lyd_new_list2(reply, nullptr, "scan-result", keys.c_str(),
                LYD_NEW_VAL_OUTPUT, &entry) != LY_SUCCESS) {
            lyd_free_siblings(reply);
            return errorReply(ctx, "cannot build rpc-reply scan-result entry");
          }
          const std::vector<std::pair<std::string, std::optional<std::string>>>
            leaves{
              {"ssid", result.ssid},
              {"ssid-octets",
                result.ssidOctets
                  ? std::optional(kernel::base64Encode(*result.ssidOctets))
                  : std::nullopt},
              {"frequency",
                result.frequency != 0
                  ? std::optional(std::to_string(result.frequency))
                  : std::nullopt},
              {"operating-frequency",
                !result.operatingFrequency.empty()
                  ? std::optional(std::format(
                      "openconfig-wifi-types:{}", result.operatingFrequency))
                  : std::nullopt},
              {"channel",
                result.channel != 0
                  ? std::optional(std::to_string(result.channel))
                  : std::nullopt},
              {"signal-db",
                result.signalDb
                  ? std::optional(std::to_string(*result.signalDb))
                  : std::nullopt},
              {"noise-db",
                result.noiseDb ? std::optional(std::to_string(*result.noiseDb))
                               : std::nullopt},
              {"security",
                !result.security.empty() ? std::optional(result.security)
                                         : std::nullopt},
              {"privacy", std::optional(result.privacy ? "true" : "false")},
              {"beacon-interval-ms",
                result.beaconIntervalMs
                  ? std::optional(std::to_string(*result.beaconIntervalMs))
                  : std::nullopt},
          };
          for (const auto& [leaf, value] : leaves) {
            if (value &&
              lyd_new_term(entry, nullptr, leaf.c_str(), value->c_str(), 0,
                nullptr) != LY_SUCCESS) {
              lyd_free_siblings(reply);
              return errorReply(
                ctx, "cannot build rpc-reply scan-result leaf");
            }
          }
          for (const auto& km : result.keyManagement) {
            if (lyd_new_term(entry, nullptr, "key-management", km.c_str(), 0,
                  nullptr) != LY_SUCCESS) {
              lyd_free_siblings(reply);
              return errorReply(
                ctx, "cannot build rpc-reply scan-result leaf");
            }
          }
        }
        return nc_server_reply_data(reply, NC_WD_EXPLICIT, NC_PARAMTYPE_FREE);
      }
      if (name == "wps-push-button") {
        // Input: interface, optional bssid. No output.
        auto res =
          kernel::wpsPushButton(*interface, yang::value(rpc, "bssid", module));
        return res ? nc_server_reply_ok() : kernelError(res.error());
      }
      if (name == "wps-pin") {
        // Input: interface, optional bssid, optional pin.
        // Output: pin, the PIN in use (generated when not given).
        auto res = kernel::wpsPin(*interface,
          yang::value(rpc, "bssid", module), yang::value(rpc, "pin", module));
        if (!res) {
          return kernelError(res.error());
        }
        if (res->empty()) {
          return errorReply(ctx,
            std::format(
              "wpa_supplicant WPS_PIN on {} returned no PIN", *interface));
        }
        return outputReply(ctx, rpcRaw, {{"pin", *res}});
      }
      // dpp-bootstrap-qr-code: interface + mandatory uri, no output.
      const auto uri = yang::value(rpc, "uri", module);
      if (!uri || uri->empty()) {
        return errorReply(
          ctx, std::format("{} is missing uri", name), NC_ERR_INVALID_VALUE);
      }
      auto res = kernel::dppBootstrapQrCode(*interface, *uri);
      return res ? nc_server_reply_ok() : kernelError(res.error());
    }

    return errorReply(ctx,
      std::format("RPC '{}:{}' is not supported", module, name),
      NC_ERR_OP_NOT_SUPPORTED);
  }

  nc_server_reply* NetconfServer::handleEstablishSubscription(
    lyd_node* rpcRaw, const libyang::DataNode& rpc, nc_session* session)
  {
    const auto* ctx = nc_session_get_ctx(session);
    auto request = parseSubscriptionRequest(m_schema.context(), rpc);
    if (!request.error.empty()) {
      return errorReply(ctx, request.error, NC_ERR_INVALID_VALUE);
    }
    if (request.hasStream == request.hasDatastore) {
      return errorReply(ctx,
        "establish-subscription needs exactly one target (stream or datastore)",
        NC_ERR_INVALID_VALUE);
    }
    if (request.subscription.stopTime &&
      *request.subscription.stopTime <= std::time(nullptr)) {
      return errorReply(
        ctx, "stop-time is not in the future", NC_ERR_INVALID_VALUE);
    }

    auto subscription = std::move(request.subscription);
    subscription.id = m_nextSubscriptionId++;
    subscription.sessionId = nc_session_get_id(session);
    subscription.user = usernameForSession(subscription.sessionId);
    subscription.subject = subjectForSession(session);
    const auto id = subscription.id;
    const bool firstForSession = std::none_of(
      m_subscriptions.begin(), m_subscriptions.end(), [&](const auto& entry) {
        return entry.second.sessionId == subscription.sessionId;
      });

    std::vector<std::pair<std::string, std::string>> output{
      {"id", std::to_string(id)},
    };
    if (subscription.replayStartTime) {
      const auto aged = m_notificationLog.agedTime().value_or(
        m_notificationLog.creationTime());
      if (aged > *subscription.replayStartTime) {
        output.emplace_back(
          "replay-start-time-revision", netconf::formatDateTime(aged));
      }
    }

    auto& stored =
      m_subscriptions.emplace(id, std::move(subscription)).first->second;
    if (firstForSession) {
      nc_session_inc_notif_status(session);
    }
    if (stored.target == Subscription::Target::Stream) {
      replaySubscription(stored);
    } else if (stored.periodic) {
      // First update immediately, or at the next anchor multiple.
      stored.nextPeriodic = std::chrono::steady_clock::now();
      if (stored.anchorTime) {
        const auto periodSeconds =
          static_cast<std::int64_t>(stored.periodCentiseconds) / 100;
        if (periodSeconds > 0) {
          const auto now = std::time(nullptr);
          const auto elapsed = now - *stored.anchorTime;
          const auto wait = periodSeconds -
            ((elapsed % periodSeconds) + periodSeconds) % periodSeconds;
          stored.nextPeriodic +=
            std::chrono::seconds(wait == periodSeconds ? 0 : wait);
        }
      }
    }
    // Dynamic subscriptions are confirmed by this reply; the
    // subscription-started notification is gated by the 'configured'
    // feature, which is not implemented (RFC 8639).
    return outputReply(ctx, rpcRaw, output);
  }

  nc_server_reply* NetconfServer::handleModifySubscription(
    const libyang::DataNode& rpc, nc_session* session)
  {
    const auto* ctx = nc_session_get_ctx(session);
    const auto id = yang::u32(rpc, "id", "ietf-subscribed-notifications");
    if (!id) {
      return errorReply(
        ctx, "modify-subscription is missing id", NC_ERR_INVALID_VALUE);
    }
    const auto it = m_subscriptions.find(*id);
    if (it == m_subscriptions.end() ||
      it->second.sessionId != nc_session_get_id(session)) {
      return errorReply(ctx, std::format("no such subscription: {}", *id),
        NC_ERR_INVALID_VALUE);
    }
    auto request = parseSubscriptionRequest(m_schema.context(), rpc);
    if (!request.error.empty()) {
      return errorReply(ctx, request.error, NC_ERR_INVALID_VALUE);
    }
    if (request.hasStream && request.hasDatastore) {
      return errorReply(
        ctx, "modify-subscription target is ambiguous", NC_ERR_INVALID_VALUE);
    }

    auto& subscription = it->second;
    if (request.hasStream || request.hasDatastore) {
      const auto keepId = subscription.id;
      const auto keepSession = subscription.sessionId;
      const auto keepUser = subscription.user;
      const auto keepSubject = subscription.subject;
      subscription = std::move(request.subscription);
      subscription.id = keepId;
      subscription.sessionId = keepSession;
      subscription.user = keepUser;
      subscription.subject = keepSubject;
    }
    if (request.subscription.stopTime) {
      subscription.stopTime = request.subscription.stopTime;
    }
    subscription.snapshotBaselined = false;
    subscription.lastSnapshot.reset();
    if (subscription.periodic) {
      subscription.nextPeriodic = std::chrono::steady_clock::now();
    }

    // subscription-modified carries the full (modified) policy.
    try {
      auto notification = m_schema.context().newPath(
        "/ietf-subscribed-notifications:subscription-modified");
      notification.newPath("id", std::to_string(subscription.id),
        libyang::CreationOptions::Update);
      if (subscription.target == Subscription::Target::Stream) {
        notification.newPath("ietf-subscribed-notifications:stream",
          subscription.stream, libyang::CreationOptions::Update);
        if (!subscription.filter.xpath.empty()) {
          notification.newPath(
            "ietf-subscribed-notifications:stream-xpath-filter",
            subscription.filter.xpath, libyang::CreationOptions::Update);
        }
      } else {
        notification.newPath("ietf-yang-push:datastore",
          std::format("ietf-datastores:{}",
            (subscription.datastore == DatastoreType::Operational
                ? "operational"
                : subscription.datastore == DatastoreType::Running ? "running"
                : subscription.datastore == DatastoreType::Candidate
                ? "candidate"
                : "startup")),
          libyang::CreationOptions::Update);
        if (!subscription.filter.xpath.empty()) {
          notification.newPath("ietf-yang-push:datastore-xpath-filter",
            subscription.filter.xpath, libyang::CreationOptions::Update);
        }
        if (subscription.periodic) {
          notification.newPath("ietf-yang-push:periodic/period",
            std::to_string(subscription.periodCentiseconds),
            libyang::CreationOptions::Update);
        }
        if (subscription.onChange) {
          notification.newPath("ietf-yang-push:on-change/dampening-period",
            std::to_string(subscription.dampeningCentiseconds),
            libyang::CreationOptions::Update);
        }
      }
      if (subscription.stopTime) {
        notification.newPath("ietf-subscribed-notifications:stop-time",
          netconf::formatDateTime(*subscription.stopTime),
          libyang::CreationOptions::Update);
      }
      deliverLater(subscription.sessionId, notification, std::time(nullptr));
    } catch (const std::exception&) {
    }
    return nc_server_reply_ok();
  }

  nc_server_reply* NetconfServer::handleDeleteSubscription(
    const libyang::DataNode& rpc, nc_session* session, bool kill)
  {
    const auto* ctx = nc_session_get_ctx(session);
    const auto id = yang::u32(rpc, "id", "ietf-subscribed-notifications");
    if (!id) {
      return errorReply(
        ctx, "delete-subscription is missing id", NC_ERR_INVALID_VALUE);
    }
    const auto it = m_subscriptions.find(*id);
    if (it == m_subscriptions.end() ||
      (!kill && it->second.sessionId != nc_session_get_id(session))) {
      return errorReply(ctx, std::format("no such subscription: {}", *id),
        NC_ERR_INVALID_VALUE);
    }
    // kill-subscription carries nacm:default-deny-all in the module;
    // the generic exec check above already ran, but core NACM does
    // not evaluate that extension, so an explicit configured rule is
    // required here when NACM is configured at all.
    if (kill) {
      const auto nacm = m_datastore.getConfig(
        DatastoreType::Running, "/ietf-netconf-acm:nacm");
      if (nacm && Nacm::isConfigured(*nacm)) {
        auto permitted = Nacm::checkExec(nacm, subjectForSession(session),
          "ietf-subscribed-notifications", "kill-subscription");
        if (!permitted || !*permitted) {
          return errorReply(ctx, "access denied by NACM for kill-subscription",
            NC_ERR_ACCESS_DENIED);
        }
      }
    }
    terminateSubscription(*id, "no-such-subscription", kill);
    return nc_server_reply_ok();
  }

  nc_server_reply* NetconfServer::handleResyncSubscription(
    const libyang::DataNode& rpc, nc_session* session)
  {
    const auto* ctx = nc_session_get_ctx(session);
    const auto id = yang::u32(rpc, "id", "ietf-yang-push");
    if (!id) {
      return errorReply(
        ctx, "resync-subscription is missing id", NC_ERR_INVALID_VALUE);
    }
    const auto it = m_subscriptions.find(*id);
    if (it == m_subscriptions.end() ||
      it->second.sessionId != nc_session_get_id(session) ||
      !it->second.onChange) {
      return errorReply(ctx,
        std::format("no such on-change subscription: {}", *id),
        NC_ERR_INVALID_VALUE);
    }
    sendPushUpdate(it->second);
    return nc_server_reply_ok();
  }

  nc_server_reply* NetconfServer::handleGet(lyd_node* rpcRaw,
    const libyang::DataNode& rpc,
    nc_session* session,
    bool operationalView)
  {
    auto* ctx = retrieveContext(m_schema.context());
    const auto filter = netconf::parseFilter(m_schema.context(), rpc);

    auto replyWith =
      [&](std::optional<libyang::DataNode> data, bool mergeServerState) {
        if (mergeServerState) {
          if (auto state = serverOperationalState()) {
            if (data) {
              data->mergeWithSiblings(*state);
              data = data->firstSibling();
            } else {
              data = state;
            }
          }
        }
        auto filtered = netconf::applyFilter(data, filter, m_schema.context());
        if (!filtered) {
          return errorReply(ctx, filtered.error().message);
        }
        return dataReply(
          ctx, rpcRaw, filterRead(*filtered, session), withDefaults(rpc));
      };

    // NMDA get-data names its datastore explicitly; <get> has no datastore
    // and returns the merged view.
    if (auto datastore = yang::value(rpc, "datastore")) {
      auto type = datastoreFromIdentity(*datastore);
      if (!type) {
        return errorReply(ctx,
          std::format("unsupported datastore '{}'", *datastore),
          NC_ERR_INVALID_VALUE);
      }
      if (*type == DatastoreType::Operational) {
        // RFC 8342: <operational> holds both applied configuration and
        // state, so it is the merged view, same as <get>.
        auto data = m_datastore.getData(filter.xpath);
        if (!data) {
          return errorReply(ctx, data.error().message);
        }
        return replyWith(*data, true);
      }
      return replyWith(m_datastore.getConfig(*type), false);
    }

    auto data = m_datastore.getData();
    if (!data) {
      return errorReply(ctx, data.error().message);
    }
    return replyWith(*data, operationalView);
  }

  nc_server_reply* NetconfServer::handleGetConfig(
    lyd_node* rpcRaw, const libyang::DataNode& rpc, nc_session* session)
  {
    auto source = yang::child(rpc, "source");
    auto datastore = datastoreFrom(source);
    if (!datastore) {
      return errorReply(retrieveContext(m_schema.context()),
        "missing or unsupported source datastore");
    }
    if (*datastore == DatastoreType::Operational) {
      return errorReply(retrieveContext(m_schema.context()),
        "get-config cannot read the operational datastore; use get-data",
        NC_ERR_OP_NOT_SUPPORTED);
    }
    const auto filter = netconf::parseFilter(m_schema.context(), rpc);
    auto data = m_datastore.getConfig(*datastore);
    auto filtered = netconf::applyFilter(data, filter, m_schema.context());
    if (!filtered) {
      return errorReply(
        retrieveContext(m_schema.context()), filtered.error().message);
    }
    return dataReply(retrieveContext(m_schema.context()), rpcRaw,
      filterRead(*filtered, session), withDefaults(rpc));
  }

  nc_server_reply* NetconfServer::handleEditConfig(
    const libyang::DataNode& rpc, nc_session* session)
  {
    auto* ctx = retrieveContext(m_schema.context());
    const auto sessionId = nc_session_get_id(session);
    auto target = datastoreFrom(yang::child(rpc, "target"));
    if (target != DatastoreType::Candidate) {
      return errorReply(ctx,
        "only the candidate datastore is supported for edit-config",
        NC_ERR_OP_NOT_SUPPORTED);
    }

    const auto defaultOp =
      yang::value(rpc, "default-operation").value_or("merge");
    if (defaultOp != "merge") {
      return errorReply(ctx,
        std::format(
          "edit-config default-operation '{}' is not supported", defaultOp),
        NC_ERR_OP_NOT_SUPPORTED);
    }
    const auto testOption =
      yang::value(rpc, "test-option").value_or("test-then-set");
    if (testOption != "test-then-set") {
      return errorReply(ctx,
        std::format(
          "edit-config test-option '{}' is not supported", testOption),
        NC_ERR_OP_NOT_SUPPORTED);
    }
    const auto errorOption =
      yang::value(rpc, "error-option").value_or("stop-on-error");
    if (errorOption != "stop-on-error" && errorOption != "rollback-on-error") {
      return errorReply(ctx,
        std::format(
          "edit-config error-option '{}' is not supported", errorOption),
        NC_ERR_OP_NOT_SUPPORTED);
    }

    auto config = yang::child(rpc, "config");
    if (!config) {
      return errorReply(ctx, "edit-config is missing the config element");
    }
    auto edit = anydataForest(m_schema.context(), *config,
      m_datastore.getConfig(DatastoreType::Operational));
    if (!edit) {
      return errorReply(ctx, "cannot parse the edit-config payload");
    }

    auto access = checkWriteAccess(
      *edit, m_datastore.getConfig(DatastoreType::Candidate), session);
    if (!access) {
      return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
    }

    auto res = m_datastore.editConfig(sessionId, *edit);
    if (!res) {
      // editConfig is atomic: a failed edit leaves the candidate unchanged, so
      // rollback-on-error is satisfied without discarding prior edits.
      return errorReply(ctx, res.error().message);
    }
    return nc_server_reply_ok();
  }

  nc_server_reply* NetconfServer::handleLock(
    const libyang::DataNode& rpc, std::uint32_t sessionId, bool lock)
  {
    auto* ctx = retrieveContext(m_schema.context());
    auto target = datastoreFrom(yang::child(rpc, "target"));
    if (!target) {
      return errorReply(ctx, "missing lock target");
    }
    auto res = lock ? m_datastore.lock(sessionId, *target)
                    : m_datastore.unlock(sessionId, *target);
    if (!res) {
      return errorReply(ctx, res.error().message);
    }
    return nc_server_reply_ok();
  }

  nc_server_reply* NetconfServer::handleEditData(
    const libyang::DataNode& rpc, nc_session* session)
  {
    auto* ctx = retrieveContext(m_schema.context());
    const auto sessionId = nc_session_get_id(session);
    auto datastore = yang::value(rpc, "datastore");
    std::string datastoreName = "operational";
    if (datastore) {
      datastoreName = yang::identitySuffix(*datastore);
      if (datastoreName != "candidate" && datastoreName != "operational") {
        return errorReply(ctx,
          "edit-data supports the candidate and operational datastores",
          NC_ERR_OP_NOT_SUPPORTED);
      }
    }

    // ietf-netconf-nmda models the content as the "config" anydata of the
    // edit-content choice.
    auto content = yang::child(rpc, "config");
    if (!content) {
      content = yang::child(rpc, "edit-content");
    }
    if (!content) {
      return errorReply(ctx, "edit-data is missing its content");
    }
    auto edit = anydataForest(m_schema.context(), *content,
      m_datastore.getConfig(DatastoreType::Operational), true);
    if (!edit) {
      return errorReply(ctx, "cannot parse the edit-data payload");
    }

    const auto current = datastoreName == "operational"
      ? m_datastore.getConfig(DatastoreType::Operational)
      : m_datastore.getConfig(DatastoreType::Candidate);
    auto access = checkWriteAccess(*edit, current, session);
    if (!access) {
      return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
    }

    if (datastoreName == "candidate") {
      auto res = m_datastore.editConfig(sessionId, *edit);
      return res ? nc_server_reply_ok() : errorReply(ctx, res.error().message);
    }
    auto res = m_datastore.editData(sessionId, *edit);
    if (!res) {
      return errorReply(ctx, res.error().message);
    }
    notifyOperationalChange();
    return nc_server_reply_ok();
  }

  nc_server_reply* NetconfServer::handleCopyConfig(
    const libyang::DataNode& rpc, nc_session* session)
  {
    auto* ctx = retrieveContext(m_schema.context());
    const auto sessionId = nc_session_get_id(session);
    auto source = datastoreFrom(yang::child(rpc, "source"));
    auto target = datastoreFrom(yang::child(rpc, "target"));
    if (!source || !target) {
      return errorReply(
        ctx, "copy-config needs a source and a target datastore");
    }

    // Core copyConfig copies the stored source tree (for operational,
    // the stored operational tree, not the merged running+operational
    // get-data view), reconciles/persists a running target like a
    // commit, and persists a startup target itself. The NACM checks
    // therefore run against exactly that stored source tree: checking
    // the merged view would deny copies of data that is not copied
    // and, worse, could miss denying data that is.
    auto sourceData = m_datastore.getConfig(*source);
    // The copy must not leak data the subject cannot read, and must
    // not write data (or delete descendants) NACM denies.
    if (auto access = checkReadAccess(sourceData, session); !access) {
      return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
    }
    auto before = m_datastore.getConfig(*target);
    if (sourceData) {
      if (auto access = checkWriteAccess(*sourceData, before, session);
        !access) {
        return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
      }
    }
    // Copying a broken sctp-dtls endpoint into running/startup is
    // the same silent-non-serving trap as committing one.
    if (*target != DatastoreType::Operational) {
      if (auto valid = validateSctpEndpoints(sourceData); !valid) {
        return errorReply(ctx, valid.error().message, NC_ERR_INVALID_VALUE);
      }
    }

    auto res = m_datastore.copyConfig(sessionId, *source, *target);
    if (!res) {
      return errorReply(ctx, res.error().message);
    }

    // netconf-config-change only names running/startup (its datastore
    // enum has no candidate/operational); candidate and operational
    // copies are observed via yang-push on-change snapshot diffs.
    if (*target == DatastoreType::Running ||
      *target == DatastoreType::Startup) {
      auto after = m_datastore.getConfig(*target);
      const char* datastoreName =
        *target == DatastoreType::Running ? "running" : "startup";
      if (auto notification = netconf::configChangeNotification(
            m_schema.context(), before, after, usernameForSession(sessionId),
            sessionId, datastoreName)) {
        sendNotification(*notification);
      }
    }
    return nc_server_reply_ok();
  }

  nc_server_reply* NetconfServer::handleDeleteConfig(
    const libyang::DataNode& rpc, nc_session* session)
  {
    auto* ctx = retrieveContext(m_schema.context());
    const auto sessionId = nc_session_get_id(session);
    auto targetNode = yang::child(rpc, "target");
    if (targetNode && yang::child(*targetNode, "url")) {
      // The ietf-netconf url feature is not advertised.
      return errorReply(ctx, "delete-config of a URL target is not supported",
        NC_ERR_OP_NOT_SUPPORTED);
    }
    // The ietf-netconf YANG models only <startup> (and <url>) as a
    // delete-config target, so candidate/running cannot arrive over
    // the wire today; they are still handled explicitly here (and
    // in Datastore::deleteConfig) rather than falling through to a
    // generic unsupported-RPC error if the model ever grows them.
    auto target = datastoreFrom(targetNode);
    if (!target) {
      return errorReply(ctx, "delete-config is missing its target datastore",
        NC_ERR_INVALID_VALUE);
    }
    if (*target == DatastoreType::Running) {
      return errorReply(ctx,
        "delete-config: the running datastore cannot be deleted",
        NC_ERR_INVALID_VALUE);
    }
    if (*target == DatastoreType::Operational) {
      return errorReply(ctx,
        "delete-config: the operational datastore is not a configuration datastore",
        NC_ERR_INVALID_VALUE);
    }

    // delete-config carries nacm:default-deny-all, and deleting the
    // whole tree needs delete access to every node in it.
    if (auto access =
          checkDefaultDenyAllExec("ietf-netconf", "delete-config", session);
      !access) {
      return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
    }
    auto before = m_datastore.getConfig(*target);
    if (auto access = checkDeleteAccess(before, session); !access) {
      return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
    }

    // Datastore::deleteConfig honors the target lock, lets target
    // subscribers veto, and (for startup) removes the persisted
    // file, restoring the tree when removal fails.
    auto res = m_datastore.deleteConfig(sessionId, *target);
    if (!res) {
      return errorReply(ctx, res.error().message);
    }

    // netconf-config-change names running/startup only; a candidate
    // deletion is observed via yang-push on-change snapshot diffs.
    if (*target == DatastoreType::Startup) {
      if (auto notification = netconf::configChangeNotification(
            m_schema.context(), before, std::nullopt,
            usernameForSession(sessionId), sessionId, "startup")) {
        sendNotification(*notification);
      }
    }
    return nc_server_reply_ok();
  }

  nc_server_reply* NetconfServer::handleSystemPower(
    const std::string& name, nc_session* session)
  {
    auto* ctx = retrieveContext(m_schema.context());
    const auto sessionId = nc_session_get_id(session);

    // system-restart/system-shutdown carry nacm:default-deny-all.
    if (auto access = checkDefaultDenyAllExec("ietf-system", name, session);
      !access) {
      return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
    }

    // Deliberately not reboot(2) and no shell: stellerid is not
    // PID 1 and must not bypass sparverius's shutdown sequencing
    // (service stop, sync, unmount). Ask sparverius over its
    // control socket (docs/sparverius-ipc.md); when no socket is
    // configured or present, refuse plainly.
    const bool socketPresent = m_options.sparveriusSocketPath &&
      std::filesystem::exists(*m_options.sparveriusSocketPath);
    auto res = kernel::requestSparveriusPowerAction(
      m_options.sparveriusSocketPath.value_or(""),
      name == "system-restart" ? kernel::SystemPowerAction::Restart
                               : kernel::SystemPowerAction::Shutdown,
      usernameForSession(sessionId), sessionId);
    if (!res) {
      return errorReply(ctx, res.error().message,
        socketPresent ? NC_ERR_OP_FAILED : NC_ERR_OP_NOT_SUPPORTED);
    }
    // Sparverius accepted and owns the sequencing; reply before it
    // stops this daemon (RFC 7317: the reply SHOULD precede the
    // restart/shutdown).
    return nc_server_reply_ok();
  }

} // namespace stelleri
