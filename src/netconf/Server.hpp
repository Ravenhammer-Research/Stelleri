#pragma once

#include "core/Datastore.hpp"
#include "core/Error.hpp"
#include "core/Nacm.hpp"
#include "core/SchemaContext.hpp"
#include "netconf/Filter.hpp"
#include "netconf/NotificationLog.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <format>
#include <string>
#include <vector>

struct lyd_node;
struct nc_pollsession;
struct nc_server_reply;
struct nc_session;

namespace stelleri {

  /// One dynamic subscription (RFC 8639 establish-subscription, with
  /// the RFC 8641 datastore target). Configured subscriptions (the
  /// 'configured' feature) are not implemented.
  struct Subscription {
    enum class Target {
      Stream, ///< ietf-subscribed-notifications stream target
      Datastore, ///< ietf-yang-push datastore target
    };

    std::uint32_t id = 0;
    std::uint32_t sessionId = 0;
    std::string user;
    /// NACM subject captured at establish time. Both served
    /// transports authenticate the username (UNIX peer credentials;
    /// DTLS client certificate naming the in-tunnel username, plus
    /// optional PAM), so system groups are included.
    NacmSubject subject;
    Target target = Target::Stream;
    std::string stream = "NETCONF";
    netconf::FilterSpec filter;
    std::optional<std::time_t> replayStartTime;
    std::optional<std::time_t> stopTime;

    // ietf-yang-push datastore target.
    DatastoreType datastore = DatastoreType::Operational;
    bool periodic = false;
    std::uint32_t periodCentiseconds = 0;
    std::optional<std::time_t> anchorTime;
    bool onChange = false;
    std::uint32_t dampeningCentiseconds = 0;
    bool syncOnStart = true;
    std::vector<std::string> excludedChange;

    std::chrono::steady_clock::time_point nextPeriodic{};
    std::chrono::steady_clock::time_point lastSent{};
    /// Last snapshot sent (or baselined) for on-change diffing,
    /// already selection- and NACM-filtered for this subscriber.
    std::optional<libyang::DataNode> lastSnapshot;
    bool snapshotBaselined = false;
    std::uint64_t sentEventRecords = 0;
    std::uint64_t excludedEventRecords = 0;
  };

  /// One DTLS-over-SCTP listen endpoint, mirroring a
  /// stelleri-sctp-server sctp-dtls endpoint in
  /// /ietf-netconf-server:netconf-server/listen/endpoints. There is no
  /// plain-SCTP variant: cert/key/CA paths are mandatory.
  /// One ietf-x509-cert-to-name (RFC 7407) mapping entry of an
  /// endpoint's netconf-server-parameters/client-identity-mappings,
  /// in configured (id) order.
  struct CertToNameEntry {
    std::optional<std::string>
      fingerprint; ///< tls-fingerprint hex, absent = any cert
    std::string
      mapType; ///< specified/san-rfc822-name/san-dns-name/san-ip-address/san-any/common-name
    std::optional<std::string> name; ///< specified only
    bool operator==(const CertToNameEntry&) const = default;
  };

  struct SctpEndpointConfig {
    std::string name = "stelleri-sctp";
    std::string address = "::";
    std::uint16_t port = 6513;
    /// Multihoming: additional local addresses of the same endpoint.
    std::vector<std::string> additionalAddresses;
    std::uint16_t outboundStreams = 10;
    std::uint16_t inboundStreams = 10;
    /// Certificate material as PEM file paths (libnetconf2's SCTP
    /// listener API takes paths). For an endpoint configured in
    /// the datastore with tls-server-parameters, these are the
    /// files netconf/Keystore.cpp materialized from the
    /// ietf-keystore/ietf-truststore/inline definitions. For a
    /// bootstrap endpoint (daemon --sctp/--dtls-* flags, no YANG
    /// endpoint), they are the flag paths. A YANG endpoint whose
    /// tls-server-parameters do not resolve gets no paths at all:
    /// bootstrap material is never silently substituted for
    /// configured material that failed to resolve.
    std::optional<std::string> certPath;
    std::optional<std::string> keyPath;
    std::optional<std::string> caPath;
    /// Digest of materialized PEM bodies (empty for bootstrap
    /// paths); detects rotation at unchanged paths.
    std::string materialDigest;
    /// PAM service; when set, DTLS clients must also send a
    /// password inside the tunnel. Unset: certificate-only auth.
    std::optional<std::string> pamService;
    /// cert-to-name mapping; empty = the certificate must name
    /// the in-tunnel username (SAN, else CN).
    std::vector<CertToNameEntry> certToName;
  };

  struct NetconfOptions {
    /// NETCONF UNIX socket path. Required at startup (the UNIX socket
    /// is the only endpoint guaranteed available during boot).
    std::optional<std::string> unixSocketPath;
    /// PAM service for UNIX-socket sessions. The peer identity is
    /// already authenticated by libnetconf2 from socket peer
    /// credentials (the requested username must equal the peer
    /// uid's passwd name unless a user-mapping allows otherwise);
    /// when this is set, the peer user must additionally pass
    /// pam_acct_mgmt() for the service (account validity, no
    /// password prompt: the user is already logged in). Unset:
    /// peer-credential identity only.
    std::optional<std::string> unixPamService;
    /// DTLS-over-SCTP bootstrap endpoints. Empty disables the
    /// bootstrap transport; endpoints configured in the datastore
    /// are served regardless.
    std::vector<SctpEndpointConfig> sctpEndpoints;
    /// Directory PEM material resolved from ietf-keystore /
    /// ietf-truststore / inline definitions is written to (0700,
    /// key files 0600). Unset: YANG-configured DTLS material
    /// cannot be materialized and such endpoints do not serve;
    /// bootstrap --dtls-* paths still work. The daemon defaults
    /// this under its data directory.
    std::optional<std::string> dtlsMaterialDir;
    /// Sparverius (PID 1) control socket for ietf-system
    /// system-restart/system-shutdown requests
    /// (docs/sparverius-ipc.md). Unset refuses both RPCs plainly;
    /// the daemon defaults it to kernel::kDefaultSparveriusSocket.
    std::optional<std::string> sparveriusSocketPath;
    /// Maximum number of concurrent sessions, 0 for unlimited.
    std::uint16_t maxSessions = 0;
    /// Terminate sessions without activity after this many seconds, 0 for off.
    std::uint32_t idleTimeoutSeconds = 0;
  };

  /// NETCONF server (UNIX socket and optional DTLS-over-SCTP
  /// listeners; SSH and plain SCTP are never offered).
  ///
  /// libnetconf2-cpp upstream only wraps the NETCONF client, so this
  /// class is a small RAII wrapper over libnetconf2's C server API
  /// (nc_server.h).
  class NetconfServer {
  public:
    NetconfServer(
      SchemaContext& schema, Datastore& datastore, NetconfOptions options);
    ~NetconfServer();

    NetconfServer(const NetconfServer&) = delete;
    NetconfServer& operator=(const NetconfServer&) = delete;

    Result<> start();
    /// Bind the network listeners once their listen addresses exist:
    /// called after the startup configuration was applied to the
    /// kernel, and retried from runOnce while binding still fails.
    /// The UNIX socket is the only endpoint available from startup.
    /// Endpoints configured in the running datastore under
    /// /ietf-netconf-server:netconf-server (stelleri-sctp-server
    /// sctp-dtls case) replace the bootstrap endpoints entirely:
    /// address, port, multihoming addresses, stream counts, PAM
    /// service, and certificate material resolved from their
    /// tls-server-parameters via ietf-keystore/ietf-truststore
    /// (see SctpEndpointConfig). Bootstrap --dtls-* paths serve
    /// only when no netconf-server tree is configured.
    void startNetworkListeners();
    /// Re-read the configured endpoints after a commit: binds new
    /// listen addresses, unbinds listen addresses no endpoint
    /// configures any more (including an endpoint whose material
    /// stopped resolving, so it cannot keep serving a stale
    /// identity), and swaps the DTLS parameters when the resolved
    /// material (or PAM service) changed, so keystore / truststore
    /// rotation takes effect without a restart. Removing every
    /// endpoint also clears the DTLS parameters. Established
    /// sessions are not dropped by an unbind.
    void refreshNetworkListeners();
    /// Validate the DTLS endpoints in the running tree the way a
    /// commit would (validateSctpEndpoints). Called once after
    /// the startup datastore is loaded, before listeners bind: a
    /// startup tree that predates commit-time validation (or was
    /// hand-edited) must be reported loudly instead of endpoints
    /// silently never binding. The caller decides policy; the
    /// daemon logs the error and keeps serving the UNIX socket,
    /// with unresolvable endpoints unbound (fail closed).
    Result<> validateStartupEndpoints();
    /// Accept at most one session, process at most one event, and
    /// service subscriptions (periodic/on-change push, stop-time).
    Result<> runOnce(int timeoutMs);
    void stop();

    /// Send a stream notification to every matching subscriber and
    /// record it for replay. Silently dropped when there are no
    /// subscribers (still recorded).
    void sendNotification(const libyang::DataNode& notification);
    void flushPendingNotifications();
    void deliverLater(std::uint32_t sessionId,
      const libyang::DataNode& notification,
      std::time_t timestamp);
    /// Hint that operational data changed (e.g. a routing-socket
    /// event): on-change yang-push subscriptions are re-evaluated on
    /// the next runOnce instead of waiting for their dampening
    /// check. Route changes reach subscribers as push-change-update
    /// on the operational tree, not as a bespoke notification.
    void notifyOperationalChange() { m_operationalChanged = true; }
    bool hasSubscribers() const { return !m_subscriptions.empty(); }
    std::size_t subscriptionCount() const { return m_subscriptions.size(); }
    std::size_t sessionCount() const { return m_sessions.size(); }

    /// User name of a session, empty when the session does not exist.
    std::string usernameForSession(std::uint32_t sessionId) const;

    void setMaxSessions(std::uint16_t value) { m_options.maxSessions = value; }
    void setIdleTimeout(std::uint32_t seconds)
    {
      m_options.idleTimeoutSeconds = seconds;
    }

  private:
    static nc_server_reply* rpcTrampoline(lyd_node* rpc, nc_session* session);
    nc_server_reply* handleRpc(lyd_node* rpc, nc_session* session);
    nc_server_reply* handleGet(lyd_node* rpcRaw,
      const libyang::DataNode& rpc,
      nc_session* session,
      bool operationalView);
    nc_server_reply* handleGetConfig(
      lyd_node* rpcRaw, const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleEditConfig(
      const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleLock(
      const libyang::DataNode& rpc, std::uint32_t sessionId, bool lock);
    nc_server_reply* handleCopyConfig(
      const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleDeleteConfig(
      const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleSystemPower(
      const std::string& name, nc_session* session);
    nc_server_reply* handleEditData(
      const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleEstablishSubscription(
      lyd_node* rpcRaw, const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleModifySubscription(
      const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleDeleteSubscription(
      const libyang::DataNode& rpc, nc_session* session, bool kill);
    nc_server_reply* handleResyncSubscription(
      const libyang::DataNode& rpc, nc_session* session);
    void checkIdleTimeout();

    /// NACM subject for a session, honoring transport authentication
    /// (see Subscription::subject).
    NacmSubject subjectForSession(nc_session* session) const;
    std::optional<libyang::DataNode> filterRead(
      const std::optional<libyang::DataNode>& data, nc_session* session);
    /// NACM write check for an edit forest, including the
    /// descendant-deny-vs-parent-delete case: deleting a container
    /// is checked against every descendant present in `current`.
    Result<> checkWriteAccess(const libyang::DataNode& edit,
      const std::optional<libyang::DataNode>& current,
      nc_session* session);
    /// NACM check that the subject may read every node of `data`
    /// (copy-config source: copying unreadable data into a readable
    /// datastore would leak it).
    Result<> checkReadAccess(
      const std::optional<libyang::DataNode>& data, nc_session* session);
    /// NACM check that the subject may delete every node of `data`
    /// (delete-config deletes the whole tree, so a rule denying
    /// delete on any node, descendant included, blocks it).
    Result<> checkDeleteAccess(
      const std::optional<libyang::DataNode>& data, nc_session* session);
    /// NACM check for an RPC carrying nacm:default-deny-all
    /// (delete-config, system-restart, system-shutdown): when NACM
    /// is configured, only an explicit matching permit rule allows
    /// it; exec-default and the built-in wheel rule do not. With no
    /// NACM configuration the house policy applies (the transport
    /// and socket permissions are the gate), as for other RPCs.
    Result<> checkDefaultDenyAllExec(
      const std::string& module, const std::string& name, nc_session* session);

    bool maySendStream(const Subscription& subscription,
      const libyang::DataNode& notification,
      std::time_t timestamp,
      const std::optional<libyang::DataNode>& nacm);
    void deliverToSession(std::uint32_t sessionId,
      const libyang::DataNode& notification,
      std::time_t timestamp);
    void replaySubscription(Subscription& subscription);
    void serviceSubscriptions();
    void terminateSubscription(
      std::uint32_t id, const std::string& reason, bool notifyOwner);
    void dropSessionSubscriptions(std::uint32_t sessionId);
    /// Selection- and NACM-filtered snapshot for a datastore
    /// subscription; also reports whether NACM excluded anything.
    std::optional<libyang::DataNode> pushSnapshot(
      const Subscription& subscription, bool& incomplete);
    void sendPushUpdate(Subscription& subscription);
    void sendPushChange(Subscription& subscription);
    /// Operational state owned by the server itself (streams,
    /// subscriptions, system/notification capabilities, applied
    /// netconf-server endpoints), merged into operational replies.
    std::optional<libyang::DataNode> serverOperationalState();
    std::vector<SctpEndpointConfig> effectiveSctpEndpoints();
    /// Commit/validate-time check of the configured sctp-dtls
    /// endpoints in `config` (see netconf::validateDtlsEndpoints):
    /// broken tls-server-parameters are an rpc-error naming the
    /// endpoint, not a listener that silently never binds.
    Result<> validateSctpEndpoints(
      const std::optional<libyang::DataNode>& config) const;

    SchemaContext& m_schema;
    Datastore& m_datastore;
    NetconfOptions m_options;
    nc_pollsession* m_poll = nullptr;
    bool m_started = false;
    bool m_networkListenersBound = false;
    bool m_operationalChanged = false;
    /// One bound DTLS-over-SCTP listener: registry address/port
    /// for the removal API, plus the signature of everything the
    /// listener was registered with (addresses, streams,
    /// material, PAM, cert-to-name) so a change re-registers it.
    struct BoundSctpListener {
      std::string address;
      std::uint16_t port = 0;
      std::string signature;
    };
    /// Bound listeners by endpoint name.
    std::map<std::string, BoundSctpListener> m_boundSctpListeners;
    /// Endpoints already warned about serving bootstrap material
    /// (no tls-server-parameters), so the migration warning is
    /// logged once per endpoint, not on every refresh.
    std::set<std::string> m_warnedBootstrapEndpoints;
    std::chrono::steady_clock::time_point m_lastNetworkAttempt{};
    std::map<std::uint32_t, nc_session*> m_sessions;
    std::map<std::uint32_t, std::chrono::steady_clock::time_point>
      m_lastActivity;
    std::map<std::uint32_t, Subscription> m_subscriptions;
    std::uint32_t m_nextSubscriptionId = 1;
    netconf::NotificationLog m_notificationLog;
    /// Notifications generated during RPC handling, delivered by
    /// flushPendingNotifications() after the poll round (i.e. after the
    /// RPC reply) so they cannot race the reply on the wire: libnetconf2
    /// clients discard notifications met while waiting for a reply.
    struct PendingDelivery {
      std::optional<std::uint32_t> sessionId; // set: targeted delivery
      libyang::DataNode notification;
      std::time_t timestamp{};
    };
    std::vector<PendingDelivery> m_pendingDeliveries;

    static NetconfServer* s_instance;
  };

} // namespace stelleri
