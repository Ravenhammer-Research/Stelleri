#pragma once

#include "core/Datastore.hpp"
#include "core/Error.hpp"
#include "core/SchemaContext.hpp"
#include "netconf/Filter.hpp"
#include "netconf/NotificationLog.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

struct lyd_node;
struct ly_ctx;
struct nc_pollsession;
struct nc_server_reply;
struct nc_session;

namespace stelleri {

/// One NETCONF notification subscription.
struct Subscription {
    std::string user;
    netconf::FilterSpec filter;
    std::optional<std::time_t> startTime;
    std::optional<std::time_t> stopTime;
};

struct NetconfOptions {
    /// NETCONF UNIX socket path. Without it (and without an SCTP listener)
    /// the server has no endpoint and cannot start.
    std::optional<std::string> unixSocketPath;
    /// SCTP listener address/port (plain SCTP, or DTLS-over-SCTP when
    /// `sctpDtls` is set). Unset disables the SCTP listener.
    std::optional<std::string> sctpAddress;
    std::uint16_t sctpPort = 0;
    bool sctpDtls = false;
    /// DTLS server certificate/key and client-CA PEM paths (DTLS only).
    std::optional<std::string> dtlsCertPath;
    std::optional<std::string> dtlsKeyPath;
    std::optional<std::string> dtlsCaPath;
    /// PAM service name for DTLS clients; when set, DTLS clients must also
    /// send a password, verified with PAM. Unset: certificate-only auth.
    std::optional<std::string> pamService;
    /// Maximum number of concurrent sessions, 0 for unlimited.
    std::uint16_t maxSessions = 0;
    /// Terminate sessions without activity after this many seconds, 0 for off.
    std::uint32_t idleTimeoutSeconds = 0;
};

/// NETCONF server (UNIX socket and optional SCTP/DTLS listeners).
///
/// libnetconf2-cpp upstream only wraps the NETCONF client, so this class is a
/// small RAII wrapper over libnetconf2's C server API (nc_server.h).
class NetconfServer {
public:
    NetconfServer(SchemaContext& schema, Datastore& datastore, NetconfOptions options);
    ~NetconfServer();

    NetconfServer(const NetconfServer&) = delete;
    NetconfServer& operator=(const NetconfServer&) = delete;

    Result<> start();
    /// Bind the network listeners once their listen addresses exist: called
    /// after the startup configuration was applied to the kernel, and
    /// retried from runOnce while binding still fails. The UNIX socket is the
    /// only endpoint available from startup.
    void startNetworkListeners();
    /// Accept at most one session and process at most one event.
    Result<> runOnce(int timeoutMs);
    void stop();

    /// Send a notification to every subscribed session. Silently dropped when
    /// there are no subscribers.
    void sendNotification(const std::string& notificationXml);
    bool hasSubscribers() const { return !m_subscriptions.empty(); }
    std::size_t sessionCount() const { return m_sessions.size(); }

    /// User name of a session, empty when the session does not exist.
    std::string usernameForSession(std::uint32_t sessionId) const;

    void setMaxSessions(std::uint16_t value) { m_options.maxSessions = value; }
    void setIdleTimeout(std::uint32_t seconds) { m_options.idleTimeoutSeconds = seconds; }

private:
    static nc_server_reply* rpcTrampoline(lyd_node* rpc, nc_session* session);
    nc_server_reply* handleRpc(lyd_node* rpc, nc_session* session);
    nc_server_reply* handleGet(lyd_node* rpcRaw, const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleGetConfig(lyd_node* rpcRaw, const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleEditConfig(const libyang::DataNode& rpc, nc_session* session);
    nc_server_reply* handleLock(const libyang::DataNode& rpc, std::uint32_t sessionId, bool lock);
    nc_server_reply* handleCopyConfig(const libyang::DataNode& rpc, nc_session* session);
    void checkIdleTimeout();
    nc_server_reply* handleEditData(const libyang::DataNode& rpc, nc_session* session);

    std::optional<libyang::DataNode> filterRead(const std::optional<libyang::DataNode>& data, nc_session* session);
    Result<> checkWriteAccess(const std::string& xml, nc_session* session);
    bool maySend(const Subscription& subscription,
        const libyang::DataNode& notification,
        std::time_t timestamp,
        const std::optional<libyang::DataNode>& nacm);
    Result<> replaySubscription(std::uint32_t sessionId, const Subscription& subscription);

    SchemaContext& m_schema;
    Datastore& m_datastore;
    NetconfOptions m_options;
    nc_pollsession* m_poll = nullptr;
    bool m_started = false;
    bool m_networkListenersBound = false;
    bool m_dtlsParamsSet = false;
    std::chrono::steady_clock::time_point m_lastNetworkAttempt{};
    std::map<std::uint32_t, nc_session*> m_sessions;
    std::map<std::uint32_t, std::chrono::steady_clock::time_point> m_lastActivity;
    std::map<std::uint32_t, Subscription> m_subscriptions;
    netconf::NotificationLog m_notificationLog;

    static NetconfServer* s_instance;
};

} // namespace stelleri
