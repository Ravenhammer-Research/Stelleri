#include "netconf/Server.hpp"

#include "core/Nacm.hpp"
#include "core/YangUtils.hpp"
#include "netconf/Filter.hpp"

#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Module.hpp>
#include <libyang-cpp/SchemaNode.hpp>

#include <libyang/libyang.h>
#include <nc_server.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <pwd.h>
#include <unistd.h>
#include <thread>
#include <optional>
#include <string>
#include <string_view>

namespace stelleri {

NetconfServer* NetconfServer::s_instance = nullptr;

namespace {

std::optional<DatastoreType> datastoreFrom(const std::optional<libyang::DataNode>& container)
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
    if (lyd_dup_siblings(getRawNode(*tree), nullptr, LYD_DUP_RECURSIVE, &duplicate) != LY_SUCCESS) {
        return nullptr;
    }
    return duplicate;
}

nc_server_reply* errorReply(const ly_ctx* ctx, const std::string& message, NC_ERR tag = NC_ERR_OP_FAILED)
{
    lyd_node* error = nullptr;
    // These tags carry an error-type argument even though the public header
    // only documents it for operation-failed.
    if (tag == NC_ERR_OP_FAILED || tag == NC_ERR_ACCESS_DENIED
        || tag == NC_ERR_OP_NOT_SUPPORTED || tag == NC_ERR_INVALID_VALUE) {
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
            LYD_NEW_ANY_USE_VALUE | LYD_NEW_VAL_OUTPUT, nullptr)
        != LY_SUCCESS) {
        lyd_free_siblings(reply);
        lyd_free_siblings(dataTree);
        return errorReply(ctx, "cannot build rpc-reply data node");
    }

    return nc_server_reply_data(reply, wd, NC_PARAMTYPE_FREE);
}

} // namespace

NetconfServer::NetconfServer(SchemaContext& schema, Datastore& datastore, NetconfOptions options)
    : m_schema(schema)
    , m_datastore(datastore)
    , m_options(std::move(options))
{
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
    // nc_server_init_ctx() is deliberately not called: it would enable every
    // ietf-netconf feature and advertise capabilities we do not implement.
    ly_ctx* serverCtx = retrieveContext(m_schema.context());
    if (nc_server_config_load_modules(&serverCtx) != 0) {
        return fail("cannot load NETCONF server configuration modules");
    }
    if (auto netconfServer = m_schema.context().getModuleLatest("libnetconf2-netconf-server")) {
        netconfServer->setImplemented({"unix-socket-path"});
    }
    if (nc_server_init() != 0) {
        return fail("cannot initialize libnetconf2");
    }

    if (m_options.sctpPort != 0) {
        auto checkPath = [](const std::optional<std::string>& path, const char* name) -> Result<> {
            if (!path || path->empty()) {
                return fail(std::string(name) + " is required for DTLS-over-SCTP");
            }
            if (!std::filesystem::exists(*path)) {
                return fail(std::string(name) + " does not exist: " + *path);
            }
            return {};
        };
        if (auto res = checkPath(m_options.dtlsCertPath, "DTLS certificate"); !res) {
            return res;
        }
        if (auto res = checkPath(m_options.dtlsKeyPath, "DTLS private key"); !res) {
            return res;
        }
        if (auto res = checkPath(m_options.dtlsCaPath, "DTLS CA certificate"); !res) {
            return res;
        }
    }

    lyd_node* config = nullptr;
    const bool hasUnix = m_options.unixSocketPath.has_value();
    if (!hasUnix) {
        // Network listeners are deferred until their addresses exist, so the
        // UNIX socket is the only endpoint that can serve from startup.
        return fail("no NETCONF endpoint configured (a UNIX socket is required at startup)");
    }
    if (hasUnix) {
        const std::filesystem::path socketPath(*m_options.unixSocketPath);
        if (nc_server_set_unix_socket_dir(socketPath.parent_path().c_str()) != 0
            || nc_server_config_add_unix_socket(serverCtx, "stelleri-unix",
                   socketPath.filename().c_str(), "0660", nullptr, nullptr, &config)
                != 0) {
            lyd_free_all(config);
            return fail("cannot configure the NETCONF UNIX socket endpoint");
        }
        passwd* pw = ::getpwuid(::geteuid());
        if (!pw
            || nc_server_config_add_unix_user_mapping(serverCtx, "stelleri-unix",
                   pw->pw_name, "*", &config)
                != 0) {
            lyd_free_all(config);
            return fail("cannot configure the NETCONF UNIX socket user mapping");
        }
    }
    if (lyd_new_implicit_tree(config, LYD_IMPLICIT_NO_STATE, nullptr) != LY_SUCCESS) {
        lyd_free_all(config);
        return fail("cannot add implicit nodes to the NETCONF server configuration");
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
    nc_server_set_capability("urn:ietf:params:netconf:capability:notification:1.0");
    if (nc_server_set_capab_withdefaults(NC_WD_EXPLICIT, NC_WD_ALL | NC_WD_ALL_TAG | NC_WD_TRIM) != 0) {
        return fail("cannot configure the with-defaults capability");
    }

    s_instance = this;
    nc_set_global_rpc_clb(&NetconfServer::rpcTrampoline);
    m_started = true;
    return {};
}

void NetconfServer::startNetworkListeners()
{
    if (!m_started || m_networkListenersBound || m_options.sctpPort == 0) {
        return;
    }
    // The listen address is provided by stelleri itself, so binding can fail
    // right after startup; retry from runOnce at most every few seconds.
    const auto now = std::chrono::steady_clock::now();
    if (m_lastNetworkAttempt != std::chrono::steady_clock::time_point{}
        && now - m_lastNetworkAttempt < std::chrono::seconds(5)) {
        return;
    }
    m_lastNetworkAttempt = now;

    const std::string address = m_options.sctpAddress.value_or("::");
    if (!m_options.dtlsCertPath || !m_options.dtlsKeyPath || !m_options.dtlsCaPath) {
        std::fprintf(stderr, "stellerid: warning: SCTP listener requires --dtls-cert, --dtls-key and --dtls-ca\n");
        return;
    }
    if (!m_dtlsParamsSet) {
        const auto orNull = [](const std::optional<std::string>& value) -> const char* {
            return value && !value->empty() ? value->c_str() : nullptr;
        };
        if (nc_server_sctp_set_dtls_params(
                orNull(m_options.dtlsCertPath), orNull(m_options.dtlsKeyPath),
                orNull(m_options.dtlsCaPath), orNull(m_options.pamService)) != 0) {
            std::fprintf(stderr, "stellerid: warning: cannot configure the DTLS-over-SCTP listener parameters\n");
            return;
        }
        m_dtlsParamsSet = true;
    }
    if (nc_server_add_sctp_listener(address.c_str(), m_options.sctpPort,
            NC_TI_SCTP_DTLS,
            m_options.unixSocketPath ? "stelleri-unix" : "stelleri-sctp") != 0) {
        // The address may not exist yet; the UNIX socket keeps working.
        std::fprintf(stderr, "stellerid: warning: cannot bind the DTLS-over-SCTP listener on %s:%u yet, will retry\n",
            address.c_str(), m_options.sctpPort);
        return;
    }
    m_networkListenersBound = true;
}

void NetconfServer::stop()
{
    m_subscriptions.clear();
    m_sessions.clear();
    m_lastActivity.clear();
    m_networkListenersBound = false;
    m_dtlsParamsSet = false;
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

Result<> NetconfServer::runOnce(int timeoutMs)
{
    if (!m_started) {
        return fail("NETCONF server is not running");
    }

    startNetworkListeners();

    nc_session* session = nullptr;
    const auto accepted = nc_accept(0, retrieveContext(m_schema.context()), &session);
    switch (accepted) {
    case NC_MSG_HELLO:
        if (m_options.maxSessions && m_sessions.size() >= m_options.maxSessions) {
            nc_session_set_status(session, NC_STATUS_INVALID);
            nc_session_free(session, nullptr);
            break;
        }
        if (nc_ps_add_session(m_poll, session) != 0) {
            nc_session_free(session, nullptr);
            return fail("cannot add NETCONF session to the poll set");
        }
        m_sessions[nc_session_get_id(session)] = session;
        m_lastActivity[nc_session_get_id(session)] = std::chrono::steady_clock::now();
        break;
    case NC_MSG_WOULDBLOCK:
        break;
    case NC_MSG_BAD_HELLO:
    case NC_MSG_ERROR:
        // Keep serving established sessions.
        break;
    default:
        break;
    }

    session = nullptr;
    const auto polled = nc_ps_poll(m_poll, timeoutMs, &session);
    if (polled & NC_PSPOLL_ERROR) {
        return fail("NETCONF poll failed");
    }
    if (session && (polled & (NC_PSPOLL_RPC | NC_PSPOLL_BAD_RPC))) {
        m_lastActivity[nc_session_get_id(session)] = std::chrono::steady_clock::now();
    }

    if ((polled & NC_PSPOLL_SESSION_TERM) && session) {
        const auto id = nc_session_get_id(session);
        [[maybe_unused]] auto closed_1 = m_datastore.sessionClosed(id);
        if (const auto count = m_subscriptions.erase(id); count > 0) {
            for (std::size_t i = 0; i < count; ++i) {
                nc_session_dec_notif_status(session);
            }
        }
        m_sessions.erase(id);
        m_lastActivity.erase(id);
        nc_session_free(session, nullptr);
    }

    checkIdleTimeout();

    // nc_ps_poll returns immediately when there is nothing to wait for.
    if (polled & (NC_PSPOLL_NOSESSIONS | NC_PSPOLL_TIMEOUT)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(std::clamp(timeoutMs, 1, 50)));
    }
    return {};
}

nc_server_reply* NetconfServer::rpcTrampoline(lyd_node* rpc, nc_session* session)
{
    if (!s_instance) {
        return nullptr;
    }
    return s_instance->handleRpc(rpc, session);
}

nc_server_reply* NetconfServer::handleRpc(lyd_node* rpcRaw, nc_session* session)
{
    auto rpc = libyang::wrapUnmanagedRawNode(rpcRaw);
    const auto name = rpc.schema().name();
    const auto module = rpc.schema().module().name();
    const auto sessionId = nc_session_get_id(session);
    const auto* ctx = nc_session_get_ctx(session);

    const auto subject = Nacm::subjectForUser(nc_session_get_username(session));
    const auto nacmData = m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    auto permitted = Nacm::checkExec(nacmData, subject, module, name);
    if (!permitted) {
        return errorReply(ctx, "NACM evaluation failed: " + permitted.error().message);
    }
    if (!*permitted) {
        return errorReply(ctx, "access denied by NACM for " + module + ":" + name, NC_ERR_ACCESS_DENIED);
    }

    if (module == "ietf-netconf") {
        if (name == "get") {
            return handleGet(rpcRaw, rpc, session);
        }
        if (name == "get-config") {
            return handleGetConfig(rpcRaw, rpc, session);
        }
        if (name == "edit-config") {
            return handleEditConfig(rpc, session);
        }
        if (name == "commit") {
            CommitOptions options;
            options.confirmed = yang::child(rpc, "confirmed").has_value();
            options.confirmTimeout = yang::u32(rpc, "confirm-timeout").value_or(600);
            options.persist = yang::value(rpc, "persist");
            options.persistId = yang::value(rpc, "persist-id");
            auto res = m_datastore.commit(sessionId, options);
            if (!res) {
                return errorReply(ctx, res.error().message);
            }
            return nc_server_reply_ok();
        }
        if (name == "cancel-commit") {
            auto res = m_datastore.cancelCommit(sessionId, yang::value(rpc, "persist-id"));
            if (!res) {
                return errorReply(ctx, res.error().message);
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
        if (name == "validate") {
            auto source = datastoreFrom(yang::child(rpc, "source"));
            if (!source) {
                return errorReply(ctx, "missing validate source");
            }
            auto res = m_datastore.validate(*source);
            return res ? nc_server_reply_ok() : errorReply(ctx, res.error().message);
        }
        if (name == "kill-session") {
            auto id = yang::u32(rpc, "session-id");
            if (!id) {
                return errorReply(ctx, "kill-session is missing session-id");
            }
            if (*id == sessionId) {
                return errorReply(ctx, "cannot kill the current session", NC_ERR_INVALID_VALUE);
            }
            const auto it = m_sessions.find(*id);
            if (it == m_sessions.end()) {
                return errorReply(ctx, "session " + std::to_string(*id) + " does not exist",
                    NC_ERR_INVALID_VALUE);
            }
            nc_session_set_status(it->second, NC_STATUS_INVALID);
            [[maybe_unused]] auto closed_2 = m_datastore.sessionClosed(*id);
            if (const auto count = m_subscriptions.erase(*id); count > 0) {
                for (std::size_t i = 0; i < count; ++i) {
                    nc_session_dec_notif_status(it->second);
                }
            }
            m_lastActivity.erase(*id);
            // The session object is reaped by the poll loop.
            return nc_server_reply_ok();
        }
        if (name == "close-session") {
            return nc_clb_default_close_session(rpcRaw, session);
        }
    }
    if (module == "ietf-netconf-monitoring" && name == "get-schema") {
        return nc_clb_default_get_schema(rpcRaw, session);
    }

    if (module == "stelleri-notifications" && name == "create-subscription") {
        const auto stream = yang::value(rpc, "stream").value_or("NETCONF");
        if (stream != "NETCONF") {
            return errorReply(ctx, "stream '" + stream + "' is not supported", NC_ERR_INVALID_VALUE);
        }
        auto filter = netconf::parseFilter(m_schema.context(), rpc);
        if (filter.subtree) {
            // The RPC tree is freed after this callback; own the filter.
            filter.subtree = filter.subtree->duplicate(libyang::DuplicationOptions::Recursive);
        }
        if (!filter.xpath.empty()) {
            if (auto valid = netconf::validateNotificationXPath(m_schema.context(), filter.xpath); !valid) {
                return errorReply(ctx, valid.error().message, NC_ERR_INVALID_VALUE);
            }
        }
        Subscription subscription;
        subscription.user = nc_session_get_username(session);
        subscription.filter = std::move(filter);
        if (auto start = yang::value(rpc, "startTime")) {
            auto parsedTime = netconf::parseDateTime(*start);
            if (!parsedTime) {
                return errorReply(ctx, "invalid startTime '" + *start + "'", NC_ERR_INVALID_VALUE);
            }
            subscription.startTime = *parsedTime;
        }
        if (auto stop = yang::value(rpc, "stopTime")) {
            auto parsedTime = netconf::parseDateTime(*stop);
            if (!parsedTime) {
                return errorReply(ctx, "invalid stopTime '" + *stop + "'", NC_ERR_INVALID_VALUE);
            }
            subscription.stopTime = *parsedTime;
        }
        nc_session_inc_notif_status(session);
        m_subscriptions.emplace(sessionId, subscription);
        if (auto res = replaySubscription(sessionId, subscription); !res) {
            return errorReply(ctx, res.error().message);
        }
        return nc_server_reply_ok();
    }

    if (module == "ietf-netconf-nmda") {
        if (name == "get-data") {
            return handleGet(rpcRaw, rpc, session);
        }
        if (name == "edit-data") {
            return handleEditData(rpc, session);
        }
    }

    return errorReply(ctx, "RPC '" + module + ":" + name + "' is not supported", NC_ERR_OP_NOT_SUPPORTED);
}

namespace {

nc_server_notif* makeNotification(const libyang::DataNode& tree, std::time_t timestamp)
{
    lyd_node* duplicate = nullptr;
    if (lyd_dup_single(getRawNode(tree), nullptr, LYD_DUP_RECURSIVE, &duplicate) != LY_SUCCESS) {
        return nullptr;
    }
    const auto text = netconf::formatDateTime(timestamp);
    char* eventTime = ::strdup(text.c_str());
    auto* notification = nc_server_notif_new(duplicate, eventTime, NC_PARAMTYPE_FREE);
    if (!notification) {
        lyd_free_siblings(duplicate);
        free(eventTime);
    }
    return notification;
}

} // namespace

bool NetconfServer::maySend(const Subscription& subscription,
    const libyang::DataNode& notification,
    std::time_t timestamp,
    const std::optional<libyang::DataNode>& nacm)
{
    if (subscription.startTime && timestamp < *subscription.startTime) {
        return false;
    }
    if (subscription.stopTime && timestamp > *subscription.stopTime) {
        return false;
    }
    auto matches = netconf::matchesFilter(notification, subscription.filter, m_schema.context());
    if (!matches || !*matches) {
        return false;
    }
    if (nacm && Nacm::isConfigured(*nacm)) {
        NacmEvaluator evaluator(*nacm, Nacm::subjectForUser(subscription.user), notification);
        if (!evaluator.checkNotification(notification)) {
            return false;
        }
    }
    return true;
}

Result<> NetconfServer::replaySubscription(std::uint32_t sessionId, const Subscription& subscription)
{
    if (!subscription.startTime) {
        return {};
    }
    const auto it = m_sessions.find(sessionId);
    if (it == m_sessions.end()) {
        return {};
    }
    const auto entries = m_notificationLog.replay(*subscription.startTime, subscription.stopTime);
    const auto nacm = m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    for (const auto& entry : entries) {
        try {
            auto parsed = m_schema.context().parseOp(entry.xml,
                libyang::DataFormat::XML,
                libyang::OperationType::NotificationYang);
            if (!parsed.tree || !maySend(subscription, *parsed.tree, entry.timestamp, nacm)) {
                continue;
            }
            auto* notification = makeNotification(*parsed.tree, entry.timestamp);
            if (!notification) {
                continue;
            }
            nc_server_notif_send(it->second, notification, 0);
            nc_server_notif_free(notification);
        } catch (const std::exception&) {
            continue;
        }
    }
    return {};
}

std::string NetconfServer::usernameForSession(std::uint32_t sessionId) const
{
    const auto it = m_sessions.find(sessionId);
    if (it == m_sessions.end() || !it->second) {
        return {};
    }
    return nc_session_get_username(it->second);
}

void NetconfServer::checkIdleTimeout()
{
    if (!m_options.idleTimeoutSeconds) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    for (auto it = m_lastActivity.begin(); it != m_lastActivity.end();) {
        if (now - it->second >= std::chrono::seconds(m_options.idleTimeoutSeconds)) {
            const auto id = it->first;
            if (const auto session = m_sessions.find(id); session != m_sessions.end()) {
                nc_session_set_status(session->second, NC_STATUS_INVALID);
                [[maybe_unused]] auto closed_3 = m_datastore.sessionClosed(id);
                if (const auto count = m_subscriptions.erase(id); count > 0) {
                    for (std::size_t i = 0; i < count; ++i) {
                        nc_session_dec_notif_status(session->second);
                    }
                }
            }
            it = m_lastActivity.erase(it);
        } else {
            ++it;
        }
    }
}

void NetconfServer::sendNotification(const std::string& notificationXml)
{
    const auto now = std::time(nullptr);
    m_notificationLog.record(now, notificationXml);

    if (m_subscriptions.empty()) {
        return;
    }
    try {
        auto parsed = m_schema.context().parseOp(notificationXml,
            libyang::DataFormat::XML,
            libyang::OperationType::NotificationYang);
        if (!parsed.tree) {
            return;
        }

        const auto nacm = m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
        auto* notification = makeNotification(*parsed.tree, now);
        if (!notification) {
            return;
        }
        for (const auto& [id, subscription] : m_subscriptions) {
            const auto it = m_sessions.find(id);
            if (it == m_sessions.end() || nc_session_get_status(it->second) != NC_STATUS_RUNNING) {
                continue;
            }
            if (!maySend(subscription, *parsed.tree, now, nacm)) {
                continue;
            }
            nc_server_notif_send(it->second, notification, 0);
        }
        nc_server_notif_free(notification);
    } catch (const std::exception&) {
        // A notification must never take the server down.
    }
}

nc_server_reply* NetconfServer::handleGet(lyd_node* rpcRaw, const libyang::DataNode& rpc, nc_session* session)
{
    auto* ctx = retrieveContext(m_schema.context());
    const auto filter = netconf::parseFilter(m_schema.context(), rpc);

    // NMDA get-data names its datastore explicitly; <get> has no datastore
    // and returns the merged view.
    if (auto datastore = yang::value(rpc, "datastore")) {
        auto name = *datastore;
        if (auto colon = name.rfind(':'); colon != std::string::npos) {
            name = name.substr(colon + 1);
        }
        std::optional<DatastoreType> type;
        if (name == "running") {
            type = DatastoreType::Running;
        } else if (name == "candidate") {
            type = DatastoreType::Candidate;
        } else if (name == "startup") {
            type = DatastoreType::Startup;
        } else if (name == "operational") {
            type = DatastoreType::Operational;
        } else {
            return errorReply(ctx, "unsupported datastore '" + name + "'", NC_ERR_INVALID_VALUE);
        }

        if (type == DatastoreType::Operational) {
            // RFC 8342: <operational> holds both applied configuration and
            // state, so it is the merged view, same as <get>.
            auto data = m_datastore.getData(filter.xpath);
            if (!data) {
                return errorReply(ctx, data.error().message);
            }
            auto filtered = netconf::applyFilter(*data, filter, m_schema.context());
            if (!filtered) {
                return errorReply(ctx, filtered.error().message);
            }
            return dataReply(ctx, rpcRaw, filterRead(*filtered, session), withDefaults(rpc));
        }
        auto filtered = netconf::applyFilter(m_datastore.getConfig(*type), filter, m_schema.context());
        if (!filtered) {
            return errorReply(ctx, filtered.error().message);
        }
        return dataReply(ctx, rpcRaw, filterRead(*filtered, session), withDefaults(rpc));
    }

    auto data = m_datastore.getData();
    if (!data) {
        return errorReply(ctx, data.error().message);
    }
    auto filtered = netconf::applyFilter(*data, filter, m_schema.context());
    if (!filtered) {
        return errorReply(ctx, filtered.error().message);
    }
    return dataReply(ctx, rpcRaw, filterRead(*filtered, session), withDefaults(rpc));
}

nc_server_reply* NetconfServer::handleGetConfig(lyd_node* rpcRaw, const libyang::DataNode& rpc, nc_session* session)
{
    auto source = yang::child(rpc, "source");
    auto datastore = datastoreFrom(source);
    if (!datastore) {
        return errorReply(retrieveContext(m_schema.context()), "missing or unsupported source datastore");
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
        return errorReply(retrieveContext(m_schema.context()), filtered.error().message);
    }
    return dataReply(retrieveContext(m_schema.context()), rpcRaw,
        filterRead(*filtered, session),
        withDefaults(rpc));
}

nc_server_reply* NetconfServer::handleEditConfig(const libyang::DataNode& rpc, nc_session* session)
{
    auto* ctx = retrieveContext(m_schema.context());
    const auto sessionId = nc_session_get_id(session);
    auto target = datastoreFrom(yang::child(rpc, "target"));
    if (target != DatastoreType::Candidate) {
        return errorReply(ctx, "only the candidate datastore is supported for edit-config",
            NC_ERR_OP_NOT_SUPPORTED);
    }

    const auto defaultOp = yang::value(rpc, "default-operation").value_or("merge");
    if (defaultOp != "merge") {
        return errorReply(ctx, "edit-config default-operation '" + defaultOp + "' is not supported",
            NC_ERR_OP_NOT_SUPPORTED);
    }
    const auto testOption = yang::value(rpc, "test-option").value_or("test-then-set");
    if (testOption != "test-then-set") {
        return errorReply(ctx, "edit-config test-option '" + testOption + "' is not supported",
            NC_ERR_OP_NOT_SUPPORTED);
    }
    const auto errorOption = yang::value(rpc, "error-option").value_or("stop-on-error");
    if (errorOption != "stop-on-error" && errorOption != "rollback-on-error") {
        return errorReply(ctx, "edit-config error-option '" + errorOption + "' is not supported",
            NC_ERR_OP_NOT_SUPPORTED);
    }

    auto config = yang::child(rpc, "config");
    if (!config) {
        return errorReply(ctx, "edit-config is missing the config element");
    }

    char* value = nullptr;
    if (lyd_any_value_str(getRawNode(*config), LYD_XML, &value) != LY_SUCCESS || !value) {
        return errorReply(ctx, "cannot serialize the edit-config payload");
    }
    std::string xml(value);
    free(value);

    auto access = checkWriteAccess(xml, session);
    if (!access) {
        return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
    }

    auto res = m_datastore.editConfig(sessionId, xml);
    if (!res) {
        // editConfig is atomic: a failed edit leaves the candidate unchanged, so
        // rollback-on-error is satisfied without discarding prior edits.
        return errorReply(ctx, res.error().message);
    }
    return nc_server_reply_ok();
}

nc_server_reply* NetconfServer::handleLock(const libyang::DataNode& rpc, std::uint32_t sessionId, bool lock)
{
    auto* ctx = retrieveContext(m_schema.context());
    auto target = datastoreFrom(yang::child(rpc, "target"));
    if (!target) {
        return errorReply(ctx, "missing lock target");
    }
    auto res = lock ? m_datastore.lock(sessionId, *target) : m_datastore.unlock(sessionId, *target);
    if (!res) {
        return errorReply(ctx, res.error().message);
    }
    return nc_server_reply_ok();
}

nc_server_reply* NetconfServer::handleEditData(const libyang::DataNode& rpc, nc_session* session)
{
    auto* ctx = retrieveContext(m_schema.context());
    const auto sessionId = nc_session_get_id(session);
    auto datastore = yang::value(rpc, "datastore");
    std::string datastoreName = "operational";
    if (datastore) {
        datastoreName = *datastore;
        if (auto colon = datastoreName.rfind(':'); colon != std::string::npos) {
            datastoreName = datastoreName.substr(colon + 1);
        }
        if (datastoreName != "candidate" && datastoreName != "operational") {
            return errorReply(ctx, "edit-data supports the candidate and operational datastores",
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
    char* value = nullptr;
    if (lyd_any_value_str(getRawNode(*content), LYD_XML, &value) != LY_SUCCESS || !value) {
        return errorReply(ctx, "cannot serialize the edit-data payload");
    }
    std::string xml(value);
    free(value);

    auto access = checkWriteAccess(xml, session);
    if (!access) {
        return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
    }

    auto res = datastoreName == "operational"
        ? m_datastore.editData(sessionId, xml)
        : m_datastore.editConfig(sessionId, xml);
    if (!res) {
        return errorReply(ctx, res.error().message);
    }
    return nc_server_reply_ok();
}

Result<> NetconfServer::checkWriteAccess(const std::string& xml, nc_session* session)
{
    auto nacm = m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    if (!nacm || !Nacm::isConfigured(*nacm)) {
        return {};
    }
    try {
        auto edit = m_schema.context().parseData(xml,
            libyang::DataFormat::XML,
            libyang::ParseOptions::ParseOnly | libyang::ParseOptions::NoState,
            libyang::ValidationOptions::NoState);
        if (!edit) {
            return fail("cannot parse edit payload for NACM write check");
        }
        return Nacm::checkWritable(*edit, *nacm, Nacm::subjectForUser(nc_session_get_username(session)));
    } catch (const std::exception& e) {
        return fail(std::string("NACM write check failed: ") + e.what());
    }
}

std::optional<libyang::DataNode> NetconfServer::filterRead(const std::optional<libyang::DataNode>& data, nc_session* session)
{
    if (!data) {
        return std::nullopt;
    }
    auto nacm = m_datastore.getConfig(DatastoreType::Running, "/ietf-netconf-acm:nacm");
    if (!nacm || !Nacm::isConfigured(*nacm)) {
        return data;
    }
    try {
        return Nacm::filterReadable(data, *nacm, Nacm::subjectForUser(nc_session_get_username(session)));
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

nc_server_reply* NetconfServer::handleCopyConfig(const libyang::DataNode& rpc, nc_session* session)
{
    auto* ctx = retrieveContext(m_schema.context());
    const auto sessionId = nc_session_get_id(session);
    auto source = datastoreFrom(yang::child(rpc, "source"));
    auto target = datastoreFrom(yang::child(rpc, "target"));
    if (!source || !target) {
        return errorReply(ctx, "copy-config needs a source and a target datastore");
    }
    if (*target == DatastoreType::Running) {
        return errorReply(ctx, "copy-config to running is not supported; use edit-config and commit",
            NC_ERR_OP_NOT_SUPPORTED);
    }

    std::optional<libyang::DataNode> sourceData;
    if (*source == DatastoreType::Operational) {
        auto data = m_datastore.getData();
        if (!data) {
            return errorReply(ctx, data.error().message);
        }
        sourceData = *data;
    } else {
        sourceData = m_datastore.getConfig(*source);
    }
    if (sourceData) {
        auto xml = sourceData->printStr(libyang::DataFormat::XML, libyang::PrintFlags::Siblings);
        if (xml) {
            auto access = checkWriteAccess(*xml, session);
            if (!access) {
                return errorReply(ctx, access.error().message, NC_ERR_ACCESS_DENIED);
            }
        }
    }

    auto res = m_datastore.copyConfig(sessionId, *source, *target);
    if (!res) {
        return errorReply(ctx, res.error().message);
    }
    if (*target == DatastoreType::Startup) {
        res = m_datastore.saveStartup(sessionId);
        if (!res) {
            return errorReply(ctx, res.error().message);
        }
    }
    return nc_server_reply_ok();
}

} // namespace stelleri
