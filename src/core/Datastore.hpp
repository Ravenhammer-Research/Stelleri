#pragma once

#include "core/Error.hpp"
#include "core/ModInfo.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"
#include "core/Types.hpp"

#include <functional>

#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace stelleri {

/// Event delivered to datastore change subscribers, following sysrepo's
/// sr_event_t.
enum class ChangeEvent {
    Update, ///< before any other event; only for subscriptions that asked for it
    Change, ///< before the changes are applied, the subscriber may veto them
    Done,   ///< after the changes were applied
    Abort,  ///< the transaction failed after the subscriber saw Change
};

/// Options of a module change subscription (sysrepo's sr_subscr_flag_t).
struct ChangeSubscriptionOptions {
    /// Only receive the Done event (SR_SUBSCR_DONE_ONLY).
    bool doneOnly = false;
    /// Also receive the Update event (SR_SUBSCR_UPDATE).
    bool update = false;
};

/// Receives the ModInfo of a datastore operation. Callbacks are invoked
/// outside the datastore lock, so they may read the datastore, but they must
/// not modify it.
using ChangeCallback = std::function<Result<>(ChangeEvent, const ModInfo&)>;

/// Receives a committed change for NETCONF notification generation. Runs
/// after the commit, outside the datastore lock.
using CommitNotification = std::function<void(const ModInfo&, SessionId)>;

/// NETCONF confirmed-commit parameters.
struct CommitOptions {
    bool confirmed = false;
    std::uint32_t confirmTimeout = 600; // seconds
    std::optional<std::string> persist;
    std::optional<std::string> persistId;
};

/// The configuration datastore: running, candidate and startup trees plus
/// per-datastore locking and plugin dispatch.
class Datastore {
public:
    Datastore(SchemaContext& schema,
        std::span<Plugin*> plugins,
        std::filesystem::path startupPath,
        bool persistOnCommit = true,
        std::filesystem::path operationalPath = {});

    Datastore(const Datastore&) = delete;
    Datastore& operator=(const Datastore&) = delete;

    SchemaContext& schema() { return m_schema; }

    /// Load the startup datastore from disk (if present) and use it as the
    /// initial running configuration.
    Result<> loadStartup();

    /// Persist the startup datastore to disk.
    Result<> saveStartup(SessionId session);

    /// Load the operational datastore from disk (if present). The operational
    /// path is a directory with one JSON file per module.
    Result<> loadOperational();

    /// Persist the operational datastore to disk.
    Result<> saveOperational();

    /// Operational data owned by one module.
    std::optional<libyang::DataNode> getModuleData(const std::string& module) const;

    /// Replace the operational data of one module.
    Result<> setModuleData(const std::string& module, const std::optional<libyang::DataNode>& data);

    std::vector<std::string> operationalModules() const;

    Result<> lock(SessionId session, DatastoreType type);
    Result<> unlock(SessionId session, DatastoreType type);
    std::optional<SessionId> lockOwner(DatastoreType type) const;

    /// Subscribe to changes of `module`, optionally filtered by `xpath`.
    /// Subscriptions with a higher priority are called first. Returns the
    /// subscription id (sysrepo's sr_module_change_subscribe).
    Result<std::uint32_t> subscribeModuleChange(const std::string& module,
        DatastoreType datastore,
        const std::optional<std::string>& xpath,
        std::uint32_t priority,
        ChangeSubscriptionOptions options,
        ChangeCallback callback);

    /// Remove a change subscription (sr_unsubscribe_sub).
    Result<> unsubscribeModuleChange(std::uint32_t subscriptionId);

    /// Set the sink that receives committed changes, used to generate the
    /// NETCONF config-change notification (sysrepo generates it internally).
    void setCommitNotification(CommitNotification notification);

    /// Configuration-only view of a datastore, optionally narrowed to a data
    /// path. Returns no value when the path matches nothing.
    std::optional<libyang::DataNode> getConfig(DatastoreType type, const std::string& xpath = "/") const;

    /// Running configuration merged with operational data (legacy <get>).
    Result<std::optional<libyang::DataNode>> getData(const std::string& xpath = "/");

    /// Operational datastore: stored operational data merged with state from
    /// the plugins.
    Result<std::optional<libyang::DataNode>> getOperational(const std::string& xpath = "/");

    /// Apply an NMDA edit-data payload to the operational datastore.
    Result<> editData(SessionId session, const std::string& xml);

    std::string printConfig(DatastoreType type, libyang::DataFormat format) const;

    /// Apply a NETCONF edit-config payload (XML) to the candidate datastore.
    Result<> editConfig(SessionId session, const std::string& xml);

    /// Validate the candidate and reconcile it into the kernel through the
    /// plugins, then make it the running configuration.
    ///
    /// With CommitOptions::confirmed the previous running configuration is
    /// kept and restored unless a plain commit (or cancelCommit) arrives
    /// before the timeout.
    Result<> commit(SessionId session, const CommitOptions& options = {});

    /// Cancel a pending confirmed commit and restore the previous
    /// configuration. A persistent commit requires the matching persist-id.
    Result<> cancelCommit(SessionId session, const std::optional<std::string>& persistId = std::nullopt);

    /// Perform deferred work: schema-mount context migration and confirmed
    /// commit expiry. Returns true when something was done.
    Result<bool> tick();

    bool hasPendingMountMigration() const;

    /// Drop a non-persistent confirmed commit owned by a closed session.
    Result<> sessionClosed(SessionId session);

    bool hasPendingConfirmedCommit() const;

    /// Reset the candidate to the running configuration.
    Result<> discard(SessionId session);

    Result<> copyConfig(SessionId session, DatastoreType from, DatastoreType to);

    /// Validate a datastore tree against the schema (configuration only).
    Result<> validate(DatastoreType type);

private:
    std::optional<libyang::DataNode>& tree(DatastoreType type);
    const std::optional<libyang::DataNode>& tree(DatastoreType type) const;
    std::size_t index(DatastoreType type) const;
    struct PendingCommit {
        std::optional<libyang::DataNode> previousRunning;
        std::chrono::steady_clock::time_point deadline;
        std::optional<std::string> persistToken;
        std::optional<SessionId> owner;
    };

    struct ChangeSubscriptionEntry {
        std::uint32_t id = 0;
        std::string module;
        DatastoreType datastore = DatastoreType::Running;
        std::optional<std::string> xpath;
        std::uint32_t priority = 0;
        ChangeSubscriptionOptions options;
        ChangeCallback callback;
    };

    /// Subscriptions interested in `info`, in delivery order.
    std::vector<ChangeSubscriptionEntry> matchingSubscriptions(const ModInfo& info) const;

    /// Deliver one event to the subscriptions that listen to it. `delivered`
    /// collects the ids that saw Change so Abort can be sent to them.
    Result<> deliverEvent(ChangeEvent event, const ModInfo& info,
        const std::vector<ChangeSubscriptionEntry>& subscriptions,
        std::vector<std::uint32_t>* delivered) const;

    Result<> checkLockedBy(SessionId session, DatastoreType type) const;
    Result<> reconcileLocked(const std::optional<libyang::DataNode>& desired,
        const std::optional<libyang::DataNode>& previous);
    struct PendingMigration {
        std::string operational;
        std::string running;
        std::string candidate;
        std::string startup;
    };

    Result<> rollbackPendingLocked(ModInfo* info = nullptr);
    Result<> migratePendingLocked();
    Result<> persistRunningLocked();
    Result<> applyEditForest(const std::string& xml,
        std::optional<libyang::DataNode>& target,
        bool validate,
        bool configOnly);
    Result<> applyEditNode(const libyang::DataNode& edit, std::optional<libyang::DataNode>& forest);
    Result<> writeTree(const std::optional<libyang::DataNode>& tree, const std::filesystem::path& path);
    void splitOperationalModules();
    std::optional<libyang::DataNode> consolidateOperational() const;
    Result<> saveOperationalLocked();
    std::optional<libyang::DataNode> subtree(const std::optional<libyang::DataNode>& forest, const std::string& xpath) const;

    SchemaContext& m_schema;
    std::vector<Plugin*> m_plugins;
    std::filesystem::path m_startupPath;
    std::filesystem::path m_operationalPath;
    bool m_persistOnCommit;

    mutable std::mutex m_mutex;
    std::optional<libyang::DataNode> m_running;
    std::optional<libyang::DataNode> m_candidate;
    std::optional<libyang::DataNode> m_startup;
    std::optional<libyang::DataNode> m_operational;
    std::map<std::string, libyang::DataNode> m_operationalModules;
    std::array<std::optional<SessionId>, 4> m_locks;
    std::vector<ChangeSubscriptionEntry> m_changeSubscriptions;
    std::uint32_t m_nextChangeSubscriptionId = 1;
    CommitNotification m_commitNotification;
    /// Bumped by every mutation so callbacks cannot commit stale changes.
    std::uint64_t m_generation = 0;
    std::optional<PendingCommit> m_pendingCommit;
    std::optional<PendingMigration> m_pendingMigration;

    friend class DatastoreTestPeer;
};

} // namespace stelleri
