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
#include <format>
#include <string>
#include <vector>

namespace stelleri {

/// Event delivered to datastore change subscribers, following sysrepo's
/// sr_event_t.
enum class ChangeEvent {
    Update, ///< before any other event; only for subscriptions that asked for it
    Change, ///< before the changes are applied, the subscriber may veto them
    Done, ///< after the changes were applied
    Abort, ///< the transaction failed after the subscriber saw Change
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
/// not modify it (a modification between Change and apply aborts the
/// operation). Update and Change run before the change is applied and may
/// veto it by returning an error; Abort then goes to every subscriber that
/// already saw Change. Done runs after a successful apply and cannot veto.
using ChangeCallback = std::function<Result<>(ChangeEvent, const ModInfo&)>;

/// Receives a committed running-datastore change for NETCONF notification
/// generation. Runs after the change, outside the datastore lock. Only
/// running changes are reported here; candidate/startup/operational changes
/// go to module change subscribers.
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

    ~Datastore();

    Datastore(const Datastore&) = delete;
    Datastore& operator=(const Datastore&) = delete;

    SchemaContext& schema() { return m_schema; }

    /// Load the startup datastore from disk (if present) and use it as the
    /// initial running configuration. Initialization: no change events are
    /// delivered, subscribe after loading.
    Result<> loadStartup();

    /// Persist the startup datastore to disk.
    Result<> saveStartup(SessionId session);

    /// Load the operational datastore from disk and provision
    /// schema-mount operational data into it (schema-mounts entries
    /// plus a yang-library below every mount instance), creating the
    /// shared mount contexts. The operational path is a directory
    /// with one JSON file per module; the schema-mounts file is
    /// parsed first, shared contexts are created, then the instance
    /// files are parsed under OperationalScope. A missing directory
    /// is provisioned from scratch. A malformed file or a shared
    /// schema-mount context failure is an error and leaves the
    /// previous operational data installed. Initialization: no
    /// change events are delivered.
    Result<> loadOperational();

    /// Persist the operational datastore to disk.
    Result<> saveOperational();

    Result<> lock(SessionId session, DatastoreType type);
    Result<> unlock(SessionId session, DatastoreType type);
    std::optional<SessionId> lockOwner(DatastoreType type) const;

    /// Subscribe to changes of `module` in one datastore, optionally filtered
    /// by `xpath`. All four datastores fire: candidate on edit-config,
    /// discard and delete-config, operational on edit-data, startup on
    /// copy-config/delete-config to startup and on commit/rollback
    /// persistence, running on commit and rollback.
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
    std::optional<libyang::DataNode> getConfig(
        DatastoreType type, const std::string& xpath = "/") const;

    /// Running configuration merged with operational data (legacy <get>).
    Result<std::optional<libyang::DataNode>> getData(const std::string& xpath = "/");

    /// Operational datastore: stored operational data merged with state from
    /// the plugins.
    Result<std::optional<libyang::DataNode>> getOperational(const std::string& xpath = "/");

    /// Apply an NMDA edit-data payload (a libyang data forest) to the
    /// operational datastore. Atomic and validated; operational
    /// subscribers may veto it. Serialization exists only at the
    /// libnetconf2 boundary; there is no XML-string edit API.
    Result<> editData(SessionId session, const libyang::DataNode& edit);

    /// Apply an edit-config payload (a libyang data forest) to the
    /// candidate datastore.
    Result<> editConfig(SessionId session, const libyang::DataNode& edit);

    /// Validate the candidate and reconcile it into the kernel through the
    /// plugins, then make it the running configuration.
    ///
    /// With CommitOptions::confirmed the previous running configuration is
    /// kept and restored unless a plain commit (or cancelCommit) arrives
    /// before the timeout.
    Result<> commit(SessionId session, const CommitOptions& options = {});

    /// Cancel a pending confirmed commit and restore the previous
    /// configuration. A persistent commit requires the matching persist-id.
    Result<> cancelCommit(
        SessionId session, const std::optional<std::string>& persistId = std::nullopt);

    /// Perform deferred work: confirmed-commit expiry first (so a failing
    /// migration cannot starve it), then schema-mount context migration,
    /// then persisting auto-provisioned mount yang-library. Returns true
    /// when something was done. A failed migration keeps its pending record
    /// and is retried by the next tick; mutating operations are refused
    /// until it succeeds.
    Result<bool> tick();

    bool hasPendingMountMigration() const;

    /// Drop a non-persistent confirmed commit owned by a closed session.
    Result<> sessionClosed(SessionId session);

    bool hasPendingConfirmedCommit() const;

    /// Reset the candidate to the running configuration. Candidate
    /// subscribers may veto the discard.
    Result<> discard(SessionId session);

    /// Copy one datastore over another. Target subscribers may veto. A
    /// running target reconciles through the plugins and persists like a
    /// commit (candidate is left untouched; refused while a confirmed
    /// commit is pending). A startup target is persisted and an operational
    /// target is split and persisted, with the previous content restored
    /// when persisting fails.
    Result<> copyConfig(SessionId session, DatastoreType from, DatastoreType to);

    /// Delete a configuration datastore (NETCONF <delete-config>,
    /// RFC 6241 section 7.4): the target tree becomes empty. Only the
    /// startup and candidate datastores can be deleted; the running
    /// datastore cannot (RFC 6241) and the operational datastore is
    /// not a configuration datastore, so both are errors. Deleting
    /// startup also removes the persisted startup file (an absent
    /// file is the empty startup configuration at load), with the
    /// previous tree restored when removal fails; running and
    /// candidate are untouched, so the deletion takes effect at the
    /// next boot or copy-config from startup, not immediately.
    /// Deleting candidate empties it (unlike discard, which resets
    /// it to running); committing afterwards reconciles the empty
    /// configuration. The target lock is honored and target
    /// subscribers may veto, like copyConfig. Deleting an already
    /// empty datastore succeeds (the datastore exists, it is empty).
    Result<> deleteConfig(SessionId session, DatastoreType type);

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

    /// One datastore's slice of a transaction: the consolidated ModInfo and
    /// the subscriptions that must see it.
    struct PreparedChange {
        ModInfo info;
        std::vector<ChangeSubscriptionEntry> subscriptions;
    };

    /// A mutating operation between its locked prepare phase and its locked
    /// apply phase. Update/Change are delivered (and may veto) before apply,
    /// Abort on veto or apply failure, Done after a successful apply.
    struct Transaction {
        std::vector<PreparedChange> changes;
        CommitNotification commitNotification;
        std::uint64_t generation = 0;
        std::vector<std::vector<std::uint32_t>> deliveredChange;
    };

    struct PendingMigration {
        std::string operational;
        std::string running;
        std::string candidate;
        std::string startup;
        bool hasPendingCommit = false;
        std::string pendingPreviousRunning;
        std::chrono::steady_clock::time_point pendingDeadline;
        std::optional<std::string> pendingPersistToken;
        std::optional<SessionId> pendingOwner;
    };

    /// Subscriptions interested in `info` (changed Write modules only), in
    /// delivery order. An XPath filter that cannot be evaluated is an error.
    Result<std::vector<ChangeSubscriptionEntry>> matchingSubscriptions(const ModInfo& info) const;

    /// Deliver one event to the subscriptions that listen to it. `delivered`
    /// collects the ids that saw Change so Abort can be sent to them.
    Result<> deliverEvent(ChangeEvent event,
        const ModInfo& info,
        const std::vector<ChangeSubscriptionEntry>& subscriptions,
        std::vector<std::uint32_t>* delivered) const;

    /// Build and consolidate the ModInfo for one datastore changing from
    /// `before` to `next`. Caller holds the lock.
    Result<PreparedChange> prepareChangeLocked(DatastoreType type,
        const std::optional<libyang::DataNode>& before,
        const std::optional<libyang::DataNode>& next) const;
    Result<PreparedChange> prepareChangeChecked(DatastoreType type,
        const std::optional<libyang::DataNode>& before,
        const std::optional<libyang::DataNode>& next) const;

    Transaction makeTransactionLocked(std::vector<PreparedChange> changes) const;

    /// Deliver Update/Change, run `applyLocked` under the lock (after
    /// re-checking the generation and `lockChecks` for `session`), then
    /// deliver Abort or Done. `notifyRunning` also reports a running change
    /// to the commit-notification sink before Done.
    Result<> runTransaction(Transaction&& transaction,
        SessionId session,
        const std::vector<DatastoreType>& lockChecks,
        const std::function<Result<>()>& applyLocked,
        bool notifyRunning);

    Result<> checkLockedBy(SessionId session, DatastoreType type) const;
    Result<> checkMigrationLocked() const;
    Result<> reconcileLocked(const std::optional<libyang::DataNode>& desired,
        const std::optional<libyang::DataNode>& previous);
    Result<> applyPluginsLocked(const std::optional<libyang::DataNode>& desired,
        const std::optional<libyang::DataNode>& previous,
        bool forceAll);

    /// Roll back the pending confirmed commit with full Update/Change/Abort/
    /// Done delivery. On failure the pending commit and the running tree are
    /// retained so the rollback can be retried.
    Result<> rollbackPending(SessionId notifySession,
        const std::vector<DatastoreType>& lockChecks,
        const std::function<Result<>()>& validateLocked);

    Result<> migratePendingLocked();
    PendingMigration captureMigrationLocked() const;
    void refreshMigrationSnapshotLocked();

    /// Insert auto-provisioned mount yang-library recorded by the schema-
    /// mount callback into `operationalTree`. Returns the instance paths
    /// applied; the caller persists the tree. This is schema-mount
    /// bookkeeping, not a subscriber-visible operational change.
    Result<std::vector<std::string>> applyProvisionedLocked(
        std::optional<libyang::DataNode>& operationalTree);
    /// Apply and persist auto-provisioned yang-library into the operational
    /// datastore. Returns true when something was persisted.
    Result<bool> persistProvisionedLocked();

    /// Provision schema-mount operational data into m_operational
    /// and, the first time, create the shared mount contexts.
    /// Persisted when provisioning changed the tree. Must run before
    /// any mounted data is parsed (startup load, first edit).
    Result<> provisionMountOperationalLocked();

    Result<> applyEditForest(const libyang::DataNode& edit,
        std::optional<libyang::DataNode>& target,
        bool validate,
        bool configOnly);
    Result<> applyEditNode(const libyang::DataNode& edit, std::optional<libyang::DataNode>& forest);
    Result<> writeTree(
        const std::optional<libyang::DataNode>& tree, const std::filesystem::path& path);
    void splitOperationalModules();
    std::optional<libyang::DataNode> consolidateOperational(
        const std::map<std::string, libyang::DataNode>& modules) const;
    Result<> saveOperationalLocked();
    std::optional<libyang::DataNode> subtree(
        const std::optional<libyang::DataNode>& forest, const std::string& xpath) const;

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
    /// A migration attempt failed after trees referencing the old mounted
    /// contexts were dropped; mutating operations are refused until a tick
    /// completes the migration from the retained snapshot.
    bool m_migrationFailed = false;
    /// Shared mount contexts have been created from provisioned
    /// operational data at least once.
    bool m_mountProvisioned = false;
};

} // namespace stelleri
