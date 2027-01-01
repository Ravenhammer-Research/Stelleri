#pragma once

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::netconf {

  /// One ietf-yang-patch edit inside a push-change-update.
  struct PushChange {
    /// create, delete or replace (ietf-yang-patch operation).
    std::string operation;
    /// Instance-identifier of the target node.
    std::string target;
    /// New value subtree for create/replace; absent for delete.
    std::optional<libyang::DataNode> value;
  };

  /// Diff two datastore snapshots into ietf-yang-patch edits for an
  /// RFC 8641 push-change-update. Change types named in
  /// `excludedChange` (ietf-yang-push change-type values) are omitted.
  /// A created/deleted subtree is one edit at its root, not one per
  /// descendant.
  std::vector<PushChange> datastoreChanges(
    const std::optional<libyang::DataNode>& before,
    const std::optional<libyang::DataNode>& after,
    const std::vector<std::string>& excludedChange);

  /// ietf-yang-push:push-update carrying `contents` (a datastore forest,
  /// already selection- and NACM-filtered by the caller).
  std::optional<libyang::DataNode> pushUpdate(libyang::Context& ctx,
    std::uint32_t subscriptionId,
    const std::optional<libyang::DataNode>& contents,
    bool incomplete);

  /// ietf-yang-push:push-change-update carrying yang-patch `changes`.
  std::optional<libyang::DataNode> pushChangeUpdate(libyang::Context& ctx,
    std::uint32_t subscriptionId,
    const std::vector<PushChange>& changes,
    bool incomplete);

  /// ietf-subscribed-notifications:subscription-terminated. `reason` is
  /// an identity in that module (e.g. "no-such-subscription").
  std::optional<libyang::DataNode> subscriptionTerminated(
    libyang::Context& ctx,
    std::uint32_t subscriptionId,
    const std::string& reason);

  /// ietf-subscribed-notifications:replay-completed.
  std::optional<libyang::DataNode> replayCompleted(
    libyang::Context& ctx, std::uint32_t subscriptionId);

  /// ietf-netconf-notifications:netconf-session-start.
  std::optional<libyang::DataNode> sessionStart(libyang::Context& ctx,
    const std::string& username,
    std::uint32_t sessionId,
    const std::string& sourceHost);

  /// ietf-netconf-notifications:netconf-session-end. `killedBy` is set
  /// only for kill-session; `reason` is the termination-reason enum
  /// (closed, killed, dropped, timeout, other).
  std::optional<libyang::DataNode> sessionEnd(libyang::Context& ctx,
    const std::string& username,
    std::uint32_t sessionId,
    std::optional<std::uint32_t> killedBy,
    const std::string& reason);

} // namespace stelleri::netconf
