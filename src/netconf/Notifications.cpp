#include "netconf/Notifications.hpp"

#include "core/SchemaMount.hpp"

#include <libyang-cpp/Collection.hpp>
#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/SchemaNode.hpp>

#include <libyang/libyang.h>

#include <algorithm>
#include <format>
#include <string_view>
#include <utility>

namespace stelleri::netconf {

  namespace {

    // libyang-cpp does not bind anydata creation or the data diff API, so
    // those calls use the C API here (see AGENTS.md), isolated in this
    // file. Everything else is built as libyang data nodes; no XML text
    // is assembled anywhere.

    std::optional<std::string> operationMeta(const libyang::DataNode& node)
    {
      for (auto meta : node.meta()) {
        if (meta.name() == "operation") {
          return meta.valueStr();
        }
      }
      return std::nullopt;
    }

    bool excluded(
      const std::vector<std::string>& excludedChange, std::string_view type)
    {
      return std::find(excludedChange.begin(), excludedChange.end(), type) !=
        excludedChange.end();
    }

    void collectChanges(const libyang::DataNode& node,
      const std::vector<std::string>& excludedChange,
      std::vector<PushChange>& changes)
    {
      const auto operation = operationMeta(node).value_or("none");
      if (isMountRoot(node)) {
        // Collapse everything below the mount point into one
        // change at the mount root (see mountRootAncestor: a
        // yang-patch target path crossing into the mounted
        // context cannot be compiled in the parent context).
        // The value is the whole mounted subtree as it stands in
        // the diff, so a replace conveys the new content; a
        // created or deleted mount root keeps its operation.
        bool changed = operation != "none";
        if (!changed) {
          for (auto child : node.childrenDfs()) {
            if (operationMeta(child).value_or("none") != "none") {
              changed = true;
              break;
            }
          }
        }
        if (!changed) {
          return;
        }
        if (operation == "create" || operation == "delete") {
          if (!excluded(excludedChange, operation)) {
            changes.push_back({operation, node.path(),
              operation == "create"
                ? std::optional(
                    node.duplicate(libyang::DuplicationOptions::Recursive))
                : std::nullopt});
          }
        } else if (!excluded(excludedChange, "replace")) {
          changes.push_back({"replace", node.path(),
            node.duplicate(libyang::DuplicationOptions::Recursive)});
        }
        return;
      }
      if (operation == "create") {
        if (!excluded(excludedChange, "create")) {
          changes.push_back({"create", node.path(),
            node.duplicate(libyang::DuplicationOptions::Recursive)});
        }
        return;
      }
      if (operation == "delete") {
        if (!excluded(excludedChange, "delete")) {
          changes.push_back({"delete", node.path(), std::nullopt});
        }
        return;
      }
      if (operation == "replace" && node.isTerm()) {
        if (!excluded(excludedChange, "replace")) {
          changes.push_back({"replace", node.path(),
            node.duplicate(libyang::DuplicationOptions::Recursive)});
        }
        return;
      }
      // "none" ancestors and moved containers: only descendants changed.
      for (auto child : node.immediateChildren()) {
        collectChanges(child, excludedChange, changes);
      }
    }

    /// Attach `value` (a forest) as the anydata child `name` of `parent`.
    bool setAnydata(libyang::Context& ctx,
      libyang::DataNode& parent,
      const char* module,
      const char* name,
      const std::optional<libyang::DataNode>& value)
    {
      lyd_node* forest = nullptr;
      if (value) {
        if (lyd_dup_siblings(getRawNode(*value), nullptr, LYD_DUP_RECURSIVE,
              &forest) != LY_SUCCESS) {
          return false;
        }
      }
      lyd_node* any = nullptr;
      const auto* schemaModule =
        ly_ctx_get_module_implemented(retrieveContext(ctx), module);
      if (!schemaModule ||
        lyd_new_any(getRawNode(parent), schemaModule, name, forest, nullptr, 0,
          LYD_NEW_ANY_USE_VALUE, &any) != LY_SUCCESS) {
        lyd_free_siblings(forest);
        return false;
      }
      return true;
    }

    std::optional<libyang::DataNode> makeNotification(
      libyang::Context& ctx, const std::string& path)
    {
      try {
        return ctx.newPath(path);
      } catch (const std::exception&) {
        return std::nullopt;
      }
    }

    bool setLeaf(libyang::DataNode& node,
      const std::string& path,
      const std::string& value)
    {
      try {
        node.newPath(path, value, libyang::CreationOptions::Update);
        return true;
      } catch (const std::exception&) {
        return false;
      }
    }

  } // namespace

  std::vector<PushChange> datastoreChanges(
    const std::optional<libyang::DataNode>& before,
    const std::optional<libyang::DataNode>& after,
    const std::vector<std::string>& excludedChange)
  {
    std::vector<PushChange> changes;
    lyd_node* diff = nullptr;
    if (lyd_diff_siblings(before ? getRawNode(*before) : nullptr,
          after ? getRawNode(*after) : nullptr, 0, &diff) != LY_SUCCESS ||
      !diff) {
      return changes;
    }
    auto diffNode = libyang::wrapRawNode(diff);
    for (auto root : diffNode.siblings()) {
      collectChanges(root, excludedChange, changes);
    }
    return changes;
  }

  std::optional<libyang::DataNode> pushUpdate(libyang::Context& ctx,
    std::uint32_t subscriptionId,
    const std::optional<libyang::DataNode>& contents,
    bool incomplete)
  {
    auto notification = makeNotification(ctx, "/ietf-yang-push:push-update");
    if (!notification ||
      !setLeaf(*notification, "id", std::to_string(subscriptionId)) ||
      !setAnydata(ctx, *notification, "ietf-yang-push", "datastore-contents",
        contents)) {
      return std::nullopt;
    }
    if (incomplete) {
      try {
        notification->newPath(
          "incomplete-update", std::nullopt, libyang::CreationOptions::Update);
      } catch (const std::exception&) {
        return std::nullopt;
      }
    }
    return notification;
  }

  std::optional<libyang::DataNode> pushChangeUpdate(libyang::Context& ctx,
    std::uint32_t subscriptionId,
    const std::vector<PushChange>& changes,
    bool incomplete)
  {
    auto notification =
      makeNotification(ctx, "/ietf-yang-push:push-change-update");
    if (!notification ||
      !setLeaf(*notification, "id", std::to_string(subscriptionId))) {
      return std::nullopt;
    }
    try {
      notification->newPath("datastore-changes/yang-patch");
      auto patchNode = notification->findPath("datastore-changes/yang-patch");
      if (!patchNode ||
        !setLeaf(*patchNode, "patch-id", std::to_string(subscriptionId))) {
        return std::nullopt;
      }
      std::size_t index = 0;
      for (const auto& change : changes) {
        const auto editId = std::format("edit-{}", ++index);
        patchNode->newPath(std::format("edit[edit-id='{}']/operation", editId),
          change.operation);
        auto edit =
          patchNode->findPath(std::format("edit[edit-id='{}']", editId));
        // "value" comes from the ietf-yang-patch grouping used by
        // ietf-yang-push, so its schema node is in the ietf-yang-push
        // module namespace.
        if (!edit || !setLeaf(*edit, "target", change.target) ||
          (change.value &&
            !setAnydata(
              ctx, *edit, "ietf-yang-push", "value", change.value))) {
          return std::nullopt;
        }
      }
    } catch (const std::exception&) {
      return std::nullopt;
    }
    if (incomplete) {
      try {
        notification->newPath(
          "incomplete-update", std::nullopt, libyang::CreationOptions::Update);
      } catch (const std::exception&) {
        return std::nullopt;
      }
    }
    return notification;
  }

  std::optional<libyang::DataNode> subscriptionTerminated(
    libyang::Context& ctx,
    std::uint32_t subscriptionId,
    const std::string& reason)
  {
    auto notification = makeNotification(
      ctx, "/ietf-subscribed-notifications:subscription-terminated");
    if (!notification ||
      !setLeaf(*notification, "id", std::to_string(subscriptionId)) ||
      !setLeaf(*notification, "reason",
        std::format("ietf-subscribed-notifications:{}", reason))) {
      return std::nullopt;
    }
    return notification;
  }

  std::optional<libyang::DataNode> replayCompleted(
    libyang::Context& ctx, std::uint32_t subscriptionId)
  {
    auto notification =
      makeNotification(ctx, "/ietf-subscribed-notifications:replay-completed");
    if (!notification ||
      !setLeaf(*notification, "id", std::to_string(subscriptionId))) {
      return std::nullopt;
    }
    return notification;
  }

  std::optional<libyang::DataNode> sessionStart(libyang::Context& ctx,
    const std::string& username,
    std::uint32_t sessionId,
    const std::string& sourceHost)
  {
    auto notification = makeNotification(
      ctx, "/ietf-netconf-notifications:netconf-session-start");
    if (!notification || !setLeaf(*notification, "username", username) ||
      !setLeaf(*notification, "session-id", std::to_string(sessionId))) {
      return std::nullopt;
    }
    // source-host is inet:ip-address. A UNIX-socket session's
    // "host" is the socket path, which is not an address: omit
    // the optional leaf instead of failing the whole
    // notification (and logging a libyang error per session).
    if (!sourceHost.empty() && sourceHost.find('/') == std::string::npos) {
      [[maybe_unused]] auto set =
        setLeaf(*notification, "source-host", sourceHost);
    }
    return notification;
  }

  std::optional<libyang::DataNode> sessionEnd(libyang::Context& ctx,
    const std::string& username,
    std::uint32_t sessionId,
    std::optional<std::uint32_t> killedBy,
    const std::string& reason)
  {
    auto notification =
      makeNotification(ctx, "/ietf-netconf-notifications:netconf-session-end");
    if (!notification || !setLeaf(*notification, "username", username) ||
      !setLeaf(*notification, "session-id", std::to_string(sessionId)) ||
      !setLeaf(*notification, "termination-reason", reason)) {
      return std::nullopt;
    }
    if (killedBy &&
      !setLeaf(*notification, "killed-by", std::to_string(*killedBy))) {
      return std::nullopt;
    }
    return notification;
  }

} // namespace stelleri::netconf
