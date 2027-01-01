#include "netconf/ConfigChange.hpp"

#include "core/SchemaMount.hpp"

#include <libyang-cpp/Collection.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/SchemaNode.hpp>

#include <libyang/libyang.h>

#include <cstdlib>
#include <format>
#include <set>
#include <utility>

namespace stelleri::netconf {

  namespace {

    // The notification is built with the libyang C API (like sysrepo does): the
    // edit list has no keys, which libyang-cpp's path-based creation cannot
    // express.

    /// Operation of a diff node, inherited from the nearest ancestor that has an
    /// explicit one. Also returns the node owning the metadata.
    std::optional<std::pair<std::string, libyang::DataNode>>
    effectiveOperation(const libyang::DataNode& node) {
      auto current = node;
      while (true) {
        for (auto meta : current.meta()) {
          if (meta.name() == "operation") {
            return std::make_pair(meta.valueStr(), current);
          }
        }
        auto parent = current.parent();
        if (!parent) {
          return std::nullopt;
        }
        current = *parent;
      }
    }

    std::optional<libyang::DataNode> fromDiff(libyang::Context& ctx,
      const libyang::DataNode& diff,
      std::string_view username,
      std::uint32_t sessionId,
      std::string_view datastore) {

      ly_ctx* rawCtx = retrieveContext(ctx);
      lyd_node* notification = nullptr;
      if (lyd_new_path(nullptr, rawCtx,
            "/ietf-netconf-notifications:netconf-config-change", nullptr, 0,
            &notification)
        != LY_SUCCESS) {
        return std::nullopt;
      }

      lyd_node* changedBy = nullptr;
      const auto sid = std::to_string(sessionId);
      if (lyd_new_inner(notification, nullptr, "changed-by", 0, &changedBy)
          != LY_SUCCESS
        || lyd_new_term(changedBy, nullptr, "username",
             std::string(username).c_str(), 0, nullptr)
          != LY_SUCCESS
        || lyd_new_term(
             changedBy, nullptr, "session-id", sid.c_str(), 0, nullptr)
          != LY_SUCCESS
        || lyd_new_term(notification, nullptr, "datastore",
             std::string(datastore).c_str(), 0, nullptr)
          != LY_SUCCESS) {
        lyd_free_all(notification);
        return std::nullopt;
      }

      std::set<std::pair<std::string, std::string>> reported;
      for (auto root : diff.siblings()) {
        for (auto node : root.childrenDfs()) {
          auto effective = effectiveOperation(node);
          if (!effective || effective->first == "none") {
            continue;
          }
          const auto& [operation, owner] = *effective;

          // Descendants of a moved user-ordered list or anydata node carry
          // the inherited operation without a change of their own.
          if (operation == "replace" && owner.path() != node.path()) {
            const auto ownerType =
              static_cast<std::uint16_t>(owner.schema().nodeType());
            constexpr auto kMovedTypes =
              static_cast<std::uint16_t>(libyang::NodeType::List)
              | static_cast<std::uint16_t>(libyang::NodeType::Leaflist)
              | static_cast<std::uint16_t>(libyang::NodeType::AnyData)
              | static_cast<std::uint16_t>(libyang::NodeType::AnyXML);
            if (ownerType & kMovedTypes) {
              continue;
            }
          }

          std::string editOperation;
          if (operation == "create") {
            editOperation = "create";
          } else if (operation == "delete") {
            editOperation = "delete";
          } else if (operation == "replace") {
            const auto type = node.schema().nodeType();
            if (type == libyang::NodeType::Leaf
              || type == libyang::NodeType::AnyData
              || type == libyang::NodeType::AnyXML) {
              editOperation = "replace";
            } else if (type == libyang::NodeType::List
              || type == libyang::NodeType::Leaflist) {
              // Exact move position is not known.
              editOperation = "merge";
            } else {
              continue;
            }
          } else {
            continue;
          }

          // Changes below a mount point are reported at the
          // mount root: the full path is an instance-identifier
          // crossing into the mounted context, which libyang
          // cannot compile in the parent context (identity
          // predicates abort on the context mismatch).
          const auto mountRoot = mountRootAncestor(node);
          const auto path = mountRoot ? mountRoot->path() : node.path();
          if (!reported.emplace(path, editOperation).second) {
            continue;
          }

          lyd_node* edit = nullptr;
          if (lyd_new_list2(notification, nullptr, "edit", nullptr, 0, &edit)
            != LY_SUCCESS) {
            lyd_free_all(notification);
            return std::nullopt;
          }
          if (lyd_new_term(edit, nullptr, "target", path.c_str(), 0, nullptr)
              != LY_SUCCESS
            || lyd_new_term(
                 edit, nullptr, "operation", editOperation.c_str(), 0, nullptr)
              != LY_SUCCESS) {
            lyd_free_all(notification);
            return std::nullopt;
          }
        }
      }

      return libyang::wrapRawNode(notification);
    }

  } // namespace

  std::optional<libyang::DataNode> configChangeNotification(
    libyang::Context& ctx,
    const ModInfo& modInfo,
    std::string_view username,
    std::uint32_t sessionId,
    std::string_view datastore) {
    const auto& diff = modInfo.notifyDiff();
    if (!diff) {
      return std::nullopt;
    }
    return fromDiff(ctx, *diff, username, sessionId, datastore);
  }

  std::optional<libyang::DataNode> configChangeNotification(
    libyang::Context& ctx,
    const std::optional<libyang::DataNode>& before,
    const std::optional<libyang::DataNode>& after,
    std::string_view username,
    std::uint32_t sessionId,
    std::string_view datastore) {
    // libyang-cpp does not bind the data diff API (see AGENTS.md).
    lyd_node* diff = nullptr;
    if (lyd_diff_siblings(before ? getRawNode(*before) : nullptr,
          after ? getRawNode(*after) : nullptr, 0, &diff)
        != LY_SUCCESS
      || !diff) {
      return std::nullopt;
    }
    auto diffNode = libyang::wrapRawNode(diff);
    return fromDiff(ctx, diffNode, username, sessionId, datastore);
  }

} // namespace stelleri::netconf
