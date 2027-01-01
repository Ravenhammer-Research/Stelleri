#include "netconf/Filter.hpp"

#include "core/YangUtils.hpp"

#include <libyang-cpp/Collection.hpp>
#include <libyang/libyang.h>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/Set.hpp>

#include <format>
#include <string>
#include <vector>

namespace stelleri::netconf {

  namespace {

    std::string nodeName(const libyang::DataNode& node)
    {
      if (node.isOpaque()) {
        return node.asOpaque().name().name;
      }
      return node.schema().name();
    }

    std::optional<std::string> nodeValue(const libyang::DataNode& node)
    {
      if (node.isOpaque()) {
        return node.asOpaque().value();
      }
      if (node.isTerm()) {
        return node.asTerm().valueStr();
      }
      return std::nullopt;
    }

    std::vector<libyang::DataNode> siblings(const libyang::DataNode& node)
    {
      std::vector<libyang::DataNode> result;
      for (auto sibling : node.siblings()) {
        result.push_back(sibling);
      }
      return result;
    }

    std::vector<libyang::DataNode> children(const libyang::DataNode& node)
    {
      std::vector<libyang::DataNode> result;
      for (auto child : node.immediateChildren()) {
        result.push_back(child);
      }
      return result;
    }

    bool matches(
      const libyang::DataNode& data, const libyang::DataNode& filter)
    {
      if (nodeName(data) != nodeName(filter)) {
        return false;
      }
      const auto filterValue = nodeValue(filter);
      if (filterValue && !filterValue->empty()) {
        const auto dataValue = nodeValue(data);
        if (!dataValue || *dataValue != *filterValue) {
          return false;
        }
      }
      const auto filterChildren = children(filter);
      if (filterChildren.empty()) {
        return true;
      }
      // A selection node matches only if every filter child has a match.
      const auto dataChildren = children(data);
      for (const auto& filterChild : filterChildren) {
        bool found = false;
        for (const auto& dataChild : dataChildren) {
          if (matches(dataChild, filterChild)) {
            found = true;
            break;
          }
        }
        if (!found) {
          return false;
        }
      }
      return true;
    }

    /// Remove children of `data` that are not selected by `filter`. An empty
    /// filter node is a containment node and keeps the whole subtree.
    void pruneChildren(
      libyang::DataNode& data, const libyang::DataNode& filter)
    {
      const auto filterChildren = children(filter);
      if (filterChildren.empty() || data.isTerm()) {
        return;
      }

      std::vector<libyang::DataNode> remove;
      for (auto child : children(data)) {
        const libyang::DataNode* matching = nullptr;
        for (const auto& candidate : filterChildren) {
          if (matches(child, candidate)) {
            matching = &candidate;
            break;
          }
        }
        if (!matching) {
          remove.push_back(child);
        } else {
          pruneChildren(child, *matching);
        }
      }
      for (auto& node : remove) {
        node.unlink();
      }
    }

    /// anyxml values are stored as serialized XML, not as child nodes. Parse the
    /// value into opaque nodes so the matcher can walk it.
    std::optional<libyang::DataNode> opaqueFilterTree(
      const libyang::DataNode& filter, libyang::Context& ctx)
    {
      // As in Server::anydataForest: lyd_any_value_str drops
      // default-flagged empty non-presence containers, which in a
      // subtree filter are the selection itself (<vrf-root/>).
      // Print the child tree with LYD_PRINT_EMPTY_CONT.
      char* value = nullptr;
      const auto* any =
        reinterpret_cast<const lyd_node_any*>(getRawNode(filter));
      const LY_ERR printed = any->child
        ? lyd_print_mem(&value, any->child, LYD_XML,
            LYD_PRINT_SIBLINGS | LYD_PRINT_EMPTY_CONT)
        : lyd_any_value_str(getRawNode(filter), LYD_XML, &value);
      if (printed != LY_SUCCESS || !value) {
        return std::nullopt;
      }
      std::string xml(value);
      free(value);
      if (xml.empty()) {
        return std::nullopt;
      }
      try {
        return ctx.parseData(xml, libyang::DataFormat::XML,
          libyang::ParseOptions::Opaque | libyang::ParseOptions::ParseOnly,
          libyang::ValidationOptions::NoState);
      } catch (const std::exception&) {
        // A notification filter starts with a notification node, which
        // cannot be parsed as ordinary data.
        try {
          auto parsed = ctx.parseOp(xml, libyang::DataFormat::XML,
            libyang::OperationType::NotificationYang);
          return parsed.tree;
        } catch (const std::exception&) {
          return std::nullopt;
        }
      }
    }

  } // namespace

  FilterSpec parseFilter(libyang::Context& ctx, const libyang::DataNode& rpc)
  {
    // NMDA get-data and RFC 8639/8641 subscriptions use dedicated
    // leaves/anydata instead of the ietf-netconf filter element.
    for (const auto* leaf :
      {"xpath-filter", "stream-xpath-filter", "datastore-xpath-filter"}) {
      if (auto xpath = yang::value(rpc, leaf)) {
        return {*xpath, std::nullopt};
      }
    }
    for (const auto* leaf : {"subtree-filter", "stream-subtree-filter",
           "datastore-subtree-filter"}) {
      if (auto subtree = yang::child(rpc, leaf)) {
        return {"", *subtree};
      }
    }

    auto filter = yang::child(rpc, "filter");
    if (!filter) {
      return {};
    }
    const auto type = yang::metaValue(*filter, "type");
    if (type && *type == "xpath") {
      return {yang::metaValue(*filter, "select").value_or(""), std::nullopt};
    }
    return {"", *filter};
  }

  Result<std::optional<libyang::DataNode>> applyXPathFilter(
    const std::optional<libyang::DataNode>& data,
    const std::string& xpath,
    libyang::Context& ctx)
  {
    if (!data || xpath.empty()) {
      return data;
    }

    try {
      std::optional<libyang::DataNode> result;
      for (auto node : data->findXPath(xpath)) {
        auto chain = node.isTerm()
          ? ctx.newPath(node.path(), node.asTerm().valueStr())
          : ctx.newPath(node.path());
        if (!node.isTerm()) {
          auto target = chain.findPath(node.path());
          if (target) {
            for (auto child : node.immediateChildren()) {
              target->insertChild(
                child.duplicate(libyang::DuplicationOptions::Recursive));
            }
          }
        }
        auto root = chain.firstSibling();
        if (!result) {
          result = root;
        } else {
          result->mergeWithSiblings(root);
        }
      }
      return result;
    } catch (const std::exception& e) {
      return fail(std::format("XPath filter evaluation failed: {}", e.what()));
    }
  }

  Result<std::optional<libyang::DataNode>> applyFilter(
    const std::optional<libyang::DataNode>& data,
    const FilterSpec& filter,
    libyang::Context& ctx)
  {
    if (filter.subtree) {
      return applySubtreeFilter(data, *filter.subtree, ctx);
    }
    if (!filter.xpath.empty()) {
      return applyXPathFilter(data, filter.xpath, ctx);
    }
    return data;
  }

  Result<> validateNotificationXPath(
    libyang::Context& ctx, const std::string& xpath)
  {
    ly_set* set = nullptr;
    const LY_ERR rc = lys_find_xpath_atoms(retrieveContext(ctx), nullptr,
      xpath.c_str(), LYS_FIND_NO_MATCH_ERROR, &set);
    bool found = false;
    if (set) {
      for (uint32_t i = 0; i < set->count; ++i) {
        if (set->snodes[i]->nodetype == LYS_NOTIF) {
          found = true;
          break;
        }
      }
    }
    ly_set_free(set, nullptr);

    if (rc != LY_SUCCESS) {
      return fail(std::format("invalid XPath filter '{}'", xpath));
    }
    if (!found) {
      return fail(std::format(
        "XPath filter '{}' does not select any notification", xpath));
    }
    return {};
  }

  Result<> validateDatastoreXPath(
    libyang::Context& ctx, const std::string& xpath)
  {
    ly_set* set = nullptr;
    const LY_ERR rc = lys_find_xpath_atoms(retrieveContext(ctx), nullptr,
      xpath.c_str(), LYS_FIND_NO_MATCH_ERROR, &set);
    bool found = false;
    if (set) {
      for (uint32_t i = 0; i < set->count; ++i) {
        if (set->snodes[i]->nodetype &
          (LYS_CONTAINER | LYS_LIST | LYS_LEAF | LYS_LEAFLIST)) {
          found = true;
          break;
        }
      }
    }
    ly_set_free(set, nullptr);

    if (rc != LY_SUCCESS) {
      return fail(std::format("invalid XPath filter '{}'", xpath));
    }
    if (!found) {
      return fail(
        std::format("XPath filter '{}' does not select any data node", xpath));
    }
    return {};
  }

  Result<bool> matchesFilter(const libyang::DataNode& notification,
    const FilterSpec& filter,
    libyang::Context& ctx)
  {
    if (filter.subtree) {
      auto res = applySubtreeFilter(notification, *filter.subtree, ctx);
      if (!res) {
        return std::unexpected(res.error());
      }
      return res->has_value();
    }
    if (!filter.xpath.empty()) {
      try {
        return !notification.findXPath(filter.xpath).empty();
      } catch (const std::exception& e) {
        return fail(
          std::format("XPath filter evaluation failed: {}", e.what()));
      }
    }
    return true;
  }

  Result<std::optional<libyang::DataNode>> applySubtreeFilter(
    const std::optional<libyang::DataNode>& data,
    const libyang::DataNode& filter,
    libyang::Context& ctx)
  {
    if (!data) {
      return std::optional<libyang::DataNode>{};
    }

    std::vector<libyang::DataNode> filterNodes;
    std::optional<libyang::DataNode> parsedFilter;
    // Wrapper filters (the RPC <filter> element, subscription anydata)
    // are term/anydata leaves carrying top-level filter nodes as children
    // or opaque content; a direct filter tree's own forest holds them.
    const bool wrapper = filter.isOpaque() || filter.isTerm() ||
      filter.schema().nodeType() == libyang::NodeType::AnyData ||
      filter.schema().nodeType() == libyang::NodeType::AnyXML;
    if (!wrapper) {
      filterNodes = siblings(filter);
    } else {
      filterNodes = children(filter);
      if (filterNodes.empty()) {
        parsedFilter = opaqueFilterTree(filter, ctx);
        if (parsedFilter) {
          filterNodes = siblings(*parsedFilter);
        }
      }
    }
    if (filterNodes.empty()) {
      // An empty filter selects everything.
      return data->duplicateWithSiblings(
        libyang::DuplicationOptions::Recursive);
    }

    auto result =
      data->duplicateWithSiblings(libyang::DuplicationOptions::Recursive);

    std::vector<libyang::DataNode> kept;
    std::vector<libyang::DataNode> remove;
    // Snapshot the siblings: unlinking nodes while a Collection iterator is
    // alive can invalidate that iterator in libyang-cpp.
    for (auto sibling : siblings(result)) {
      const libyang::DataNode* matching = nullptr;
      for (const auto& candidate : filterNodes) {
        if (matches(sibling, candidate)) {
          matching = &candidate;
          break;
        }
      }
      if (matching) {
        pruneChildren(sibling, *matching);
        kept.push_back(sibling);
      } else {
        remove.push_back(sibling);
      }
    }
    for (auto& node : remove) {
      node.unlink();
    }

    if (kept.empty()) {
      return std::nullopt;
    }
    return kept.front();
  }

} // namespace stelleri::netconf
