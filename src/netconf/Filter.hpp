#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <format>
#include <string>

#include <optional>

namespace stelleri::netconf {

  /// A parsed NETCONF filter: either an XPath expression or a subtree filter.
  struct FilterSpec {
    std::string xpath;
    std::optional<libyang::DataNode> subtree;

    bool empty() const { return xpath.empty() && !subtree; }
  };

  /// Extract the filter of an RPC (get/get-config/get-data, or the
  /// stream/datastore filter leaves of an RFC 8639/8641
  /// establish/modify-subscription). The returned subtree node is
  /// owned by the RPC tree; callers that keep it must duplicate it.
  FilterSpec parseFilter(libyang::Context& ctx, const libyang::DataNode& rpc);

  /// Apply a FilterSpec (XPath or subtree) to a data tree.
  Result<std::optional<libyang::DataNode>> applyFilter(
    const std::optional<libyang::DataNode>& data,
    const FilterSpec& filter,
    libyang::Context& ctx);

  /// Select nodes with an XPath expression, keeping their ancestors and keys.
  Result<std::optional<libyang::DataNode>> applyXPathFilter(
    const std::optional<libyang::DataNode>& data,
    const std::string& xpath,
    libyang::Context& ctx);

  /// Check that an XPath filter is valid and selects at least one notification,
  /// mirroring sysrepo's sr_subscr_notif_xpath_check().
  Result<> validateNotificationXPath(
    libyang::Context& ctx, const std::string& xpath);

  /// Check that an XPath filter is valid and selects at least one data
  /// node, for RFC 8641 datastore-xpath-filter validation.
  Result<> validateDatastoreXPath(
    libyang::Context& ctx, const std::string& xpath);

  /// True when a notification matches the filter. An empty filter matches all.
  Result<bool> matchesFilter(const libyang::DataNode& notification,
    const FilterSpec& filter,
    libyang::Context& ctx);

  /// Apply a NETCONF subtree filter to a data tree.
  ///
  /// The filter is usually an opaque node tree parsed from the anyxml
  /// <filter> element. Matching is by local node name; namespace URIs are not
  /// compared yet (documented limitation). List keys are included because
  /// matching nodes are duplicated together with their parent chain.
  ///
  /// Returns std::nullopt when nothing matched (an empty <data/> reply).
  Result<std::optional<libyang::DataNode>> applySubtreeFilter(
    const std::optional<libyang::DataNode>& data,
    const libyang::DataNode& filter,
    libyang::Context& ctx);

} // namespace stelleri::netconf
