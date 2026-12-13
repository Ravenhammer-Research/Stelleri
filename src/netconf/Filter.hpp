#pragma once

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <optional>

namespace netrepo::netconf {

/// Apply a NETCONF subtree filter to a data tree.
///
/// The filter is usually an opaque node tree parsed from the anyxml
/// <filter> element. Matching is by local node name; namespace URIs are not
/// compared yet. List keys are included because matching nodes are duplicated
/// together with their parent chain.
///
/// Returns std::nullopt when nothing matched (an empty <data/> reply).
std::optional<libyang::DataNode> applySubtreeFilter(
    const std::optional<libyang::DataNode>& data,
    const libyang::DataNode& filter,
    libyang::Context& ctx);

} // namespace netrepo::netconf
