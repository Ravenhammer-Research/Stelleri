#pragma once

#include "client/DomainEdit.hpp"
#include "client/Netconf.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace stelleri::client::detail {

  Result<std::vector<LeafEdit>> domainLeafEdits(const Domain& domain,
    const std::vector<DomainFieldEdit>& edits,
    const char* what);
  std::optional<libyang::DataNode> containerNode(
    const libyang::DataNode& data, const Domain& domain);
  std::string leaf(
    const libyang::DataNode& parent, const char* name, const char* module);
  std::uint64_t u64Leaf(
    const libyang::DataNode& parent, const char* name, const char* module);
  std::vector<std::pair<std::string, std::string>> flattened(
    const libyang::DataNode& entry);

} // namespace stelleri::client::detail
