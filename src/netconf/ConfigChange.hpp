#pragma once

#include "core/ModInfo.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <string_view>

namespace stelleri::netconf {

  /// Build the ietf-netconf-notifications:netconf-config-change
  /// notification for the changes in `modInfo`, as a libyang data node.
  /// Returns no value when there is no diff. Mirrors sysrepo's
  /// sr_modinfo_generate_config_change_notif().
  std::optional<libyang::DataNode> configChangeNotification(
    libyang::Context& ctx,
    const ModInfo& modInfo,
    std::string_view username,
    std::uint32_t sessionId,
    std::string_view datastore = "running");

  /// Same notification for an explicit before/after pair (copy-config,
  /// whose target datastore is not necessarily running). `datastore` is
  /// the ietf-netconf-notifications datastore enumeration value
  /// ("running", "candidate" or "startup").
  std::optional<libyang::DataNode> configChangeNotification(
    libyang::Context& ctx,
    const std::optional<libyang::DataNode>& before,
    const std::optional<libyang::DataNode>& after,
    std::string_view username,
    std::uint32_t sessionId,
    std::string_view datastore);

} // namespace stelleri::netconf
