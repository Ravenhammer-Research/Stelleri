#pragma once

#include "core/Error.hpp"

#include <format>
#include <string>
#include <vector>

namespace stelleri::client {

  /// A Stelleri instance seen through LLDP.
  struct Instance {
    std::string name; ///< chassis/system name
    std::string description; ///< system description
    std::string chassisId; ///< chassis id as printed by lldpd
    std::vector<std::string> managementAddresses;
  };

  /// Marker used in the LLDP system description of a Stelleri instance.
  inline constexpr const char* kStelleriDescriptionPrefix = "Stelleri";

  /// True when an LLDP neighbor looks like a Stelleri instance.
  bool looksLikeStelleri(
    const std::string& name, const std::string& description);

  /// Queries the local lldpd for LLDP neighbors advertising themselves as
  /// Stelleri instances. Fails when lldpd is not running.
  ///
  /// This is the one exception to the NETCONF-only client rule (Paige):
  /// finding peer Stelleri instances is done over LLDP, directly against
  /// the local lldpd, independently of any NETCONF session. Everything
  /// else in the client -- including advertising this instance, which is
  /// LLDP configuration written over NETCONF (NetconfSession::
  /// advertiseInstance) -- speaks NETCONF only.
  Result<std::vector<Instance>> discoverInstances();

} // namespace stelleri::client
