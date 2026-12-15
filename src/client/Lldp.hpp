#pragma once

#include "core/Error.hpp"

#include <string>
#include <vector>

namespace stelleri::client {

/// A Stelleri instance seen through LLDP.
struct Instance {
    std::string name;         ///< chassis/system name
    std::string description;  ///< system description
    std::string chassisId;    ///< chassis id as printed by lldpd
    std::vector<std::string> managementAddresses;
};

/// Marker used in the LLDP system description of a Stelleri instance.
inline constexpr const char* kStelleriDescriptionPrefix = "Stelleri";

/// True when an LLDP neighbor looks like a Stelleri instance.
bool looksLikeStelleri(const std::string& name, const std::string& description);

/// Queries the local lldpd for LLDP neighbors advertising themselves as
/// Stelleri instances. Fails when lldpd is not running.
Result<std::vector<Instance>> discoverInstances();

/// Asks the local lldpd to advertise this host as a Stelleri instance.
/// `managementPattern`, when not empty, selects the interfaces whose
/// addresses are advertised as management addresses (e.g. "fe80*").
Result<> advertiseInstance(const std::string& name, const std::string& description,
    const std::string& managementPattern = {});

} // namespace stelleri::client
