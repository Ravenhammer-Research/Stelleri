#pragma once

#include "core/Error.hpp"

#include <cstdint>
#include <optional>
#include <utility>
#include <format>
#include <string>
#include <vector>

namespace stelleri::kernel {

  /// Settings of the local lldpd daemon as a plain value object. `enabled`
  /// maps to lldpd's paused flag, `helloTimer` to its transmit interval and
  /// `ttl` to interval * hold multiplier. Optional strings set an override
  /// when present and clear it when `std::nullopt`.
  struct LldpSettings {
    bool enabled{true};
    int helloTimer{30};
    int ttl{120};
    std::optional<std::string> systemName;
    std::optional<std::string> systemDescription;
    std::optional<std::string> ifacePattern;
    bool advertiseManagement{true};
    bool advertiseCapabilities{true};
    std::optional<std::string> chassisId;
  };

  /// True when the lldpd control socket exists.
  bool lldpdAvailable();

  /// Pushes `settings` to the running lldpd through its control socket.
  Result<> applyLldpSettings(const LldpSettings& settings);

  /// Reads the configuration currently in effect in lldpd.
  Result<LldpSettings> readLldpSettings();

  struct LldpNeighbor {
    std::string interface;
    std::string id;
    std::optional<std::string> portId;
    std::optional<std::string> portDescription;
    std::optional<std::string> chassisId;
    std::optional<std::string> systemName;
    std::optional<std::string> systemDescription;
    std::optional<std::string> managementAddress;
    std::vector<std::string> managementAddresses;
    std::optional<std::string> chassisIdType; // lldpd subtype string
    std::optional<std::string> portIdType;
    // (identity name, enabled) for each advertised system capability.
    std::vector<std::pair<std::string, bool>> capabilities;
    std::optional<std::uint32_t> ttl;
    std::optional<std::uint32_t> ageSeconds;
  };

  /// Read LLDP neighbors known to lldpd.
  Result<std::vector<LldpNeighbor>> listLldpNeighbors();

} // namespace stelleri::kernel
