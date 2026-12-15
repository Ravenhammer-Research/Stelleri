#pragma once

#include "core/Error.hpp"

#include <optional>
#include <string>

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
};

/// True when the lldpd control socket exists.
bool lldpdAvailable();

/// Pushes `settings` to the running lldpd through its control socket.
Result<> applyLldpSettings(const LldpSettings& settings);

/// Reads the configuration currently in effect in lldpd.
Result<LldpSettings> readLldpSettings();

} // namespace stelleri::kernel
