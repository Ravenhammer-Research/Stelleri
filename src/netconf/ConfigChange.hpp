#pragma once

#include "core/ModInfo.hpp"

#include <libyang-cpp/Context.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace stelleri::netconf {

/// Build the ietf-netconf-notifications:netconf-config-change notification
/// for the changes in `modInfo`, as XML. Returns no value when there is no
/// diff. Mirrors sysrepo's sr_modinfo_generate_config_change_notif().
std::optional<std::string> configChangeXml(libyang::Context& ctx,
    const ModInfo& modInfo,
    std::string_view username,
    std::uint32_t sessionId);

} // namespace stelleri::netconf
