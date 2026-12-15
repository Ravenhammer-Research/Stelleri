#pragma once

#include "kernel/Route.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <string>

namespace stelleri::netconf {

/// Serialize a routing-socket event as a stelleri:route-change notification.
std::optional<std::string> routeChangeXml(libyang::Context& ctx, const kernel::RouteEvent& event);

} // namespace stelleri::netconf
