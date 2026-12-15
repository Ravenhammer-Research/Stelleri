#pragma once

#include "kernel/Route.hpp"

#include <string>

namespace stelleri::netconf {

/// Serialize a routing-socket event as a stelleri:route-change notification.
std::string routeChangeXml(const kernel::RouteEvent& event);

} // namespace stelleri::netconf
