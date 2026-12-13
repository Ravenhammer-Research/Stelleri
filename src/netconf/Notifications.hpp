#pragma once

#include "kernel/Route.hpp"

#include <string>

namespace netrepo::netconf {

/// Serialize a routing-socket event as a netrepo:route-change notification.
std::string routeChangeXml(const kernel::RouteEvent& event);

} // namespace netrepo::netconf
