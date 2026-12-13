#pragma once

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <optional>

namespace netrepo {

/// Generate ietf-yang-library operational data for the current context,
/// including the datastores supported by netrepo. Mirrors sysrepo's
/// sr_module_data_append_yanglib().
std::optional<libyang::DataNode> generateYangLibrary(libyang::Context& context);

} // namespace netrepo
