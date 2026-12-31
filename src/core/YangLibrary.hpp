#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

/// Generate ietf-yang-library operational data for the current context,
/// including the datastores supported by stelleri. Mirrors sysrepo's
/// sr_module_data_append_yanglib().
std::optional<libyang::DataNode> generateYangLibrary(libyang::Context& context);

/// Order a set of module names so that every module follows its imports.
Result<std::vector<std::string>> dependencyOrder(libyang::Context& context,
    const std::vector<std::string>& modules);

} // namespace stelleri
