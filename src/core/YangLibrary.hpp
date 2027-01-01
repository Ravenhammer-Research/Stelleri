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
  std::optional<libyang::DataNode> generateYangLibrary(
    libyang::Context& context);

  /// Whether a yang-library tree's content-id is the module-set
  /// hash of its own contents. A persisted yang-library whose
  /// module entries were edited without updating the content-id
  /// must not be trusted: libyang keys shared mount contexts by
  /// content-id, so it would silently reuse a context built from
  /// different modules.
  bool yangLibraryContentIdMatches(const libyang::DataNode& yangLibrary);

  /// Order a set of module names so that every module follows its imports.
  Result<std::vector<std::string>> dependencyOrder(
    libyang::Context& context, const std::vector<std::string>& modules);

} // namespace stelleri
