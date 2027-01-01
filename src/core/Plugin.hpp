#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

  /// A southbound provider. Plugins translate committed YANG configuration into
  /// kernel state and contribute operational state back into the datastore.
  ///
  /// Plugins are reconciliation-oriented: `apply` receives the whole candidate
  /// tree (not a diff) and must make the kernel match it for the subtrees it
  /// owns. A failed apply aborts the commit; the running datastore is unchanged.
  class Plugin {
  public:
    virtual ~Plugin() = default;

    virtual std::string name() const = 0;

    /// Data paths whose change triggers `apply`.
    virtual std::vector<std::string> roots() const = 0;

    /// Reconcile the kernel with `candidate`. `running` is the configuration
    /// that was previously applied, which lets plugins remove only state they
    /// created themselves.
    virtual Result<> apply(const std::optional<libyang::DataNode>& candidate,
      const std::optional<libyang::DataNode>& running) = 0;

    /// Add operational (read-only) nodes below `root`, which is a mutable copy
    /// of the running configuration tree. The plugin may create `root` itself
    /// when the running configuration is empty.
    virtual Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) = 0;
  };

} // namespace stelleri
