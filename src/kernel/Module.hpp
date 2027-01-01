#pragma once

#include "core/Error.hpp"

#include <string_view>

namespace stelleri::kernel {

  /// Ensure a kernel module is loaded, loading it with kldload(2) when
  /// it is not. `name` is the module file base name without ".ko"
  /// (e.g. "if_bridge", "ipfw_nat", "ng_ether"). Already-loaded and
  /// compiled-in modules are success. Loading "ipfw" first sets the
  /// net.inet.ip.fw.default_to_accept kenv so the default rule is
  /// accept and loading the module can never cut existing connectivity
  /// (SSH included); the allow-guard in FirewallPlugin then governs
  /// rule changes. Never shells out.
  Result<> ensureModule(std::string_view name);

  /// Ensure the module providing an interface clone type is loaded
  /// ("bridge" -> if_bridge, "pflog" -> pflog, ...). Success does not
  /// guarantee the cloner registered; callers re-check SIOCIFGCLONERS.
  Result<> ensureCloneModule(std::string_view cloneType);

} // namespace stelleri::kernel
