#pragma once

#include "core/Plugin.hpp"

namespace stelleri {

  /// Applies ietf-routing static routes to FreeBSD FIBs through PF_ROUTE.
  class RoutingPlugin : public Plugin {
  public:
    std::string name() const override { return "routing"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
      const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;
  };

} // namespace stelleri
