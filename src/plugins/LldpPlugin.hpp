#pragma once

#include "core/Plugin.hpp"
#include "kernel/Lldpd.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <format>
#include <optional>

namespace stelleri {

  /// Applies the OpenConfig LLDP configuration (`openconfig-lldp:/lldp`) to
  /// the local lldpd daemon through its control socket, and reports the
  /// daemon's effective configuration as operational state.
  class LldpPlugin : public Plugin {
  public:
    std::string name() const override { return "lldp"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
      const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

    /// The lldpd settings a candidate tree asks for. Pure translation, kept
    /// separate from the daemon call so it can be unit tested.
    static kernel::LldpSettings desiredSettings(
      const std::optional<libyang::DataNode>& candidate);
  };

} // namespace stelleri
