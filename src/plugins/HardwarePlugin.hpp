#pragma once

#include "core/Plugin.hpp"
#include "kernel/Hardware.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <ctime>
#include <functional>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

  /// Populates ietf-hardware (RFC 8348) operational state from the
  /// detected inventory (kernel::hardwareInventory: libdevinfo device
  /// tree plus hw.* sysctls): one chassis component containing cpu,
  /// memory (iana-hardware:module; there is no memory identity) and
  /// network-port components. Manufacturer, model, serial number,
  /// revision and UUID leaves are never populated: FreeBSD's devinfo
  /// and hw.* sysctls do not report them, and inventing values would
  /// be worse than omitting the leaves.
  ///
  /// No features are advertised (SchemaContext): entity-mib (no
  /// ENTITY-MIB), hardware-state (no ENTITY-STATE-MIB admin/oper state
  /// is derivable) and hardware-sensor (no sensor readings) all stay
  /// out of the schema.
  ///
  /// Configuration policy: the config-true leaves (alias, asset-id,
  /// uri, plus the mandatory class and optional parent/parent-rel-pos
  /// that identify the component) are stored configuration only, like
  /// ietf-system contact/location. They persist in the running/startup
  /// datastore and are reflected in operational state for the matching
  /// detected component; nothing is written to the hardware. An entry
  /// naming a detected component whose class (or configured parent /
  /// parent-rel-pos) disagrees with the detected values is rejected at
  /// commit, per the RFC 8348 matching procedure. An entry naming a
  /// component that is not currently detected is accepted and stored:
  /// it applies if that hardware appears (or returns), and until then
  /// it is absent from operational state rather than shown as a
  /// phantom component.
  class HardwarePlugin : public Plugin {
  public:
    /// Inventory and clock backends, injectable so unit tests never
    /// depend on the hardware of the machine running them.
    struct Backend {
      std::function<Result<std::vector<kernel::HardwareComponent>>()>
        inventory;
      std::function<std::time_t()> now;

      Backend()
        : inventory([] { return kernel::hardwareInventory(); })
        , now([] { return std::time(nullptr); })
      {
      }
    };

    explicit HardwarePlugin(Backend backend = {});

    std::string name() const override { return "hardware"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
      const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

  private:
    Backend m_backend;

    // last-change tracking: fingerprint of the inventory last shown
    // in operational state and when it first differed. The first
    // observation after startup counts as a change (the list was not
    // being reported before), which is stated plainly rather than
    // claiming knowledge of when the hardware actually changed.
    std::string m_lastFingerprint;
    std::optional<std::string> m_lastChange;
  };

} // namespace stelleri
