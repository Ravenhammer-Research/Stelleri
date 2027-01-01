#pragma once

#include "core/Plugin.hpp"
#include "plugins/SparveriusBackend.hpp"

#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

  /// bhyve guests (/stelleri-vm:virtual-machines).
  ///
  /// Ownership split, plainly: sparverius (PID 1) owns process
  /// supervision -- VM instance create/destroy, the bhyve process
  /// (execve with an argv built from this configuration, never a
  /// shell), console/framebuffer endpoints, restart/reap -- over
  /// the sparverius IPC (docs/sparverius-ipc.md SPARVERIUS/2
  /// VM_ENSURE / VM_REMOVE / VM_STATUS). stelleri owns the
  /// configuration and datastore, validates it here, reconciles
  /// the host interfaces guests attach to through the
  /// interfaces/vnet plugins (which run before this one), and
  /// fails the commit plainly when sparverius is absent or
  /// refuses; stellerid never execs bhyve itself.
  class VmPlugin : public Plugin {
  public:
    using Backend = sparverius_plugin::Backend;

    explicit VmPlugin(Backend backend = {});

    std::string name() const override { return "vm"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
      const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

  private:
    Backend m_backend;
  };

} // namespace stelleri
