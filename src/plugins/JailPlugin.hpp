#pragma once

#include "core/Plugin.hpp"
#include "kernel/Jail.hpp"
#include "plugins/SparveriusBackend.hpp"

#include <functional>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

  /// Jail definitions and lifecycle (/stelleri-jail:jails).
  ///
  /// Ownership split, plainly: sparverius (PID 1) owns process
  /// supervision -- prison create/update/remove, exec-start/stop
  /// argv, mounts, rctl -- over the sparverius IPC
  /// (docs/sparverius-ipc.md SPARVERIUS/2 JAIL_ENSURE /
  /// JAIL_REMOVE / JAIL_STATUS). stelleri owns the configuration
  /// and datastore, validates it here, and fails the commit
  /// plainly when sparverius is absent or refuses; stellerid
  /// never calls jail_set and never execs a jail command.
  /// Networking into the prison is VnetPlugin (interface loan +
  /// mounted vnet-root tree), which reconciles after this plugin
  /// so the prison exists before interfaces move.
  class JailPlugin : public Plugin {
  public:
    struct Backend {
      sparverius_plugin::Backend sparverius;
      // Read-only kernel state merged into operational data;
      // injectable so tests need no prison.
      std::function<Result<std::optional<kernel::JailInfo>>(
        const std::string&)>
        findJail;

      Backend()
        : findJail(
            [](const std::string& name) { return kernel::findJail(name); })
      {
      }
      Backend(std::optional<std::filesystem::path> socketPath)
        : sparverius(socketPath)
        , findJail(
            [](const std::string& name) { return kernel::findJail(name); })
      {
      }
    };

    explicit JailPlugin(Backend backend = {});

    std::string name() const override { return "jail"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
      const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

  private:
    Backend m_backend;
  };

} // namespace stelleri
