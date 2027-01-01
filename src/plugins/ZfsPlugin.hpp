#pragma once

#include "core/Plugin.hpp"
#include "plugins/SparveriusBackend.hpp"

#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

  /// ZFS pools/datasets/snapshots (/stelleri-zfs:zfs).
  ///
  /// Applier design, plainly: the sparverius IPC
  /// (docs/sparverius-ipc.md SPARVERIUS/2 ZFS_POOL_ENSURE /
  /// ZFS_POOL_REMOVE / ZFS_DATASET_REMOVE / ZFS_SNAPSHOT_REMOVE /
  /// ZFS_POOL_STATUS), not libzfs in stellerid and never the
  /// zpool/zfs commands. Pool import/export and dataset mounting
  /// sequence with boot, jail roots and VM disks, which PID 1
  /// owns; libzfs is a private unstable API. stelleri owns the
  /// configuration, validation and datastore and fails the commit
  /// plainly when sparverius is absent or refuses. This plugin
  /// reconciles before the jail/VM plugins so datasets exist
  /// before jail roots and zvol disks reference them.
  ///
  /// Destructive operations are explicit: pool creation needs
  /// create=true plus a vdev layout; destroying a pool, dataset
  /// or snapshot on entry removal needs destroy-on-remove=true
  /// already committed in the entry being removed; otherwise
  /// removal only forgets. Rollback is one-shot on
  /// rollback-snapshot value change.
  class ZfsPlugin : public Plugin {
  public:
    using Backend = sparverius_plugin::Backend;

    explicit ZfsPlugin(Backend backend = {});

    std::string name() const override { return "zfs"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
      const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

  private:
    Backend m_backend;
  };

} // namespace stelleri
