#include "sparv/zfs.hpp"

#include <format>
#include <string_view>

#ifdef __FreeBSD__
// The libzfs(3) headers installed in the base system come from OpenZFS and
// expect the Solaris-style types its SPL provides at build time. compat/
// vendors the missing headers from /usr/src; these aliases fill in the few
// types libspl would otherwise define.
#include <cstdarg>
#include <sys/types.h>

using boolean_t = unsigned int;
using hrtime_t = long long;
using uchar_t = unsigned char;
using ulong_t = unsigned long;
using uint_t = unsigned int;

#include <libnvpair.h>
#include <libzfs.h>
#endif

namespace sparv {

Result<DatasetSpec> dataset_spec_from_unit(const Unit& unit) {
  DatasetSpec spec;
  spec.dataset = unit.dataset.dataset;
  spec.create = unit.dataset.create;
  spec.mount = unit.dataset.mount;
  if (spec.dataset.empty()) {
    return fail(ErrorCode::invalid_argument,
                std::format("'{}': [Dataset] Dataset= is required", unit.name));
  }
  // libzfs validates names too; rejecting garbage here gives a better error.
  for (const char character : spec.dataset) {
    const bool allowed =
        (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
        (character >= '0' && character <= '9') || character == '-' || character == '_' ||
        character == '.' || character == ':' || character == '/';
    if (!allowed || spec.dataset.front() == '/' || spec.dataset.back() == '/') {
      return fail(ErrorCode::invalid_argument,
                  std::format("'{}': invalid ZFS dataset name '{}'", unit.name, spec.dataset));
    }
  }
  return spec;
}

#ifdef __FreeBSD__
namespace {

class ZfsHandle {
public:
  ZfsHandle() : handle_(libzfs_init()) {}
  ~ZfsHandle() {
    if (handle_ != nullptr) {
      libzfs_fini(handle_);
    }
  }

  ZfsHandle(const ZfsHandle&) = delete;
  ZfsHandle& operator=(const ZfsHandle&) = delete;

  [[nodiscard]] libzfs_handle_t* get() const noexcept { return handle_; }
  [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }

private:
  libzfs_handle_t* handle_;
};

class ZfsDataset {
public:
  explicit ZfsDataset(zfs_handle_t* handle) : handle_(handle) {}
  ~ZfsDataset() {
    if (handle_ != nullptr) {
      zfs_close(handle_);
    }
  }

  ZfsDataset(const ZfsDataset&) = delete;
  ZfsDataset& operator=(const ZfsDataset&) = delete;

  [[nodiscard]] zfs_handle_t* get() const noexcept { return handle_; }
  [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }

private:
  zfs_handle_t* handle_;
};

[[nodiscard]] Error zfs_error(libzfs_handle_t* handle, std::string_view action,
                              std::string_view dataset) {
  return Error{ErrorCode::io_error, std::format("cannot {} '{}': {}", action, dataset,
                                                libzfs_error_description(handle))};
}

[[nodiscard]] VoidResult require_zfs(const ZfsHandle& zfs) {
  if (!zfs.valid()) {
    return fail(ErrorCode::io_error, "cannot initialize libzfs (is /dev/zfs available?)");
  }
  return {};
}

} // namespace

Result<bool> dataset_mounted(const std::string& dataset) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) {
    return std::unexpected(ready.error());
  }
  ZfsDataset handle(zfs_open(zfs.get(), dataset.c_str(), ZFS_TYPE_FILESYSTEM));
  if (!handle.valid()) {
    return fail(ErrorCode::not_found, std::format("cannot open dataset '{}': {}", dataset,
                                                  libzfs_error_description(zfs.get())));
  }
  return zfs_is_mounted(handle.get(), nullptr) != 0;
}

VoidResult ensure_dataset(const DatasetSpec& spec) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) {
    return ready;
  }
  if (spec.create && !zfs_dataset_exists(zfs.get(), spec.dataset.c_str(), ZFS_TYPE_FILESYSTEM)) {
    if (zfs_create(zfs.get(), spec.dataset.c_str(), ZFS_TYPE_FILESYSTEM, nullptr) != 0) {
      return std::unexpected(zfs_error(zfs.get(), "create", spec.dataset));
    }
  }
  if (!spec.mount) {
    return {};
  }

  ZfsDataset handle(zfs_open(zfs.get(), spec.dataset.c_str(), ZFS_TYPE_FILESYSTEM));
  if (!handle.valid()) {
    return fail(ErrorCode::not_found, std::format("cannot open dataset '{}': {}", spec.dataset,
                                                  libzfs_error_description(zfs.get())));
  }
  if (zfs_is_mounted(handle.get(), nullptr) != 0) {
    return {};
  }
  if (zfs_mount(handle.get(), nullptr, 0) != 0) {
    return std::unexpected(zfs_error(zfs.get(), "mount", spec.dataset));
  }
  return {};
}

VoidResult unmount_dataset(const DatasetSpec& spec) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) {
    return ready;
  }
  if (!zfs_dataset_exists(zfs.get(), spec.dataset.c_str(), ZFS_TYPE_FILESYSTEM)) {
    return {};
  }
  ZfsDataset handle(zfs_open(zfs.get(), spec.dataset.c_str(), ZFS_TYPE_FILESYSTEM));
  if (!handle.valid()) {
    return fail(ErrorCode::not_found, std::format("cannot open dataset '{}': {}", spec.dataset,
                                                  libzfs_error_description(zfs.get())));
  }
  if (zfs_is_mounted(handle.get(), nullptr) == 0) {
    return {};
  }
  if (zfs_unmount(handle.get(), nullptr, 0) != 0) {
    return std::unexpected(zfs_error(zfs.get(), "unmount", spec.dataset));
  }
  return {};
}

#else

Result<bool> dataset_mounted(const std::string&) {
  return fail(ErrorCode::not_supported, "ZFS dataset units require FreeBSD");
}

VoidResult ensure_dataset(const DatasetSpec&) {
  return fail(ErrorCode::not_supported, "ZFS dataset units require FreeBSD");
}

VoidResult unmount_dataset(const DatasetSpec&) {
  return fail(ErrorCode::not_supported, "ZFS dataset units require FreeBSD");
}

#endif

// --- pool / snapshot / destroy (SPARVERIUS/2) ---
#ifdef __FreeBSD__
namespace {
struct PoolHandle {
  explicit PoolHandle(zpool_handle_t* h) : handle(h) {}
  ~PoolHandle() { if (handle) zpool_close(handle); }
  PoolHandle(const PoolHandle&) = delete;
  PoolHandle& operator=(const PoolHandle&) = delete;
  zpool_handle_t* handle;
};
struct NvList {
  NvList() : list(fnvlist_alloc()) {}
  explicit NvList(nvlist_t* l) : list(l) {}
  ~NvList() { if (list) fnvlist_free(list); }
  NvList(const NvList&) = delete;
  NvList& operator=(const NvList&) = delete;
  nvlist_t* list;
};
[[nodiscard]] nvlist_t* vdev_node(const std::string& device) {
  NvList node;
  const bool file = device.starts_with('/') && !device.starts_with("/dev/");
  fnvlist_add_string(node.list, ZPOOL_CONFIG_TYPE, file ? VDEV_TYPE_FILE : VDEV_TYPE_DISK);
  fnvlist_add_string(node.list, ZPOOL_CONFIG_PATH, device.c_str());
  nvlist_t* raw = node.list;
  node.list = nullptr;
  return raw;
}
} // namespace

Result<bool> pool_exists(const std::string& pool) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return std::unexpected(ready.error());
  PoolHandle handle(zpool_open_canfail(zfs.get(), pool.c_str()));
  return handle.handle != nullptr;
}

Result<bool> dataset_exists(const std::string& dataset) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return std::unexpected(ready.error());
  const zfs_type_t type = static_cast<zfs_type_t>(dataset.contains('@') ? ZFS_TYPE_SNAPSHOT : ZFS_TYPE_DATASET);
  return zfs_dataset_exists(zfs.get(), dataset.c_str(), type) != 0;
}

VoidResult create_pool(const std::string& pool, const std::vector<VdevSpec>& vdevs,
                       const std::string& altroot) {
  if (vdevs.empty()) {
    return fail(ErrorCode::invalid_argument,
                std::format("pool '{}' absent and no vdev layout to create from", pool));
  }
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  if (PoolHandle existing(zpool_open_canfail(zfs.get(), pool.c_str())); existing.handle) {
    return {}; // idempotent ensure
  }
  std::vector<nvlist_t*> children;
  for (const auto& vdev : vdevs) {
    if (vdev.devices.empty()) {
      return fail(ErrorCode::invalid_argument,
                  std::format("pool '{}': {} vdev has no devices", pool, vdev.type));
    }
    if (vdev.type == "stripe") {
      for (const auto& device : vdev.devices) children.push_back(vdev_node(device));
      continue;
    }
    if (vdev.type == "log" || vdev.type == "cache" || vdev.type == "spare") {
      for (const auto& device : vdev.devices) {
        nvlist_t* node = vdev_node(device);
        if (vdev.type == "log") fnvlist_add_uint64(node, ZPOOL_CONFIG_IS_LOG, 1);
        if (vdev.type == "spare") fnvlist_add_uint64(node, ZPOOL_CONFIG_IS_SPARE, 1);
        if (vdev.type == "cache") fnvlist_add_string(node, ZPOOL_CONFIG_TYPE, VDEV_TYPE_L2CACHE);
        children.push_back(node);
      }
      continue;
    }
    const bool mirror = vdev.type == "mirror";
    const bool raidz = vdev.type.starts_with("raidz");
    if (!mirror && !raidz) {
      return fail(ErrorCode::invalid_argument,
                  std::format("pool '{}': unknown vdev type '{}'", pool, vdev.type));
    }
    NvList node;
    fnvlist_add_string(node.list, ZPOOL_CONFIG_TYPE, mirror ? VDEV_TYPE_MIRROR : VDEV_TYPE_RAIDZ);
    if (raidz) {
      const std::uint64_t parity = vdev.type == "raidz1" ? 1 : vdev.type == "raidz2" ? 2 : 3;
      fnvlist_add_uint64(node.list, ZPOOL_CONFIG_NPARITY, parity);
    }
    std::vector<nvlist_t*> members;
    for (const auto& device : vdev.devices) members.push_back(vdev_node(device));
    fnvlist_add_nvlist_array(node.list, ZPOOL_CONFIG_CHILDREN, members.data(), members.size());
    for (nvlist_t* member : members) fnvlist_free(member);
    children.push_back(node.list);
    node.list = nullptr;
  }
  NvList root;
  fnvlist_add_string(root.list, ZPOOL_CONFIG_TYPE, VDEV_TYPE_ROOT);
  fnvlist_add_nvlist_array(root.list, ZPOOL_CONFIG_CHILDREN, children.data(), children.size());
  for (nvlist_t* child : children) fnvlist_free(child);
  // zpool_create takes the root vdev nvlist directly. libzfs does
  // not enable feature flags by itself (the zpool command passes
  // them explicitly), so pass every known feature as enabled;
  // unknown names on older libzfs are ignored by the create.
  NvList props;
  static const char* const features[] = {
        "async_destroy",
        "empty_bpobj",
        "lz4_compress",
        "multi_vdev_crash_dump",
        "spacemap_histogram",
        "enabled_txg",
        "hole_birth",
        "extensible_dataset",
        "embedded_data",
        "bookmarks",
        "filesystem_limits",
        "large_blocks",
        "large_dnode",
        "sha512",
        "skein",
        "edonr",
        "userobj_accounting",
        "encryption",
        "project_quota",
        "device_removal",
        "obsolete_counts",
        "zpool_checkpoint",
        "spacemap_v2",
        "allocation_classes",
        "resilver_defer",
        "bookmark_v2",
        "redaction_bookmarks",
        "redacted_datasets",
        "bookmark_written",
        "log_spacemap",
        "livelist",
        "device_rebuild",
        "zstd_compress",
        "draid",
        "zilsaxattr",
        "head_errlog",
        "blake3",
        "block_cloning",
        "vdev_zaps_v2",
        "redaction_list_spill"};
  for (const char* feature : features) {
    fnvlist_add_string(props.list, (std::string("feature@") + feature).c_str(), "enabled");
  }
  if (zpool_create(zfs.get(), pool.c_str(), root.list, props.list, nullptr) != 0) {
    return std::unexpected(zfs_error(zfs.get(), "create pool", pool));
  }
  if (!altroot.empty()) {
    // Altroot is an import property: export and re-import with it so
    // feature flags stay at their defaults.
    PoolHandle handle(zpool_open_canfail(zfs.get(), pool.c_str()));
    if (!handle.handle) return std::unexpected(zfs_error(zfs.get(), "open pool", pool));
    nvlist_t* config = zpool_get_config(handle.handle, nullptr);
    if (config == nullptr) return std::unexpected(zfs_error(zfs.get(), "config pool", pool));
    NvList saved;
    fnvlist_add_nvlist(saved.list, "config", config);
    if (zpool_export(handle.handle, boolean_t{0}, nullptr) != 0) {
      return std::unexpected(zfs_error(zfs.get(), "export pool", pool));
    }
    nvlist_t* import_config = nullptr;
    (void)nvlist_lookup_nvlist(saved.list, "config", &import_config);
    NvList props;
    fnvlist_add_string(props.list, "altroot", altroot.c_str());
    if (zpool_import_props(zfs.get(), import_config, pool.c_str(), props.list, 0) != 0) {
      return std::unexpected(zfs_error(zfs.get(), "import pool with altroot", pool));
    }
  }
  return {};
}

VoidResult destroy_pool(const std::string& pool) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  PoolHandle handle(zpool_open_canfail(zfs.get(), pool.c_str()));
  if (!handle.handle) return {};
  if (zpool_destroy(handle.handle, nullptr) != 0) {
    return std::unexpected(zfs_error(zfs.get(), "destroy pool", pool));
  }
  return {};
}

VoidResult export_pool(const std::string& pool) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  PoolHandle handle(zpool_open_canfail(zfs.get(), pool.c_str()));
  if (!handle.handle) return {};
  if (zpool_export(handle.handle, boolean_t{0}, nullptr) != 0) {
    return std::unexpected(zfs_error(zfs.get(), "export pool", pool));
  }
  return {};
}

VoidResult destroy_dataset(const std::string& dataset) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  const bool snapshot = dataset.contains('@');
  const zfs_type_t type = static_cast<zfs_type_t>(snapshot ? ZFS_TYPE_SNAPSHOT : ZFS_TYPE_DATASET);
  if (!zfs_dataset_exists(zfs.get(), dataset.c_str(), type)) return {};
  ZfsDataset handle(zfs_open(zfs.get(), dataset.c_str(), type));
  if (!handle.valid()) {
    return std::unexpected(zfs_error(zfs.get(), "open", dataset));
  }
  if (!snapshot) {
    (void)zfs_unmount(handle.get(), nullptr, 0);
  }
  // Held snapshots refuse here (libzfs error), per spec.
  if (zfs_destroy(handle.get(), boolean_t{0}) != 0) {
    return std::unexpected(zfs_error(zfs.get(), "destroy", dataset));
  }
  return {};
}

VoidResult set_snapshot_hold(const std::string& snapshot, bool hold) {
  const auto at = snapshot.find('@');
  if (at == std::string::npos) {
    return fail(ErrorCode::invalid_argument, std::format("'{}' is not a snapshot", snapshot));
  }
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  ZfsDataset handle(zfs_open(zfs.get(), snapshot.substr(0, at).c_str(), ZFS_TYPE_DATASET));
  if (!handle.valid()) return std::unexpected(zfs_error(zfs.get(), "open", snapshot));
  const std::string short_name = snapshot.substr(at + 1);
  const int rc = hold ? zfs_hold(handle.get(), short_name.c_str(), "stelleri", boolean_t{0}, -1)
                      : zfs_release(handle.get(), short_name.c_str(), "stelleri", boolean_t{0});
  if (rc != 0) {
    // Already held / not held is the desired end state.
    const int err = libzfs_errno(zfs.get());
    if (err == EZFS_EXISTS || err == EZFS_NOENT) return {};
    return std::unexpected(zfs_error(zfs.get(), hold ? "hold" : "release", snapshot));
  }
  return {};
}

VoidResult create_snapshot(const std::string& snapshot, bool recursive, bool hold) {
  if (!snapshot.contains('@')) {
    return fail(ErrorCode::invalid_argument, std::format("'{}' is not a snapshot", snapshot));
  }
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  if (!zfs_dataset_exists(zfs.get(), snapshot.c_str(), ZFS_TYPE_SNAPSHOT)) {
    if (zfs_snapshot(zfs.get(), snapshot.c_str(), recursive ? boolean_t{1} : boolean_t{0}, nullptr) != 0) {
      return std::unexpected(zfs_error(zfs.get(), "snapshot", snapshot));
    }
  }
  if (hold) return set_snapshot_hold(snapshot, true);
  return {};
}

VoidResult rollback_dataset(const std::string& dataset, const std::string& snapshot) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  ZfsDataset ds(zfs_open(zfs.get(), dataset.c_str(), ZFS_TYPE_DATASET));
  if (!ds.valid()) return std::unexpected(zfs_error(zfs.get(), "open", dataset));
  ZfsDataset snap(zfs_open(zfs.get(), snapshot.c_str(), ZFS_TYPE_SNAPSHOT));
  if (!snap.valid()) return std::unexpected(zfs_error(zfs.get(), "open", snapshot));
  if (zfs_rollback(ds.get(), snap.get(), boolean_t{0}) != 0) {
    return std::unexpected(zfs_error(zfs.get(), "rollback", dataset));
  }
  return {};
}

VoidResult set_dataset_properties(
    const std::string& dataset,
    const std::map<std::string, std::string, std::less<>>& properties) {
  if (properties.empty()) return {};
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  ZfsDataset handle(zfs_open(zfs.get(), dataset.c_str(), ZFS_TYPE_DATASET));
  if (!handle.valid()) return std::unexpected(zfs_error(zfs.get(), "open", dataset));
  for (const auto& [key, value] : properties) {
    if (zfs_prop_set(handle.get(), key.c_str(), value.c_str()) != 0) {
      return std::unexpected(zfs_error(zfs.get(), std::format("set {}={} on", key, value), dataset));
    }
  }
  return {};
}

VoidResult create_volume(const std::string& dataset, std::uint64_t volsize_mib) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  if (zfs_dataset_exists(zfs.get(), dataset.c_str(), ZFS_TYPE_VOLUME)) return {};
  NvList props;
  if (volsize_mib > 0) {
    fnvlist_add_uint64(props.list, "volsize", volsize_mib * 1024 * 1024);
  }
  if (zfs_create(zfs.get(), dataset.c_str(), ZFS_TYPE_VOLUME, props.list) != 0) {
    return std::unexpected(zfs_error(zfs.get(), "create volume", dataset));
  }
  return {};
}

VoidResult scrub_pool(const std::string& pool) {
  ZfsHandle zfs;
  if (auto ready = require_zfs(zfs); !ready) return ready;
  PoolHandle handle(zpool_open_canfail(zfs.get(), pool.c_str()));
  if (!handle.handle) {
    return fail(ErrorCode::not_found, std::format("pool '{}' is not imported", pool));
  }
  if (zpool_scan(handle.handle, POOL_SCAN_SCRUB, POOL_SCRUB_NORMAL) != 0) {
    return std::unexpected(zfs_error(zfs.get(), "scrub pool", pool));
  }
  return {};
}
#else
namespace {
[[nodiscard]] VoidResult zfs_unsupported() {
  return fail(ErrorCode::not_supported, "ZFS units require FreeBSD");
}
} // namespace
Result<bool> pool_exists(const std::string&) { return std::unexpected(zfs_unsupported().error()); }
Result<bool> dataset_exists(const std::string&) { return std::unexpected(zfs_unsupported().error()); }
VoidResult create_pool(const std::string&, const std::vector<VdevSpec>&, const std::string&) { return zfs_unsupported(); }
VoidResult destroy_pool(const std::string&) { return zfs_unsupported(); }
VoidResult export_pool(const std::string&) { return zfs_unsupported(); }
VoidResult destroy_dataset(const std::string&) { return zfs_unsupported(); }
VoidResult create_snapshot(const std::string&, bool, bool) { return zfs_unsupported(); }
VoidResult set_snapshot_hold(const std::string&, bool) { return zfs_unsupported(); }
VoidResult rollback_dataset(const std::string&, const std::string&) { return zfs_unsupported(); }
VoidResult set_dataset_properties(const std::string&, const std::map<std::string, std::string, std::less<>>&) { return zfs_unsupported(); }
VoidResult scrub_pool(const std::string&) { return zfs_unsupported(); }
VoidResult create_volume(const std::string&, std::uint64_t) { return zfs_unsupported(); }
#endif

} // namespace sparv
