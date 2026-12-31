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

} // namespace sparv
