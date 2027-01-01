#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "sparv/error.hpp"
#include "sparv/unit.hpp"

namespace sparv {

// A ZFS dataset described by the [Dataset] unit section.
struct DatasetSpec {
  std::string dataset;
  bool create{false};
  bool mount{true};
};

[[nodiscard]] Result<DatasetSpec> dataset_spec_from_unit(const Unit& unit);

// True when the dataset is currently mounted.
[[nodiscard]] Result<bool> dataset_mounted(const std::string& dataset);

// Creates the dataset when Create=yes and it does not exist yet, then mounts
// it when Mount=yes and it is not mounted. Requires root.
[[nodiscard]] VoidResult ensure_dataset(const DatasetSpec& spec);

// Unmounts the dataset when it is mounted. Requires root.
[[nodiscard]] VoidResult unmount_dataset(const DatasetSpec& spec);



// One top-level vdev in a pool creation layout (stelleri-zfs vdev list).
struct VdevSpec {
  std::string type; // stripe|mirror|raidz1|raidz2|raidz3|log|cache|spare
  std::vector<std::string> devices;
};

[[nodiscard]] Result<bool> pool_exists(const std::string& pool);
[[nodiscard]] Result<bool> dataset_exists(const std::string& dataset);
// create=true + absent: build the pool from the vdev layout via
// zpool_create (never the zpool command). Existing pool is a no-op.
[[nodiscard]] VoidResult create_pool(const std::string& pool,
                                     const std::vector<VdevSpec>& vdevs,
                                     const std::string& altroot = {});
// Destroys pool and all data. Only on explicit destroy=true.
[[nodiscard]] VoidResult destroy_pool(const std::string& pool);
[[nodiscard]] VoidResult export_pool(const std::string& pool);
// Dataset or snapshot (name contains '@'); held snapshot refuses.
[[nodiscard]] VoidResult destroy_dataset(const std::string& dataset);
[[nodiscard]] VoidResult create_snapshot(const std::string& snapshot, bool recursive,
                                         bool hold);
[[nodiscard]] VoidResult set_snapshot_hold(const std::string& snapshot, bool hold);
[[nodiscard]] VoidResult rollback_dataset(const std::string& dataset,
                                          const std::string& snapshot);
[[nodiscard]] VoidResult set_dataset_properties(
    const std::string& dataset,
    const std::map<std::string, std::string, std::less<>>& properties);
[[nodiscard]] VoidResult scrub_pool(const std::string& pool);
[[nodiscard]] VoidResult create_volume(const std::string& dataset, std::uint64_t volsize_mib);

} // namespace sparv
