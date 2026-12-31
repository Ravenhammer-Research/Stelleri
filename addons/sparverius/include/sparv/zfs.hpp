#pragma once

#include <string>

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

} // namespace sparv
