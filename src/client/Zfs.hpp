#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "client/DomainEdit.hpp"

namespace stelleri::client {

  using ZfsPoolEdit = DomainFieldEdit;

  struct ZfsDataset {
    std::string name;
    std::string type;
    std::string mountpoint;
    bool present{false};
    std::uint64_t usedBytes{0};
    std::uint64_t availableBytes{0};
    std::string error;
  };

  struct ZfsSnapshot {
    std::string name;
    bool present{false};
    std::string creation;
    std::uint64_t usedBytes{0};
    std::string error;
  };

  /// One configured ZFS pool plus supervisor state and its
  /// configured datasets/snapshots.
  struct ZfsPool {
    std::string name;
    bool enabled{true};
    std::string supervisor; // imported/exported/absent/failed/unavailable
    std::string health;
    std::uint64_t sizeBytes{0};
    std::uint64_t allocatedBytes{0};
    std::uint64_t freeBytes{0};
    std::string scrubState;
    std::string error;
    std::vector<ZfsDataset> datasets;
    std::vector<ZfsSnapshot> snapshots;
    std::vector<std::pair<std::string, std::string>> entries;
  };

} // namespace stelleri::client
