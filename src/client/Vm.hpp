#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "client/DomainEdit.hpp"

namespace stelleri::client {

  using VmEdit = DomainFieldEdit;

  /// One configured bhyve guest plus supervisor state.
  struct VirtualMachine {
    std::string name;
    bool enabled{true};
    std::uint32_t cpus{0};
    std::uint64_t memoryMib{0};
    std::string supervisor;
    std::optional<std::uint32_t> pid;
    std::string consoleDevice;
    std::string error;
    std::vector<std::pair<std::string, std::string>> entries;
  };

} // namespace stelleri::client
