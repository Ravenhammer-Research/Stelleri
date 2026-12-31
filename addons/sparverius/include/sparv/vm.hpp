#pragma once

#include <string>
#include <vector>

#include "sparv/error.hpp"
#include "sparv/unit.hpp"

namespace sparv {

// A bhyve VM described by the [VM] unit section.
struct VmSpec {
  std::string name;
  std::string memory{"512M"};
  unsigned vcpus{1};
  std::string disk;
  std::string firmware;
  std::string console;
  std::string bhyve{"/usr/sbin/bhyve"};
  std::string bhyvectl{"/usr/sbin/bhyvectl"};
};

[[nodiscard]] Result<VmSpec> vm_spec_from_unit(const Unit& unit);

// The bhyve(8) command line for a VM.
[[nodiscard]] Result<std::vector<std::string>> bhyve_argv(const VmSpec& spec);

// bhyvectl(8) invocation that destroys the VM after bhyve exits.
[[nodiscard]] Result<std::vector<std::string>> bhyvectl_destroy_argv(const VmSpec& spec);

} // namespace sparv
