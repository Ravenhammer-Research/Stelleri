#pragma once

#include <string>
#include <vector>

#include "sparv/error.hpp"
#include "sparv/unit.hpp"

namespace sparv {

// A bhyve VM described by the [VM] unit section.
struct VmDisk {
  std::string path; // image, device, or /dev/zvol/<dataset>
  bool readonly{false};
  bool boot{false};
};

struct VmNetwork {
  std::string model{"virtio-net"}; // virtio-net|e1000
  std::string host_interface;      // tap/epair end
  std::string mac_address;
};

struct VmSpec {
  std::string name;
  std::string memory{"512M"};
  unsigned vcpus{1};
  std::string disk; // legacy single Disk=; merged into disks
  std::vector<VmDisk> disks;
  std::vector<VmNetwork> networks;
  std::vector<std::string> passthrough; // PCI BDFs
  std::string firmware;
  std::string console;
  std::string framebuffer; // e.g. tcp=127.0.0.1:5900,w=1024,h=768
  std::string uuid;
  std::string bhyve{"/usr/sbin/bhyve"};
  std::string bhyvectl{"/usr/sbin/bhyvectl"};
};

[[nodiscard]] Result<VmSpec> vm_spec_from_unit(const Unit& unit);

// The bhyve(8) command line for a VM.
[[nodiscard]] Result<std::vector<std::string>> bhyve_argv(const VmSpec& spec);

// bhyvectl(8) invocation that destroys the VM after bhyve exits.
[[nodiscard]] Result<std::vector<std::string>> bhyvectl_destroy_argv(const VmSpec& spec);

} // namespace sparv
