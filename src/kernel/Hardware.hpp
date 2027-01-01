#pragma once

#include "core/Error.hpp"

#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::kernel {

  /// Hardware component kinds stelleri can actually derive from FreeBSD.
  /// The plugin maps these to iana-hardware identities; this header stays
  /// free of YANG knowledge. iana-hardware has no memory or NIC identity:
  /// memory is a module and a network interface device is a port there.
  enum class HardwareClass {
    Chassis,
    Cpu,
    Memory,
    NetworkPort,
  };

  /// One detected hardware component. Only fields FreeBSD reports are
  /// filled; there is no manufacturer, model, serial number or revision
  /// here because neither devinfo(3) nor the hw.* sysctls provide them
  /// (SMBIOS data would, via the loader kenv, but that is a different
  /// source and is not read).
  struct HardwareComponent {
    std::string name; // "chassis", "cpu0", "memory", "em0", ...
    HardwareClass hardwareClass = HardwareClass::Chassis;
    std::optional<std::string> description;
    std::optional<std::string>
      parent; // component name, "chassis" for all but itself
    std::optional<std::int32_t>
      parentRelPos; // index among same-class siblings
    std::vector<std::string> containsChild; // chassis only

    bool operator==(const HardwareComponent&) const = default;
  };

  /// One entry of the kernel device tree, as reported by libdevinfo.
  struct DeviceInfo {
    std::string name; // dd_name, e.g. "cpu0", "em0"
    std::string driverName; // dd_drivername, e.g. "cpu", "em"
    std::string description; // dd_desc, may be empty
    std::string parentName; // dd_parent's dd_name, may be empty

    bool operator==(const DeviceInfo&) const = default;
  };

  /// Everything the inventory assembly needs, gathered from the host.
  /// Each source degrades independently: a failed devinfo snapshot leaves
  /// `devices` empty (CPUs and memory still come from sysctls, network
  /// ports lose their descriptions), a missing sysctl leaves its field
  /// empty. Nothing is invented to fill a gap.
  struct HardwareFacts {
    std::vector<DeviceInfo> devices;
    std::vector<std::string> interfaceNames;
    std::optional<int> cpuCount; // hw.ncpu
    std::optional<std::string> cpuModel; // hw.model
    std::optional<std::uint64_t> physicalMemoryBytes; // hw.physmem
  };

  /// Pure assembly of the component list from gathered facts, kept
  /// separate from the host calls so it can be unit tested:
  /// - one chassis component, parent of everything else;
  /// - one cpu component per devinfo "cpu" driver device, or hw.ncpu
  ///   synthesized cpu0..cpuN-1 entries when devinfo has none, described
  ///   by the device description or hw.model;
  /// - one memory component when hw.physmem is known, described by its
  ///   exact byte size (FreeBSD does not report DIMM layout here);
  /// - one network-port component per devinfo device whose name is also
  ///   a network interface (cloned interfaces such as vlan/epair have no
  ///   device and are not hardware), described by the device description.
  ///   When devinfo is unavailable no ports are reported at all: an
  ///   interface name alone does not prove a physical port exists.
  std::vector<HardwareComponent> assembleHardwareInventory(
    const HardwareFacts& facts);

  /// Gather facts from the host: libdevinfo device tree (RAII snapshot,
  /// no shelling out to devinfo(8)), hw.* sysctls and the interface list.
  Result<HardwareFacts> readHardwareFacts();

  /// Detected hardware inventory of this host.
  Result<std::vector<HardwareComponent>> hardwareInventory();

} // namespace stelleri::kernel
