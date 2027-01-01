#include "kernel/Hardware.hpp"

#include "kernel/Interface.hpp"

#include <devinfo.h>
#include <sys/sysctl.h>
#include <sys/types.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <format>
#include <iterator>
#include <set>
#include <utility>

namespace stelleri::kernel {
  namespace {

    std::optional<std::string> sysctlString(const char* name)
    {
      std::size_t length = 0;
      if (::sysctlbyname(name, nullptr, &length, nullptr, 0) < 0 ||
        length == 0) {
        return std::nullopt;
      }
      std::string value(length, '\0');
      if (::sysctlbyname(name, value.data(), &length, nullptr, 0) < 0) {
        return std::nullopt;
      }
      value.resize(length);
      while (!value.empty() && value.back() == '\0') {
        value.pop_back();
      }
      if (value.empty()) {
        return std::nullopt;
      }
      return value;
    }

    std::optional<int> sysctlInt(const char* name)
    {
      int value = 0;
      std::size_t length = sizeof(value);
      if (::sysctlbyname(name, &value, &length, nullptr, 0) < 0 ||
        length != sizeof(value)) {
        return std::nullopt;
      }
      return value;
    }

    std::optional<std::uint64_t> sysctlUint64(const char* name)
    {
      // hw.physmem is a long: 8 bytes on 64-bit, 4 on 32-bit. Accept the
      // width the kernel reports instead of assuming one.
      std::uint64_t value = 0;
      std::size_t length = sizeof(value);
      if (::sysctlbyname(name, &value, &length, nullptr, 0) < 0) {
        return std::nullopt;
      }
      if (length == sizeof(std::uint32_t)) {
        return static_cast<std::uint32_t>(value);
      }
      if (length != sizeof(value)) {
        return std::nullopt;
      }
      return value;
    }

    /// RAII libdevinfo snapshot. devinfo_init() takes a coherent copy of
    /// the kernel device/resource tables; every pointer it hands out is
    /// invalidated by devinfo_free(), so devices are copied into
    /// DeviceInfo strings while the snapshot lives. The library keeps
    /// global state, so snapshots must not overlap: this wrapper is
    /// move-only and readHardwareFacts() holds exactly one at a time.
    class DevinfoSnapshot {
    public:
      static Result<DevinfoSnapshot> open()
      {
        if (::devinfo_init() != 0) {
          const int code = errno;
          return fail(
            std::format("devinfo_init: {}", std::strerror(code)), code);
        }
        return DevinfoSnapshot{};
      }

      DevinfoSnapshot(DevinfoSnapshot&& other) noexcept
        : m_active(std::exchange(other.m_active, false))
      {
      }
      DevinfoSnapshot& operator=(DevinfoSnapshot&&) = delete;
      DevinfoSnapshot(const DevinfoSnapshot&) = delete;
      DevinfoSnapshot& operator=(const DevinfoSnapshot&) = delete;

      ~DevinfoSnapshot()
      {
        if (m_active) {
          ::devinfo_free();
        }
      }

      std::vector<DeviceInfo> devices() const
      {
        std::vector<DeviceInfo> result;
        if (auto* root = ::devinfo_handle_to_device(DEVINFO_ROOT_DEVICE)) {
          Walk walk{result, {}};
          walkChildren(root, walk);
        }
        return result;
      }

    private:
      DevinfoSnapshot() = default;

      struct Walk {
        std::vector<DeviceInfo>& devices;
        std::set<devinfo_handle_t> visited;
      };

      static std::string text(const char* value)
      {
        return value != nullptr ? value : "";
      }

      static int collectChild(struct devinfo_dev* child, void* arg)
      {
        auto& walk = *static_cast<Walk*>(arg);
        // The kernel tree should be acyclic; the visited set keeps a
        // corrupt snapshot from recursing forever.
        if (!walk.visited.insert(child->dd_handle).second) {
          return 0;
        }
        DeviceInfo info;
        info.name = text(child->dd_name);
        info.driverName = text(child->dd_drivername);
        info.description = text(child->dd_desc);
        if (auto* parent = ::devinfo_handle_to_device(child->dd_parent)) {
          info.parentName = text(parent->dd_name);
        }
        walk.devices.push_back(std::move(info));
        walkChildren(child, walk);
        return 0;
      }

      static void walkChildren(struct devinfo_dev* parent, Walk& walk)
      {
        ::devinfo_foreach_device_child(parent, &collectChild, &walk);
      }

      bool m_active = true;
    };

    bool endsWithNumber(const std::string& name, std::size_t& digitsBegin)
    {
      digitsBegin = name.size();
      while (digitsBegin > 0 && name[digitsBegin - 1] >= '0' &&
        name[digitsBegin - 1] <= '9') {
        --digitsBegin;
      }
      return digitsBegin < name.size();
    }

    /// Order cpu2 before cpu10: compare the non-numeric prefix, then the
    /// numeric suffix by value. Names without a suffix sort plainly.
    bool naturalLess(const std::string& a, const std::string& b)
    {
      std::size_t aDigits = 0;
      std::size_t bDigits = 0;
      const bool aNumbered = endsWithNumber(a, aDigits);
      const bool bNumbered = endsWithNumber(b, bDigits);
      if (aNumbered && bNumbered &&
        a.compare(0, aDigits, b, 0, bDigits) == 0) {
        const auto aValue = std::stoull(a.substr(aDigits));
        const auto bValue = std::stoull(b.substr(bDigits));
        if (aValue != bValue) {
          return aValue < bValue;
        }
      }
      return a < b;
    }

  } // namespace

  std::vector<HardwareComponent> assembleHardwareInventory(
    const HardwareFacts& facts)
  {
    std::vector<HardwareComponent> components;

    HardwareComponent chassis;
    chassis.name = "chassis";
    chassis.hardwareClass = HardwareClass::Chassis;
    components.push_back(chassis);

    // CPUs: devinfo devices first, hw.ncpu synthesis only as fallback.
    std::vector<HardwareComponent> cpus;
    for (const auto& device : facts.devices) {
      if (device.driverName != "cpu" || device.name.empty()) {
        continue;
      }
      HardwareComponent cpu;
      cpu.name = device.name;
      cpu.hardwareClass = HardwareClass::Cpu;
      if (!device.description.empty()) {
        cpu.description = device.description;
      } else {
        cpu.description = facts.cpuModel;
      }
      cpus.push_back(std::move(cpu));
    }
    if (cpus.empty() && facts.cpuCount && *facts.cpuCount > 0) {
      for (int i = 0; i < *facts.cpuCount; ++i) {
        HardwareComponent cpu;
        cpu.name = std::format("cpu{}", i);
        cpu.hardwareClass = HardwareClass::Cpu;
        cpu.description = facts.cpuModel;
        cpus.push_back(std::move(cpu));
      }
    }
    std::sort(cpus.begin(), cpus.end(),
      [](const HardwareComponent& a, const HardwareComponent& b) {
        return naturalLess(a.name, b.name);
      });
    cpus.erase(std::unique(cpus.begin(), cpus.end(),
                 [](const HardwareComponent& a, const HardwareComponent& b) {
                   return a.name == b.name;
                 }),
      cpus.end());

    std::vector<HardwareComponent> rest;
    if (facts.physicalMemoryBytes) {
      HardwareComponent memory;
      memory.name = "memory";
      memory.hardwareClass = HardwareClass::Memory;
      memory.description =
        std::format("{} bytes of physical memory", *facts.physicalMemoryBytes);
      rest.push_back(std::move(memory));
    }

    // Network ports: a devinfo device that is also an interface.
    const std::set<std::string> interfaces(
      facts.interfaceNames.begin(), facts.interfaceNames.end());
    std::vector<HardwareComponent> ports;
    for (const auto& device : facts.devices) {
      if (device.name.empty() || !interfaces.contains(device.name)) {
        continue;
      }
      HardwareComponent port;
      port.name = device.name;
      port.hardwareClass = HardwareClass::NetworkPort;
      if (!device.description.empty()) {
        port.description = device.description;
      }
      ports.push_back(std::move(port));
    }
    std::sort(ports.begin(), ports.end(),
      [](const HardwareComponent& a, const HardwareComponent& b) {
        return naturalLess(a.name, b.name);
      });
    ports.erase(std::unique(ports.begin(), ports.end(),
                  [](const HardwareComponent& a, const HardwareComponent& b) {
                    return a.name == b.name;
                  }),
      ports.end());

    rest.insert(rest.end(), std::make_move_iterator(cpus.begin()),
      std::make_move_iterator(cpus.end()));
    rest.insert(rest.end(), std::make_move_iterator(ports.begin()),
      std::make_move_iterator(ports.end()));

    // Parent and sibling position. The device-tree parent (a bus such
    // as pci0 or acpi0) is not itself a reported component, so every
    // component is contained directly by the chassis; parent-rel-pos
    // counts within each class, per RFC 8348.
    std::set<std::string> seen{components.front().name};
    int cpuPos = 0;
    int memoryPos = 0;
    int portPos = 0;
    for (auto& component : rest) {
      if (!seen.insert(component.name).second) {
        continue; // e.g. an interface literally named "memory"
      }
      component.parent = "chassis";
      switch (component.hardwareClass) {
        case HardwareClass::Cpu: component.parentRelPos = cpuPos++; break;
        case HardwareClass::Memory:
          component.parentRelPos = memoryPos++;
          break;
        case HardwareClass::NetworkPort:
          component.parentRelPos = portPos++;
          break;
        case HardwareClass::Chassis: break;
      }
      components.front().containsChild.push_back(component.name);
      components.push_back(std::move(component));
    }
    return components;
  }

  Result<HardwareFacts> readHardwareFacts()
  {
    HardwareFacts facts;
    // A failed snapshot is not fatal: sysctls still yield chassis,
    // CPUs and memory. Ports need device descriptions to prove they
    // are physical, so they are simply absent then.
    if (auto snapshot = DevinfoSnapshot::open()) {
      facts.devices = snapshot->devices();
    }
    if (auto interfaces = Interface::list()) {
      facts.interfaceNames.reserve(interfaces->size());
      for (const auto& interface : *interfaces) {
        facts.interfaceNames.push_back(interface.name);
      }
    }
    facts.cpuCount = sysctlInt("hw.ncpu");
    facts.cpuModel = sysctlString("hw.model");
    facts.physicalMemoryBytes = sysctlUint64("hw.physmem");
    return facts;
  }

  Result<std::vector<HardwareComponent>> hardwareInventory()
  {
    auto facts = readHardwareFacts();
    if (!facts) {
      return std::unexpected(facts.error());
    }
    return assembleHardwareInventory(*facts);
  }

} // namespace stelleri::kernel
