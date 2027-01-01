#include "sparv/vm.hpp"

#include <algorithm>
#include <charconv>
#include <map>
#include <format>
#include <string_view>

namespace sparv {
namespace {

[[nodiscard]] std::string default_vm_name(std::string_view unit_name) {
  std::string name(unit_name);
  constexpr std::string_view suffix = ".vm";
  if (name.ends_with(suffix)) {
    name.resize(name.size() - suffix.size());
  }
  return name;
}

[[nodiscard]] Result<unsigned> parse_vcpus(std::string_view value) {
  unsigned count = 0;
  const auto [pointer, error] = std::from_chars(value.data(), value.data() + value.size(), count);
  if (error != std::errc{} || pointer != value.data() + value.size() || count == 0 || count > 255) {
    return fail(ErrorCode::parse_error,
                std::format("invalid VCPUs value '{}' (expected 1..255)", value));
  }
  return count;
}

} // namespace

Result<VmSpec> vm_spec_from_unit(const Unit& unit) {
  VmSpec spec;
  spec.name = default_vm_name(unit.name);

  const auto lookup = [&unit](std::string_view key) -> const std::string* {
    const auto it = unit.vm.find(key);
    return it == unit.vm.end() ? nullptr : &it->second;
  };

  if (const auto* name = lookup("Name"); name != nullptr) {
    spec.name = *name;
  }
  if (const auto* memory = lookup("Memory"); memory != nullptr) {
    spec.memory = *memory;
  }
  if (const auto* vcpus = lookup("VCPUs"); vcpus != nullptr) {
    auto count = parse_vcpus(*vcpus);
    if (!count) {
      return std::unexpected(count.error());
    }
    spec.vcpus = *count;
  }
  if (const auto* disk = lookup("Disk"); disk != nullptr) {
    spec.disk = *disk;
  }
  if (const auto* firmware = lookup("Firmware"); firmware != nullptr) {
    spec.firmware = *firmware;
  }
  if (const auto* console = lookup("Console"); console != nullptr) {
    spec.console = *console;
  }
  if (const auto* bhyve = lookup("BhyvePath"); bhyve != nullptr) {
    spec.bhyve = *bhyve;
  }
  if (const auto* bhyvectl = lookup("BhyvectlPath"); bhyvectl != nullptr) {
    spec.bhyvectl = *bhyvectl;
  }
  if (const auto* fb = lookup("Framebuffer"); fb != nullptr) spec.framebuffer = *fb;
  if (const auto* uuid = lookup("Uuid"); uuid != nullptr) spec.uuid = *uuid;
  // Disk.<i>.* / Network.<i>.* / Passthrough.<i> from ENSURE flattening.
  std::map<unsigned, VmDisk> disks;
  std::map<unsigned, VmNetwork> networks;
  std::map<unsigned, std::string> passthrough;
  const auto indexed = [](std::string_view key, std::string_view prefix, unsigned& index,
                          std::string_view& leaf) {
    if (!key.starts_with(prefix)) return false;
    const std::string_view rest = key.substr(prefix.size());
    const std::size_t dot = rest.find('.');
    const std::string_view number = dot == std::string_view::npos ? rest : rest.substr(0, dot);
    unsigned value = 0;
    const auto [ptr, err] = std::from_chars(number.data(), number.data() + number.size(), value);
    if (err != std::errc{} || ptr != number.data() + number.size()) return false;
    index = value;
    leaf = dot == std::string_view::npos ? std::string_view{} : rest.substr(dot + 1);
    return true;
  };
  for (const auto& [key, value] : unit.vm) {
    unsigned index = 0;
    std::string_view leaf;
    if (indexed(key, "Disk.", index, leaf)) {
      auto& disk = disks[index];
      if (leaf == "path") disk.path = value;
      else if (leaf == "readonly") disk.readonly = value == "true" || value == "1";
      else if (leaf == "boot") disk.boot = value == "true" || value == "1";
      else return fail(ErrorCode::invalid_argument,
                       std::format("'{}': unknown disk key '{}'", unit.name, key));
    } else if (indexed(key, "Network.", index, leaf)) {
      auto& net = networks[index];
      if (leaf == "model") net.model = value;
      else if (leaf == "host-interface") net.host_interface = value;
      else if (leaf == "mac-address") net.mac_address = value;
      else return fail(ErrorCode::invalid_argument,
                       std::format("'{}': unknown network key '{}'", unit.name, key));
    } else if (indexed(key, "Passthrough.", index, leaf)) {
      passthrough[index] = value;
    }
  }
  for (auto& [index, disk] : disks) {
    if (disk.path.empty()) {
      return fail(ErrorCode::invalid_argument,
                  std::format("'{}': Disk.{} has no path", unit.name, index));
    }
    spec.disks.push_back(std::move(disk));
  }
  for (auto& [index, net] : networks) {
    if (net.host_interface.empty()) {
      return fail(ErrorCode::invalid_argument,
                  std::format("'{}': Network.{} has no host-interface", unit.name, index));
    }
    if (net.model != "virtio-net" && net.model != "e1000") {
      return fail(ErrorCode::invalid_argument,
                  std::format("'{}': unknown network model '{}'", unit.name, net.model));
    }
    spec.networks.push_back(std::move(net));
  }
  for (auto& [index, bdf] : passthrough) spec.passthrough.push_back(bdf);
  if (!spec.disk.empty() &&
      std::none_of(spec.disks.begin(), spec.disks.end(),
                   [&](const VmDisk& d) { return d.path == spec.disk; })) {
    spec.disks.insert(spec.disks.begin(), VmDisk{spec.disk, false, false});
  }

  if (spec.name.empty()) {
    return fail(ErrorCode::invalid_argument, std::format("'{}': VM name is empty", unit.name));
  }
  if (spec.memory.empty()) {
    return fail(ErrorCode::invalid_argument, std::format("'{}': Memory= is empty", unit.name));
  }
  return spec;
}

Result<std::vector<std::string>> bhyve_argv(const VmSpec& spec) {
  if (spec.name.empty()) {
    return fail(ErrorCode::invalid_argument, "VM name is empty");
  }
  std::vector<std::string> argv{
      spec.bhyve, "-c", std::to_string(spec.vcpus), "-m", spec.memory,
      "-H",       "-s", "0:0,hostbridge",           "-s", "31,lpc",
  };
  std::vector<VmDisk> disks = spec.disks;
  if (disks.empty() && !spec.disk.empty()) disks.push_back(VmDisk{spec.disk, false, false});
  // Boot disk first so firmware sees it at the lowest slot.
  std::stable_partition(disks.begin(), disks.end(),
                        [](const VmDisk& d) { return d.boot; });
  unsigned slot = 3;
  for (const auto& disk : disks) {
    std::string device = std::format("{}:0,virtio-blk,{}", slot++, disk.path);
    if (disk.readonly) device += ",ro";
    argv.insert(argv.end(), {"-s", device});
  }
  for (const auto& net : spec.networks) {
    std::string device = std::format("{}:0,{},{}", slot++, net.model, net.host_interface);
    if (!net.mac_address.empty()) device += ",mac=" + net.mac_address;
    argv.insert(argv.end(), {"-s", device});
  }
  for (const auto& bdf : spec.passthrough) {
    argv.insert(argv.end(), {"-s", std::format("{}:0,passthru,{}", slot++, bdf)});
  }
  if (slot > 30) {
    return fail(ErrorCode::invalid_argument,
                std::format("VM '{}': too many PCI devices", spec.name));
  }
  if (!spec.framebuffer.empty()) {
    argv.insert(argv.end(), {"-s", "29:0,fbuf," + spec.framebuffer});
    argv.insert(argv.end(), {"-s", "30:0,xhci,tablet"});
  }
  if (!spec.uuid.empty()) {
    argv.insert(argv.end(), {"-U", spec.uuid});
  }
  if (!spec.console.empty()) {
    argv.insert(argv.end(), {"-l", "com1," + spec.console});
  }
  if (!spec.firmware.empty()) {
    argv.insert(argv.end(), {"-l", "bootrom," + spec.firmware});
  }
  argv.push_back(spec.name);
  return argv;
}

Result<std::vector<std::string>> bhyvectl_destroy_argv(const VmSpec& spec) {
  if (spec.name.empty()) {
    return fail(ErrorCode::invalid_argument, "VM name is empty");
  }
  return std::vector<std::string>{spec.bhyvectl, "--destroy", "--vm=" + spec.name};
}

} // namespace sparv
