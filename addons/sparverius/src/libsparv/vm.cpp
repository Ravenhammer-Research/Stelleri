#include "sparv/vm.hpp"

#include <charconv>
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
  if (!spec.disk.empty()) {
    argv.insert(argv.end(), {"-s", "3:0,virtio-blk," + spec.disk});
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
