#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sparv {

enum class UnitKind {
  service,
  jail,
  vm,
  socket,
  timer,
  target,
  device,
  zfs,
  unknown,
};

[[nodiscard]] constexpr std::string_view to_string(UnitKind kind) noexcept {
  switch (kind) {
  case UnitKind::service:
    return "service";
  case UnitKind::jail:
    return "jail";
  case UnitKind::vm:
    return "vm";
  case UnitKind::socket:
    return "socket";
  case UnitKind::timer:
    return "timer";
  case UnitKind::target:
    return "target";
  case UnitKind::device:
    return "device";
  case UnitKind::zfs:
    return "zfs";
  case UnitKind::unknown:
    return "unknown";
  }
  return "unknown";
}

// Unit names end in a suffix that selects their kind, e.g. "nginx.service".
[[nodiscard]] UnitKind unit_kind_from_name(std::string_view name) noexcept;

enum class ServiceType {
  simple,
  oneshot,
  forking,
  notify,
  idle,
};

[[nodiscard]] constexpr std::string_view to_string(ServiceType type) noexcept {
  switch (type) {
  case ServiceType::simple:
    return "simple";
  case ServiceType::oneshot:
    return "oneshot";
  case ServiceType::forking:
    return "forking";
  case ServiceType::notify:
    return "notify";
  case ServiceType::idle:
    return "idle";
  }
  return "simple";
}

enum class RestartPolicy {
  no,
  on_failure,
  always,
};

[[nodiscard]] constexpr std::string_view to_string(RestartPolicy policy) noexcept {
  switch (policy) {
  case RestartPolicy::no:
    return "no";
  case RestartPolicy::on_failure:
    return "on-failure";
  case RestartPolicy::always:
    return "always";
  }
  return "no";
}

struct ServiceConfig {
  ServiceType type{ServiceType::simple};
  std::vector<std::string> exec_start;
  std::vector<std::string> exec_stop;
  std::string working_directory;
  std::string user;
  std::string group;
  // Jail unit to run in ("Jail=").
  std::string jail;

  // Additional environment variables merged over the daemon environment.
  std::map<std::string, std::string, std::less<>> environment;

  RestartPolicy restart{RestartPolicy::no};
  std::uint32_t restart_delay_ms{100};
  std::uint32_t timeout_start_ms{30'000};
  std::uint32_t timeout_stop_ms{10'000};
  std::string pid_file;
  bool remain_after_exit{false};
  // Root directory for the service (requires root).
  std::string chroot_directory;
  // Soft and hard RLIMIT_NOFILE, 0 means unchanged.
  std::uint64_t limit_nofile{0};
  // The service owns the console (e.g. a getty): the daemon stops printing
  // boot status lines once it has started.
  bool console{false};
};

struct InstallConfig {
  std::vector<std::string> wanted_by;
  std::vector<std::string> required_by;
};

struct SocketConfig {
  // Unix socket paths or "address:port" endpoints.
  std::vector<std::string> listen_stream;
  std::vector<std::string> listen_datagram;
  // Service to activate. Empty means the same basename with .service.
  std::string service;
  std::uint32_t socket_mode{0666};
};

struct TimerConfig {
  // Monotonic triggers, in milliseconds.
  std::optional<std::uint32_t> on_boot_ms;
  std::optional<std::uint32_t> on_active_ms;
  std::optional<std::uint32_t> on_unit_active_ms;
  // Unit to activate. Empty means the same basename with .service.
  std::string unit;
};

// A device unit driven by devd(8) events.
struct DeviceConfig {
  // "key=value" patterns matched against a devd event; all must match.
  std::vector<std::string> match;
  // Stop the units wanted by this device unit when the device detaches.
  bool stop_on_detach{false};
};

// A ZFS dataset unit.
struct DatasetConfig {
  // Dataset name, e.g. "zroot/usr/src".
  std::string dataset;
  // Create the dataset if it does not exist.
  bool create{false};
  // Mount the dataset while the unit is active.
  bool mount{true};
};

// One unit loaded from disk. Section-specific settings for jails and VMs are
// kept as raw key/value maps until their managers are implemented.
struct Unit {
  std::string name;
  UnitKind kind{UnitKind::unknown};
  std::string description;

  std::vector<std::string> requires_units;
  std::vector<std::string> wants;
  std::vector<std::string> after;
  std::vector<std::string> before;
  std::vector<std::string> conflicts;
  std::vector<std::string> part_of;

  ServiceConfig service;
  SocketConfig socket;
  TimerConfig timer;
  DeviceConfig device;
  DatasetConfig dataset;
  InstallConfig install;

  std::map<std::string, std::string, std::less<>> jail;
  std::map<std::string, std::string, std::less<>> vm;

  std::filesystem::path source;
};

} // namespace sparv
