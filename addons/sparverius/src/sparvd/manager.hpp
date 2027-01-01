#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <vector>

#include "sparv/config.hpp"
#include "sparv/device.hpp"
#include "sparv/ipc.hpp"
#include "sparv/log.hpp"
#include "sparv/text_protocol.hpp"
#include "sparv/value.hpp"

namespace sparv::daemon {

struct Options {
  std::filesystem::path config_dir;
  std::filesystem::path runtime_dir;
  std::filesystem::path log_dir;
  // devd(8) event socket that drives .device units.
  std::filesystem::path devd_socket{"/var/run/devd.seqpacket.pipe"};
  // When set, this target is started once the daemon is initialized.
  std::string target;
  // PID 1 mode: no subreaper setup, and shutdown powers off/reboots.
  bool pid1{false};
  std::vector<std::string> argv;
  LogLevel log_level{LogLevel::info};
};

enum class UnitState {
  inactive,
  activating,
  active,
  deactivating,
  failed,
};

[[nodiscard]] std::string_view to_string(UnitState state) noexcept;

enum class PowerAction {
  none,
  poweroff,
  reboot,
};

struct RuntimeUnit {
  Unit unit;
  UnitState state{UnitState::inactive};
  pid_t pid{-1};
  pid_t stop_pid{-1};
  int jid{-1};
  unsigned restarts{0};
  std::chrono::steady_clock::time_point state_since{std::chrono::steady_clock::now()};
  std::chrono::steady_clock::time_point restart_at{};
  bool restart_pending{false};
  bool stop_requested{false};
  bool timed_out{false};
  bool kill_sent{false};
  bool restart_after_stop{false};
  bool pid_polled{false};
  // Type=forking launcher exited; waiting for its PIDFile to appear.
  bool pid_file_pending{false};
  bool ready{false};
  bool start_timed_out{false};
  std::chrono::steady_clock::time_point timer_started{};
  std::chrono::steady_clock::time_point timer_next{};
  bool timer_armed{false};
  bool timer_boot_done{false};
  bool timer_active_done{false};
  std::string last_error;
  std::map<std::string, std::string, std::less<>> device_env;
};

class Manager {
public:
  Manager(Options options, Logger logger);
  ~Manager();

  Manager(const Manager&) = delete;
  Manager& operator=(const Manager&) = delete;

  [[nodiscard]] VoidResult initialize();
  [[nodiscard]] VoidResult run();

  [[nodiscard]] bool is_pid1() const noexcept { return pid1_; }
  [[nodiscard]] PowerAction power_action() const noexcept { return power_action_; }

private:
  // Configuration.
  [[nodiscard]] VoidResult load_config();
  [[nodiscard]] UnitMap unit_map() const;
  [[nodiscard]] RuntimeUnit* find_unit(std::string_view name);

  // Event loop.
  [[nodiscard]] VoidResult setup_event_loop();
  void handle_event(std::int16_t filter, std::uintptr_t ident, std::intptr_t data);
  void handle_signal(int signal_number);
  void handle_accept();
  void handle_client_read(int fd);
  void handle_worker_read(int fd);
  void watch_pid(pid_t pid, const std::string& unit_name);
  void handle_client_write(int fd);
  void handle_notify(int fd);
  void handle_proc_event(pid_t pid, int status);
  void handle_socket_event(int fd);
  void handle_devd_event();
  void update_device_units(const DevdEvent& event);
  void scan_devices();
  void do_reexec();
  [[nodiscard]] VoidResult connect_devd();
  // Prints "[  OK  ] ..." style boot progress to the console (PID 1 only,
  // until a Console=yes service takes the console over).
  void console_status(std::string_view message);
  void flush_client(int fd);
  void close_client(int fd);
  void tick();
  [[nodiscard]] bool set_event(int fd, std::int16_t filter, std::uint16_t flags);

  // Control methods.
  [[nodiscard]] Result<Value> dispatch(const ipc::Request& request, uid_t peer_uid);
  // SPARVERIUS text protocol on the same control socket (one line, then close).
  [[nodiscard]] std::string dispatch_text(const text_protocol::Request& request, uid_t peer_uid);
  [[nodiscard]] std::string dispatch_text_v2(const text_protocol::Request& request);
  [[nodiscard]] Result<Value> handle_start(std::string_view name);
  [[nodiscard]] Result<Value> handle_stop(std::string_view name);
  [[nodiscard]] Result<Value> handle_restart(std::string_view name);
  [[nodiscard]] Result<Value> handle_reload();
  [[nodiscard]] Result<Value> handle_validate(const Value& params);
  [[nodiscard]] Result<Value> handle_enable(std::string_view name, bool enable);
  [[nodiscard]] Value handle_list_units() const;
  [[nodiscard]] Result<Value> handle_get_unit(std::string_view name) const;
  [[nodiscard]] Value unit_state_value(const RuntimeUnit& unit) const;

  // Supervision.
  [[nodiscard]] Result<std::vector<std::string>> start_units(std::string_view root);
  [[nodiscard]] Result<std::vector<std::string>> stop_units(std::string_view root);
  [[nodiscard]] VoidResult start_single(RuntimeUnit& unit);
  void stop_single(RuntimeUnit& unit);
  [[nodiscard]] VoidResult start_socket(RuntimeUnit& unit);
  void stop_socket(RuntimeUnit& unit);
  [[nodiscard]] VoidResult start_jail(RuntimeUnit& unit);
  void stop_jail(RuntimeUnit& unit);
  [[nodiscard]] VoidResult start_vm(RuntimeUnit& unit);
  void stop_vm(RuntimeUnit& unit);
  [[nodiscard]] VoidResult start_zfs(RuntimeUnit& unit);
  void stop_zfs(RuntimeUnit& unit);
  [[nodiscard]] Result<pid_t> spawn_vm_destroy(RuntimeUnit& unit);
  [[nodiscard]] VoidResult start_timer(RuntimeUnit& unit);
  void stop_timer(RuntimeUnit& unit);
  void arm_timer(RuntimeUnit& unit);
  void handle_timer_elapsed(RuntimeUnit& unit);
  [[nodiscard]] std::string unit_for_timer(const RuntimeUnit& timer_unit) const;
  [[nodiscard]] std::string service_for_socket(const RuntimeUnit& socket_unit) const;
  [[nodiscard]] std::vector<int> sockets_for_service(std::string_view service_name) const;
  void reap_children();
  void on_child_exit(RuntimeUnit& unit, int status);
  void on_process_exit(RuntimeUnit& unit, int status, bool exited_ok);
  void on_stop_command_exit(RuntimeUnit& unit, int status);
  void apply_restart_policy(RuntimeUnit& unit, int status, bool exited_ok);
  void signal_main(RuntimeUnit& unit, int signal_number);
  void schedule_restart(RuntimeUnit& unit);
  void begin_shutdown();
  void finish_shutdown();
  [[nodiscard]] bool has_live_children() const;
  [[nodiscard]] Result<std::filesystem::path> ensure_notify_socket(const RuntimeUnit& unit);
  [[nodiscard]] Result<pid_t> adopt_pid_file(RuntimeUnit& unit);

  Options options_;
  Logger logger_;
  int kqueue_fd_{-1};
  int listen_fd_{-1};
  // devd(8) event socket, -1 while disconnected.
  int devd_fd_{-1};
  std::chrono::steady_clock::time_point devd_retry_at_{};
  std::filesystem::path socket_path_;
  std::filesystem::path pid_path_;
  bool running_{true};
  bool shutdown_requested_{false};
  bool reexec_requested_{false};
  bool shutting_down_{false};
  bool pid1_{false};
  // A Console=yes service (getty) owns the console: stop printing status.
  bool console_owned_{false};
  PowerAction power_action_{PowerAction::none};
  std::chrono::steady_clock::time_point boot_time_{std::chrono::steady_clock::now()};
  std::chrono::steady_clock::time_point shutdown_deadline_{};
  std::chrono::steady_clock::time_point shutdown_hard_deadline_{};

  std::map<std::string, RuntimeUnit, std::less<>> units_;
  std::map<pid_t, std::string> pid_to_unit_;
  std::map<pid_t, std::string> tracked_pids_;
  // Listening socket fd -> owning socket unit.
  std::map<int, std::string> listen_fds_;

  struct NotifySocket {
    std::string unit;
    std::filesystem::path path;
  };
  std::map<int, NotifySocket> notify_sockets_;

  struct Client {
    int fd{-1};
    uid_t uid{0};
    gid_t gid{0};
    std::string input;
    std::string output;
    bool write_enabled{false};
    bool close_after_write{false};
  };
  std::map<int, Client> clients_;

  // ENSURE/REMOVE worker children: blocking kernel work (pool import,
  // jail create, dataset destroy) must not stall PID 1's event loop.
  struct Worker {
    int client_fd{-1};
    pid_t pid{-1};
    std::string unit_name;
    text_protocol::Request request;
    std::string buffer;
  };
  std::map<int, Worker> workers_; // pipe read fd -> worker
  // Parent-side adopt pass after a worker completes: record the
  // unit definitions/state the worker produced, no kernel work.
  bool adopt_mode_{false};
  struct AdoptState {
    UnitState state{UnitState::inactive};
    pid_t pid{-1};
    int jid{-1};
    std::string error;
  };
  std::map<std::string, AdoptState, std::less<>> adopt_states_;
};

} // namespace sparv::daemon
