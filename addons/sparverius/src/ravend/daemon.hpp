#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <vector>

#include "sparv/log.hpp"
#include "sparv/raven.hpp"
#include "sparv/value.hpp"

namespace sparv::ravend {

struct Options {
  std::filesystem::path storage_dir{"/var/log/raven"};
  std::filesystem::path runtime_dir{"/var/run/raven"};
  // Datagram socket for native senders (default: <runtime>/log.sock).
  std::filesystem::path log_socket;
  // Classic syslog socket.
  std::filesystem::path syslog_socket{"/var/run/log"};
  // "host[:port]" targets forwarded over UDP (default port 514).
  std::vector<std::string> forward;
  std::uint64_t max_file_size{64 * 1024 * 1024};
  std::uint64_t max_total_size{1024ULL * 1024 * 1024};
  LogLevel log_level{LogLevel::info};
};

class Daemon {
public:
  Daemon(Options options, Logger logger);
  ~Daemon();

  Daemon(const Daemon&) = delete;
  Daemon& operator=(const Daemon&) = delete;

  [[nodiscard]] VoidResult initialize();
  [[nodiscard]] VoidResult run();

private:
  struct Client {
    std::string input;
    std::string output;
    bool write_enabled{false};
    bool close_after_write{false};
  };

  struct Forwarder {
    int fd{-1};
    struct sockaddr_storage address {};
    socklen_t length{0};
    std::string spec;
  };

  struct FileInfo {
    std::filesystem::path path;
    raven::FileHeader header;
    std::uint64_t size{0};
  };

  // Event loop.
  [[nodiscard]] VoidResult setup_event_loop();
  [[nodiscard]] bool set_event(int fd, std::int16_t filter, std::uint16_t flags);
  void handle_event(std::int16_t filter, std::uintptr_t ident, std::intptr_t data);
  void handle_signal(int signal_number);

  // Inputs.
  [[nodiscard]] VoidResult open_log_socket();
  [[nodiscard]] VoidResult open_syslog_socket();
  [[nodiscard]] VoidResult open_klog();
  void handle_datagram(int fd);
  void handle_klog();
  void collect(std::string_view text);

  // Forwarding.
  [[nodiscard]] VoidResult open_forwarders();
  void forward(const raven::Entry& entry);

  // Journal storage.
  [[nodiscard]] VoidResult open_journal();
  void scan_journal();
  [[nodiscard]] VoidResult create_active_file();
  void record(const raven::Entry& entry);
  void rotate();
  std::uint64_t vacuum(std::uint64_t max_total);
  [[nodiscard]] std::vector<std::array<std::uint8_t, 16>> boots() const;
  [[nodiscard]] Result<Value> query(const raven::Filter& filter, std::optional<int> boot_offset,
                                    std::size_t limit) const;
  [[nodiscard]] Value stats() const;

  // Control connection.
  void handle_accept();
  void handle_client_read(int fd);
  void flush_client(int fd);
  void close_client(int fd);
  [[nodiscard]] Result<Value> dispatch(std::string_view method, const Value& params,
                                      bool privileged);

  [[nodiscard]] std::uint64_t total_size() const;

  Options options_;
  Logger logger_;
  int kqueue_fd_{-1};
  int control_fd_{-1};
  int log_fd_{-1};
  int syslog_fd_{-1};
  int klog_fd_{-1};
  std::map<int, Client> clients_;
  std::vector<Forwarder> forwarders_;
  std::string klog_buffer_;

  std::vector<FileInfo> files_;
  raven::FileWriter writer_;
  std::array<std::uint8_t, 16> boot_id_{};
  std::array<std::uint8_t, 16> machine_id_{};
  std::string hostname_;

  std::uint64_t received_{0};
  std::uint64_t forwarded_{0};
  std::uint64_t dropped_{0};
  bool running_{true};
};

} // namespace sparv::ravend
