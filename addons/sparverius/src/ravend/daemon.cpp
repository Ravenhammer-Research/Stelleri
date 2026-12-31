#include "daemon.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <format>
#include <fstream>
#include <netdb.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#include "sparv/ipc.hpp"
#include "sparv/platform.hpp"
#include "sparv/process.hpp"
#include "sparv/version.hpp"

namespace sparv::ravend {
namespace {

constexpr std::uint64_t usec_per_second = 1'000'000;
constexpr std::size_t max_datagram = 64 * 1024;
constexpr std::size_t max_query_entries = 1000;
constexpr std::size_t max_query_bytes = 512 * 1024;

[[nodiscard]] std::uint64_t realtime_usec() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(now).count());
}

[[nodiscard]] std::uint64_t monotonic_usec() {
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(now).count());
}

// Real time at which the machine booted, used to decide whether a stored boot
// id still belongs to this boot.
[[nodiscard]] std::uint64_t boot_realtime_seconds() {
  struct timespec uptime{};
  if (::clock_gettime(CLOCK_UPTIME, &uptime) != 0) {
    return 0;
  }
  const auto up = static_cast<std::uint64_t>(uptime.tv_sec);
  return realtime_usec() / usec_per_second - up;
}

[[nodiscard]] std::array<std::uint8_t, 16> parse_hex_id(std::string_view text) {
  std::array<std::uint8_t, 16> id{};
  if (text.size() < 32) {
    return id;
  }
  const auto nibble = [](char character) -> int {
    if (character >= '0' && character <= '9') {
      return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
      return character - 'a' + 10;
    }
    if (character >= 'A' && character <= 'F') {
      return character - 'A' + 10;
    }
    return -1;
  };
  for (std::size_t index = 0; index < 16; ++index) {
    const int high = nibble(text[index * 2]);
    const int low = nibble(text[index * 2 + 1]);
    if (high < 0 || low < 0) {
      return {};
    }
    id[index] = static_cast<std::uint8_t>((high << 4) | low);
  }
  return id;
}

[[nodiscard]] std::string hex_id(const std::array<std::uint8_t, 16>& id) {
  std::string text;
  text.reserve(32);
  for (const auto byte : id) {
    text += std::format("{:02x}", byte);
  }
  return text;
}

[[nodiscard]] std::array<std::uint8_t, 16> load_boot_id(const std::filesystem::path& path) {
  const auto boot_seconds = boot_realtime_seconds();
  {
    std::ifstream input(path);
    std::uint64_t stored_seconds = 0;
    std::string stored_id;
    if (input >> stored_seconds >> stored_id) {
      const auto difference = stored_seconds > boot_seconds ? stored_seconds - boot_seconds
                                                            : boot_seconds - stored_seconds;
      if (difference <= 2) {
        return parse_hex_id(stored_id);
      }
    }
  }
  std::array<std::uint8_t, 16> id{};
  ::arc4random_buf(id.data(), id.size());
  std::ofstream output(path, std::ios::trunc);
  output << boot_seconds << ' ' << hex_id(id) << '\n';
  return id;
}

[[nodiscard]] std::array<std::uint8_t, 16> load_machine_id() {
  std::ifstream input("/etc/machine-id");
  std::string text;
  if (input >> text) {
    return parse_hex_id(text);
  }
  return {};
}

[[nodiscard]] Result<int> bind_datagram(const std::filesystem::path& path, mode_t mode,
                                        bool replace_stale) {
  const std::string text = path.string();
  if (text.size() >= sizeof(sockaddr_un{}.sun_path)) {
    return fail(ErrorCode::invalid_argument, std::format("socket path '{}' is too long", text));
  }
  struct sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, text.c_str(), text.size() + 1);

  struct stat status{};
  if (::lstat(text.c_str(), &status) == 0 && replace_stale) {
    if (!S_ISSOCK(status.st_mode)) {
      return fail(ErrorCode::already_exists, std::format("'{}' exists and is not a socket", text));
    }
    const int probe = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (probe >= 0) {
      const bool live =
          ::connect(probe, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) == 0;
      ::close(probe);
      if (live) {
        return fail(ErrorCode::already_exists, std::format("socket '{}' is already in use", text));
      }
    }
    (void)::unlink(text.c_str());
  }

  const int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return fail(ErrorCode::io_error, std::format("socket: {}", std::strerror(errno)));
  }
  if (::bind(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
    const int error = errno;
    ::close(fd);
    return fail(ErrorCode::io_error, std::format("bind({}): {}", text, std::strerror(error)));
  }
  if (::chmod(text.c_str(), mode) != 0) {
    const int error = errno;
    ::close(fd);
    (void)::unlink(text.c_str());
    return fail(ErrorCode::io_error, std::format("chmod({}): {}", text, std::strerror(error)));
  }
  return fd;
}

[[nodiscard]] raven::Entry kernel_entry(std::string message) {
  raven::Entry entry;
  entry.realtime_usec = realtime_usec();
  entry.monotonic_usec = monotonic_usec();
  entry.priority = LOG_KERN | LOG_INFO;
  entry.unit = "kernel";
  // Console output from userland carries its own "<PRI>" prefix.
  if (message.size() > 3 && message.front() == '<') {
    const auto close = message.find('>');
    if (close != std::string::npos && close <= 4) {
      std::uint32_t priority = 0;
      bool digits = close > 1;
      for (std::size_t index = 1; index < close; ++index) {
        const char character = message[index];
        if (character < '0' || character > '9') {
          digits = false;
          break;
        }
        priority = priority * 10 + static_cast<std::uint32_t>(character - '0');
      }
      if (digits && priority <= 191) {
        entry.priority = static_cast<std::uint8_t>(priority);
        message.erase(0, close + 1);
      }
    }
  }
  entry.message = std::move(message);
  return entry;
}

[[nodiscard]] std::optional<std::string> string_param(const Value& params, std::string_view key) {
  const auto* value = params.find(key);
  if (value == nullptr || value->get_string() == nullptr) {
    return std::nullopt;
  }
  return *value->get_string();
}

[[nodiscard]] std::optional<std::uint64_t> unsigned_param(const Value& params,
                                                          std::string_view key) {
  const auto* value = params.find(key);
  if (value == nullptr || !value->is_number()) {
    return std::nullopt;
  }
  if (value->is_unsigned_integer()) {
    return *value->get_if<std::uint64_t>();
  }
  const auto signed_value = *value->get_if<std::int64_t>();
  if (signed_value < 0) {
    return std::nullopt;
  }
  return static_cast<std::uint64_t>(signed_value);
}

} // namespace

Daemon::Daemon(Options options, Logger logger) : options_(std::move(options)), logger_(logger) {
  if (options_.log_socket.empty()) {
    options_.log_socket = options_.runtime_dir / "log.sock";
  }
}

Daemon::~Daemon() {
  for (auto& [fd, client] : clients_) {
    (void)client;
    ::close(fd);
  }
  clients_.clear();
  for (auto& forwarder : forwarders_) {
    if (forwarder.fd >= 0) {
      ::close(forwarder.fd);
    }
  }
  forwarders_.clear();
  if (klog_fd_ >= 0) {
    ::close(klog_fd_);
  }
  if (syslog_fd_ >= 0) {
    ::close(syslog_fd_);
  }
  if (log_fd_ >= 0) {
    ::close(log_fd_);
  }
  if (control_fd_ >= 0) {
    ::close(control_fd_);
  }
  if (kqueue_fd_ >= 0) {
    ::close(kqueue_fd_);
  }
  std::error_code error;
  std::filesystem::remove(options_.log_socket, error);
  if (syslog_fd_ >= 0) {
    std::filesystem::remove(options_.syslog_socket, error);
  }
  std::filesystem::remove(options_.runtime_dir / "control.sock", error);
}

VoidResult Daemon::initialize() {
  hostname_ = platform::hostname();

  std::error_code error;
  std::filesystem::create_directories(options_.runtime_dir, error);
  if (error) {
    return fail(ErrorCode::io_error, std::format("cannot create runtime directory '{}': {}",
                                                 options_.runtime_dir.string(), error.message()));
  }
  std::filesystem::create_directories(options_.storage_dir, error);
  if (error) {
    return fail(ErrorCode::io_error, std::format("cannot create storage directory '{}': {}",
                                                 options_.storage_dir.string(), error.message()));
  }

  boot_id_ = load_boot_id(options_.runtime_dir / "boot_id");
  machine_id_ = load_machine_id();

  if (auto result = open_journal(); !result) {
    return result;
  }

  if (auto result = open_log_socket(); !result) {
    return result;
  }
  if (auto result = open_syslog_socket(); !result) {
    return result;
  }
  if (auto result = open_klog(); !result) {
    return result;
  }
  if (auto result = open_forwarders(); !result) {
    return result;
  }
  if (auto result = setup_event_loop(); !result) {
    return result;
  }

  logger_.info(std::format("ravend listening on '{}' ({} journal file(s), {} bytes)",
                           (options_.runtime_dir / "control.sock").string(), files_.size(),
                           total_size()));
  return {};
}

VoidResult Daemon::run() {
  std::array<struct kevent, 32> events{};
  while (running_) {
    const int count = ::kevent(kqueue_fd_, nullptr, 0, events.data(), events.size(), nullptr);
    if (count < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(ErrorCode::io_error, std::format("kevent: {}", std::strerror(errno)));
    }
    for (int index = 0; index < count; ++index) {
      const auto& event = events[static_cast<std::size_t>(index)];
      handle_event(event.filter, event.ident, event.data);
    }
  }
  return {};
}

VoidResult Daemon::setup_event_loop() {
  kqueue_fd_ = ::kqueue();
  if (kqueue_fd_ < 0) {
    return fail(ErrorCode::io_error, std::format("kqueue: {}", std::strerror(errno)));
  }

  struct sigaction ignore{};
  ignore.sa_handler = SIG_IGN;
  sigemptyset(&ignore.sa_mask);
  for (const int signal_number : {SIGTERM, SIGINT, SIGPIPE}) {
    if (::sigaction(signal_number, &ignore, nullptr) != 0) {
      return fail(ErrorCode::io_error,
                  std::format("sigaction({}): {}", signal_number, std::strerror(errno)));
    }
  }
  for (const int signal_number : {SIGTERM, SIGINT}) {
    if (!set_event(signal_number, EVFILT_SIGNAL, EV_ADD | EV_ENABLE)) {
      return fail(ErrorCode::io_error,
                  std::format("cannot register signal {} with kqueue", signal_number));
    }
  }

  auto listen_fd = platform::listen_unix(options_.runtime_dir / "control.sock", 0660);
  if (!listen_fd) {
    return std::unexpected(listen_fd.error());
  }
  control_fd_ = *listen_fd;

  for (const int fd : {control_fd_, log_fd_, syslog_fd_, klog_fd_}) {
    if (fd >= 0 && !set_event(fd, EVFILT_READ, EV_ADD | EV_ENABLE)) {
      return fail(ErrorCode::io_error, std::format("cannot register fd {} with kqueue", fd));
    }
  }
  return {};
}

bool Daemon::set_event(int fd, std::int16_t filter, std::uint16_t flags) {
  struct kevent event{};
  EV_SET(&event, static_cast<std::uintptr_t>(fd), filter, flags, 0, 0, nullptr);
  return ::kevent(kqueue_fd_, &event, 1, nullptr, 0, nullptr) == 0;
}

void Daemon::handle_event(std::int16_t filter, std::uintptr_t ident, std::intptr_t data) {
  if (filter == EVFILT_SIGNAL) {
    handle_signal(static_cast<int>(ident));
    return;
  }
  if (filter == EVFILT_READ) {
    const int fd = static_cast<int>(ident);
    if (fd == control_fd_) {
      handle_accept();
    } else if (fd == log_fd_ || fd == syslog_fd_) {
      handle_datagram(fd);
    } else if (fd == klog_fd_) {
      handle_klog();
    } else {
      handle_client_read(fd);
    }
    return;
  }
  if (filter == EVFILT_WRITE) {
    flush_client(static_cast<int>(ident));
    return;
  }
  (void)data;
}

void Daemon::handle_signal(int signal_number) {
  logger_.info(std::format("received signal {}, shutting down", signal_number));
  running_ = false;
}

VoidResult Daemon::open_log_socket() {
  auto fd = bind_datagram(options_.log_socket, 0660, true);
  if (!fd) {
    return std::unexpected(fd.error());
  }
  log_fd_ = *fd;
  return {};
}

VoidResult Daemon::open_syslog_socket() {
  // A live syslogd is never replaced; a stale socket left by a previous
  // ravend is taken over, otherwise no syslog messages would be collected.
  auto fd = bind_datagram(options_.syslog_socket, 0666, true);
  if (!fd) {
    logger_.warning(std::format("syslog socket '{}' not available: {}",
                                options_.syslog_socket.string(), fd.error().describe()));
    return {};
  }
  syslog_fd_ = *fd;
  return {};
}

VoidResult Daemon::open_klog() {
  const int fd = ::open("/dev/klog", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    logger_.info(std::format("kernel log not available: {}", std::strerror(errno)));
    return {};
  }
  klog_fd_ = fd;
  return {};
}

VoidResult Daemon::open_forwarders() {
  for (const auto& spec : options_.forward) {
    std::string host = spec;
    std::string port = "514";
    if (spec.starts_with("[")) {
      const auto close = spec.find(']');
      if (close == std::string::npos) {
        return fail(ErrorCode::invalid_argument, std::format("invalid forward target '{}'", spec));
      }
      host = spec.substr(1, close - 1);
      if (spec.size() > close + 2 && spec[close + 1] == ':') {
        port = spec.substr(close + 2);
      }
    } else {
      const auto colon = spec.rfind(':');
      if (colon != std::string::npos && spec.find(':') == colon) {
        host = spec.substr(0, colon);
        port = spec.substr(colon + 1);
      }
    }

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo* result = nullptr;
    const int error = ::getaddrinfo(host.c_str(), port.c_str(), &hints, &result);
    if (error != 0) {
      return fail(ErrorCode::invalid_argument, std::format("cannot resolve forward target '{}': {}",
                                                           spec, ::gai_strerror(error)));
    }
    bool added = false;
    for (auto* info = result; info != nullptr; info = info->ai_next) {
      const int fd = ::socket(info->ai_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (fd < 0) {
        continue;
      }
      Forwarder forwarder;
      forwarder.fd = fd;
      forwarder.spec = spec;
      std::memcpy(&forwarder.address, info->ai_addr, info->ai_addrlen);
      forwarder.length = static_cast<socklen_t>(info->ai_addrlen);
      forwarders_.push_back(std::move(forwarder));
      added = true;
      break;
    }
    ::freeaddrinfo(result);
    if (!added) {
      return fail(ErrorCode::io_error, std::format("cannot create socket for '{}'", spec));
    }
    logger_.info(std::format("forwarding syslog to {}", spec));
  }
  return {};
}

void Daemon::handle_datagram(int fd) {
  std::array<char, max_datagram> buffer{};
  for (;;) {
    const ssize_t received = ::recv(fd, buffer.data(), buffer.size(), 0);
    if (received < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return;
      }
      logger_.warning(std::format("recv: {}", std::strerror(errno)));
      return;
    }
    if (received == 0) {
      return;
    }
    collect(std::string_view(buffer.data(), static_cast<std::size_t>(received)));
  }
}

void Daemon::handle_klog() {
  std::array<char, 4096> buffer{};
  for (;;) {
    const ssize_t received = ::read(klog_fd_, buffer.data(), buffer.size());
    if (received < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      logger_.warning(std::format("klog: {}", std::strerror(errno)));
      break;
    }
    if (received == 0) {
      break;
    }
    klog_buffer_.append(buffer.data(), static_cast<std::size_t>(received));
    for (;;) {
      const auto newline = klog_buffer_.find('\n');
      if (newline == std::string::npos) {
        break;
      }
      std::string line = klog_buffer_.substr(0, newline);
      klog_buffer_.erase(0, newline + 1);
      if (line.empty()) {
        continue;
      }
      record(kernel_entry(std::move(line)));
    }
    if (klog_buffer_.size() > max_datagram) {
      record(kernel_entry(std::move(klog_buffer_)));
      klog_buffer_.clear();
    }
  }
}

void Daemon::collect(std::string_view text) {
  auto message = raven::parse_syslog_message(text);
  raven::Entry entry;
  entry.realtime_usec = realtime_usec();
  entry.monotonic_usec = monotonic_usec();
  entry.pid = message.pid;
  entry.priority = message.priority;
  entry.unit = std::move(message.unit);
  entry.message = std::move(message.message);
  record(entry);
}

void Daemon::forward(const raven::Entry& entry) {
  if (forwarders_.empty()) {
    return;
  }
  const std::string line = raven::format_syslog_message(entry, hostname_);
  for (const auto& forwarder : forwarders_) {
    const ssize_t sent =
        ::sendto(forwarder.fd, line.data(), line.size(), 0,
                 reinterpret_cast<const struct sockaddr*>(&forwarder.address), forwarder.length);
    if (sent < 0) {
      ++dropped_;
      logger_.debug(std::format("cannot forward to {}: {}", forwarder.spec, std::strerror(errno)));
    } else {
      ++forwarded_;
    }
  }
}

VoidResult Daemon::open_journal() {
  scan_journal();
  if (auto result = create_active_file(); !result) {
    return result;
  }
  return {};
}

void Daemon::scan_journal() {
  files_.clear();
  std::error_code error;
  for (const auto& entry : std::filesystem::directory_iterator(options_.storage_dir, error)) {
    if (!entry.is_regular_file()) {
      continue;
    }
    const auto name = entry.path().filename().string();
    if (!name.starts_with("raven-") || !name.ends_with(".log")) {
      continue;
    }
    auto header = raven::read_header(entry.path());
    if (!header) {
      logger_.warning(
          std::format("ignoring '{}': {}", entry.path().string(), header.error().describe()));
      continue;
    }
    FileInfo info;
    info.path = entry.path();
    info.header = *header;
    info.size = static_cast<std::uint64_t>(entry.file_size(error));
    files_.push_back(std::move(info));
  }
  if (error) {
    logger_.warning(
        std::format("cannot scan '{}': {}", options_.storage_dir.string(), error.message()));
  }
  std::sort(files_.begin(), files_.end(), [](const FileInfo& left, const FileInfo& right) {
    return left.header.created_usec < right.header.created_usec;
  });
}

VoidResult Daemon::create_active_file() {
  raven::FileHeader header;
  header.created_usec = realtime_usec();
  header.machine_id = machine_id_;
  header.boot_id = boot_id_;
  if (!files_.empty() && header.created_usec <= files_.back().header.created_usec) {
    header.created_usec = files_.back().header.created_usec + 1;
  }
  const auto path = options_.storage_dir / std::format("raven-{}.log", header.created_usec);
  auto writer = raven::FileWriter::create(path, header);
  if (!writer) {
    return std::unexpected(writer.error());
  }
  writer_ = std::move(*writer);
  files_.push_back(FileInfo{path, header, writer_.size()});
  return {};
}

void Daemon::record(const raven::Entry& entry) {
  if (auto appended = writer_.append(entry); !appended) {
    logger_.error(appended.error().describe());
    return;
  }
  ++received_;
  files_.back().size = writer_.size();
  forward(entry);

  if (writer_.size() >= options_.max_file_size) {
    rotate();
  }
  if (total_size() > options_.max_total_size) {
    (void)vacuum(options_.max_total_size);
  }
}

void Daemon::rotate() {
  logger_.info(std::format("rotating journal at {} bytes", writer_.size()));
  if (auto result = create_active_file(); !result) {
    logger_.error(result.error().describe());
  }
}

std::uint64_t Daemon::vacuum(std::uint64_t max_total) {
  std::uint64_t removed = 0;
  while (total_size() > max_total && files_.size() > 1) {
    const auto& oldest = files_.front();
    std::error_code error;
    std::filesystem::remove(oldest.path, error);
    if (error) {
      logger_.warning(std::format("cannot remove '{}': {}", oldest.path.string(), error.message()));
      break;
    }
    files_.erase(files_.begin());
    ++removed;
  }
  return removed;
}

std::uint64_t Daemon::total_size() const {
  std::uint64_t total = 0;
  for (const auto& file : files_) {
    total += file.size;
  }
  return total;
}

std::vector<std::array<std::uint8_t, 16>> Daemon::boots() const {
  std::vector<std::array<std::uint8_t, 16>> result;
  for (const auto& file : files_) {
    if (result.empty() || result.back() != file.header.boot_id) {
      result.push_back(file.header.boot_id);
    }
  }
  return result;
}

Result<Value> Daemon::query(const raven::Filter& filter, std::optional<int> boot_offset,
                            std::size_t limit) const {
  std::optional<std::array<std::uint8_t, 16>> selected;
  if (boot_offset) {
    auto boot_ids = boots();
    if (boot_ids.empty()) {
      return fail(ErrorCode::not_found, "no boots recorded");
    }
    // 0 is the current boot, -1 the previous one, and so on.
    long current = static_cast<long>(boot_ids.size()) - 1;
    for (long index = static_cast<long>(boot_ids.size()) - 1; index >= 0; --index) {
      if (boot_ids[static_cast<std::size_t>(index)] == boot_id_) {
        current = index;
        break;
      }
    }
    const long index = current + *boot_offset;
    if (index < 0 || index >= static_cast<long>(boot_ids.size())) {
      return fail(ErrorCode::not_found, std::format("boot {} is not recorded", *boot_offset));
    }
    selected = boot_ids[static_cast<std::size_t>(index)];
  }

  std::vector<raven::Entry> entries;
  std::size_t bytes = 0;
  const std::size_t cap = std::min(limit == 0 ? max_query_entries : limit, max_query_entries);
  for (const auto& file : files_) {
    if (selected && file.header.boot_id != *selected) {
      continue;
    }
    auto contents = raven::read_entries(file.path);
    if (!contents) {
      continue;
    }
    for (auto& entry : contents->entries) {
      if (!raven::matches(filter, entry)) {
        continue;
      }
      bytes += entry.message.size() + entry.unit.size() + 64;
      if (bytes > max_query_bytes) {
        break;
      }
      entries.push_back(std::move(entry));
    }
  }

  // Keep the newest entries when a limit applies (logctl -n).
  if (entries.size() > cap) {
    entries.erase(entries.begin(), entries.end() - static_cast<long>(cap));
  }

  Value list = Value::Array{};
  for (const auto& entry : entries) {
    Value value;
    value.set("time_usec", entry.realtime_usec)
        .set("monotonic_usec", entry.monotonic_usec)
        .set("unit", entry.unit)
        .set("pid", entry.pid)
        .set("priority", entry.priority)
        .set("message", entry.message);
    list.push(std::move(value));
  }
  Value result;
  result.set("entries", std::move(list)).set("truncated", entries.size() >= cap);
  return result;
}

Value Daemon::stats() const {
  Value boot_list = Value::Array{};
  for (const auto& boot : boots()) {
    boot_list.push(hex_id(boot));
  }
  Value result;
  result.set("files", static_cast<std::uint64_t>(files_.size()))
      .set("disk_usage", total_size())
      .set("boots", std::move(boot_list))
      .set("received", received_)
      .set("forwarded", forwarded_)
      .set("dropped", dropped_);
  return result;
}

void Daemon::handle_accept() {
  for (;;) {
    const int fd = ::accept4(control_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return;
      }
      if (errno == EINTR) {
        continue;
      }
      logger_.warning(std::format("accept: {}", std::strerror(errno)));
      return;
    }
    clients_.insert_or_assign(fd, Client{});
    if (!set_event(fd, EVFILT_READ, EV_ADD | EV_ENABLE)) {
      logger_.warning("cannot register client with kqueue");
      close_client(fd);
    }
  }
}

void Daemon::handle_client_read(int fd) {
  auto it = clients_.find(fd);
  if (it == clients_.end()) {
    return;
  }

  auto credentials = platform::peer_credentials(fd);
  const bool privileged =
      credentials && (credentials->first == ::getuid() || credentials->first == 0);

  bool peer_closed = false;
  std::array<char, 4096> buffer{};
  for (;;) {
    const ssize_t received = ::recv(fd, buffer.data(), buffer.size(), 0);
    if (received > 0) {
      it->second.input.append(buffer.data(), static_cast<std::size_t>(received));
      continue;
    }
    if (received == 0) {
      peer_closed = true;
      break;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      break;
    }
    peer_closed = true;
    break;
  }

  bool protocol_error = false;
  for (;;) {
    auto frame = ipc::extract_frame(it->second.input);
    if (!frame) {
      protocol_error = true;
      break;
    }
    if (!*frame) {
      break;
    }
    ipc::Response response;
    auto request = ipc::decode_request(**frame);
    if (!request) {
      response.id = 0;
      response.ok = false;
      response.error_code = std::string(sparv::to_string(request.error().code));
      response.error_message = request.error().message;
    } else {
      response.id = request->id;
      auto result = dispatch(request->method, request->params, privileged);
      if (result) {
        response.ok = true;
        response.result = std::move(*result);
      } else {
        response.ok = false;
        response.error_code = std::string(sparv::to_string(result.error().code));
        response.error_message = result.error().message;
      }
    }
    auto encoded = ipc::encode(response);
    if (!encoded) {
      protocol_error = true;
      break;
    }
    auto framed = ipc::frame(*encoded);
    if (!framed) {
      protocol_error = true;
      break;
    }
    it->second.output += *framed;
  }

  if (protocol_error) {
    it->second.close_after_write = true;
  }
  flush_client(fd);
  if (!clients_.contains(fd)) {
    return;
  }
  if (protocol_error || peer_closed) {
    auto& client = clients_.at(fd);
    if (client.output.empty()) {
      close_client(fd);
    } else {
      client.close_after_write = true;
    }
  }
}

void Daemon::flush_client(int fd) {
  auto it = clients_.find(fd);
  if (it == clients_.end()) {
    return;
  }
  Client& client = it->second;
  while (!client.output.empty()) {
    const ssize_t sent = ::send(fd, client.output.data(), client.output.size(), 0);
    if (sent > 0) {
      client.output.erase(0, static_cast<std::size_t>(sent));
      continue;
    }
    if (sent < 0 && errno == EINTR) {
      continue;
    }
    if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (!client.write_enabled) {
        (void)set_event(fd, EVFILT_WRITE, EV_ADD | EV_ENABLE);
        client.write_enabled = true;
      }
      return;
    }
    close_client(fd);
    return;
  }
  if (client.write_enabled) {
    (void)set_event(fd, EVFILT_WRITE, EV_DELETE);
    client.write_enabled = false;
  }
  if (client.close_after_write) {
    close_client(fd);
  }
}

void Daemon::close_client(int fd) {
  const auto it = clients_.find(fd);
  if (it == clients_.end()) {
    return;
  }
  (void)set_event(fd, EVFILT_READ, EV_DELETE);
  (void)set_event(fd, EVFILT_WRITE, EV_DELETE);
  ::close(fd);
  clients_.erase(it);
}

Result<Value> Daemon::dispatch(std::string_view method, const Value& params, bool privileged) {
  if (method == "ping") {
    Value result;
    result.set("pong", true)
        .set("name", std::string(project_name))
        .set("version", std::string(project_version));
    return result;
  }
  if (method == "version") {
    Value result;
    result.set("daemon", std::string(project_name))
        .set("version", std::string(project_version))
        .set("protocol", std::string(ipc::protocol_version))
        .set("pid", static_cast<std::int64_t>(::getpid()))
        .set("hostname", hostname_);
    return result;
  }
  if (method == "query") {
    raven::Filter filter;
    if (const auto* units = params.find("units"); units != nullptr && units->is_array()) {
      for (const auto& unit : *units->get_array()) {
        if (unit.get_string() != nullptr) {
          filter.units.push_back(*unit.get_string());
        }
      }
    }
    if (const auto priority = unsigned_param(params, "priority"); priority) {
      filter.max_severity = static_cast<std::uint8_t>(std::min<std::uint64_t>(*priority, 7));
    }
    filter.since_usec = unsigned_param(params, "since_usec");
    filter.until_usec = unsigned_param(params, "until_usec");
    std::optional<int> boot_offset;
    if (const auto* boot = params.find("boot"); boot != nullptr && boot->is_number()) {
      boot_offset = boot->is_unsigned_integer() ? static_cast<int>(*boot->get_if<std::uint64_t>())
                                                : static_cast<int>(*boot->get_if<std::int64_t>());
    }
    const auto limit = unsigned_param(params, "limit").value_or(0);
    return query(filter, boot_offset, static_cast<std::size_t>(limit));
  }
  if (method == "stats") {
    return stats();
  }
  if (method == "vacuum") {
    if (!privileged) {
      return fail(ErrorCode::permission_denied, "vacuum requires the daemon user or root");
    }
    const auto max_total = unsigned_param(params, "max_size").value_or(options_.max_total_size);
    const auto removed = vacuum(max_total);
    Value result;
    result.set("removed", removed).set("disk_usage", total_size());
    return result;
  }
  if (method == "rotate") {
    if (!privileged) {
      return fail(ErrorCode::permission_denied, "rotate requires the daemon user or root");
    }
    rotate();
    Value result;
    result.set("rotated", true).set("files", static_cast<std::uint64_t>(files_.size()));
    return result;
  }
  return fail(ErrorCode::not_found, std::format("unknown method '{}'", method));
}

} // namespace sparv::ravend
