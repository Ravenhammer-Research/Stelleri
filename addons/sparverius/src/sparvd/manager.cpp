#include "manager.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <fstream>
#include <limits>
#include <set>
#include <signal.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "sparv/graph.hpp"
#include "sparv/jail.hpp"
#include "sparv/platform.hpp"
#include "sparv/process.hpp"
#include "sparv/version.hpp"
#include "sparv/vm.hpp"
#include "sparv/zfs.hpp"

namespace sparv::daemon {
namespace {

constexpr auto tick_interval = std::chrono::milliseconds(100);

[[nodiscard]] std::string describe_status(int status) {
  if (WIFEXITED(status)) {
    return std::format("exit code {}", WEXITSTATUS(status));
  }
  if (WIFSIGNALED(status)) {
    return std::format("signal {}", WTERMSIG(status));
  }
  return std::format("wait status {}", status);
}

[[nodiscard]] Result<std::string> require_name(const Value& params) {
  const auto* value = params.find("name");
  if (value == nullptr || value->get_string() == nullptr) {
    return fail(ErrorCode::invalid_argument, "missing string parameter 'name'");
  }
  return *value->get_string();
}

[[nodiscard]] Value string_array(const std::vector<std::string>& items) {
  Value result = Value::Array{};
  for (const auto& item : items) {
    result.push(item);
  }
  return result;
}

[[nodiscard]] Result<int> create_listen_socket(const std::string& spec, bool stream,
                                               std::uint32_t mode) {
  const int type = (stream ? SOCK_STREAM : SOCK_DGRAM) | SOCK_CLOEXEC | SOCK_NONBLOCK;

  if (!spec.empty() && spec.front() == '/') {
    if (spec.size() >= sizeof(sockaddr_un{}.sun_path)) {
      return fail(ErrorCode::invalid_argument,
                  std::format("unix socket path '{}' is too long", spec));
    }
    struct stat status{};
    if (::lstat(spec.c_str(), &status) == 0) {
      if (!S_ISSOCK(status.st_mode)) {
        return fail(ErrorCode::already_exists,
                    std::format("'{}' exists and is not a socket", spec));
      }
      if (stream) {
        struct sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, spec.c_str(), spec.size() + 1);
        const int probe = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (probe >= 0) {
          const bool live =
              ::connect(probe, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) == 0;
          ::close(probe);
          if (live) {
            return fail(ErrorCode::already_exists,
                        std::format("socket '{}' is already in use", spec));
          }
        }
      }
      (void)::unlink(spec.c_str());
    }

    const int fd = ::socket(AF_UNIX, type, 0);
    if (fd < 0) {
      return fail(ErrorCode::io_error, std::format("socket: {}", std::strerror(errno)));
    }
    struct sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, spec.c_str(), spec.size() + 1);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
      const int error = errno;
      ::close(fd);
      return fail(ErrorCode::io_error, std::format("bind({}): {}", spec, std::strerror(error)));
    }
    if (::chmod(spec.c_str(), static_cast<mode_t>(mode)) != 0) {
      const int error = errno;
      ::close(fd);
      (void)::unlink(spec.c_str());
      return fail(ErrorCode::io_error, std::format("chmod({}): {}", spec, std::strerror(error)));
    }
    if (stream && ::listen(fd, 128) != 0) {
      const int error = errno;
      ::close(fd);
      (void)::unlink(spec.c_str());
      return fail(ErrorCode::io_error, std::format("listen: {}", std::strerror(error)));
    }
    return fd;
  }

  return fail(ErrorCode::invalid_argument,
              std::format("listen address '{}' is not supported: Sparverius only listens on "
                          "unix socket paths",
                          spec));
}

} // namespace

std::string_view to_string(UnitState state) noexcept {
  switch (state) {
  case UnitState::inactive:
    return "inactive";
  case UnitState::activating:
    return "activating";
  case UnitState::active:
    return "active";
  case UnitState::deactivating:
    return "deactivating";
  case UnitState::failed:
    return "failed";
  }
  return "unknown";
}

Manager::Manager(Options options, Logger logger) : options_(std::move(options)), logger_(logger) {}

Manager::~Manager() {
  for (auto& [fd, client] : clients_) {
    ::close(fd);
  }
  clients_.clear();
  for (auto& [fd, notify] : notify_sockets_) {
    ::close(fd);
    std::error_code error;
    std::filesystem::remove(notify.path, error);
  }
  notify_sockets_.clear();
  for (auto& [fd, unit] : listen_fds_) {
    ::close(fd);
  }
  listen_fds_.clear();
  if (devd_fd_ >= 0) {
    ::close(devd_fd_);
  }
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
  }
  if (kqueue_fd_ >= 0) {
    ::close(kqueue_fd_);
  }
  std::error_code error;
  if (!socket_path_.empty()) {
    std::filesystem::remove(socket_path_, error);
  }
  if (!pid_path_.empty()) {
    std::filesystem::remove(pid_path_, error);
  }
}

VoidResult Manager::initialize() {
  std::error_code error;
  std::filesystem::create_directories(options_.runtime_dir, error);
  if (error) {
    return fail(ErrorCode::io_error, std::format("cannot create runtime directory '{}': {}",
                                                 options_.runtime_dir.string(), error.message()));
  }
  std::filesystem::create_directories(options_.log_dir, error);
  if (error) {
    return fail(ErrorCode::io_error, std::format("cannot create log directory '{}': {}",
                                                 options_.log_dir.string(), error.message()));
  }

  pid1_ = options_.pid1 || ::getpid() == 1;
  if (pid1_) {
    logger_.info("running in PID 1 mode");
  } else if (::getenv("SPARV_REEXEC_LISTEN_FD") != nullptr) {
    // Reexec: subreaper status survives exec, re-acquiring fails EBUSY.
  } else if (auto result = platform::set_subreaper(); !result) {
    return result;
  }

  socket_path_ = options_.runtime_dir / "control.sock";
  pid_path_ = options_.runtime_dir / "sparvd.pid";
  const char* reexec_fd = ::getenv("SPARV_REEXEC_LISTEN_FD");
  const bool reexec = reexec_fd != nullptr;
  if (reexec) {
    listen_fd_ = std::atoi(reexec_fd);
    ::unsetenv("SPARV_REEXEC_LISTEN_FD");
    logger_.info("daemon-reexec: inherited control socket");
  }

  if (!reexec && std::filesystem::exists(socket_path_, error)) {
    auto probe = platform::connect_unix(socket_path_);
    if (probe) {
      ::close(*probe);
      return fail(
          ErrorCode::already_exists,
          std::format("another sparvd is already listening on '{}'", socket_path_.string()));
    }
    struct stat status{};
    if (::lstat(socket_path_.c_str(), &status) != 0) {
      return fail(ErrorCode::io_error,
                  std::format("lstat({}): {}", socket_path_.string(), std::strerror(errno)));
    }
    if (!S_ISSOCK(status.st_mode)) {
      return fail(ErrorCode::already_exists,
                  std::format("'{}' exists and is not a socket", socket_path_.string()));
    }
    std::filesystem::remove(socket_path_, error);
    if (error) {
      return fail(ErrorCode::io_error, std::format("cannot remove stale socket '{}': {}",
                                                   socket_path_.string(), error.message()));
    }
  }

  if (!reexec) {
    auto listen_fd = platform::listen_unix(socket_path_, 0660);
    if (!listen_fd) {
      return std::unexpected(listen_fd.error());
    }
    listen_fd_ = *listen_fd;
  }

  {
    std::ofstream pid_file(pid_path_);
    if (!pid_file) {
      return fail(ErrorCode::io_error,
                  std::format("cannot write pid file '{}'", pid_path_.string()));
    }
    pid_file << ::getpid() << '\n';
  }

  if (auto result = load_config(); !result) {
    return result;
  }
  if (reexec) {
    std::ifstream state(options_.runtime_dir / "reexec.state");
    std::string name;
    long long pid = -1;
    long long jid = -1;
    int unit_state = 0;
    while (state >> name >> pid >> jid >> unit_state) {
      if (auto it = units_.find(name); it != units_.end()) {
        it->second.pid = static_cast<pid_t>(pid);
        it->second.jid = static_cast<int>(jid);
        it->second.state = static_cast<UnitState>(unit_state);
        if (pid > 0) pid_to_unit_[static_cast<pid_t>(pid)] = name;
      }
    }
    std::error_code ec;
    std::filesystem::remove(options_.runtime_dir / "reexec.state", ec);
  }
  if (auto result = setup_event_loop(); !result) {
    return result;
  }
  if (!reexec && !options_.target.empty()) {
    auto started = start_units(options_.target);
    if (!started) {
      logger_.error(std::format("failed to start target '{}': {}", options_.target,
                                started.error().describe()));
    } else {
      logger_.info(std::format("started target '{}' ({} units)", options_.target, started->size()));
    }
  }
  logger_.info(
      std::format("sparvd listening on '{}' ({} units)", socket_path_.string(), units_.size()));
  return {};
}

VoidResult Manager::load_config() {
  auto loaded = load_units(options_.config_dir);
  if (!loaded) {
    return std::unexpected(loaded.error());
  }
  for (const auto& warning : loaded->warnings) {
    logger_.warning(warning);
  }

  std::map<std::string, RuntimeUnit, std::less<>> next;
  for (const auto& [name, unit] : loaded->units) {
    const auto existing = units_.find(name);
    if (existing != units_.end() && existing->second.state != UnitState::inactive &&
        existing->second.state != UnitState::failed) {
      // Keep the runtime state (and the configuration it was started with).
      next.insert_or_assign(name, existing->second);
    } else {
      RuntimeUnit runtime;
      runtime.unit = unit;
      next.insert_or_assign(name, std::move(runtime));
    }
  }
  // Keep running units that disappeared from disk until they are stopped.
  for (const auto& [name, runtime] : units_) {
    if (!next.contains(name) && runtime.state != UnitState::inactive) {
      next.insert_or_assign(name, runtime);
    }
  }
  units_ = std::move(next);
  return {};
}

UnitMap Manager::unit_map() const {
  UnitMap map;
  for (const auto& [name, runtime] : units_) {
    map.emplace(name, runtime.unit);
  }
  return map;
}

RuntimeUnit* Manager::find_unit(std::string_view name) {
  const auto it = units_.find(name);
  return it == units_.end() ? nullptr : &it->second;
}

VoidResult Manager::setup_event_loop() {
  kqueue_fd_ = ::kqueue();
  if (kqueue_fd_ < 0) {
    return fail(ErrorCode::io_error, std::format("kqueue: {}", std::strerror(errno)));
  }

  struct sigaction ignore{};
  ignore.sa_handler = SIG_IGN;
  sigemptyset(&ignore.sa_mask);
  for (const int signal_number : {SIGTERM, SIGINT, SIGPIPE, SIGUSR1, SIGUSR2}) {
    if (::sigaction(signal_number, &ignore, nullptr) != 0) {
      return fail(ErrorCode::io_error,
                  std::format("sigaction({}): {}", signal_number, std::strerror(errno)));
    }
  }

  if (!set_event(listen_fd_, EVFILT_READ, EV_ADD | EV_ENABLE)) {
    return fail(ErrorCode::io_error, "cannot register the control socket with kqueue");
  }
  for (const int signal_number : {SIGCHLD, SIGTERM, SIGINT, SIGUSR1, SIGUSR2}) {
    if (!set_event(signal_number, EVFILT_SIGNAL, EV_ADD | EV_ENABLE)) {
      return fail(ErrorCode::io_error,
                  std::format("cannot register signal {} with kqueue", signal_number));
    }
  }

  struct kevent timer{};
  EV_SET(&timer, 1, EVFILT_TIMER, EV_ADD | EV_ENABLE, NOTE_MSECONDS,
         static_cast<std::intptr_t>(tick_interval.count()), nullptr);
  if (::kevent(kqueue_fd_, &timer, 1, nullptr, 0, nullptr) != 0) {
    return fail(ErrorCode::io_error, std::format("kevent(timer): {}", std::strerror(errno)));
  }

  // devd is optional: device units simply stay inactive when it is absent
  // (e.g. inside a jail or a VM).
  if (auto connected = connect_devd(); !connected) {
    logger_.warning(
        std::format("{}; .device units will wait for devd", connected.error().describe()));
    devd_retry_at_ = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  }
  return {};
}

VoidResult Manager::connect_devd() {
  if (devd_fd_ >= 0) {
    return {};
  }
  const std::string path = options_.devd_socket.string();
  if (path.size() >= sizeof(sockaddr_un{}.sun_path)) {
    return fail(ErrorCode::invalid_argument,
                std::format("devd socket path '{}' is too long", path));
  }
  struct sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.c_str(), path.size() + 1);

  const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return fail(ErrorCode::io_error, std::format("socket: {}", std::strerror(errno)));
  }
  if (::connect(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
    const int error = errno;
    ::close(fd);
    return fail(ErrorCode::io_error,
                std::format("cannot connect to devd socket '{}': {}", path, std::strerror(error)));
  }
  if (!set_event(fd, EVFILT_READ, EV_ADD | EV_ENABLE)) {
    ::close(fd);
    return fail(ErrorCode::io_error, "cannot register the devd socket with kqueue");
  }
  devd_fd_ = fd;
  logger_.info(std::format("watching devd events on '{}'", path));
  scan_devices();
  return {};
}

bool Manager::set_event(int fd, std::int16_t filter, std::uint16_t flags) {
  struct kevent event{};
  EV_SET(&event, static_cast<std::uintptr_t>(fd), filter, flags, 0, 0, nullptr);
  return ::kevent(kqueue_fd_, &event, 1, nullptr, 0, nullptr) == 0;
}

VoidResult Manager::run() {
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
    if (shutdown_requested_ && !shutting_down_) {
      begin_shutdown();
    }
  }
  return {};
}

void Manager::handle_event(std::int16_t filter, std::uintptr_t ident, std::intptr_t data) {
  if (filter == EVFILT_SIGNAL) {
    handle_signal(static_cast<int>(ident));
    return;
  }
  if (filter == EVFILT_TIMER) {
    tick();
    return;
  }
  if (filter == EVFILT_PROC) {
    handle_proc_event(static_cast<pid_t>(ident), static_cast<int>(data));
    return;
  }
  if (filter == EVFILT_READ) {
    const int fd = static_cast<int>(ident);
    if (fd == listen_fd_) {
      handle_accept();
      return;
    }
    if (fd == devd_fd_) {
      handle_devd_event();
      return;
    }
    if (listen_fds_.contains(fd)) {
      handle_socket_event(fd);
      return;
    }
    if (notify_sockets_.contains(fd)) {
      handle_notify(fd);
      return;
    }
    if (workers_.contains(fd)) {
      handle_worker_read(fd);
      return;
    }
    handle_client_read(fd);
    return;
  }
  if (filter == EVFILT_WRITE) {
    handle_client_write(static_cast<int>(ident));
  }
}

void Manager::handle_signal(int signal_number) {
  if (signal_number == SIGCHLD) {
    reap_children();
    return;
  }
  if (signal_number == SIGTERM || signal_number == SIGINT) {
    if (pid1_) {
      // Match init(8): reboot(8) sends SIGINT, halt(8) sends SIGTERM.
      power_action_ = signal_number == SIGINT ? PowerAction::reboot : PowerAction::poweroff;
    }
    logger_.info(std::format("received signal {}, shutting down", signal_number));
    shutdown_requested_ = true;
    return;
  }
  if (pid1_ && (signal_number == SIGUSR1 || signal_number == SIGUSR2)) {
    // halt(8) sends SIGUSR1, poweroff(8) sends SIGUSR2.
    power_action_ = PowerAction::poweroff;
    logger_.info(std::format("received signal {}, powering off", signal_number));
    shutdown_requested_ = true;
  }
}

void Manager::console_status(std::string_view message) {
  if (!pid1_ || console_owned_) {
    return;
  }
  // "\r\n": the console tty may have ONLCR disabled while getty is running.
  std::fprintf(stdout, "%.*s\r\n", static_cast<int>(message.size()), message.data());
  std::fflush(stdout);
}

void Manager::handle_accept() {
  for (;;) {
    struct sockaddr_un address{};
    socklen_t length = sizeof(address);
    const int fd = ::accept4(listen_fd_, reinterpret_cast<struct sockaddr*>(&address), &length,
                             SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      if (errno == EINTR) {
        continue;
      }
      logger_.error(std::format("accept: {}", std::strerror(errno)));
      break;
    }
    auto credentials = platform::peer_credentials(fd);
    if (!credentials) {
      logger_.warning(credentials.error().describe());
      ::close(fd);
      continue;
    }
    Client client;
    client.fd = fd;
    client.uid = credentials->first;
    client.gid = credentials->second;
    clients_.insert_or_assign(fd, std::move(client));
    if (!set_event(fd, EVFILT_READ, EV_ADD | EV_ENABLE)) {
      logger_.error("cannot register client socket with kqueue");
      close_client(fd);
    }
  }
}

void Manager::handle_client_read(int fd) {
  auto it = clients_.find(fd);
  if (it == clients_.end()) {
    return;
  }

  bool peer_closed = false;
  std::array<char, 16384> buffer{};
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

  if (it->second.input.size() > ipc::max_message_size * 2) {
    it->second.close_after_write = true;
  }

  // Demultiplex: SPARVERIUS/ text requests share the control socket with
  // the binary sparvctl protocol (binary frames start with 0x00).
  if (!it->second.input.empty() && text_protocol::looks_like_text(it->second.input)) {
    const std::size_t newline = it->second.input.find('\n');
    if (newline == std::string::npos && !peer_closed &&
        it->second.input.size() <= text_protocol::max_v2_line) {
      return; // Wait for the rest of the line.
    }
    std::string reply;
    if (it->second.input.size() > text_protocol::max_v2_line && newline == std::string::npos) {
      reply = text_protocol::error_reply("invalid", "request line too long");
    } else {
      const std::string line = it->second.input.substr(0, newline);
      auto request = text_protocol::parse(line);
      if (!request) {
        const bool unsupported = request.error().code == ErrorCode::not_supported;
        reply = text_protocol::error_reply(unsupported ? "unsupported" : "invalid",
                                           request.error().message);
      } else if (request->version == 2 &&
                 (request->verb.ends_with("_ENSURE") || request->verb.ends_with("_REMOVE")) &&
                 (it->second.uid == ::getuid() || it->second.uid == 0)) {
        // Blocking kernel work runs in a forked worker; the reply is
        // sent when it completes (stelleri waits, never retries).
        const std::string suffix = request->verb.starts_with("JAIL_") ? ".jail"
                                   : request->verb.starts_with("VM_") ? ".vm" : ".dataset";
        const std::string unit_name = request->field("name") + suffix;
        bool busy = false;
        for (const auto& [pipe_fd, worker] : workers_) {
          if (worker.unit_name == unit_name) busy = true;
        }
        if (busy) {
          reply = text_protocol::error_reply(
              "busy", std::format("another operation on '{}' is in progress", unit_name));
        } else {
          int pipe_fds[2] = {-1, -1};
          if (::pipe2(pipe_fds, O_CLOEXEC) != 0) {
            reply = text_protocol::error_reply("internal", "cannot create worker pipe");
          } else {
            const pid_t pid = ::fork();
            if (pid == 0) {
              // Worker child: no event loop, no listening sockets.
              ::close(pipe_fds[0]);
              if (kqueue_fd_ >= 0) ::close(kqueue_fd_);
              if (listen_fd_ >= 0) ::close(listen_fd_);
              if (devd_fd_ >= 0) ::close(devd_fd_);
              for (const auto& [client_fd, client] : clients_) ::close(client_fd);
              for (const auto& [socket_fd, owner] : listen_fds_) ::close(socket_fd);
              for (const auto& [notify_fd, notify] : notify_sockets_) ::close(notify_fd);
              for (const auto& [worker_fd, worker] : workers_) ::close(worker_fd);
              std::string result = dispatch_text(*request, it->second.uid);
              if (!result.ends_with('\n')) result += '\n';
              for (const auto& [name, runtime] : units_) {
                if (name != unit_name && !name.ends_with(".dataset")) continue;
                std::string error = runtime.last_error;
                std::replace(error.begin(), error.end(), '\t', ' ');
                std::replace(error.begin(), error.end(), '\n', ' ');
                result += std::format("U\t{}\t{}\t{}\t{}\t{}\n", name,
                                      to_string(runtime.state), runtime.pid, runtime.jid,
                                      error);
              }
              const char* data = result.data();
              std::size_t remaining = result.size();
              while (remaining > 0) {
                const ssize_t written = ::write(pipe_fds[1], data, remaining);
                if (written <= 0) break;
                data += written;
                remaining -= static_cast<std::size_t>(written);
              }
              ::close(pipe_fds[1]);
              ::_exit(0);
            }
            ::close(pipe_fds[1]);
            if (pid < 0) {
              ::close(pipe_fds[0]);
              reply = text_protocol::error_reply("internal", "cannot fork worker");
            } else {
              const int flags = ::fcntl(pipe_fds[0], F_GETFL, 0);
              (void)::fcntl(pipe_fds[0], F_SETFL, flags | O_NONBLOCK);
              Worker worker;
              worker.client_fd = fd;
              worker.pid = pid;
              worker.unit_name = unit_name;
              worker.request = *request;
              workers_.insert_or_assign(pipe_fds[0], std::move(worker));
              (void)set_event(pipe_fds[0], EVFILT_READ, EV_ADD | EV_ENABLE);
              // Client half-closed after sending; stop reading it or
              // the EOF event closes it before the worker replies.
              (void)set_event(fd, EVFILT_READ, EV_DELETE);
              it->second.input.clear();
              return; // reply deferred to handle_worker_read
            }
          }
        }
      } else {
        reply = dispatch_text(*request, it->second.uid);
      }
    }
    it->second.input.clear();
    it->second.output += reply;
    it->second.close_after_write = true;
    flush_client(fd);
    return;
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
      auto result = dispatch(*request, it->second.uid);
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

void Manager::watch_pid(pid_t pid, const std::string& unit_name) {
  struct kevent event{};
  EV_SET(&event, pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
  if (::kevent(kqueue_fd_, &event, 1, nullptr, 0, nullptr) != 0) {
    logger_.warning(std::format("cannot watch pid {} with kqueue ({}); polling instead", pid,
                                std::strerror(errno)));
    if (auto it = units_.find(unit_name); it != units_.end()) {
      it->second.pid_polled = true;
    }
    return;
  }
  tracked_pids_.insert_or_assign(pid, unit_name);
}

void Manager::handle_worker_read(int fd) {
  auto it = workers_.find(fd);
  if (it == workers_.end()) return;
  std::array<char, 8192> buffer{};
  for (;;) {
    const ssize_t received = ::read(fd, buffer.data(), buffer.size());
    if (received > 0) {
      it->second.buffer.append(buffer.data(), static_cast<std::size_t>(received));
      continue;
    }
    if (received < 0 && errno == EINTR) continue;
    if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
    break; // EOF: worker finished
  }
  Worker worker = std::move(it->second);
  workers_.erase(it);
  (void)set_event(fd, EVFILT_READ, EV_DELETE);
  ::close(fd);

  // First line is the reply; U lines carry unit state to adopt.
  std::string reply = text_protocol::error_reply("internal", "worker died without a reply");
  adopt_states_.clear();
  std::size_t pos = 0;
  bool first = true;
  while (pos < worker.buffer.size()) {
    const std::size_t newline = worker.buffer.find('\n', pos);
    const std::string line = worker.buffer.substr(
        pos, newline == std::string::npos ? std::string::npos : newline - pos);
    pos = newline == std::string::npos ? worker.buffer.size() : newline + 1;
    if (first) {
      if (!line.empty()) reply = line + "\n";
      first = false;
      continue;
    }
    // U\tname\tstate\tpid\tjid\terror
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (true) {
      const std::size_t tab = line.find('\t', start);
      parts.push_back(line.substr(start, tab == std::string::npos ? std::string::npos
                                                                   : tab - start));
      if (tab == std::string::npos) break;
      start = tab + 1;
    }
    if (parts.size() >= 6 && parts[0] == "U") {
      AdoptState state;
      state.state = parts[2] == "active" ? UnitState::active
                    : parts[2] == "failed" ? UnitState::failed
                    : parts[2] == "activating" ? UnitState::activating
                                               : UnitState::inactive;
      state.pid = static_cast<pid_t>(std::stoi(parts[3]));
      state.jid = std::stoi(parts[4]);
      state.error = parts[5];
      adopt_states_[parts[1]] = state;
    }
  }
  if (reply.starts_with("OK") || worker.request.verb.ends_with("_ENSURE")) {
    adopt_mode_ = true;
    (void)dispatch_text_v2(worker.request);
    adopt_mode_ = false;
    adopt_states_.clear();
  }
  auto client_it = clients_.find(worker.client_fd);
  if (client_it != clients_.end()) {
    client_it->second.output += reply;
    client_it->second.close_after_write = true;
    flush_client(worker.client_fd);
  }
}

void Manager::handle_client_write(int fd) {
  flush_client(fd);
}

void Manager::flush_client(int fd) {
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

void Manager::close_client(int fd) {
  const auto it = clients_.find(fd);
  if (it == clients_.end()) {
    return;
  }
  (void)set_event(fd, EVFILT_READ, EV_DELETE);
  (void)set_event(fd, EVFILT_WRITE, EV_DELETE);
  ::close(fd);
  clients_.erase(it);
}

std::string Manager::dispatch_text(const text_protocol::Request& request, uid_t peer_uid) {
  logger_.info(std::format("SPARVERIUS/{} {} source={} user={} session={} name={}",
                           request.version, request.verb, request.field("source"),
                           request.field("user"), request.field("session"),
                           request.field("name")));
  if (peer_uid != ::getuid() && peer_uid != 0) {
    return text_protocol::error_reply("denied", "peer is not authorized");
  }
  if (request.version == 1 && (request.verb == "RESTART" || request.verb == "SHUTDOWN")) {
    if (!pid1_) {
      // Explicit, not emulated: system restart/shutdown is PID 1 work.
      return text_protocol::error_reply(
          "unsupported", std::format("{} requires sparvd running as PID 1", request.verb));
    }
    if (shutdown_requested_ || shutting_down_) {
      return text_protocol::error_reply("busy", "shutdown already in progress");
    }
    power_action_ = request.verb == "RESTART" ? PowerAction::reboot : PowerAction::poweroff;
    shutdown_requested_ = true;
    // Reply is queued and flushed before tick() begins shutdown sequencing.
    return text_protocol::ok_reply(request.verb == "RESTART" ? "restart accepted"
                                                              : "shutdown accepted");
  }
  if (request.version == 2 &&
      (request.verb == "JAIL_STATUS" || request.verb == "VM_STATUS" ||
       request.verb == "ZFS_POOL_STATUS")) {
    const std::string name = request.field("name");
    if (name.empty()) {
      return text_protocol::error_reply("invalid", "name is required");
    }
    const std::string suffix = request.verb == "JAIL_STATUS" ? ".jail"
                               : request.verb == "VM_STATUS" ? ".vm" : ".dataset";
    const auto it = units_.find(name + suffix);
    if (it == units_.end()) {
      return text_protocol::ok_reply("supervisor=absent error=");
    }
    const auto& unit = it->second;
    const std::string supervisor =
        unit.state == UnitState::active ? (suffix == ".dataset" ? "imported" : "running")
        : unit.state == UnitState::failed ? "failed" : "stopped";
    return text_protocol::ok_reply(std::format(
        "supervisor={} pid={} jid={} error={}", supervisor, unit.pid, unit.jid,
        unit.last_error));
  }
  if (request.version == 2) {
    return dispatch_text_v2(request);
  }
  return text_protocol::error_reply(
      "unsupported", std::format("unknown or unimplemented verb '{}'", request.verb));
}

std::string Manager::dispatch_text_v2(const text_protocol::Request& request) {
  const std::string name = request.field("name");
  if (name.empty()) {
    return text_protocol::error_reply("invalid", "name is required");
  }
  const bool jail = request.verb.starts_with("JAIL_");
  const bool vm = request.verb.starts_with("VM_");
  const bool zfs = request.verb.starts_with("ZFS_");
  if (!jail && !vm && !zfs) {
    return text_protocol::error_reply(
        "unsupported", std::format("unknown or unimplemented verb '{}'", request.verb));
  }
  const std::string suffix = jail ? ".jail" : vm ? ".vm" : ".dataset";
  const std::string unit_name = name + suffix;

  if (request.verb.ends_with("_REMOVE")) {
    // ZFS dataset/snapshot removal names are full dataset names; the
    // tracked unit (if any) is keyed by that name. Destroy only on
    // explicit destroy=true (committed-flag rule); held snapshots and
    // pool destroy go through libzfs in ensure_dataset's sibling path
    // and are refused here rather than emulated.
    const bool destroy = request.field("destroy") == "true";
    auto it = units_.find(unit_name);
    if (it == units_.end() && zfs) {
      it = units_.find(name + ".dataset");
    }
    if (destroy && zfs && !adopt_mode_) {
      // Unmount children before the pool root covering them.
      std::vector<RuntimeUnit*> stopping;
      for (auto& [unit_key, runtime] : units_) {
        if (runtime.unit.kind == UnitKind::zfs &&
            (runtime.unit.dataset.dataset == name ||
             runtime.unit.dataset.dataset.starts_with(name + "/"))) {
          stopping.push_back(&runtime);
        }
      }
      std::sort(stopping.begin(), stopping.end(), [](const RuntimeUnit* a, const RuntimeUnit* b) {
        return a->unit.dataset.dataset.size() > b->unit.dataset.dataset.size();
      });
      for (RuntimeUnit* runtime : stopping) stop_single(*runtime);
      // Committed-flag rule: stelleri sends destroy=true only when
      // destroy-on-remove was committed in the removed entry.
      logger_.info(std::format("{} {} destroy=true (audit)", request.verb, name));
      auto destroyed = request.verb == "ZFS_POOL_REMOVE" ? destroy_pool(name)
                                                         : destroy_dataset(name);
      if (!destroyed) {
        return text_protocol::error_reply("internal", destroyed.error().message);
      }
    }
    if (it != units_.end()) {
      if (!adopt_mode_) stop_single(it->second);
      units_.erase(it);
    }
    logger_.info(std::format("{} {} removed (destroy={})", request.verb, name, destroy));
    return text_protocol::ok_reply("");
  }
  if (!request.verb.ends_with("_ENSURE")) {
    return text_protocol::error_reply(
        "unsupported", std::format("unknown or unimplemented verb '{}'", request.verb));
  }

  // ENSURE: build/update the tracked unit from the flattened spec.
  // Unknown spec keys are ERR unsupported <key>: silently dropping a
  // configured parameter would store config as if applied.
  static const std::set<std::string> audit_keys{"source", "user", "session", "name"};
  Unit unit;
  unit.name = unit_name;
  unit.kind = jail ? UnitKind::jail : vm ? UnitKind::vm : UnitKind::zfs;
  unit.description = std::format("{} {} (from stelleri datastore)", request.verb, name);
  bool enabled = true;
  std::string zfs_altroot;
  bool zfs_scrub = false;
  const auto unsupported = [](const std::string& key) {
    return text_protocol::error_reply("unsupported", std::format("{} is not honored by sparvd yet", key));
  };
  for (const auto& [key, values] : request.fields) {
    if (audit_keys.contains(key) || values.empty()) {
      continue;
    }
    const std::string& value = values.front();
    if (key == "enabled") {
      enabled = value == "true";
      continue;
    }
    if (key == "depends" || key.starts_with("depends.")) {
      for (const auto& dep : values) {
        unit.wants.push_back(dep + suffix);
        unit.after.push_back(dep + suffix);
      }
      continue;
    }
    if (jail) {
      // Map YANG leaves to jail(8) parameters.
      static const std::map<std::string, std::string> params{
          {"path", "path"}, {"hostname", "host.hostname"}, {"persist", "persist"},
          {"vnet", "vnet"}, {"children-max", "children.max"},
          {"enforce-statfs", "enforce_statfs"}, {"devfs-ruleset", "devfs_ruleset"},
          {"allow-raw-sockets", "allow.raw_sockets"}, {"allow-sysvipc", "allow.sysvipc"},
          {"allow-chflags", "allow.chflags"}, {"allow-mount", "allow.mount"},
          {"allow-quotas", "allow.quotas"}, {"allow-socket-af", "allow.socket_af"},
      };
      if (key == "dataset") {
        if (unit.jail.contains("path")) return unsupported(key);
        unit.jail["path"] = std::format("/{}", value);
        continue;
      }
      if (key == "ip4-address" || key == "ip6-address" ||
          key.starts_with("ip4-address.") || key.starts_with("ip6-address.")) {
        std::string joined;
        for (const auto& v : values) joined += (joined.empty() ? "" : ",") + v;
        unit.jail[key.starts_with("ip4") ? "ip4.addr" : "ip6.addr"] = joined;
        continue;
      }
      if (key == "restart-policy" || key.starts_with("exec-start") ||
          key.starts_with("exec-stop")) {
        continue; // recorded in spec; exec runs via Jail= services
      }
      if (key.starts_with("mount.") || key.starts_with("rctl.")) {
        // Repeated option values get sub-indexes so none are dropped.
        std::string stored = key;
        if (unit.jail.contains(stored)) {
          unsigned n = 0;
          while (unit.jail.contains(stored + "." + std::to_string(n))) ++n;
          stored += "." + std::to_string(n);
        }
        unit.jail[stored] = value;
        for (std::size_t i = 1; i < values.size(); ++i) {
          unit.jail[key + "." + std::to_string(i)] = values[i];
        }
        continue;
      }
      const auto it = params.find(key);
      if (it == params.end()) return unsupported(key);
      unit.jail[it->second] = (value == "true") ? "1" : (value == "false") ? "0" : value;
      if (key == "vnet" && value == "inherit") unit.jail.erase(it->second);
      continue;
    }
    if (vm) {
      if (key == "cpus") { unit.vm["VCPUs"] = value; continue; }
      if (key == "memory-mib") { unit.vm["Memory"] = value + "M"; continue; }
      if (key == "firmware" || key == "bootrom") { unit.vm["Firmware"] = value; continue; }
      if (key == "console") { unit.vm["Console"] = value; continue; }
      if (key == "restart-policy") continue;
      if (key == "uuid") { unit.vm["Uuid"] = value; continue; }
      if (key == "framebuffer") { unit.vm["Framebuffer"] = value; continue; }
      if (key == "framebuffer-resolution") continue; // folded into framebuffer by client
      if (key.starts_with("passthrough")) {
        for (std::size_t i = 0; i < values.size(); ++i) {
          unit.vm[std::format("Passthrough.{}", i)] = values[i];
        }
        continue;
      }
      if (key.starts_with("disk.")) {
        // disk.<i>.path|dataset|readonly|boot -> Disk.<i>.*
        const std::size_t dot = key.find('.', 5);
        if (dot == std::string::npos) return unsupported(key);
        const std::string index = key.substr(5, dot - 5);
        const std::string leaf = key.substr(dot + 1);
        if (leaf == "path") unit.vm["Disk." + index + ".path"] = value;
        else if (leaf == "dataset") unit.vm["Disk." + index + ".path"] = "/dev/zvol/" + value;
        else if (leaf == "readonly" || leaf == "boot") unit.vm["Disk." + index + "." + leaf] = value;
        else if (leaf == "name" || leaf == "source" || leaf == "format") {
          if (leaf == "format" && value != "raw") return unsupported(key);
        } else return unsupported(key);
        continue;
      }
      if (key.starts_with("network.")) {
        const std::size_t dot = key.find('.', 8);
        if (dot == std::string::npos) return unsupported(key);
        const std::string index = key.substr(8, dot - 8);
        const std::string leaf = key.substr(dot + 1);
        if (leaf == "model" || leaf == "host-interface" || leaf == "mac-address") {
          unit.vm["Network." + index + "." + leaf] = value;
        } else if (leaf != "name") return unsupported(key);
        continue;
      }
      return unsupported(key);
    }
    // ZFS pool ensure: pool itself as dataset unit; configured
    // datasets tracked as their own units below.
    if (key == "create") { unit.dataset.create = value == "true"; continue; }
    if (key == "altroot") { zfs_altroot = value; continue; }
    if (key == "cachefile") { continue; } // pool prop, applied below via altroot path
    if (key == "scrub") { zfs_scrub = value == "true"; continue; }
    if (key == "destroy-on-remove") continue;
    if (key.starts_with("dataset.") || key.starts_with("vdev.") ||
        key.starts_with("snapshot.") || key.starts_with("rollback.")) {
      continue; // handled after pool unit, or refused below
    }
    return unsupported(key);
  }
  if (zfs) {
    unit.dataset.dataset = name;
    unit.dataset.mount = enabled;
    unit.dataset.create = false; // pool creation is create_pool, not dataset create
  }
  if (jail) unit.jail["name"] = name;
  if (vm) unit.vm["Name"] = name;

  auto existing = units_.find(unit_name);
  const bool was_active = existing != units_.end() &&
      (existing->second.state == UnitState::active ||
       existing->second.state == UnitState::activating);
  if (existing != units_.end() && was_active && !enabled) {
    stop_single(existing->second);
  }
  RuntimeUnit runtime;
  if (existing != units_.end()) {
    runtime = existing->second;
  }
  runtime.unit = unit;
  units_.insert_or_assign(unit_name, runtime);
  auto& tracked = units_.at(unit_name);

  // ZFS: pool create/import/export, datasets+properties, snapshots,
  // one-shot rollback, scrub. In adopt mode the worker already did
  // the kernel work; the parent only records tracked units.
  if (zfs) {
    const auto field = [&request](const std::string& key) {
      return request.field(key);
    };
    // Parse indexed sublists: vdev/dataset/snapshot/rollback.<i>.<leaf>
    std::map<unsigned, VdevSpec> vdevs;
    std::map<unsigned, std::map<std::string, std::string>> datasets;
    std::map<unsigned, std::map<std::string, std::string>> snapshots;
    std::map<unsigned, std::map<std::string, std::string>> rollbacks;
    for (const auto& [key, values] : request.fields) {
      if (values.empty()) continue;
      const std::size_t first = key.find('.');
      if (first == std::string::npos) continue;
      const std::size_t second = key.find('.', first + 1);
      if (second == std::string::npos) continue;
      unsigned index = 0;
      const std::string number = key.substr(first + 1, second - first - 1);
      const auto [ptr, err] =
          std::from_chars(number.data(), number.data() + number.size(), index);
      if (err != std::errc{} || ptr != number.data() + number.size()) continue;
      const std::string head = key.substr(0, first);
      const std::string leaf = key.substr(second + 1);
      if (head == "vdev") {
        if (leaf == "type") vdevs[index].type = values.front();
        else if (leaf == "device" || leaf.starts_with("device."))
          for (const auto& v : values) vdevs[index].devices.push_back(v);
      } else if (head == "dataset") {
        datasets[index][leaf] = values.front();
      } else if (head == "snapshot") {
        snapshots[index][leaf] = values.front();
      } else if (head == "rollback") {
        rollbacks[index][leaf] = values.front();
      }
    }
    const bool create = field("create") == "true";
    if (!adopt_mode_ && enabled) {
      auto exists = pool_exists(name);
      if (!exists) return text_protocol::error_reply("internal", exists.error().message);
      if (!*exists) {
        if (!create) {
          return text_protocol::error_reply(
              "internal", std::format("pool '{}' is absent and create is not set", name));
        }
        std::vector<VdevSpec> layout;
        for (auto& [index, vdev] : vdevs) layout.push_back(std::move(vdev));
        logger_.info(std::format("ZFS_POOL_ENSURE {} creating pool (audit)", name));
        if (auto made = create_pool(name, layout, zfs_altroot); !made) {
          return text_protocol::error_reply("internal", made.error().message);
        }
      }
    }
    if (!adopt_mode_ && !enabled) {
      if (auto exported = export_pool(name); !exported) {
        return text_protocol::error_reply("internal", exported.error().message);
      }
    }
    // Pool root mounts before child datasets, or the root mount
    // covers their mountpoints.
    if (enabled && !adopt_mode_ && tracked.state != UnitState::active) {
      if (auto started = start_single(tracked); !started) {
        tracked.state = UnitState::failed;
        tracked.last_error = started.error().message;
        return text_protocol::error_reply("internal", started.error().message);
      }
    }
    // Configured datasets as tracked units, with properties applied.
    static const std::map<std::string, std::string> prop_names{
        {"mountpoint", "mountpoint"}, {"compression", "compression"},
        {"atime", "atime"}, {"readonly", "readonly"}, {"exec", "exec"},
        {"setuid", "setuid"}, {"snapdir", "snapdir"}};
    for (const auto& [index, entry] : datasets) {
      const auto name_it = entry.find("name");
      if (name_it == entry.end()) continue;
      const std::string dataset = name_it->second;
      Unit du;
      du.name = dataset + ".dataset";
      du.kind = UnitKind::zfs;
      du.dataset.dataset = dataset;
      du.dataset.create = true;
      du.dataset.mount = enabled && entry.count("type") == 0 ||
                         (enabled && entry.at("type") != "volume");
      RuntimeUnit dr;
      if (auto it = units_.find(du.name); it != units_.end()) dr = it->second;
      dr.unit = du;
      units_.insert_or_assign(du.name, dr);
      if (!enabled || adopt_mode_) continue;
      const bool volume = entry.count("type") && entry.at("type") == "volume";
      if (volume) {
        std::uint64_t volsize = 0;
        if (auto it = entry.find("volsize-mib"); it != entry.end()) {
          volsize = std::stoull(it->second);
        }
        if (auto made = create_volume(dataset, volsize); !made) {
          return text_protocol::error_reply("internal", made.error().message);
        }
        units_.at(du.name).state = UnitState::active;
      } else if (auto started = start_single(units_.at(du.name)); !started) {
        units_.at(du.name).state = UnitState::failed;
        units_.at(du.name).last_error = started.error().message;
        return text_protocol::error_reply("internal", started.error().message);
      }
      std::map<std::string, std::string, std::less<>> props;
      for (const auto& [leaf, value] : entry) {
        if (auto it = prop_names.find(leaf); it != prop_names.end()) {
          props[it->second] = (value == "true") ? "on" : (value == "false") ? "off" : value;
          if (leaf == "snapdir") props[it->second] = value == "true" ? "visible" : "hidden";
        } else if (leaf == "quota-mib") props["quota"] = value + "M";
        else if (leaf == "reservation-mib") props["reservation"] = value + "M";
        else if (leaf == "refreservation-mib") props["refreservation"] = value + "M";
        else if (leaf == "recordsize-kib") props["recordsize"] = value + "K";
        else if (leaf == "volsize-mib" && volume) props["volsize"] = value + "M";
        else if (leaf == "name" || leaf == "type" || leaf == "destroy-on-remove" ||
                 leaf == "rollback-snapshot" || leaf == "volsize-mib") continue;
        else return unsupported("dataset." + std::to_string(index) + "." + leaf);
      }
      if (auto set = set_dataset_properties(dataset, props); !set) {
        return text_protocol::error_reply("internal", set.error().message);
      }
    }
    if (!adopt_mode_ && enabled) {
      for (const auto& [index, entry] : snapshots) {
        const auto name_it = entry.find("name");
        if (name_it == entry.end()) continue;
        const bool recursive = entry.count("recursive") && entry.at("recursive") == "true";
        const bool hold = entry.count("hold") && entry.at("hold") == "true";
        if (auto made = create_snapshot(name_it->second, recursive, hold); !made) {
          return text_protocol::error_reply("internal", made.error().message);
        }
        if (!hold) {
          if (auto released = set_snapshot_hold(name_it->second, false); !released) {
            return text_protocol::error_reply("internal", released.error().message);
          }
        }
      }
      for (const auto& [index, entry] : rollbacks) {
        if (!entry.count("dataset") || !entry.count("snapshot")) continue;
        logger_.info(std::format("ZFS rollback {} to {} (audit)", entry.at("dataset"),
                                 entry.at("snapshot")));
        if (auto rolled = rollback_dataset(entry.at("dataset"), entry.at("snapshot"));
            !rolled) {
          return text_protocol::error_reply("internal", rolled.error().message);
        }
      }
      if (zfs_scrub) {
        if (auto scrubbed = scrub_pool(name); !scrubbed) {
          return text_protocol::error_reply("internal", scrubbed.error().message);
        }
      }
    }
  }

  if (!enabled) {
    if (tracked.state == UnitState::active) stop_single(tracked);
    tracked.state = UnitState::inactive;
    return text_protocol::ok_reply("");
  }
  if (adopt_mode_) {
    const auto it = adopt_states_.find(unit_name);
    if (it != adopt_states_.end()) {
      tracked.state = it->second.state;
      tracked.pid = it->second.pid;
      tracked.jid = it->second.jid;
      tracked.last_error = it->second.error;
      if (tracked.pid > 0) {
        watch_pid(tracked.pid, unit_name);
      }
    }
    return text_protocol::ok_reply("");
  }
  if (tracked.state == UnitState::active && (jail || zfs)) {
    return text_protocol::ok_reply(""); // idempotent ensure
  }
  if (tracked.state == UnitState::active && vm) {
    return text_protocol::error_reply(
        "busy", std::format("vm '{}' is running; hardware change requires stop", name));
  }
  if (auto started = start_single(tracked); !started) {
    tracked.state = UnitState::failed;
    tracked.last_error = started.error().message;
    return text_protocol::error_reply("internal", started.error().message);
  }
  logger_.info(std::format("{} {} ensured", request.verb, name));
  return text_protocol::ok_reply("");
}

Result<Value> Manager::dispatch(const ipc::Request& request, uid_t peer_uid) {
  const bool privileged = peer_uid == ::getuid() || peer_uid == 0;
  const auto& method = request.method;

  const auto require_privilege = [privileged]() -> VoidResult {
    if (!privileged) {
      return fail(ErrorCode::permission_denied,
                  "control operations require the daemon user or root");
    }
    return {};
  };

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
        .set("hostname", platform::hostname());
    return result;
  }
  if (method == "list-units") {
    return handle_list_units();
  }
  if (method == "get-unit") {
    auto name = require_name(request.params);
    if (!name) {
      return std::unexpected(name.error());
    }
    return handle_get_unit(*name);
  }
  if (method == "validate") {
    return handle_validate(request.params);
  }
  if (method == "start-unit") {
    if (auto result = require_privilege(); !result) {
      return std::unexpected(result.error());
    }
    auto name = require_name(request.params);
    if (!name) {
      return std::unexpected(name.error());
    }
    return handle_start(*name);
  }
  if (method == "stop-unit") {
    if (auto result = require_privilege(); !result) {
      return std::unexpected(result.error());
    }
    auto name = require_name(request.params);
    if (!name) {
      return std::unexpected(name.error());
    }
    return handle_stop(*name);
  }
  if (method == "restart-unit") {
    if (auto result = require_privilege(); !result) {
      return std::unexpected(result.error());
    }
    auto name = require_name(request.params);
    if (!name) {
      return std::unexpected(name.error());
    }
    return handle_restart(*name);
  }
  if (method == "daemon-reexec") {
    if (auto result = require_privilege(); !result) {
      return std::unexpected(result.error());
    }
    reexec_requested_ = true;
    Value result;
    result.set("reexec", true);
    return result;
  }
  if (method == "reload") {
    if (auto result = require_privilege(); !result) {
      return std::unexpected(result.error());
    }
    return handle_reload();
  }
  if (method == "enable-unit" || method == "disable-unit") {
    if (auto result = require_privilege(); !result) {
      return std::unexpected(result.error());
    }
    auto name = require_name(request.params);
    if (!name) {
      return std::unexpected(name.error());
    }
    return handle_enable(*name, method == "enable-unit");
  }
  if (method == "shutdown" || method == "poweroff" || method == "reboot") {
    if (auto result = require_privilege(); !result) {
      return std::unexpected(result.error());
    }
    if (method != "shutdown" && !pid1_) {
      return fail(ErrorCode::not_supported, std::format("'{}' requires PID 1 mode", method));
    }
    if (pid1_) {
      power_action_ = method == "reboot" ? PowerAction::reboot : PowerAction::poweroff;
    }
    shutdown_requested_ = true;
    Value result;
    result.set("shutdown", true);
    if (pid1_) {
      result.set("action", method == "reboot" ? "reboot" : "poweroff");
    }
    return result;
  }
  return fail(ErrorCode::not_found, std::format("unknown method '{}'", method));
}

Result<Value> Manager::handle_start(std::string_view name) {
  auto started = start_units(name);
  if (!started) {
    return std::unexpected(started.error());
  }
  Value result;
  result.set("started", string_array(*started));
  return result;
}

Result<Value> Manager::handle_stop(std::string_view name) {
  auto stopped = stop_units(name);
  if (!stopped) {
    return std::unexpected(stopped.error());
  }
  Value result;
  result.set("stopped", string_array(*stopped));
  return result;
}

Result<Value> Manager::handle_restart(std::string_view name) {
  auto* unit = find_unit(name);
  if (unit == nullptr) {
    return fail(ErrorCode::not_found, std::format("unit '{}' not found", name));
  }
  if (unit->unit.kind == UnitKind::jail || unit->unit.kind == UnitKind::zfs) {
    stop_single(*unit);
    return handle_start(name);
  }
  if (unit->pid > 0) {
    unit->restart_after_stop = true;
    stop_single(*unit);
    Value result;
    result.set("restarting", std::string(name));
    return result;
  }
  return handle_start(name);
}

Result<Value> Manager::handle_reload() {
  if (auto result = load_config(); !result) {
    return std::unexpected(result.error());
  }
  Value result;
  result.set("reloaded", true).set("units", static_cast<std::uint64_t>(units_.size()));
  return result;
}

Result<Value> Manager::handle_enable(std::string_view name, bool enable) {
  const auto it = units_.find(name);
  if (it == units_.end()) {
    return fail(ErrorCode::not_found, std::format("unit '{}' not found", name));
  }
  const auto& unit = it->second.unit;
  std::vector<std::filesystem::path> links;

  if (enable) {
    if (unit.install.wanted_by.empty() && unit.install.required_by.empty()) {
      return fail(ErrorCode::invalid_argument,
                  std::format("'{}' has no [Install] section (WantedBy= or RequiredBy=)", name));
    }
    const auto create_link = [&](const std::string& target, std::string_view suffix) -> VoidResult {
      const auto directory = options_.config_dir / (target + std::string(suffix));
      std::error_code error;
      std::filesystem::create_directories(directory, error);
      if (error) {
        return fail(ErrorCode::io_error,
                    std::format("cannot create '{}': {}", directory.string(), error.message()));
      }
      const auto path = directory / name;
      std::filesystem::remove(path, error);
      error.clear();
      if (::symlink(("../" + std::string(name)).c_str(), path.c_str()) != 0) {
        return fail(ErrorCode::io_error, std::format("cannot create symlink '{}': {}",
                                                     path.string(), std::strerror(errno)));
      }
      links.push_back(path);
      return {};
    };
    for (const auto& target : unit.install.wanted_by) {
      if (auto result = create_link(target, ".wants"); !result) {
        return std::unexpected(result.error());
      }
    }
    for (const auto& target : unit.install.required_by) {
      if (auto result = create_link(target, ".requires"); !result) {
        return std::unexpected(result.error());
      }
    }
  } else {
    std::error_code error;
    for (const auto& entry : std::filesystem::directory_iterator(options_.config_dir, error)) {
      if (!entry.is_directory()) {
        continue;
      }
      const auto dirname = entry.path().filename().string();
      if (!dirname.ends_with(".wants") && !dirname.ends_with(".requires")) {
        continue;
      }
      std::filesystem::remove(entry.path() / name, error);
      if (error) {
        return fail(ErrorCode::io_error,
                    std::format("cannot remove '{}/{}': {}", entry.path().string(),
                                std::string(name), error.message()));
      }
    }
    if (error) {
      return fail(ErrorCode::io_error, std::format("cannot read '{}': {}",
                                                   options_.config_dir.string(), error.message()));
    }
  }

  if (auto reloaded = load_config(); !reloaded) {
    return std::unexpected(reloaded.error());
  }

  Value link_values = Value::Array{};
  for (const auto& link : links) {
    link_values.push(link.string());
  }
  Value result;
  result.set("unit", std::string(name)).set("enabled", enable).set("links", std::move(link_values));
  return result;
}

Result<Value> Manager::handle_validate(const Value& params) {
  std::filesystem::path directory = options_.config_dir;
  if (const auto* path = params.find("path"); path != nullptr && path->get_string() != nullptr) {
    directory = *path->get_string();
  }
  auto loaded = load_units(directory);
  if (!loaded) {
    return std::unexpected(loaded.error());
  }
  Value warnings = Value::Array{};
  for (const auto& warning : loaded->warnings) {
    warnings.push(warning);
  }
  Value result;
  result.set("path", directory.string())
      .set("units", static_cast<std::uint64_t>(loaded->units.size()))
      .set("warnings", std::move(warnings));
  return result;
}

Value Manager::handle_list_units() const {
  Value units = Value::Array{};
  for (const auto& [name, unit] : units_) {
    units.push(unit_state_value(unit));
  }
  Value result;
  result.set("units", std::move(units));
  return result;
}

Result<Value> Manager::handle_get_unit(std::string_view name) const {
  const auto it = units_.find(name);
  if (it == units_.end()) {
    return fail(ErrorCode::not_found, std::format("unit '{}' not found", name));
  }
  return unit_state_value(it->second);
}

Value Manager::unit_state_value(const RuntimeUnit& unit) const {
  Value result;
  result.set("name", unit.unit.name)
      .set("kind", std::string(sparv::to_string(unit.unit.kind)))
      .set("description", unit.unit.description)
      .set("state", std::string(daemon::to_string(unit.state)))
      .set("pid", static_cast<std::int64_t>(unit.pid))
      .set("jid", static_cast<std::int64_t>(unit.jid))
      .set("restarts", unit.restarts)
      .set("error", unit.last_error);
  return result;
}

Result<std::vector<std::string>> Manager::start_units(std::string_view root) {
  const UnitMap map = unit_map();
  const std::array<std::string, 1> roots{std::string(root)};
  auto plan = plan_start(map, roots);
  if (!plan) {
    return std::unexpected(plan.error());
  }
  for (const auto& warning : plan->warnings) {
    logger_.warning(warning);
  }

  const std::set<std::string, std::less<>> required(plan->required.begin(), plan->required.end());
  std::vector<std::string> started;
  for (const auto& name : plan->order) {
    auto it = units_.find(name);
    if (it == units_.end()) {
      continue;
    }
    auto& unit = it->second;
    if (unit.state == UnitState::active || unit.state == UnitState::activating) {
      continue;
    }
    if (auto result = start_single(unit); !result) {
      unit.state = UnitState::failed;
      unit.last_error = result.error().message;
      logger_.error(std::format("failed to start {}: {}", name, result.error().describe()));
      console_status(std::format("[FAILED] Failed to start {}: {}", name, result.error().message));
      if (required.contains(name) || name == root) {
        return fail(result.error().code,
                    std::format("failed to start '{}': {}", name, result.error().message));
      }
      continue;
    }
    started.push_back(name);
    if (unit.unit.kind == UnitKind::target) {
      console_status(std::format("[  OK  ] Reached target {}", name));
    } else if (unit.state == UnitState::active) {
      console_status(std::format("[  OK  ] Started {}", name));
    } else {
      console_status(std::format("[  OK  ] Starting {}", name));
    }
    if (unit.unit.service.console) {
      // e.g. getty: the console belongs to it from now on.
      console_owned_ = true;
    }
  }
  return started;
}

Result<std::vector<std::string>> Manager::stop_units(std::string_view root) {
  const UnitMap map = unit_map();
  const std::array<std::string, 1> roots{std::string(root)};
  auto plan = plan_stop(map, roots);
  if (!plan) {
    return std::unexpected(plan.error());
  }
  std::vector<std::string> stopped;
  for (const auto& name : plan->order) {
    auto it = units_.find(name);
    if (it == units_.end()) {
      continue;
    }
    if (it->second.state == UnitState::inactive) {
      continue;
    }
    stop_single(it->second);
    stopped.push_back(name);
    console_status(std::format("[  OK  ] Stopped {}", name));
  }
  return stopped;
}

VoidResult Manager::start_single(RuntimeUnit& runtime) {
  const auto now = std::chrono::steady_clock::now();
  if (runtime.unit.kind == UnitKind::target) {
    runtime.state = UnitState::active;
    runtime.state_since = now;
    return {};
  }
  if (runtime.unit.kind == UnitKind::socket) {
    return start_socket(runtime);
  }
  if (runtime.unit.kind == UnitKind::timer) {
    return start_timer(runtime);
  }
  if (runtime.unit.kind == UnitKind::jail) {
    return start_jail(runtime);
  }
  if (runtime.unit.kind == UnitKind::vm) {
    return start_vm(runtime);
  }
  if (runtime.unit.kind == UnitKind::zfs) {
    return start_zfs(runtime);
  }
  if (runtime.unit.kind == UnitKind::device) {
    if (runtime.state == UnitState::active) {
      return {};
    }
    // Passive unit: it becomes active when devd reports a matching event.
    runtime.state = UnitState::activating;
    runtime.state_since = now;
    runtime.last_error.clear();
    logger_.info(std::format("{} is waiting for a matching devd event", runtime.unit.name));
    return {};
  }
  if (runtime.unit.kind != UnitKind::service) {
    return fail(ErrorCode::not_supported, std::format("unit kind '{}' is not supported yet",
                                                      sparv::to_string(runtime.unit.kind)));
  }

  auto& service = runtime.unit.service;
  if (runtime.pid > 0) {
    return fail(ErrorCode::already_exists,
                std::format("'{}' is already running", runtime.unit.name));
  }
  if (runtime.stop_pid > 0) {
    return fail(ErrorCode::already_exists,
                std::format("'{}' still has an ExecStop command running", runtime.unit.name));
  }
  if (service.exec_start.empty()) {
    return fail(ErrorCode::invalid_argument,
                std::format("'{}' has no ExecStart", runtime.unit.name));
  }
  if (service.type == ServiceType::forking && service.pid_file.empty()) {
    return fail(ErrorCode::invalid_argument,
                std::format("'{}': Type=forking requires PIDFile=", runtime.unit.name));
  }

  auto environment = service.environment;
  for (const auto& [dev_name, dev_unit] : units_) {
    if (dev_unit.unit.kind == UnitKind::device &&
        dev_unit.state == UnitState::active) {
      for (const auto& [key, value] : dev_unit.device_env) {
        environment.try_emplace(key, value);
      }
    }
  }
  if (service.type == ServiceType::notify) {
    auto notify_path = ensure_notify_socket(runtime);
    if (!notify_path) {
      return std::unexpected(notify_path.error());
    }
    environment.insert_or_assign("NOTIFY_SOCKET", notify_path->string());
  }

  auto log_fd = open_unit_log(options_.log_dir, runtime.unit.name);
  if (!log_fd) {
    return std::unexpected(log_fd.error());
  }

  SpawnOptions spawn_options;
  spawn_options.argv = service.exec_start;
  spawn_options.environment = std::move(environment);
  spawn_options.working_directory = service.working_directory;
  spawn_options.user = service.user;
  spawn_options.group = service.group;
  spawn_options.stdout_fd = *log_fd;
  spawn_options.stderr_fd = *log_fd;
  spawn_options.pass_fds = sockets_for_service(runtime.unit.name);
  spawn_options.limit_nofile = service.limit_nofile;
  spawn_options.chroot_directory = service.chroot_directory;
  if (!service.jail.empty()) {
    const auto jail_it = units_.find(service.jail);
    if (jail_it == units_.end()) {
      return fail(ErrorCode::not_found, std::format("'{}': jail unit '{}' is not loaded",
                                                    runtime.unit.name, service.jail));
    }
    if (jail_it->second.jid < 0) {
      return fail(ErrorCode::invalid_argument,
                  std::format("'{}': jail '{}' is not running", runtime.unit.name, service.jail));
    }
    spawn_options.jail_id = jail_it->second.jid;
  }
  auto pid = spawn(spawn_options);
  ::close(*log_fd);
  if (!pid) {
    return std::unexpected(pid.error());
  }

  runtime.pid = *pid;
  pid_to_unit_.insert_or_assign(*pid, runtime.unit.name);
  runtime.state = service.type == ServiceType::simple || service.type == ServiceType::idle
                      ? UnitState::active
                      : UnitState::activating;
  runtime.state_since = now;
  runtime.stop_requested = false;
  runtime.restart_pending = false;
  runtime.timed_out = false;
  runtime.kill_sent = false;
  runtime.ready = false;
  runtime.pid_polled = false;
  runtime.pid_file_pending = false;
  runtime.start_timed_out = false;
  runtime.last_error.clear();
  logger_.info(std::format("started {} (pid {})", runtime.unit.name, *pid));
  return {};
}

void Manager::stop_single(RuntimeUnit& unit) {
  unit.restart_pending = false;
  unit.pid_file_pending = false;
  if (unit.unit.kind == UnitKind::socket) {
    stop_socket(unit);
    return;
  }
  if (unit.unit.kind == UnitKind::timer) {
    stop_timer(unit);
    return;
  }
  if (unit.unit.kind == UnitKind::jail) {
    stop_jail(unit);
    return;
  }
  if (unit.unit.kind == UnitKind::vm) {
    stop_vm(unit);
    return;
  }
  if (unit.unit.kind == UnitKind::zfs) {
    stop_zfs(unit);
    return;
  }
  if (unit.unit.kind == UnitKind::device) {
    unit.state = UnitState::inactive;
    unit.stop_requested = false;
    unit.last_error.clear();
    return;
  }
  if (unit.stop_requested) {
    return;
  }
  if (unit.pid <= 0 && unit.stop_pid <= 0 && unit.state != UnitState::active) {
    unit.state = UnitState::inactive;
    unit.last_error.clear();
    return;
  }

  unit.stop_requested = true;
  unit.state = UnitState::deactivating;
  unit.state_since = std::chrono::steady_clock::now();
  unit.kill_sent = false;

  if (unit.stop_pid <= 0 && !unit.unit.service.exec_stop.empty()) {
    auto log_fd = open_unit_log(options_.log_dir, unit.unit.name);
    if (log_fd) {
      SpawnOptions spawn_options;
      spawn_options.argv = unit.unit.service.exec_stop;
      spawn_options.environment = unit.unit.service.environment;
      spawn_options.working_directory = unit.unit.service.working_directory;
      spawn_options.user = unit.unit.service.user;
      spawn_options.group = unit.unit.service.group;
      spawn_options.stdout_fd = *log_fd;
      spawn_options.stderr_fd = *log_fd;
      auto pid = spawn(spawn_options);
      ::close(*log_fd);
      if (pid) {
        unit.stop_pid = *pid;
        pid_to_unit_.insert_or_assign(*pid, unit.unit.name);
        logger_.info(std::format("running ExecStop for {} (pid {})", unit.unit.name, *pid));
        return;
      }
      logger_.warning(
          std::format("{}: cannot run ExecStop: {}", unit.unit.name, pid.error().describe()));
    } else {
      logger_.warning(std::format("{}: cannot open log for ExecStop: {}", unit.unit.name,
                                  log_fd.error().describe()));
    }
  }

  signal_main(unit, SIGTERM);
  if (unit.pid <= 0 && unit.stop_pid <= 0) {
    unit.state = UnitState::inactive;
    unit.stop_requested = false;
  }
}

VoidResult Manager::start_socket(RuntimeUnit& unit) {
  auto& socket = unit.unit.socket;
  if (socket.listen_stream.empty() && socket.listen_datagram.empty()) {
    return fail(ErrorCode::invalid_argument,
                std::format("'{}' has no ListenStream= or ListenDatagram=", unit.unit.name));
  }

  const auto add = [&](const std::string& spec, bool stream) -> VoidResult {
    auto fd = create_listen_socket(spec, stream, socket.socket_mode);
    if (!fd) {
      return std::unexpected(fd.error());
    }
    if (!set_event(*fd, EVFILT_READ, EV_ADD | EV_ENABLE | EV_CLEAR)) {
      ::close(*fd);
      return fail(ErrorCode::io_error, std::format("cannot register '{}' with kqueue", spec));
    }
    listen_fds_.emplace(*fd, unit.unit.name);
    return {};
  };

  for (const auto& spec : socket.listen_stream) {
    if (auto result = add(spec, true); !result) {
      stop_socket(unit);
      return result;
    }
  }
  for (const auto& spec : socket.listen_datagram) {
    if (auto result = add(spec, false); !result) {
      stop_socket(unit);
      return result;
    }
  }

  unit.state = UnitState::active;
  unit.state_since = std::chrono::steady_clock::now();
  unit.last_error.clear();
  logger_.info(std::format("{} is listening ({} socket(s))", unit.unit.name,
                           socket.listen_stream.size() + socket.listen_datagram.size()));
  return {};
}

void Manager::stop_socket(RuntimeUnit& unit) {
  for (auto it = listen_fds_.begin(); it != listen_fds_.end();) {
    if (it->second != unit.unit.name) {
      ++it;
      continue;
    }
    const int fd = it->first;
    (void)set_event(fd, EVFILT_READ, EV_DELETE);
    ::close(fd);
    it = listen_fds_.erase(it);
  }
  for (const auto& spec : unit.unit.socket.listen_stream) {
    if (!spec.empty() && spec.front() == '/') {
      (void)::unlink(spec.c_str());
    }
  }
  for (const auto& spec : unit.unit.socket.listen_datagram) {
    if (!spec.empty() && spec.front() == '/') {
      (void)::unlink(spec.c_str());
    }
  }
  unit.state = UnitState::inactive;
  unit.stop_requested = false;
  unit.last_error.clear();
}

VoidResult Manager::start_vm(RuntimeUnit& unit) {
  auto spec = vm_spec_from_unit(unit.unit);
  if (!spec) {
    return std::unexpected(spec.error());
  }
  auto argv = bhyve_argv(*spec);
  if (!argv) {
    return std::unexpected(argv.error());
  }
  auto log_fd = open_unit_log(options_.log_dir, unit.unit.name);
  if (!log_fd) {
    return std::unexpected(log_fd.error());
  }

  SpawnOptions spawn_options;
  spawn_options.argv = std::move(*argv);
  spawn_options.stdout_fd = *log_fd;
  spawn_options.stderr_fd = *log_fd;
  auto pid = spawn(spawn_options);
  ::close(*log_fd);
  if (!pid) {
    return std::unexpected(pid.error());
  }

  unit.pid = *pid;
  pid_to_unit_.insert_or_assign(*pid, unit.unit.name);
  unit.state = UnitState::active;
  unit.state_since = std::chrono::steady_clock::now();
  unit.stop_requested = false;
  unit.restart_pending = false;
  unit.kill_sent = false;
  unit.last_error.clear();
  logger_.info(std::format("started {} (bhyve pid {})", unit.unit.name, *pid));
  return {};
}

void Manager::stop_vm(RuntimeUnit& unit) {
  if (unit.pid <= 0) {
    unit.state = UnitState::inactive;
    return;
  }
  if (unit.stop_requested) {
    return;
  }
  unit.stop_requested = true;
  unit.state = UnitState::deactivating;
  unit.state_since = std::chrono::steady_clock::now();
  unit.kill_sent = false;
  signal_main(unit, SIGTERM);
  logger_.info(std::format("stopping {} (bhyve pid {})", unit.unit.name, unit.pid));
}

VoidResult Manager::start_zfs(RuntimeUnit& unit) {
  auto spec = dataset_spec_from_unit(unit.unit);
  if (!spec) {
    return std::unexpected(spec.error());
  }
  if (auto ensured = ensure_dataset(*spec); !ensured) {
    return ensured;
  }
  unit.state = UnitState::active;
  unit.state_since = std::chrono::steady_clock::now();
  unit.last_error.clear();
  logger_.info(std::format("{} is active (dataset '{}')", unit.unit.name, spec->dataset));
  return {};
}

void Manager::stop_zfs(RuntimeUnit& unit) {
  auto spec = dataset_spec_from_unit(unit.unit);
  if (!spec) {
    unit.state = UnitState::failed;
    unit.last_error = spec.error().message;
    logger_.error(std::format("{}: {}", unit.unit.name, spec.error().describe()));
    return;
  }
  if (auto unmounted = unmount_dataset(*spec); !unmounted) {
    unit.state = UnitState::failed;
    unit.last_error = unmounted.error().message;
    logger_.error(std::format("{}: {}", unit.unit.name, unmounted.error().describe()));
    return;
  }
  unit.state = UnitState::inactive;
  unit.stop_requested = false;
  unit.last_error.clear();
  logger_.info(std::format("{} stopped (dataset '{}')", unit.unit.name, spec->dataset));
}

Result<pid_t> Manager::spawn_vm_destroy(RuntimeUnit& unit) {
  auto spec = vm_spec_from_unit(unit.unit);
  if (!spec) {
    return std::unexpected(spec.error());
  }
  auto argv = bhyvectl_destroy_argv(*spec);
  if (!argv) {
    return std::unexpected(argv.error());
  }
  auto log_fd = open_unit_log(options_.log_dir, unit.unit.name);
  if (!log_fd) {
    return std::unexpected(log_fd.error());
  }

  SpawnOptions spawn_options;
  spawn_options.argv = std::move(*argv);
  spawn_options.stdout_fd = *log_fd;
  spawn_options.stderr_fd = *log_fd;
  auto pid = spawn(spawn_options);
  ::close(*log_fd);
  return pid;
}

VoidResult Manager::start_timer(RuntimeUnit& unit) {
  const auto& timer = unit.unit.timer;
  if (!timer.on_boot_ms && !timer.on_active_ms && !timer.on_unit_active_ms) {
    return fail(
        ErrorCode::invalid_argument,
        std::format("'{}' has no OnBootSec=, OnActiveSec= or OnUnitActiveSec=", unit.unit.name));
  }
  unit.timer_started = std::chrono::steady_clock::now();
  unit.timer_boot_done = false;
  unit.timer_active_done = false;
  unit.state = UnitState::active;
  unit.state_since = unit.timer_started;
  unit.last_error.clear();
  arm_timer(unit);
  logger_.info(std::format("{} is armed", unit.unit.name));
  return {};
}

void Manager::stop_timer(RuntimeUnit& unit) {
  unit.timer_armed = false;
  unit.state = UnitState::inactive;
  unit.stop_requested = false;
  unit.last_error.clear();
}

void Manager::arm_timer(RuntimeUnit& unit) {
  const auto& timer = unit.unit.timer;
  const auto now = std::chrono::steady_clock::now();
  std::optional<std::chrono::steady_clock::time_point> next;

  const auto consider = [&next](std::chrono::steady_clock::time_point candidate) {
    next = next ? std::min(*next, candidate) : candidate;
  };

  if (timer.on_boot_ms && !unit.timer_boot_done) {
    consider(boot_time_ + std::chrono::milliseconds(*timer.on_boot_ms));
  }
  if (timer.on_active_ms && !unit.timer_active_done) {
    consider(unit.timer_started + std::chrono::milliseconds(*timer.on_active_ms));
  }
  if (timer.on_unit_active_ms) {
    consider(now + std::chrono::milliseconds(*timer.on_unit_active_ms));
  }

  if (next) {
    unit.timer_next = *next;
    unit.timer_armed = true;
  } else {
    unit.timer_armed = false;
  }
}

void Manager::handle_timer_elapsed(RuntimeUnit& unit) {
  const auto& timer = unit.unit.timer;
  const auto now = std::chrono::steady_clock::now();

  if (timer.on_boot_ms && !unit.timer_boot_done &&
      boot_time_ + std::chrono::milliseconds(*timer.on_boot_ms) <= now) {
    unit.timer_boot_done = true;
  }
  if (timer.on_active_ms && !unit.timer_active_done &&
      unit.timer_started + std::chrono::milliseconds(*timer.on_active_ms) <= now) {
    unit.timer_active_done = true;
  }

  const std::string unit_name = unit_for_timer(unit);
  const auto service_it = units_.find(unit_name);
  if (service_it == units_.end()) {
    logger_.warning(std::format("{} activates {}, which is not loaded", unit.unit.name, unit_name));
  } else {
    const auto state = service_it->second.state;
    if (state != UnitState::active && state != UnitState::activating &&
        state != UnitState::deactivating) {
      logger_.info(std::format("{} elapsed, starting {}", unit.unit.name, unit_name));
      if (auto started = start_units(unit_name); !started) {
        logger_.error(std::format("cannot activate {}: {}", unit_name, started.error().describe()));
      }
    }
  }
  arm_timer(unit);
}

VoidResult Manager::start_jail(RuntimeUnit& unit) {
  auto spec = jail_spec_from_unit(unit.unit);
  if (!spec) {
    return std::unexpected(spec.error());
  }
  auto jid = create_jail(*spec);
  if (!jid) {
    return std::unexpected(jid.error());
  }
  unit.jid = *jid;
  const auto rollback = [&]() {
    (void)remove_jail_mounts(*spec);
    (void)remove_jail_rctl(*spec);
    (void)remove_jail(*jid);
    unit.jid = -1;
  };
  if (auto mounted = apply_jail_mounts(*spec); !mounted) {
    rollback();
    return mounted;
  }
  if (auto limited = apply_jail_rctl(*spec); !limited) {
    rollback();
    return limited;
  }
  unit.state = UnitState::active;
  unit.state_since = std::chrono::steady_clock::now();
  unit.last_error.clear();
  logger_.info(
      std::format("{} is running (jid {}, path '{}')", unit.unit.name, unit.jid, spec->path));
  return {};
}

void Manager::stop_jail(RuntimeUnit& unit) {
  // Services living in the jail are stopped first: removing the jail kills
  // every remaining process in it.
  for (auto& [name, runtime] : units_) {
    if (runtime.unit.kind != UnitKind::service || runtime.unit.service.jail != unit.unit.name) {
      continue;
    }
    if (runtime.pid > 0 || runtime.state == UnitState::active) {
      stop_single(runtime);
    }
  }

  if (auto spec = jail_spec_from_unit(unit.unit); spec) {
    if (auto unmounted = remove_jail_mounts(*spec); !unmounted) {
      logger_.warning(std::format("{}: {}", unit.unit.name, unmounted.error().describe()));
    }
    if (auto unlimited = remove_jail_rctl(*spec); !unlimited) {
      logger_.warning(std::format("{}: {}", unit.unit.name, unlimited.error().describe()));
    }
  }
  if (unit.jid >= 0) {
    if (auto removed = remove_jail(unit.jid); !removed) {
      unit.state = UnitState::failed;
      unit.last_error = removed.error().message;
      logger_.error(std::format("{}: {}", unit.unit.name, removed.error().describe()));
      return;
    }
    logger_.info(std::format("{} removed (jid {})", unit.unit.name, unit.jid));
    unit.jid = -1;
  }
  unit.state = UnitState::inactive;
  unit.stop_requested = false;
  unit.last_error.clear();
}

std::string Manager::unit_for_timer(const RuntimeUnit& timer_unit) const {
  if (!timer_unit.unit.timer.unit.empty()) {
    return timer_unit.unit.timer.unit;
  }
  std::string name = timer_unit.unit.name;
  constexpr std::string_view suffix = ".timer";
  if (name.ends_with(suffix)) {
    name.replace(name.size() - suffix.size(), suffix.size(), ".service");
  } else {
    name += ".service";
  }
  return name;
}

std::string Manager::service_for_socket(const RuntimeUnit& socket_unit) const {
  if (!socket_unit.unit.socket.service.empty()) {
    return socket_unit.unit.socket.service;
  }
  std::string name = socket_unit.unit.name;
  constexpr std::string_view suffix = ".socket";
  if (name.ends_with(suffix)) {
    name.replace(name.size() - suffix.size(), suffix.size(), ".service");
  } else {
    name += ".service";
  }
  return name;
}

std::vector<int> Manager::sockets_for_service(std::string_view service_name) const {
  std::vector<int> result;
  for (const auto& [fd, socket_unit_name] : listen_fds_) {
    const auto it = units_.find(socket_unit_name);
    if (it == units_.end() || it->second.state != UnitState::active) {
      continue;
    }
    if (std::string_view(service_for_socket(it->second)) == service_name) {
      result.push_back(fd);
    }
  }
  return result;
}

void Manager::handle_socket_event(int fd) {
  if (shutting_down_) {
    return;
  }
  const auto fd_it = listen_fds_.find(fd);
  if (fd_it == listen_fds_.end()) {
    return;
  }
  const auto socket_it = units_.find(fd_it->second);
  if (socket_it == units_.end()) {
    return;
  }
  const std::string service_name = service_for_socket(socket_it->second);
  const auto service_it = units_.find(service_name);
  if (service_it == units_.end()) {
    logger_.warning(std::format("{} activates {}, which is not loaded", socket_it->second.unit.name,
                                service_name));
    return;
  }
  const auto state = service_it->second.state;
  if (state == UnitState::active || state == UnitState::activating ||
      state == UnitState::deactivating) {
    return;
  }
  logger_.info(
      std::format("connection on {}, starting {}", socket_it->second.unit.name, service_name));
  if (auto started = start_units(service_name); !started) {
    logger_.error(std::format("cannot activate {}: {}", service_name, started.error().describe()));
  }
}

void Manager::handle_devd_event() {
  std::array<char, 16384> buffer{};
  for (;;) {
    const ssize_t received = ::recv(devd_fd_, buffer.data(), buffer.size(), 0);
    if (received < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return;
      }
      logger_.warning(std::format("devd: recv: {}", std::strerror(errno)));
      break;
    }
    if (received == 0) {
      logger_.info("devd disconnected");
      break;
    }
    std::string_view text(buffer.data(), static_cast<std::size_t>(received));
    while (!text.empty()) {
      const auto newline = text.find('\n');
      const auto line = text.substr(0, newline);
      text.remove_prefix(newline == std::string_view::npos ? text.size() : newline + 1);
      if (line.empty()) {
        continue;
      }
      if (auto event = parse_devd_event(line); event) {
        update_device_units(*event);
      }
    }
  }
  (void)set_event(devd_fd_, EVFILT_READ, EV_DELETE);
  ::close(devd_fd_);
  devd_fd_ = -1;
  devd_retry_at_ = std::chrono::steady_clock::now() + std::chrono::seconds(5);
}

void Manager::update_device_units(const DevdEvent& event) {
  logger_.debug(std::format("devd event: {}", event.raw));
  std::vector<std::string> matching;
  for (const auto& [name, unit] : units_) {
    if (unit.unit.kind == UnitKind::device &&
        (event.attach ? devd_event_matches(unit.unit.device.match, event)
                      : devd_detach_matches(unit.unit.device.match, event))) {
      matching.push_back(name);
    }
  }

  const auto now = std::chrono::steady_clock::now();
  for (const auto& name : matching) {
    auto it = units_.find(name);
    if (it == units_.end()) {
      continue;
    }
    auto& unit = it->second;
    if (event.attach) {
      if (unit.state == UnitState::active) {
        continue;
      }
      unit.state = UnitState::active;
      unit.state_since = now;
      unit.last_error.clear();
      unit.device_env.clear();
      for (const auto& [key, value] : event.fields) {
        std::string env_key = "SPARV_DEVICE_";
        for (char ch : key) {
          env_key += (ch >= 'a' && ch <= 'z') ? static_cast<char>(ch - 'a' + 'A')
                     : (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ? ch : '_';
        }
        unit.device_env[env_key] = value;
      }
      if (auto cdev = event.fields.find("cdev"); cdev != event.fields.end()) {
        unit.device_env["SPARV_DEVICE"] = "/dev/" + cdev->second;
        unit.device_env["SPARV_DEVICE_NAME"] = cdev->second;
      }
      logger_.info(std::format("{} is available", name));
      // Wants= (including <device>.wants/ links) start with the device.
      if (auto started = start_units(name); !started) {
        logger_.error(
            std::format("cannot start units for {}: {}", name, started.error().describe()));
      }
    } else {
      if (unit.state == UnitState::inactive) {
        continue;
      }
      logger_.info(std::format("{} is gone", name));
      if (unit.unit.device.stop_on_detach) {
        if (auto stopped = stop_units(name); !stopped) {
          logger_.error(
              std::format("cannot stop units for {}: {}", name, stopped.error().describe()));
        }
      } else {
        unit.state = UnitState::inactive;
        unit.state_since = now;
        unit.stop_requested = false;
      }
    }
  }
}

void Manager::scan_devices() {
  // devd does not replay: synthesize attach events for cdevs already
  // present so .device units activate at boot/reconnect.
  std::error_code error;
  for (const auto& entry : std::filesystem::directory_iterator("/dev", error)) {
    DevdEvent event;
    event.attach = true;
    event.fields["system"] = "DEVFS";
    event.fields["subsystem"] = "CDEV";
    event.fields["type"] = "CREATE";
    event.fields["cdev"] = entry.path().filename().string();
    event.raw = "scan cdev=" + event.fields["cdev"];
    update_device_units(event);
  }
}

void Manager::do_reexec() {
  // daemon-reexec: exec new sparvd binary (same argv) without reboot.
  // Preserve control listen fd + unit pid/state via runtime state file.
  const auto state_path = options_.runtime_dir / "reexec.state";
  {
    std::ofstream out(state_path);
    for (const auto& [name, unit] : units_) {
      out << name << ' ' << unit.pid << ' ' << unit.jid << ' '
          << static_cast<int>(unit.state) << '\n';
    }
  }
  const int flags = ::fcntl(listen_fd_, F_GETFD);
  if (flags >= 0) {
    (void)::fcntl(listen_fd_, F_SETFD, flags & ~FD_CLOEXEC);
  }
  ::setenv("SPARV_REEXEC_LISTEN_FD", std::to_string(listen_fd_).c_str(), 1);
  std::vector<char*> argv;
  std::vector<std::string> storage = options_.argv;
  if (storage.empty()) storage.push_back("sparvd");
  for (auto& arg : storage) argv.push_back(arg.data());
  argv.push_back(nullptr);
  char exe[4096]{};
  const ssize_t len = ::readlink("/proc/curproc/file", exe, sizeof(exe) - 1);
  const char* path = len > 0 ? exe : argv[0];
  logger_.info(std::format("daemon-reexec: exec {}", path));
  ::execv(path, argv.data());
  logger_.error(std::format("daemon-reexec failed: {}", std::strerror(errno)));
  reexec_requested_ = false;
}

void Manager::reap_children() {
  for (;;) {
    int status = 0;
    const pid_t pid = ::waitpid(-1, &status, WNOHANG);
    if (pid <= 0) {
      break;
    }
    const auto it = pid_to_unit_.find(pid);
    if (it == pid_to_unit_.end()) {
      logger_.debug(std::format("reaped orphan pid {}", pid));
      continue;
    }
    const std::string name = it->second;
    pid_to_unit_.erase(it);
    const auto unit_it = units_.find(name);
    if (unit_it == units_.end()) {
      continue;
    }
    auto& unit = unit_it->second;
    if (pid == unit.stop_pid) {
      on_stop_command_exit(unit, status);
      continue;
    }
    if (pid == unit.pid) {
      on_child_exit(unit, status);
      continue;
    }
    logger_.debug(std::format("reaped pid {} with no matching unit process", pid));
  }
}

void Manager::on_child_exit(RuntimeUnit& unit, int status) {
  unit.pid = -1;
  unit.pid_polled = false;
  const auto now = std::chrono::steady_clock::now();
  const bool exited_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
  const bool ran_long_enough = now - unit.state_since > std::chrono::seconds(10);

  if (unit.unit.kind == UnitKind::vm) {
    // bhyve has exited; destroy the VM so the name is not left registered.
    auto destroy = spawn_vm_destroy(unit);
    if (destroy) {
      unit.stop_pid = *destroy;
      pid_to_unit_.insert_or_assign(*destroy, unit.unit.name);
      unit.stop_requested = true;
      unit.state = UnitState::deactivating;
      unit.state_since = now;
      return;
    }
    logger_.warning(
        std::format("{}: cannot clean up the VM: {}", unit.unit.name, destroy.error().describe()));
    unit.state = exited_ok ? UnitState::inactive : UnitState::failed;
    unit.last_error = exited_ok ? "" : std::format("exited with {}", describe_status(status));
    return;
  }

  if (unit.stop_requested) {
    on_process_exit(unit, status, exited_ok);
    return;
  }

  const auto& service = unit.unit.service;
  if (service.type == ServiceType::oneshot) {
    if (exited_ok) {
      unit.state = service.remain_after_exit ? UnitState::active : UnitState::inactive;
      unit.last_error.clear();
      logger_.info(std::format("{} completed", unit.unit.name));
    } else {
      unit.state = UnitState::failed;
      unit.last_error = std::format("exited with {}", describe_status(status));
      logger_.error(std::format("{} failed: {}", unit.unit.name, unit.last_error));
      if (service.restart == RestartPolicy::always ||
          service.restart == RestartPolicy::on_failure) {
        schedule_restart(unit);
      }
    }
    return;
  }

  if (service.type == ServiceType::forking && unit.state == UnitState::activating) {
    if (!exited_ok) {
      logger_.error(
          std::format("{}: launcher failed ({})", unit.unit.name, describe_status(status)));
      apply_restart_policy(unit, status, false);
      return;
    }
    auto adopted = adopt_pid_file(unit);
    if (!adopted) {
      // The daemon may not have written its PIDFile yet: retry from the tick
      // until the start timeout expires instead of failing immediately.
      unit.pid_file_pending = true;
      unit.state_since = now;
      logger_.info(std::format("{} forked, waiting for PIDFile '{}'", unit.unit.name,
                               unit.unit.service.pid_file));
      return;
    }
    unit.ready = true;
    unit.state = UnitState::active;
    unit.state_since = now;
    logger_.info(std::format("{} forked, adopted pid {}", unit.unit.name, *adopted));
    return;
  }

  if (service.type == ServiceType::notify && unit.state == UnitState::activating && !unit.ready) {
    logger_.error(std::format("{}: exited before sending READY=1", unit.unit.name));
    apply_restart_policy(unit, status, false);
    return;
  }

  if (exited_ok && ran_long_enough) {
    unit.restarts = 0;
  }
  apply_restart_policy(unit, status, exited_ok);
}

void Manager::on_process_exit(RuntimeUnit& unit, int status, bool exited_ok) {
  if (unit.stop_requested) {
    if (unit.start_timed_out) {
      unit.start_timed_out = false;
      unit.stop_requested = false;
      unit.restart_pending = false;
      unit.state = UnitState::failed;
      unit.last_error = "start timed out";
      logger_.error(std::format("{} failed to start in time", unit.unit.name));
      apply_restart_policy(unit, status, false);
      return;
    }
    const bool restart = unit.restart_after_stop;
    unit.stop_requested = false;
    unit.restart_after_stop = false;
    unit.restart_pending = false;
    unit.state = unit.timed_out ? UnitState::failed : UnitState::inactive;
    if (unit.timed_out) {
      unit.last_error = "stop timed out";
    }
    logger_.info(std::format("stopped {} ({})", unit.unit.name, describe_status(status)));
    if (restart) {
      unit.restart_pending = true;
      unit.restart_at = std::chrono::steady_clock::now();
      unit.state = UnitState::activating;
    }
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  if (exited_ok && now - unit.state_since > std::chrono::seconds(10)) {
    unit.restarts = 0;
  }
  apply_restart_policy(unit, status, exited_ok);
}

void Manager::on_stop_command_exit(RuntimeUnit& unit, int status) {
  unit.stop_pid = -1;
  const bool exited_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
  if (exited_ok) {
    logger_.info(std::format("{}: ExecStop finished", unit.unit.name));
  } else {
    logger_.warning(
        std::format("{}: ExecStop failed ({})", unit.unit.name, describe_status(status)));
  }

  if (unit.restart_after_stop) {
    unit.restart_after_stop = false;
    unit.stop_requested = false;
    unit.state = UnitState::inactive;
    if (auto result = start_single(unit); !result) {
      unit.state = UnitState::failed;
      unit.last_error = result.error().message;
      logger_.error(
          std::format("restart of {} failed: {}", unit.unit.name, result.error().describe()));
    }
    return;
  }

  if (unit.pid > 0) {
    signal_main(unit, SIGTERM);
    return;
  }
  if (unit.restart_pending) {
    unit.restart_pending = false;
    if (auto result = start_single(unit); !result) {
      unit.state = UnitState::failed;
      unit.last_error = result.error().message;
      logger_.error(
          std::format("restart of {} failed: {}", unit.unit.name, result.error().describe()));
    }
    return;
  }
  if (unit.state == UnitState::deactivating) {
    unit.state = UnitState::inactive;
    unit.stop_requested = false;
  }
}

void Manager::apply_restart_policy(RuntimeUnit& unit, int status, bool exited_ok) {
  const auto& service = unit.unit.service;
  const bool should_restart = service.restart == RestartPolicy::always ||
                              (service.restart == RestartPolicy::on_failure && !exited_ok);
  if (should_restart) {
    schedule_restart(unit);
    return;
  }
  unit.state = exited_ok ? UnitState::inactive : UnitState::failed;
  unit.last_error = exited_ok ? "" : std::format("exited with {}", describe_status(status));
  if (exited_ok) {
    logger_.info(std::format("{} exited", unit.unit.name));
  } else {
    logger_.error(std::format("{} failed: {}", unit.unit.name, unit.last_error));
  }
}

void Manager::signal_main(RuntimeUnit& unit, int signal_number) {
  if (unit.pid <= 0) {
    return;
  }
  int result = 0;
  if (pid_to_unit_.contains(unit.pid)) {
    // Direct child: it leads its own process group.
    result = ::kill(-unit.pid, signal_number);
    if (result != 0 && errno == ESRCH) {
      result = ::kill(unit.pid, signal_number);
    }
  } else {
    // Adopted daemon from a PID file.
    result = ::kill(unit.pid, signal_number);
  }
  if (result != 0 && errno != ESRCH) {
    logger_.warning(std::format("cannot send signal {} to {} (pid {}): {}", signal_number,
                                unit.unit.name, unit.pid, std::strerror(errno)));
  }
}

void Manager::handle_proc_event(pid_t pid, int status) {
  const auto it = tracked_pids_.find(pid);
  if (it == tracked_pids_.end()) {
    return;
  }
  const std::string name = it->second;
  tracked_pids_.erase(it);
  const auto unit_it = units_.find(name);
  if (unit_it == units_.end()) {
    return;
  }
  auto& unit = unit_it->second;
  if (unit.pid != pid) {
    return;
  }
  unit.pid = -1;
  unit.pid_polled = false;
  const bool exited_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
  logger_.info(std::format("{} (pid {}) exited ({})", name, pid, describe_status(status)));
  on_process_exit(unit, status, exited_ok);
}

Result<pid_t> Manager::adopt_pid_file(RuntimeUnit& unit) {
  const auto& path = unit.unit.service.pid_file;
  std::ifstream input(path);
  if (!input) {
    return fail(ErrorCode::io_error, std::format("cannot read PIDFile '{}'", path));
  }
  long long value = 0;
  input >> value;
  if (!input || value <= 1) {
    return fail(ErrorCode::parse_error, std::format("invalid pid in PIDFile '{}'", path));
  }
  const auto pid = static_cast<pid_t>(value);
  if (::kill(pid, 0) != 0 && errno == ESRCH) {
    return fail(ErrorCode::not_found,
                std::format("pid {} from PIDFile '{}' is not running", pid, path));
  }

  unit.pid = pid;
  unit.pid_polled = false;
  struct kevent event{};
  EV_SET(&event, pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
  if (::kevent(kqueue_fd_, &event, 1, nullptr, 0, nullptr) != 0) {
    if (errno == ESRCH) {
      unit.pid = -1;
      return fail(ErrorCode::not_found,
                  std::format("pid {} from PIDFile '{}' already exited", pid, path));
    }
    logger_.warning(std::format("cannot watch pid {} with kqueue ({}); polling instead", pid,
                                std::strerror(errno)));
    unit.pid_polled = true;
  } else {
    tracked_pids_.insert_or_assign(pid, unit.unit.name);
  }
  return pid;
}

Result<std::filesystem::path> Manager::ensure_notify_socket(const RuntimeUnit& unit) {
  for (const auto& [fd, notify] : notify_sockets_) {
    if (notify.unit == unit.unit.name) {
      return notify.path;
    }
  }

  std::error_code error;
  const auto directory = options_.runtime_dir / "notify";
  std::filesystem::create_directories(directory, error);
  if (error) {
    return fail(ErrorCode::io_error,
                std::format("cannot create '{}': {}", directory.string(), error.message()));
  }

  std::string safe_name = unit.unit.name;
  for (char& character : safe_name) {
    if (character == '/' || character == '\0') {
      character = '_';
    }
  }
  const auto path = directory / (safe_name + ".sock");
  (void)::unlink(path.c_str());

  const int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return fail(ErrorCode::io_error, std::format("socket: {}", std::strerror(errno)));
  }
  struct sockaddr_un address{};
  address.sun_family = AF_UNIX;
  const std::string text = path.string();
  if (text.size() >= sizeof(address.sun_path)) {
    ::close(fd);
    return fail(ErrorCode::invalid_argument,
                std::format("notify socket path '{}' is too long", text));
  }
  std::memcpy(address.sun_path, text.c_str(), text.size() + 1);
  if (::bind(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
    const int bind_error = errno;
    ::close(fd);
    return fail(ErrorCode::io_error, std::format("bind({}): {}", text, std::strerror(bind_error)));
  }

  auto identity = resolve_identity(unit.unit.service.user, unit.unit.service.group);
  if (!identity) {
    ::close(fd);
    (void)::unlink(path.c_str());
    return std::unexpected(identity.error());
  }
  if (::chown(path.c_str(), identity->uid, identity->gid) != 0 ||
      ::chmod(path.c_str(), 0600) != 0) {
    const int permission_error = errno;
    ::close(fd);
    (void)::unlink(path.c_str());
    return fail(ErrorCode::io_error, std::format("cannot restrict notify socket '{}': {}", text,
                                                 std::strerror(permission_error)));
  }

  if (!set_event(fd, EVFILT_READ, EV_ADD | EV_ENABLE)) {
    ::close(fd);
    (void)::unlink(path.c_str());
    return fail(ErrorCode::io_error, "cannot register the notify socket with kqueue");
  }
  notify_sockets_.emplace(fd, NotifySocket{unit.unit.name, path});
  return path;
}

void Manager::handle_notify(int fd) {
  const auto socket_it = notify_sockets_.find(fd);
  if (socket_it == notify_sockets_.end()) {
    return;
  }
  const std::string name = socket_it->second.unit;
  std::array<char, 16384> buffer{};
  for (;;) {
    const ssize_t received = ::recv(fd, buffer.data(), buffer.size(), 0);
    if (received < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (received == 0) {
      break;
    }
    std::string_view text(buffer.data(), static_cast<std::size_t>(received));
    bool ready = false;
    while (!text.empty()) {
      const auto newline = text.find('\n');
      const auto line = text.substr(0, newline);
      text.remove_prefix(newline == std::string_view::npos ? text.size() : newline + 1);
      if (line == "READY=1") {
        ready = true;
      }
    }
    if (!ready) {
      continue;
    }
    const auto unit_it = units_.find(name);
    if (unit_it == units_.end()) {
      continue;
    }
    auto& unit = unit_it->second;
    if (unit.unit.service.type != ServiceType::notify || unit.state != UnitState::activating) {
      continue;
    }
    unit.ready = true;
    unit.state = UnitState::active;
    unit.state_since = std::chrono::steady_clock::now();
    logger_.info(std::format("{} is ready", name));
  }
}

void Manager::schedule_restart(RuntimeUnit& unit) {
  ++unit.restarts;
  const unsigned exponent = std::min(unit.restarts - 1, 8U);
  const std::uint64_t base = std::max<std::uint64_t>(unit.unit.service.restart_delay_ms, 1);
  const auto delay = std::min<std::uint64_t>(base << exponent, 30'000);
  unit.restart_at = std::chrono::steady_clock::now() + std::chrono::milliseconds(delay);
  unit.restart_pending = true;
  unit.state = UnitState::activating;
  logger_.warning(
      std::format("restarting {} in {} ms (attempt {})", unit.unit.name, delay, unit.restarts));
}

void Manager::tick() {
  if (reexec_requested_) {
    do_reexec();
  }
  const auto now = std::chrono::steady_clock::now();

  // Reconnect to devd when it restarts (or was not running at startup).
  if (devd_fd_ < 0 && !shutting_down_ && now >= devd_retry_at_) {
    devd_retry_at_ = now + std::chrono::seconds(5);
    if (auto connected = connect_devd(); !connected) {
      logger_.debug(connected.error().describe());
    }
  }

  for (auto& [name, unit] : units_) {
    if (unit.pid > 0) {
      if (unit.state == UnitState::activating && !unit.stop_requested) {
        const auto timeout = std::chrono::milliseconds(unit.unit.service.timeout_start_ms);
        if (now - unit.state_since >= timeout) {
          unit.last_error = "start timed out";
          unit.timed_out = true;
          unit.start_timed_out = true;
          logger_.error(std::format("{}: start timed out after {} ms, sending SIGKILL", name,
                                    unit.unit.service.timeout_start_ms));
          signal_main(unit, SIGKILL);
          unit.stop_requested = true;
          unit.state = UnitState::deactivating;
          unit.state_since = now;
          unit.kill_sent = true;
        }
      } else if (unit.state == UnitState::deactivating && !unit.kill_sent) {
        const auto timeout = std::chrono::milliseconds(unit.unit.service.timeout_stop_ms);
        if (now - unit.state_since >= timeout) {
          logger_.warning(std::format("{}: stop timed out, sending SIGKILL", name));
          if (unit.stop_pid > 0) {
            (void)::kill(unit.stop_pid, SIGKILL);
          }
          signal_main(unit, SIGKILL);
          unit.kill_sent = true;
        }
      }
    } else if (unit.state == UnitState::deactivating && unit.stop_pid > 0 && !unit.kill_sent) {
      const auto timeout = std::chrono::milliseconds(unit.unit.service.timeout_stop_ms);
      if (now - unit.state_since >= timeout) {
        logger_.warning(std::format("{}: ExecStop timed out, sending SIGKILL", name));
        (void)::kill(unit.stop_pid, SIGKILL);
        unit.kill_sent = true;
      }
    }

    // Polling fallback for adopted daemons that kqueue cannot watch.
    if (unit.pid_polled && unit.pid > 0 && ::kill(unit.pid, 0) != 0 && errno == ESRCH) {
      const pid_t exited_pid = unit.pid;
      unit.pid = -1;
      unit.pid_polled = false;
      logger_.info(std::format("{} (pid {}) exited (polled)", name, exited_pid));
      on_process_exit(unit, 0, false);
      continue;
    }

    // A forking launcher exited before its PIDFile was written.
    if (unit.pid_file_pending) {
      auto adopted = adopt_pid_file(unit);
      if (adopted) {
        unit.pid_file_pending = false;
        unit.ready = true;
        unit.state = UnitState::active;
        unit.state_since = now;
        logger_.info(std::format("{} forked, adopted pid {}", name, *adopted));
        continue;
      }
      const auto timeout = std::chrono::milliseconds(unit.unit.service.timeout_start_ms);
      if (now - unit.state_since >= timeout) {
        unit.pid_file_pending = false;
        unit.last_error = std::format("PIDFile '{}' did not appear: {}", unit.unit.service.pid_file,
                                      adopted.error().message);
        logger_.error(std::format("{}: {}", name, unit.last_error));
        apply_restart_policy(unit, 0, false);
      }
      continue;
    }

    if (unit.unit.kind == UnitKind::timer && unit.state == UnitState::active && unit.timer_armed &&
        now >= unit.timer_next) {
      handle_timer_elapsed(unit);
    }

    if (unit.restart_pending && now >= unit.restart_at) {
      unit.restart_pending = false;
      if (auto result = start_single(unit); !result) {
        unit.state = UnitState::failed;
        unit.last_error = result.error().message;
        logger_.error(std::format("restart of {} failed: {}", name, result.error().describe()));
      }
    }
  }

  if (shutting_down_) {
    if (!has_live_children()) {
      finish_shutdown();
      return;
    }
    if (now >= shutdown_deadline_) {
      for (auto& [name, unit] : units_) {
        if ((unit.pid > 0 || unit.stop_pid > 0) && !unit.kill_sent) {
          if (unit.stop_pid > 0) {
            (void)::kill(unit.stop_pid, SIGKILL);
          }
          signal_main(unit, SIGKILL);
          unit.kill_sent = true;
        }
      }
      if (now >= shutdown_hard_deadline_) {
        logger_.warning("shutdown deadline passed with live children; exiting");
        finish_shutdown();
      }
    }
  }
}

bool Manager::has_live_children() const {
  return std::any_of(units_.begin(), units_.end(), [](const auto& entry) {
    return entry.second.pid > 0 || entry.second.stop_pid > 0;
  });
}

void Manager::begin_shutdown() {
  shutting_down_ = true;
  const auto now = std::chrono::steady_clock::now();
  shutdown_deadline_ = now + std::chrono::seconds(5);
  shutdown_hard_deadline_ = shutdown_deadline_ + std::chrono::seconds(1);
  logger_.info("shutting down");
  for (auto& [name, unit] : units_) {
    unit.restart_pending = false;
    unit.restart_after_stop = false;
    if (unit.pid > 0 || unit.stop_pid > 0 || unit.state == UnitState::active) {
      stop_single(unit);
    }
  }
}

void Manager::finish_shutdown() {
  logger_.info("shutdown complete");
  running_ = false;
}

} // namespace sparv::daemon
