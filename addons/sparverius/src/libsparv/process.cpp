#include "sparv/process.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <grp.h>
#include <map>
#include <pwd.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include <array>

// clang-format off
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/jail.h>
#endif
#include <sys/resource.h>
// clang-format on

extern char** environ;

namespace sparv {
namespace {

constexpr std::string_view default_path =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

[[nodiscard]] std::vector<std::string>
build_environment(const std::map<std::string, std::string, std::less<>>& overrides) {
  std::map<std::string, std::string, std::less<>> merged;
  for (char** entry = environ; entry != nullptr && *entry != nullptr; ++entry) {
    const std::string_view text = *entry;
    const auto equals = text.find('=');
    if (equals != std::string_view::npos) {
      merged.insert_or_assign(std::string(text.substr(0, equals)),
                              std::string(text.substr(equals + 1)));
    }
  }
  for (const auto& [key, value] : overrides) {
    merged.insert_or_assign(key, value);
  }
  std::vector<std::string> result;
  result.reserve(merged.size());
  for (const auto& [key, value] : merged) {
    result.push_back(std::format("{}={}", key, value));
  }
  return result;
}

// Closes every descriptor in [low, high]. Uses close_range(2) where available
// (FreeBSD 13+, Linux 5.9+) and falls back to a loop.
void close_fds_range(unsigned low, unsigned high) {
  if (low > high) {
    return;
  }
#if defined(__FreeBSD__) || defined(__linux__)
  ::close_range(low, high, 0);
#else
  for (unsigned fd = low; fd <= high; ++fd) {
    ::close(static_cast<int>(fd));
  }
#endif
}

} // namespace

Result<Identity> resolve_identity(std::string_view user_name, std::string_view group_name) {
  Identity identity{::getuid(), ::getgid(), {}};
  if (!user_name.empty()) {
    passwd entry{};
    passwd* result = nullptr;
    std::array<char, 16384> buffer{};
    if (::getpwnam_r(std::string(user_name).c_str(), &entry, buffer.data(), buffer.size(),
                     &result) != 0 ||
        result == nullptr) {
      return fail(ErrorCode::not_found, std::format("unknown user '{}'", user_name));
    }
    identity.uid = result->pw_uid;
    identity.gid = result->pw_gid;
    identity.user = result->pw_name;
  }
  if (!group_name.empty()) {
    group entry{};
    group* result = nullptr;
    std::array<char, 16384> buffer{};
    if (::getgrnam_r(std::string(group_name).c_str(), &entry, buffer.data(), buffer.size(),
                     &result) != 0 ||
        result == nullptr) {
      return fail(ErrorCode::not_found, std::format("unknown group '{}'", group_name));
    }
    identity.gid = result->gr_gid;
  }
  return identity;
}

Result<std::string> resolve_executable(std::string_view name, std::string_view path) {
  if (name.empty()) {
    return fail(ErrorCode::invalid_argument, "empty executable name");
  }
  if (name.find('/') != std::string_view::npos) {
    std::string result(name);
    if (::access(result.c_str(), X_OK) != 0) {
      return fail(ErrorCode::not_found, std::format("'{}' is not executable", result));
    }
    return result;
  }
  const std::string_view search_path = path.empty() ? default_path : path;
  std::size_t start = 0;
  while (start <= search_path.size()) {
    const auto end = search_path.find(':', start);
    const std::string_view directory = search_path.substr(
        start, end == std::string_view::npos ? std::string_view::npos : end - start);
    std::string candidate =
        directory.empty() ? std::string(name) : std::format("{}/{}", directory, name);
    if (::access(candidate.c_str(), X_OK) == 0) {
      return candidate;
    }
    if (end == std::string_view::npos) {
      break;
    }
    start = end + 1;
  }
  return fail(ErrorCode::not_found, std::format("'{}' was not found in PATH", name));
}

Result<pid_t> spawn(const SpawnOptions& options) {
  if (options.argv.empty() || options.argv[0].empty()) {
    return fail(ErrorCode::invalid_argument, "empty command line");
  }
#ifndef __FreeBSD__
  if (options.jail_id >= 0) {
    return fail(ErrorCode::not_supported, "jail attach is only available on FreeBSD");
  }
#endif

  auto identity = resolve_identity(options.user, options.group);
  if (!identity) {
    return std::unexpected(identity.error());
  }
  const bool switch_identity = !options.user.empty() || !options.group.empty();

  std::string path;
  if (const auto* configured_path = [&]() -> const std::string* {
        const auto it = options.environment.find("PATH");
        return it == options.environment.end() ? nullptr : &it->second;
      }()) {
    path = *configured_path;
  } else if (const char* inherited = ::getenv("PATH"); inherited != nullptr) {
    path = inherited;
  }
  auto executable = resolve_executable(options.argv[0], path);
  if (!executable) {
    return std::unexpected(executable.error());
  }

  std::vector<char*> argv_pointers;
  argv_pointers.reserve(options.argv.size() + 1);
  for (const auto& argument : options.argv) {
    argv_pointers.push_back(const_cast<char*>(argument.c_str()));
  }
  argv_pointers.push_back(nullptr);

  // Duplicate listening sockets above the target fd range so that arranging
  // them at 3..3+N in the child cannot clobber each other.
  std::vector<int> pass_sources;
  pass_sources.reserve(options.pass_fds.size());
  for (const int source : options.pass_fds) {
    const int copy =
        ::fcntl(source, F_DUPFD_CLOEXEC, 3 + static_cast<int>(options.pass_fds.size()));
    if (copy < 0) {
      const int error = errno;
      for (const int fd : pass_sources) {
        ::close(fd);
      }
      return fail(ErrorCode::io_error,
                  std::format("fcntl(F_DUPFD_CLOEXEC): {}", std::strerror(error)));
    }
    pass_sources.push_back(copy);
  }

  auto environment = build_environment(options.environment);
  // LISTEN_PID is rewritten with the child pid right before exec. The buffer
  // must stay alive and must not reallocate in the child.
  char listen_pid_entry[32]{};
  if (!pass_sources.empty()) {
    environment.push_back(std::format("LISTEN_FDS={}", pass_sources.size()));
    std::snprintf(listen_pid_entry, sizeof(listen_pid_entry), "LISTEN_PID=%d",
                  static_cast<int>(::getpid()));
  }

  std::vector<char*> env_pointers;
  env_pointers.reserve(environment.size() + 2);
  for (auto& entry : environment) {
    env_pointers.push_back(entry.data());
  }
  if (!pass_sources.empty()) {
    env_pointers.push_back(listen_pid_entry);
  }
  env_pointers.push_back(nullptr);

  int error_pipe[2] = {-1, -1};
  if (::pipe2(error_pipe, O_CLOEXEC) != 0) {
    for (const int fd : pass_sources) {
      ::close(fd);
    }
    return fail(ErrorCode::io_error, std::format("pipe2: {}", std::strerror(errno)));
  }

  const pid_t pid = ::fork();
  if (pid < 0) {
    const int error = errno;
    ::close(error_pipe[0]);
    ::close(error_pipe[1]);
    for (const int fd : pass_sources) {
      ::close(fd);
    }
    return fail(ErrorCode::io_error, std::format("fork: {}", std::strerror(error)));
  }

  if (pid == 0) {
    // Child. Everything here is async-signal-safe enough for a single-threaded
    // parent that forks and immediately execs.
    ::close(error_pipe[0]);
    const int pass_count = static_cast<int>(pass_sources.size());

    // Keep the error pipe out of the range reserved for passed sockets.
    int error_fd = error_pipe[1];
    if (error_fd >= 3 && error_fd < 3 + pass_count) {
      const int moved = ::fcntl(error_fd, F_DUPFD_CLOEXEC, 3 + pass_count);
      if (moved < 0) {
        ::_exit(125);
      }
      ::close(error_fd);
      error_fd = moved;
    }

    if (options.new_process_group) {
      // Detach from the daemon's controlling terminal: otherwise a service
      // that opens a tty (getty) is stopped with SIGTTIN for touching the
      // terminal from a background process group. setsid() also starts a new
      // process group, so setpgid() is only a fallback.
      if (::setsid() != 0) {
        (void)::setpgid(0, 0);
      }
    }

    if (options.stdin_fd >= 0) {
      (void)::dup2(options.stdin_fd, STDIN_FILENO);
    } else {
      const int null_fd = ::open("/dev/null", O_RDONLY);
      if (null_fd >= 0) {
        (void)::dup2(null_fd, STDIN_FILENO);
      }
    }
    if (options.stdout_fd >= 0) {
      (void)::dup2(options.stdout_fd, STDOUT_FILENO);
    }
    if (options.stderr_fd >= 0) {
      (void)::dup2(options.stderr_fd, STDERR_FILENO);
    }

#ifdef __FreeBSD__
    if (options.jail_id >= 0 && ::jail_attach(options.jail_id) != 0) {
      const int error = errno;
      (void)!::write(error_fd, &error, sizeof(error));
      ::_exit(126);
    }
#endif

    if (!options.chroot_directory.empty() &&
        (::chroot(options.chroot_directory.c_str()) != 0 || ::chdir("/") != 0)) {
      const int error = errno;
      (void)!::write(error_fd, &error, sizeof(error));
      ::_exit(126);
    }

    if (!options.working_directory.empty() && ::chdir(options.working_directory.c_str()) != 0) {
      const int error = errno;
      (void)!::write(error_fd, &error, sizeof(error));
      ::_exit(126);
    }

    // Arrange inherited listening sockets at 3..3+N and advertise them with
    // the LISTEN_FDS protocol.
    for (int index = 0; index < pass_count; ++index) {
      const int target = 3 + index;
      const int source = pass_sources[static_cast<std::size_t>(index)];
      if (::dup2(source, target) < 0) {
        const int error = errno;
        (void)!::write(error_fd, &error, sizeof(error));
        ::_exit(125);
      }
      ::close(source);
    }
    if (pass_count > 0) {
      std::snprintf(listen_pid_entry, sizeof(listen_pid_entry), "LISTEN_PID=%d",
                    static_cast<int>(::getpid()));
    }

    close_fds_range(static_cast<unsigned>(3 + pass_count), static_cast<unsigned>(error_fd) - 1);
    close_fds_range(static_cast<unsigned>(error_fd) + 1, ~0u);

    // Signal dispositions survive exec: undo the ones sparvd ignores for
    // itself so services get standard behaviour.
    struct sigaction default_action{};
    default_action.sa_handler = SIG_DFL;
    sigemptyset(&default_action.sa_mask);
    for (const int signal_number : {SIGTERM, SIGINT, SIGPIPE}) {
      (void)::sigaction(signal_number, &default_action, nullptr);
    }

    if (switch_identity) {
      if ((!identity->user.empty() && ::initgroups(identity->user.c_str(), identity->gid) != 0) ||
          ::setgid(identity->gid) != 0 || ::setuid(identity->uid) != 0) {
        const int error = errno;
        (void)!::write(error_fd, &error, sizeof(error));
        ::_exit(126);
      }
    }

    if (options.limit_nofile > 0) {
      const struct rlimit limit{static_cast<rlim_t>(options.limit_nofile),
                                static_cast<rlim_t>(options.limit_nofile)};
      if (::setrlimit(RLIMIT_NOFILE, &limit) != 0) {
        const int error = errno;
        (void)!::write(error_fd, &error, sizeof(error));
        ::_exit(126);
      }
    }

    ::execve(executable->c_str(), argv_pointers.data(), env_pointers.data());
    const int error = errno;
    (void)!::write(error_fd, &error, sizeof(error));
    ::_exit(127);
  }

  for (const int fd : pass_sources) {
    ::close(fd);
  }
  ::close(error_pipe[1]);
  int child_error = 0;
  ssize_t read_result = 0;
  do {
    read_result = ::read(error_pipe[0], &child_error, sizeof(child_error));
  } while (read_result < 0 && errno == EINTR);
  ::close(error_pipe[0]);

  if (read_result == static_cast<ssize_t>(sizeof(child_error))) {
    int status = 0;
    (void)::waitpid(pid, &status, 0);
    return fail(ErrorCode::io_error,
                std::format("cannot execute '{}': {}", *executable, std::strerror(child_error)));
  }
  return pid;
}

Result<int> run_and_wait(const std::vector<std::string>& argv) {
  SpawnOptions options;
  options.argv = argv;
  auto pid = spawn(options);
  if (!pid) {
    return std::unexpected(pid.error());
  }
  int status = 0;
  for (;;) {
    const pid_t waited = ::waitpid(*pid, &status, 0);
    if (waited == *pid) {
      return status;
    }
    if (waited < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(ErrorCode::io_error, std::format("waitpid({}): {}", *pid, std::strerror(errno)));
    }
  }
}

} // namespace sparv
