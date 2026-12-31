#pragma once

#include <map>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <vector>

#include "sparv/error.hpp"

namespace sparv {

struct SpawnOptions {
  std::vector<std::string> argv;
  std::map<std::string, std::string, std::less<>> environment;
  std::string working_directory;
  std::string user;
  std::string group;
  int stdin_fd{-1};
  int stdout_fd{-1};
  int stderr_fd{-1};
  bool new_process_group{true};
  // Jail to attach to before exec (-1 = none). FreeBSD only.
  int jail_id{-1};
  // Root directory for the child, applied after jail attach (requires root).
  std::string chroot_directory;
  // RLIMIT_NOFILE soft/hard limit, 0 leaves it unchanged.
  std::uint64_t limit_nofile{0};
  // Listening sockets handed to the child at fd 3..3+N, with LISTEN_FDS and
  // LISTEN_PID set in the environment (sd_listen_fds protocol).
  std::vector<int> pass_fds;
};

struct Identity {
  uid_t uid{0};
  gid_t gid{0};
  std::string user;
};

// Resolves user/group names to ids. Empty names keep the current identity.
[[nodiscard]] Result<Identity> resolve_identity(std::string_view user, std::string_view group);

// Forks and execs. Returns the child pid, or an error if the exec failed (the
// child is reaped in that case). The caller owns the child and must waitpid().
[[nodiscard]] Result<pid_t> spawn(const SpawnOptions& options);

// Spawns argv and waits for it. Returns the raw wait status.
[[nodiscard]] Result<int> run_and_wait(const std::vector<std::string>& argv);

// Resolves an executable name against PATH (or returns it unchanged when it
// contains a slash).
[[nodiscard]] Result<std::string> resolve_executable(std::string_view name,
                                                     std::string_view path = {});

} // namespace sparv
