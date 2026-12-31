#pragma once

#include <sys/types.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <utility>

#include "sparv/error.hpp"

namespace sparv::platform {

// Makes this process the reaper for orphaned descendants (procctl on FreeBSD,
// PR_SET_CHILD_SUBREAPER on Linux). Required when sparvd is not PID 1.
[[nodiscard]] VoidResult set_subreaper();

[[nodiscard]] VoidResult set_nonblocking(int fd);
[[nodiscard]] VoidResult set_cloexec(int fd);

[[nodiscard]] Result<std::pair<uid_t, gid_t>> peer_credentials(int fd);

// Creates, binds and listens on a unix stream socket. The socket file is created
// with the given mode.
[[nodiscard]] Result<int> listen_unix(const std::filesystem::path& path, mode_t mode);
[[nodiscard]] Result<int> connect_unix(const std::filesystem::path& path);

[[nodiscard]] std::string hostname();

[[nodiscard]] bool jails_supported() noexcept;
[[nodiscard]] bool bhyve_supported() noexcept;

// True when the process runs inside a jail.
[[nodiscard]] bool jailed() noexcept;

// Enters Capsicum in the calling process/thread. Currently a placeholder that
// reports not_supported until the control path is ready for it.
[[nodiscard]] VoidResult enter_capsicum();

// Detaches from the terminal: fork, setsid, redirect stdio to /dev/null.
[[nodiscard]] VoidResult daemonize();

} // namespace sparv::platform
