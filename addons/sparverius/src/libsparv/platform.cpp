#include "sparv/platform.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef __FreeBSD__
#include <sys/capsicum.h>
#include <sys/procctl.h>
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <sys/prctl.h>
#endif

namespace sparv::platform {
namespace {

[[nodiscard]] Result<sockaddr_un> make_address(const std::filesystem::path& path) {
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  const std::string text = path.string();
  if (text.empty() || text.size() >= sizeof(address.sun_path)) {
    return fail(ErrorCode::invalid_argument,
                std::format("socket path '{}' is empty or too long", text));
  }
  std::memcpy(address.sun_path, text.c_str(), text.size() + 1);
  return address;
}

} // namespace

VoidResult set_subreaper() {
#if defined(__FreeBSD__)
  if (::procctl(P_PID, ::getpid(), PROC_REAP_ACQUIRE, nullptr) != 0) {
    return fail(ErrorCode::io_error,
                std::format("procctl(PROC_REAP_ACQUIRE): {}", std::strerror(errno)));
  }
  return {};
#elif defined(__linux__)
  if (::prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
    return fail(ErrorCode::io_error,
                std::format("prctl(PR_SET_CHILD_SUBREAPER): {}", std::strerror(errno)));
  }
  return {};
#else
  return fail(ErrorCode::not_supported, "subreaper is not supported on this platform");
#endif
}

VoidResult set_nonblocking(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    return fail(ErrorCode::io_error, std::format("fcntl(O_NONBLOCK): {}", std::strerror(errno)));
  }
  return {};
}

VoidResult set_cloexec(int fd) {
  const int flags = ::fcntl(fd, F_GETFD, 0);
  if (flags < 0 || ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0) {
    return fail(ErrorCode::io_error, std::format("fcntl(FD_CLOEXEC): {}", std::strerror(errno)));
  }
  return {};
}

Result<std::pair<uid_t, gid_t>> peer_credentials(int fd) {
#if defined(__FreeBSD__)
  uid_t uid = 0;
  gid_t gid = 0;
  if (::getpeereid(fd, &uid, &gid) != 0) {
    return fail(ErrorCode::io_error, std::format("getpeereid: {}", std::strerror(errno)));
  }
  return std::pair{uid, gid};
#elif defined(__linux__)
  struct ucred credentials{};
  socklen_t length = sizeof(credentials);
  if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0) {
    return fail(ErrorCode::io_error,
                std::format("getsockopt(SO_PEERCRED): {}", std::strerror(errno)));
  }
  return std::pair{credentials.uid, credentials.gid};
#else
  return fail(ErrorCode::not_supported, "peer credentials are not supported on this platform");
#endif
}

Result<int> listen_unix(const std::filesystem::path& path, mode_t mode) {
  auto address = make_address(path);
  if (!address) {
    return std::unexpected(address.error());
  }
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) {
    return fail(ErrorCode::io_error, std::format("socket: {}", std::strerror(errno)));
  }
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&*address), sizeof(*address)) != 0) {
    const int error = errno;
    ::close(fd);
    return fail(ErrorCode::io_error,
                std::format("bind({}): {}", path.string(), std::strerror(error)));
  }
  if (::listen(fd, 64) != 0) {
    const int error = errno;
    ::close(fd);
    return fail(ErrorCode::io_error, std::format("listen: {}", std::strerror(error)));
  }
  if (::chmod(path.c_str(), mode) != 0) {
    const int error = errno;
    ::close(fd);
    return fail(ErrorCode::io_error,
                std::format("chmod({}): {}", path.string(), std::strerror(error)));
  }
  return fd;
}

Result<int> connect_unix(const std::filesystem::path& path) {
  auto address = make_address(path);
  if (!address) {
    return std::unexpected(address.error());
  }
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return fail(ErrorCode::io_error, std::format("socket: {}", std::strerror(errno)));
  }
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&*address), sizeof(*address)) != 0) {
    const int error = errno;
    ::close(fd);
    return fail(ErrorCode::io_error,
                std::format("connect({}): {}", path.string(), std::strerror(error)));
  }
  return fd;
}

std::string hostname() {
  char buffer[256]{};
  if (::gethostname(buffer, sizeof(buffer) - 1) != 0) {
    return "unknown";
  }
  return buffer;
}

bool jails_supported() noexcept {
#ifdef __FreeBSD__
  return true;
#else
  return false;
#endif
}

bool bhyve_supported() noexcept {
#ifdef __FreeBSD__
  return ::access("/dev/vmm", F_OK) == 0;
#else
  return false;
#endif
}

bool jailed() noexcept {
#ifdef __FreeBSD__
  int value = 0;
  std::size_t size = sizeof(value);
  if (::sysctlbyname("security.jail.jailed", &value, &size, nullptr, 0) != 0) {
    return false;
  }
  return value != 0;
#else
  return false;
#endif
}

VoidResult enter_capsicum() {
#ifdef __FreeBSD__
  return fail(ErrorCode::not_supported,
              "Capsicum sandboxing is not wired up yet (planned for the hardening milestone)");
#else
  return fail(ErrorCode::not_supported, "Capsicum is only available on FreeBSD");
#endif
}

VoidResult daemonize() {
  const pid_t pid = ::fork();
  if (pid < 0) {
    return fail(ErrorCode::io_error, std::format("fork: {}", std::strerror(errno)));
  }
  if (pid > 0) {
    ::_exit(0);
  }
  if (::setsid() < 0) {
    return fail(ErrorCode::io_error, std::format("setsid: {}", std::strerror(errno)));
  }
  const int null_fd = ::open("/dev/null", O_RDWR);
  if (null_fd < 0) {
    return fail(ErrorCode::io_error, std::format("open(/dev/null): {}", std::strerror(errno)));
  }
  for (const int target : {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO}) {
    if (::dup2(null_fd, target) < 0) {
      const int error = errno;
      ::close(null_fd);
      return fail(ErrorCode::io_error, std::format("dup2: {}", std::strerror(error)));
    }
  }
  if (null_fd > STDERR_FILENO) {
    ::close(null_fd);
  }
  return {};
}

} // namespace sparv::platform
