// Minimal sd_notify-compatible helper for the integration test: sends
// "READY=1" to $NOTIFY_SOCKET, then stays alive until it is killed.
#include <cstdlib>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main() {
  const char* path = std::getenv("NOTIFY_SOCKET");
  if (path == nullptr) {
    return 1;
  }
  const int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
  if (fd < 0) {
    return 1;
  }
  struct sockaddr_un address{};
  address.sun_family = AF_UNIX;
  if (std::strlen(path) >= sizeof(address.sun_path)) {
    return 1;
  }
  std::strcpy(address.sun_path, path);
  constexpr char message[] = "READY=1";
  const ssize_t sent = ::sendto(fd, message, sizeof(message) - 1, 0,
                                reinterpret_cast<struct sockaddr*>(&address), sizeof(address));
  ::close(fd);
  if (sent < 0) {
    return 1;
  }
  for (;;) {
    ::sleep(60);
  }
}
