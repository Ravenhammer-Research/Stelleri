// Fake devd: creates a SOCK_SEQPACKET listening socket at the given path,
// accepts one client and sends the given messages with a delay in between.
// Used by the devd integration test so it never touches the real devd(8).
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char** argv) {
  if (argc < 4) {
    std::fprintf(stderr, "usage: %s <socket-path> <delay-ms> <message>...\n", argv[0]);
    return 2;
  }
  const std::string path = argv[1];
  const int delay_ms = std::atoi(argv[2]);

  if (path.size() >= sizeof(sockaddr_un{}.sun_path)) {
    std::fprintf(stderr, "socket path is too long\n");
    return 2;
  }
  struct sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.c_str(), path.size() + 1);

  const int listen_fd = ::socket(AF_UNIX, SOCK_SEQPACKET, 0);
  if (listen_fd < 0) {
    std::perror("socket");
    return 1;
  }
  (void)::unlink(path.c_str());
  if (::bind(listen_fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0 ||
      ::listen(listen_fd, 1) != 0) {
    std::perror("bind/listen");
    return 1;
  }

  const int client = ::accept(listen_fd, nullptr, nullptr);
  if (client < 0) {
    std::perror("accept");
    return 1;
  }
  for (int index = 3; index < argc; ++index) {
    if (index > 3 && delay_ms > 0) {
      ::usleep(static_cast<useconds_t>(delay_ms) * 1000);
    }
    const std::string message = std::string(argv[index]) + "\n";
    if (::send(client, message.data(), message.size(), 0) < 0) {
      std::perror("send");
      return 1;
    }
  }
  ::close(client);
  ::close(listen_fd);
  (void)::unlink(path.c_str());
  return 0;
}
