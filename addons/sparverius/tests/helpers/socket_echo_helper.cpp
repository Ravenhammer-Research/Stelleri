// Accepts one connection on the inherited listening socket (fd 3) and writes a
// greeting. Verifies socket activation and LISTEN_FDS fd passing.
#include <cstdlib>
#include <sys/socket.h>
#include <unistd.h>

int main() {
  const char* listen_fds = std::getenv("LISTEN_FDS");
  if (listen_fds == nullptr || std::atoi(listen_fds) < 1) {
    return 1;
  }
  const int client = ::accept(3, nullptr, nullptr);
  if (client < 0) {
    return 1;
  }
  constexpr char message[] = "hello from socket activation\n";
  (void)!::write(client, message, sizeof(message) - 1);
  ::close(client);
  return 0;
}
