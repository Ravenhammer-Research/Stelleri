#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

#include "sparv/error.hpp"
#include "sparv/value.hpp"

namespace sparv::ipc {

inline constexpr std::string_view protocol_version = "1";
inline constexpr std::size_t max_message_size = 1024 * 1024;

struct Request {
  std::uint64_t id{0};
  std::string method;
  Value params;
};

struct Response {
  std::uint64_t id{0};
  bool ok{false};
  Value result;
  std::string error_code;
  std::string error_message;
};

// Messages are encoded into a binary payload and framed with a 4-byte
// big-endian length prefix on the wire.
[[nodiscard]] Result<std::string> encode(const Request& request);
[[nodiscard]] Result<std::string> encode(const Response& response);

[[nodiscard]] Result<Request> decode_request(std::string_view payload);
[[nodiscard]] Result<Response> decode_response(std::string_view payload);

// Pops one complete frame payload from `buffer`. Returns nullopt when the buffer
// does not hold a full frame yet.
[[nodiscard]] Result<std::optional<std::string>> extract_frame(std::string& buffer);

// Adds the 4-byte length prefix to a payload.
[[nodiscard]] Result<std::string> frame(std::string_view payload);

[[nodiscard]] VoidResult write_frame(int fd, std::string_view payload);

// Blocking read of one frame, using poll() for the timeout.
[[nodiscard]] Result<std::string> read_frame(int fd, std::string& buffer,
                                             std::chrono::milliseconds timeout);

class Client {
public:
  Client() = default;
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;
  Client(Client&& other) noexcept;
  Client& operator=(Client&& other) noexcept;
  ~Client();

  [[nodiscard]] static Result<Client>
  connect(const std::filesystem::path& socket_path,
          std::chrono::milliseconds timeout = std::chrono::seconds(5));

  [[nodiscard]] Result<Value> call(std::string_view method, Value params = Value::Object{});

  [[nodiscard]] int fd() const noexcept { return fd_; }
  [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

private:
  explicit Client(int fd) : fd_(fd) {}

  int fd_{-1};
  std::uint64_t next_id_{1};
  std::string buffer_;
  std::chrono::milliseconds timeout_{std::chrono::seconds(5)};
};

} // namespace sparv::ipc
