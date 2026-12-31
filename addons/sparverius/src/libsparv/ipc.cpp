#include "sparv/ipc.hpp"

#include <array>
#include <bit>
#include <cerrno>
#include <cstring>
#include <format>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

#include "sparv/platform.hpp"

namespace sparv::ipc {
namespace {

inline constexpr std::uint8_t message_request = 1;
inline constexpr std::uint8_t message_response = 2;
inline constexpr unsigned max_depth = 64;
inline constexpr std::uint32_t max_container_items = 65536;

enum class Tag : std::uint8_t {
  null_value = 0,
  false_value = 1,
  true_value = 2,
  int64_value = 3,
  uint64_value = 4,
  string_value = 5,
  array_value = 6,
  object_value = 7,
};

void append_u32(std::string& out, std::uint32_t value) {
  out.push_back(static_cast<char>((value >> 24) & 0xff));
  out.push_back(static_cast<char>((value >> 16) & 0xff));
  out.push_back(static_cast<char>((value >> 8) & 0xff));
  out.push_back(static_cast<char>(value & 0xff));
}

void append_u64(std::string& out, std::uint64_t value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<char>((value >> shift) & 0xff));
  }
}

void append_string(std::string& out, std::string_view text) {
  append_u32(out, static_cast<std::uint32_t>(text.size()));
  out.append(text);
}

struct Reader {
  std::string_view data;
  std::size_t offset{0};

  [[nodiscard]] std::size_t remaining() const { return data.size() - offset; }

  [[nodiscard]] Result<std::uint8_t> u8() {
    if (remaining() < 1) {
      return fail(ErrorCode::protocol_error, "truncated message");
    }
    return static_cast<std::uint8_t>(data[offset++]);
  }

  [[nodiscard]] Result<std::uint32_t> u32() {
    if (remaining() < 4) {
      return fail(ErrorCode::protocol_error, "truncated message");
    }
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
      value = (value << 8) | static_cast<std::uint8_t>(data[offset++]);
    }
    return value;
  }

  [[nodiscard]] Result<std::uint64_t> u64() {
    if (remaining() < 8) {
      return fail(ErrorCode::protocol_error, "truncated message");
    }
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
      value = (value << 8) | static_cast<std::uint8_t>(data[offset++]);
    }
    return value;
  }

  [[nodiscard]] Result<std::string_view> str() {
    auto length = u32();
    if (!length) {
      return std::unexpected(length.error());
    }
    if (remaining() < *length) {
      return fail(ErrorCode::protocol_error, "truncated string");
    }
    const auto result = data.substr(offset, *length);
    offset += *length;
    return result;
  }
};

[[nodiscard]] Result<Value> decode_value(Reader& reader, unsigned depth) {
  if (depth > max_depth) {
    return fail(ErrorCode::protocol_error, "value nesting is too deep");
  }
  auto tag = reader.u8();
  if (!tag) {
    return std::unexpected(tag.error());
  }
  switch (static_cast<Tag>(*tag)) {
  case Tag::null_value:
    return Value{};
  case Tag::false_value:
    return Value{false};
  case Tag::true_value:
    return Value{true};
  case Tag::int64_value: {
    auto raw = reader.u64();
    if (!raw) {
      return std::unexpected(raw.error());
    }
    return Value{std::bit_cast<std::int64_t>(*raw)};
  }
  case Tag::uint64_value: {
    auto raw = reader.u64();
    if (!raw) {
      return std::unexpected(raw.error());
    }
    return Value{*raw};
  }
  case Tag::string_value: {
    auto text = reader.str();
    if (!text) {
      return std::unexpected(text.error());
    }
    return Value{std::string(*text)};
  }
  case Tag::array_value: {
    auto count = reader.u32();
    if (!count) {
      return std::unexpected(count.error());
    }
    if (*count > max_container_items || *count > reader.remaining()) {
      return fail(ErrorCode::protocol_error, "invalid array size");
    }
    Value::Array array;
    array.reserve(*count);
    for (std::uint32_t i = 0; i < *count; ++i) {
      auto item = decode_value(reader, depth + 1);
      if (!item) {
        return std::unexpected(item.error());
      }
      array.push_back(std::move(*item));
    }
    return Value{std::move(array)};
  }
  case Tag::object_value: {
    auto count = reader.u32();
    if (!count) {
      return std::unexpected(count.error());
    }
    if (*count > max_container_items || *count > reader.remaining()) {
      return fail(ErrorCode::protocol_error, "invalid object size");
    }
    Value::Object object;
    for (std::uint32_t i = 0; i < *count; ++i) {
      auto key = reader.str();
      if (!key) {
        return std::unexpected(key.error());
      }
      auto item = decode_value(reader, depth + 1);
      if (!item) {
        return std::unexpected(item.error());
      }
      object.insert_or_assign(std::string(*key), std::move(*item));
    }
    return Value{std::move(object)};
  }
  }
  return fail(ErrorCode::protocol_error,
              std::format("unknown value tag {}", static_cast<int>(*tag)));
}

[[nodiscard]] VoidResult encode_value(const Value& value, std::string& out, unsigned depth) {
  if (depth > max_depth) {
    return fail(ErrorCode::invalid_argument, "value nesting is too deep");
  }
  switch (value.type()) {
  case Value::Type::null:
    out.push_back(static_cast<char>(Tag::null_value));
    return {};
  case Value::Type::boolean:
    out.push_back(static_cast<char>(*value.get_if<bool>() ? Tag::true_value : Tag::false_value));
    return {};
  case Value::Type::integer:
    out.push_back(static_cast<char>(Tag::int64_value));
    append_u64(out, std::bit_cast<std::uint64_t>(*value.get_if<std::int64_t>()));
    return {};
  case Value::Type::unsigned_integer:
    out.push_back(static_cast<char>(Tag::uint64_value));
    append_u64(out, *value.get_if<std::uint64_t>());
    return {};
  case Value::Type::string:
    out.push_back(static_cast<char>(Tag::string_value));
    append_string(out, *value.get_string());
    return {};
  case Value::Type::array: {
    const auto& array = *value.get_array();
    if (array.size() > max_container_items) {
      return fail(ErrorCode::invalid_argument, "array has too many items");
    }
    out.push_back(static_cast<char>(Tag::array_value));
    append_u32(out, static_cast<std::uint32_t>(array.size()));
    for (const auto& item : array) {
      if (auto result = encode_value(item, out, depth + 1); !result) {
        return result;
      }
    }
    return {};
  }
  case Value::Type::object: {
    const auto& object = *value.get_object();
    if (object.size() > max_container_items) {
      return fail(ErrorCode::invalid_argument, "object has too many items");
    }
    out.push_back(static_cast<char>(Tag::object_value));
    append_u32(out, static_cast<std::uint32_t>(object.size()));
    for (const auto& [key, item] : object) {
      append_string(out, key);
      if (auto result = encode_value(item, out, depth + 1); !result) {
        return result;
      }
    }
    return {};
  }
  }
  return fail(ErrorCode::internal, "unhandled value type");
}

} // namespace

Result<std::string> encode(const Request& request) {
  if (request.method.empty()) {
    return fail(ErrorCode::invalid_argument, "request method must not be empty");
  }
  std::string payload;
  payload.push_back(static_cast<char>(message_request));
  append_u64(payload, request.id);
  append_string(payload, request.method);
  if (auto result = encode_value(request.params, payload, 0); !result) {
    return std::unexpected(result.error());
  }
  return payload;
}

Result<std::string> encode(const Response& response) {
  std::string payload;
  payload.push_back(static_cast<char>(message_response));
  append_u64(payload, response.id);
  payload.push_back(response.ok ? 1 : 0);
  if (response.ok) {
    if (auto result = encode_value(response.result, payload, 0); !result) {
      return std::unexpected(result.error());
    }
  } else {
    append_string(payload, response.error_code);
    append_string(payload, response.error_message);
  }
  return payload;
}

Result<Request> decode_request(std::string_view payload) {
  Reader reader{payload};
  auto type = reader.u8();
  if (!type) {
    return std::unexpected(type.error());
  }
  if (*type != message_request) {
    return fail(ErrorCode::protocol_error, "expected a request message");
  }
  Request request;
  auto id = reader.u64();
  if (!id) {
    return std::unexpected(id.error());
  }
  request.id = *id;
  auto method = reader.str();
  if (!method) {
    return std::unexpected(method.error());
  }
  request.method = std::string(*method);
  auto params = decode_value(reader, 0);
  if (!params) {
    return std::unexpected(params.error());
  }
  request.params = std::move(*params);
  if (reader.offset != payload.size()) {
    return fail(ErrorCode::protocol_error, "trailing bytes after request");
  }
  return request;
}

Result<Response> decode_response(std::string_view payload) {
  Reader reader{payload};
  auto type = reader.u8();
  if (!type) {
    return std::unexpected(type.error());
  }
  if (*type != message_response) {
    return fail(ErrorCode::protocol_error, "expected a response message");
  }
  Response response;
  auto id = reader.u64();
  if (!id) {
    return std::unexpected(id.error());
  }
  response.id = *id;
  auto status = reader.u8();
  if (!status) {
    return std::unexpected(status.error());
  }
  response.ok = *status != 0;
  if (response.ok) {
    auto result = decode_value(reader, 0);
    if (!result) {
      return std::unexpected(result.error());
    }
    response.result = std::move(*result);
  } else {
    auto code = reader.str();
    if (!code) {
      return std::unexpected(code.error());
    }
    auto message = reader.str();
    if (!message) {
      return std::unexpected(message.error());
    }
    response.error_code = std::string(*code);
    response.error_message = std::string(*message);
  }
  if (reader.offset != payload.size()) {
    return fail(ErrorCode::protocol_error, "trailing bytes after response");
  }
  return response;
}

Result<std::optional<std::string>> extract_frame(std::string& buffer) {
  if (buffer.size() < 4) {
    return std::nullopt;
  }
  const auto* bytes = reinterpret_cast<const unsigned char*>(buffer.data());
  const std::uint32_t length =
      (static_cast<std::uint32_t>(bytes[0]) << 24) | (static_cast<std::uint32_t>(bytes[1]) << 16) |
      (static_cast<std::uint32_t>(bytes[2]) << 8) | static_cast<std::uint32_t>(bytes[3]);
  if (length > max_message_size) {
    return fail(ErrorCode::protocol_error, "frame exceeds the maximum message size");
  }
  if (buffer.size() < 4 + static_cast<std::size_t>(length)) {
    return std::nullopt;
  }
  std::string payload = buffer.substr(4, length);
  buffer.erase(0, 4 + static_cast<std::size_t>(length));
  return payload;
}

VoidResult write_all(int fd, std::string_view data) {
  while (!data.empty()) {
    const ssize_t written = ::send(fd, data.data(), data.size(), 0);
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(ErrorCode::io_error, std::format("send: {}", std::strerror(errno)));
    }
    if (written == 0) {
      return fail(ErrorCode::io_error, "connection closed while writing");
    }
    data.remove_prefix(static_cast<std::size_t>(written));
  }
  return {};
}

Result<std::string> frame(std::string_view payload) {
  if (payload.size() > max_message_size) {
    return fail(ErrorCode::invalid_argument, "message exceeds the maximum size");
  }
  std::string framed;
  framed.reserve(4 + payload.size());
  append_u32(framed, static_cast<std::uint32_t>(payload.size()));
  framed.append(payload);
  return framed;
}

VoidResult write_frame(int fd, std::string_view payload) {
  auto bytes = frame(payload);
  if (!bytes) {
    return std::unexpected(bytes.error());
  }
  return write_all(fd, *bytes);
}

Result<std::string> read_frame(int fd, std::string& buffer, std::chrono::milliseconds timeout) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  std::array<char, 8192> chunk{};
  for (;;) {
    auto frame = extract_frame(buffer);
    if (!frame) {
      return std::unexpected(frame.error());
    }
    if (*frame) {
      return std::move(**frame);
    }
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now());
    if (remaining <= std::chrono::milliseconds::zero()) {
      return fail(ErrorCode::timeout, "timed out waiting for a response");
    }
    pollfd descriptor{fd, POLLIN, 0};
    const int ready = ::poll(&descriptor, 1, static_cast<int>(remaining.count()));
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(ErrorCode::io_error, std::format("poll: {}", std::strerror(errno)));
    }
    if (ready == 0) {
      return fail(ErrorCode::timeout, "timed out waiting for a response");
    }
    const ssize_t received = ::recv(fd, chunk.data(), chunk.size(), 0);
    if (received < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(ErrorCode::io_error, std::format("recv: {}", std::strerror(errno)));
    }
    if (received == 0) {
      return fail(ErrorCode::io_error, "connection closed by peer");
    }
    buffer.append(chunk.data(), static_cast<std::size_t>(received));
    if (buffer.size() > max_message_size + 4) {
      return fail(ErrorCode::protocol_error, "response exceeds the maximum message size");
    }
  }
}

Client::Client(Client&& other) noexcept
    : fd_(std::exchange(other.fd_, -1)), next_id_(other.next_id_),
      buffer_(std::move(other.buffer_)), timeout_(other.timeout_) {}

Client& Client::operator=(Client&& other) noexcept {
  if (this != &other) {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = std::exchange(other.fd_, -1);
    next_id_ = other.next_id_;
    buffer_ = std::move(other.buffer_);
    timeout_ = other.timeout_;
  }
  return *this;
}

Client::~Client() {
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

Result<Client> Client::connect(const std::filesystem::path& socket_path,
                               std::chrono::milliseconds timeout) {
  auto fd = platform::connect_unix(socket_path);
  if (!fd) {
    return std::unexpected(fd.error());
  }
  Client client(*fd);
  client.timeout_ = timeout;
  return client;
}

Result<Value> Client::call(std::string_view method, Value params) {
  if (fd_ < 0) {
    return fail(ErrorCode::invalid_argument, "client is not connected");
  }
  const std::uint64_t id = next_id_++;
  auto payload = encode(Request{id, std::string(method), std::move(params)});
  if (!payload) {
    return std::unexpected(payload.error());
  }
  if (auto result = write_frame(fd_, *payload); !result) {
    return std::unexpected(result.error());
  }
  auto frame = read_frame(fd_, buffer_, timeout_);
  if (!frame) {
    return std::unexpected(frame.error());
  }
  auto response = decode_response(*frame);
  if (!response) {
    return std::unexpected(response.error());
  }
  if (response->id != id) {
    return fail(ErrorCode::protocol_error,
                std::format("response id {} does not match request id {}", response->id, id));
  }
  if (!response->ok) {
    return std::unexpected(
        Error{error_code_from_string(response->error_code), response->error_message});
  }
  return response->result;
}

} // namespace sparv::ipc
