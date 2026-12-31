#pragma once

#include <expected>
#include <string>
#include <string_view>
#include <utility>

namespace sparv {

enum class ErrorCode {
  invalid_argument,
  parse_error,
  not_found,
  already_exists,
  io_error,
  protocol_error,
  permission_denied,
  not_supported,
  timeout,
  internal,
};

[[nodiscard]] constexpr std::string_view to_string(ErrorCode code) noexcept {
  switch (code) {
  case ErrorCode::invalid_argument:
    return "invalid_argument";
  case ErrorCode::parse_error:
    return "parse_error";
  case ErrorCode::not_found:
    return "not_found";
  case ErrorCode::already_exists:
    return "already_exists";
  case ErrorCode::io_error:
    return "io_error";
  case ErrorCode::protocol_error:
    return "protocol_error";
  case ErrorCode::permission_denied:
    return "permission_denied";
  case ErrorCode::not_supported:
    return "not_supported";
  case ErrorCode::timeout:
    return "timeout";
  case ErrorCode::internal:
    return "internal";
  }
  return "internal";
}

[[nodiscard]] constexpr ErrorCode error_code_from_string(std::string_view name) noexcept {
  if (name == "invalid_argument")
    return ErrorCode::invalid_argument;
  if (name == "parse_error")
    return ErrorCode::parse_error;
  if (name == "not_found")
    return ErrorCode::not_found;
  if (name == "already_exists")
    return ErrorCode::already_exists;
  if (name == "io_error")
    return ErrorCode::io_error;
  if (name == "protocol_error")
    return ErrorCode::protocol_error;
  if (name == "permission_denied")
    return ErrorCode::permission_denied;
  if (name == "not_supported")
    return ErrorCode::not_supported;
  if (name == "timeout")
    return ErrorCode::timeout;
  return ErrorCode::internal;
}

struct Error {
  ErrorCode code{ErrorCode::internal};
  std::string message;

  [[nodiscard]] std::string describe() const {
    return std::string(sparv::to_string(code)) + ": " + message;
  }
};

template <typename T> using Result = std::expected<T, Error>;
using VoidResult = std::expected<void, Error>;

[[nodiscard]] inline std::unexpected<Error> fail(ErrorCode code, std::string message) {
  return std::unexpected(Error{code, std::move(message)});
}

} // namespace sparv
