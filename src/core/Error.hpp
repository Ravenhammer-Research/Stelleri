#pragma once

#include <cstdint>
#include <expected>
#include <format>
#include <string>
#include <utility>

namespace stelleri {

  struct Error {
    std::string message;
    int code = 0;

    Error(std::string message, int code = 0)
      : message(std::move(message))
      , code(code)
    {
    }
  };

  template <typename T = void>
  using Result = std::expected<T, Error>;

  inline std::unexpected<Error> fail(std::string message, int code = 0)
  {
    return std::unexpected(Error(std::move(message), code));
  }

} // namespace stelleri
