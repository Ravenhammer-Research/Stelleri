#include "sparv/text_protocol.hpp"

#include <algorithm>
#include <format>

namespace sparv::text_protocol {
namespace {

[[nodiscard]] bool key_char(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
}

[[nodiscard]] int hex_digit(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

[[nodiscard]] Result<std::string> percent_decode(std::string_view value) {
  std::string decoded;
  decoded.reserve(value.size());
  for (std::size_t i = 0; i < value.size(); ++i) {
    if (value[i] != '%') {
      decoded.push_back(value[i]);
      continue;
    }
    if (i + 2 >= value.size() || hex_digit(value[i + 1]) < 0 || hex_digit(value[i + 2]) < 0) {
      return fail(ErrorCode::invalid_argument, "bad percent-encoding in field value");
    }
    decoded.push_back(static_cast<char>(hex_digit(value[i + 1]) * 16 + hex_digit(value[i + 2])));
    i += 2;
  }
  return decoded;
}

[[nodiscard]] std::string sanitize(std::string_view message) {
  std::string clean;
  clean.reserve(message.size());
  for (const char c : message) {
    clean.push_back(c == '\r' || c == '\n' ? ' ' : c);
  }
  return clean;
}

} // namespace

bool looks_like_text(std::string_view input) noexcept {
  const std::size_t compared = std::min(input.size(), prefix.size());
  return input.substr(0, compared) == prefix.substr(0, compared);
}

Result<Request> parse(std::string_view line) {
  if (!line.starts_with(prefix)) {
    return fail(ErrorCode::not_supported, "unknown protocol");
  }
  line.remove_prefix(prefix.size());

  const std::size_t version_end = line.find(' ');
  if (version_end == std::string_view::npos) {
    return fail(ErrorCode::invalid_argument, "missing verb");
  }
  const std::string_view version_text = line.substr(0, version_end);
  Request request;
  if (version_text == "1") {
    request.version = 1;
  } else if (version_text == "2") {
    request.version = 2;
  } else {
    return fail(ErrorCode::not_supported,
                std::format("unsupported protocol version '{}'", version_text));
  }
  if (line.size() + prefix.size() > (request.version == 1 ? max_v1_line : max_v2_line)) {
    return fail(ErrorCode::invalid_argument, "request line too long");
  }
  line.remove_prefix(version_end + 1);

  const std::size_t verb_end = line.find(' ');
  request.verb = std::string(line.substr(0, verb_end));
  if (request.verb.empty()) {
    return fail(ErrorCode::invalid_argument, "missing verb");
  }
  for (const char c : request.verb) {
    if (!((c >= 'A' && c <= 'Z') || c == '_')) {
      return fail(ErrorCode::invalid_argument, std::format("bad verb '{}'", request.verb));
    }
  }
  if (verb_end == std::string_view::npos) {
    return request;
  }
  line.remove_prefix(verb_end + 1);

  while (!line.empty()) {
    const std::size_t field_end = line.find(' ');
    const std::string_view field = line.substr(0, field_end);
    const std::size_t equals = field.find('=');
    if (equals == std::string_view::npos || equals == 0) {
      return fail(ErrorCode::invalid_argument, std::format("bad field '{}'", field));
    }
    const std::string_view key = field.substr(0, equals);
    for (const char c : key) {
      if (!key_char(c)) {
        return fail(ErrorCode::invalid_argument, std::format("bad field key '{}'", key));
      }
    }
    auto value = percent_decode(field.substr(equals + 1));
    if (!value) {
      return std::unexpected(value.error());
    }
    request.fields[std::string(key)].push_back(std::move(*value));
    if (field_end == std::string_view::npos) {
      break;
    }
    line.remove_prefix(field_end + 1);
    if (line.empty()) {
      return fail(ErrorCode::invalid_argument, "trailing space in request");
    }
  }
  return request;
}

std::string error_reply(std::string_view code, std::string_view message) {
  return std::format("ERR {} {}\n", code, sanitize(message));
}

std::string ok_reply(std::string_view message) {
  return message.empty() ? std::string("OK\n") : std::format("OK {}\n", sanitize(message));
}

} // namespace sparv::text_protocol
