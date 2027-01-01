#pragma once

#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "sparv/error.hpp"

namespace sparv::text_protocol {

// SPARVERIUS text protocol (docs/sparverius-ipc.md in stelleri): one
// LF-terminated line per connection on the same control socket as the
// binary sparvctl protocol, demultiplexed by the "SPARVERIUS/" prefix.
inline constexpr std::string_view prefix = "SPARVERIUS/";
inline constexpr std::size_t max_v1_line = 1024;
inline constexpr std::size_t max_v2_line = 64 * 1024;

struct Request {
  int version{0};
  std::string verb;
  // Percent-decoded key=value fields; repeated keys keep order (lists).
  std::map<std::string, std::vector<std::string>, std::less<>> fields;

  [[nodiscard]] std::string field(std::string_view key) const {
    const auto it = fields.find(key);
    return it == fields.end() || it->second.empty() ? std::string{} : it->second.front();
  }
};

// True when `input` could still become a text request (a prefix of
// "SPARVERIUS/" or a full text line in progress).
[[nodiscard]] bool looks_like_text(std::string_view input) noexcept;

// Parses one request line (without the trailing LF). Errors carry the
// wire error code in Error::message prefix form "code message" via
// reply_error(); callers should use error_reply() below.
[[nodiscard]] Result<Request> parse(std::string_view line);

// "ERR <code> <message>\n" with CR/LF stripped from the message.
[[nodiscard]] std::string error_reply(std::string_view code, std::string_view message);
[[nodiscard]] std::string ok_reply(std::string_view message);

} // namespace sparv::text_protocol
