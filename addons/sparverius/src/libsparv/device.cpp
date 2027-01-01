#include "sparv/device.hpp"

#include <fnmatch.h>

namespace sparv {
namespace {

// Splits a devd line into tokens, honouring double quotes and backslash
// escapes the way devd(8) emits them.
[[nodiscard]] std::vector<std::string> tokenize(std::string_view line) {
  std::vector<std::string> tokens;
  std::string current;
  bool quoted = false;
  bool escape = false;
  bool token = false;
  for (const char character : line) {
    if (escape) {
      current.push_back(character);
      escape = false;
      token = true;
      continue;
    }
    if (character == '\\' && quoted) {
      escape = true;
      token = true;
      continue;
    }
    if (character == '"') {
      quoted = !quoted;
      token = true;
      continue;
    }
    if (!quoted && (character == ' ' || character == '\t' || character == '\r')) {
      if (token) {
        tokens.push_back(std::move(current));
        current.clear();
        token = false;
      }
      continue;
    }
    current.push_back(character);
    token = true;
  }
  if (token) {
    tokens.push_back(std::move(current));
  }
  return tokens;
}

} // namespace

std::optional<DevdEvent> parse_devd_event(std::string_view line) {
  if (line.empty() || line.front() != '!') {
    return std::nullopt;
  }
  line.remove_prefix(1);

  DevdEvent event;
  event.raw = std::string(line);
  for (const auto& token : tokenize(line)) {
    const auto equals = token.find('=');
    if (equals == std::string::npos || equals == 0) {
      continue;
    }
    event.fields.insert_or_assign(token.substr(0, equals), token.substr(equals + 1));
  }
  if (event.fields.empty()) {
    return std::nullopt;
  }
  const auto type = event.fields.find("type");
  event.attach = type == event.fields.end() ||
                 (type->second != "DESTROY" && type->second != "DETACH" &&
                  type->second != "LINK_DOWN");
  return event;
}

bool devd_event_matches(const std::vector<std::string>& patterns, const DevdEvent& event) {
  if (patterns.empty()) {
    return false;
  }
  for (const auto& pattern : patterns) {
    const auto equals = pattern.find('=');
    if (equals == std::string::npos || equals == 0) {
      return false;
    }
    const std::string_view key(pattern.data(), equals);
    const std::string expected = pattern.substr(equals + 1);

    std::string actual;
    if (key == "event") {
      actual = event.attach ? "attach" : "detach";
    } else {
      const auto it = event.fields.find(key);
      if (it == event.fields.end()) {
        return false;
      }
      actual = it->second;
    }
    if (::fnmatch(expected.c_str(), actual.c_str(), 0) != 0) {
      return false;
    }
  }
  return true;
}

bool devd_detach_matches(const std::vector<std::string>& patterns,
                         const DevdEvent& event) {
  std::vector<std::string> kept;
  for (const auto& pattern : patterns) {
    if (!pattern.starts_with("type=") && !pattern.starts_with("event=")) {
      kept.push_back(pattern);
    }
  }
  return devd_event_matches(kept, event);
}

} // namespace sparv
