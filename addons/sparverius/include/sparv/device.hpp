#pragma once

#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sparv {

// One devd(8) system event ("!key=value ...").
struct DevdEvent {
  std::string raw;
  std::map<std::string, std::string, std::less<>> fields;
  // False when the event describes a detach (type=DESTROY).
  bool attach{true};
};

// Parses one devd event line. Returns nullopt for vendor messages ('+'/'-'
// lines) and malformed input.
[[nodiscard]] std::optional<DevdEvent> parse_devd_event(std::string_view line);

// True when every "key=value" pattern matches the event (values are shell
// glob patterns interpreted with fnmatch(3)). The pseudo-field "event" is
// "attach" or "detach". An empty pattern list never matches.
[[nodiscard]] bool devd_event_matches(const std::vector<std::string>& patterns,
                                      const DevdEvent& event);

// Detach matching: same patterns, but type=/event= patterns are ignored
// (a unit matching type=CREATE must still see its device go away).
[[nodiscard]] bool devd_detach_matches(const std::vector<std::string>& patterns,
                                       const DevdEvent& event);

} // namespace sparv
