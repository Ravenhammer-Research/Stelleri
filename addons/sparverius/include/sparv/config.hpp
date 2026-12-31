#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "sparv/error.hpp"
#include "sparv/unit.hpp"

namespace sparv {

using UnitMap = std::map<std::string, Unit, std::less<>>;

struct UnitSet {
  UnitMap units;
  std::vector<std::string> warnings;
};

// Loads every unit file from `directory` (recursively not supported) and applies
// drop-ins from "<unit>.d/*.conf" in lexicographic order.
[[nodiscard]] Result<UnitSet> load_units(const std::filesystem::path& directory);

struct LoadedUnit {
  Unit unit;
  std::vector<std::string> warnings;
};

// Loads a single unit file (and its drop-ins).
[[nodiscard]] Result<LoadedUnit> load_unit_file(const std::filesystem::path& path);

// Splits a command line into argv using shell-like quoting. No globbing, no
// variable expansion: only whitespace, single/double quotes and backslash.
[[nodiscard]] Result<std::vector<std::string>> split_argv(std::string_view command);

// Quotes argv back into a human readable command line (not necessarily round-trippable).
[[nodiscard]] std::string join_argv(const std::vector<std::string>& argv);

[[nodiscard]] Result<bool> parse_boolean(std::string_view value);

// Parses a duration. A bare number means seconds; suffixes "ms", "s", "min", "h"
// are accepted.
[[nodiscard]] Result<std::uint32_t> parse_duration_ms(std::string_view value);

} // namespace sparv
