#pragma once

#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "sparv/config.hpp"
#include "sparv/error.hpp"

namespace sparv {

struct StartPlan {
  // Units to start, dependencies first.
  std::vector<std::string> order;
  // Units reachable through Requires from the roots (a failure here aborts).
  std::vector<std::string> required;
  std::vector<std::string> warnings;
};

// Computes the start transaction for the given roots, following Requires and
// Wants, honouring After/Before. Missing Wants are reported as warnings; missing
// Requires are errors.
[[nodiscard]] Result<StartPlan> plan_start(const UnitMap& units,
                                           std::span<const std::string> roots);

// Stop is the reverse of start.
[[nodiscard]] Result<StartPlan> plan_stop(const UnitMap& units, std::span<const std::string> roots);

} // namespace sparv
