#include "sparv/graph.hpp"

#include <algorithm>
#include <deque>
#include <format>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace sparv {
namespace {

using Adjacency = std::map<std::string, std::set<std::string>, std::less<>>;
using NameSet = std::set<std::string, std::less<>>;

[[nodiscard]] std::vector<std::string> find_cycle(const Adjacency& adjacency,
                                                  const NameSet& remaining) {
  std::map<std::string, int, std::less<>> color;
  std::vector<std::string> stack;
  std::vector<std::string> cycle;

  std::function<bool(const std::string&)> visit = [&](const std::string& node) -> bool {
    color[node] = 1;
    stack.push_back(node);
    const auto it = adjacency.find(node);
    if (it != adjacency.end()) {
      for (const auto& next : it->second) {
        if (!remaining.contains(next)) {
          continue;
        }
        const int state = color.contains(next) ? color[next] : 0;
        if (state == 0) {
          if (visit(next)) {
            return true;
          }
        } else if (state == 1) {
          const auto start = std::find(stack.begin(), stack.end(), next);
          cycle.assign(start, stack.end());
          cycle.push_back(next);
          return true;
        }
      }
    }
    stack.pop_back();
    color[node] = 2;
    return false;
  };

  for (const auto& node : remaining) {
    if ((!color.contains(node) || color[node] == 0) && visit(node)) {
      break;
    }
  }
  return cycle;
}

} // namespace

Result<StartPlan> plan_start(const UnitMap& units, std::span<const std::string> roots) {
  if (roots.empty()) {
    return fail(ErrorCode::invalid_argument, "no units requested");
  }

  StartPlan plan;

  // Closure over Requires and Wants.
  NameSet closure;
  std::deque<std::string> pending;
  for (const auto& root : roots) {
    if (!units.contains(root)) {
      return fail(ErrorCode::not_found, std::format("unit '{}' not found", root));
    }
    if (closure.insert(root).second) {
      pending.push_back(root);
    }
  }

  while (!pending.empty()) {
    const std::string name = pending.front();
    pending.pop_front();
    const auto& unit = units.at(name);
    for (const auto& dependency : unit.requires_units) {
      if (!units.contains(dependency)) {
        return fail(ErrorCode::not_found,
                    std::format("unit '{}' requires '{}', which was not found", name, dependency));
      }
      if (closure.insert(dependency).second) {
        pending.push_back(dependency);
      }
    }
    for (const auto& dependency : unit.wants) {
      if (!units.contains(dependency)) {
        plan.warnings.push_back(
            std::format("unit '{}' wants '{}', which was not found", name, dependency));
        continue;
      }
      if (closure.insert(dependency).second) {
        pending.push_back(dependency);
      }
    }
  }

  // Required closure: failures here abort the transaction.
  NameSet required(roots.begin(), roots.end());
  {
    std::deque<std::string> queue(roots.begin(), roots.end());
    while (!queue.empty()) {
      const std::string name = queue.front();
      queue.pop_front();
      const auto& unit = units.at(name);
      for (const auto& dependency : unit.requires_units) {
        if (required.insert(dependency).second) {
          queue.push_back(dependency);
        }
      }
    }
  }

  // Ordering edges: "from" must start before "to".
  Adjacency adjacency;
  for (const auto& name : closure) {
    adjacency[name];
  }
  const auto add_edge = [&adjacency](const std::string& from, const std::string& to) -> VoidResult {
    if (from == to) {
      return fail(ErrorCode::parse_error, std::format("unit '{}' depends on itself", from));
    }
    adjacency[from].insert(to);
    return {};
  };

  for (const auto& name : closure) {
    const auto& unit = units.at(name);
    for (const auto& dependency : unit.requires_units) {
      if (auto result = add_edge(dependency, name); !result) {
        return std::unexpected(result.error());
      }
    }
    for (const auto& dependency : unit.wants) {
      if (closure.contains(dependency)) {
        if (auto result = add_edge(dependency, name); !result) {
          return std::unexpected(result.error());
        }
      }
    }
    for (const auto& dependency : unit.after) {
      if (closure.contains(dependency)) {
        if (auto result = add_edge(dependency, name); !result) {
          return std::unexpected(result.error());
        }
      }
    }
    for (const auto& dependency : unit.before) {
      if (closure.contains(dependency)) {
        if (auto result = add_edge(name, dependency); !result) {
          return std::unexpected(result.error());
        }
      }
    }
    for (const auto& conflict : unit.conflicts) {
      if (closure.contains(conflict)) {
        plan.warnings.push_back(
            std::format("units '{}' and '{}' conflict; conflicting units are not stopped "
                        "automatically yet",
                        name, conflict));
      }
    }
  }

  // Kahn's algorithm with lexicographic tie-breaking for determinism.
  std::map<std::string, int, std::less<>> indegree;
  for (const auto& name : closure) {
    indegree[name] = 0;
  }
  for (const auto& [from, successors] : adjacency) {
    for (const auto& to : successors) {
      ++indegree[to];
    }
  }

  NameSet ready;
  for (const auto& [name, degree] : indegree) {
    if (degree == 0) {
      ready.insert(name);
    }
  }

  while (!ready.empty()) {
    const auto it = ready.begin();
    const std::string name = *it;
    ready.erase(it);
    plan.order.push_back(name);
    for (const auto& next : adjacency[name]) {
      if (--indegree[next] == 0) {
        ready.insert(next);
      }
    }
  }

  if (plan.order.size() != closure.size()) {
    NameSet remaining;
    for (const auto& [name, degree] : indegree) {
      if (degree > 0) {
        remaining.insert(name);
      }
    }
    const auto cycle = find_cycle(adjacency, remaining);
    std::string description;
    for (const auto& name : cycle) {
      if (!description.empty()) {
        description += " -> ";
      }
      description += name;
    }
    if (description.empty()) {
      description = "unknown cycle";
    }
    return fail(ErrorCode::parse_error, std::format("dependency cycle detected: {}", description));
  }

  for (const auto& name : plan.order) {
    if (required.contains(name)) {
      plan.required.push_back(name);
    }
  }
  return plan;
}

Result<StartPlan> plan_stop(const UnitMap& units, std::span<const std::string> roots) {
  auto plan = plan_start(units, roots);
  if (!plan) {
    return std::unexpected(plan.error());
  }
  std::reverse(plan->order.begin(), plan->order.end());
  return plan;
}

} // namespace sparv
