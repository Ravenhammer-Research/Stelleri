#include "check.hpp"

#include <algorithm>
#include <array>
#include <string>
#include <vector>

#include "sparv/graph.hpp"

namespace {

sparv::Unit make_unit(std::string name) {
  sparv::Unit unit;
  unit.name = std::move(name);
  unit.kind = sparv::unit_kind_from_name(unit.name);
  return unit;
}

std::array<std::string, 1> single_root(std::string name) {
  return {std::move(name)};
}

std::size_t position(const std::vector<std::string>& order, std::string_view name) {
  const auto it = std::find(order.begin(), order.end(), name);
  return it == order.end() ? order.size() : static_cast<std::size_t>(it - order.begin());
}

} // namespace

void test_PlanStart_OrdersDependenciesBeforeDependents() {
  sparv::UnitMap units;
  units["db.service"] = make_unit("db.service");
  units["app.service"] = make_unit("app.service");
  units["app.service"].requires_units = {"db.service"};
  units["app.service"].after = {"db.service"};
  units["web.service"] = make_unit("web.service");
  units["web.service"].requires_units = {"app.service"};

  auto roots = single_root("web.service");
  auto plan = sparv::plan_start(units, roots);
  REQUIRE_TRUE(plan.has_value()) << plan.error().describe();
  CHECK_EQ(plan->order.size(), 3U);
  CHECK_LT(position(plan->order, "db.service"), position(plan->order, "app.service"));
  CHECK_LT(position(plan->order, "app.service"), position(plan->order, "web.service"));
  CHECK_EQ(plan->required.size(), 3U);
}

void test_PlanStart_DetectsDependencyCycles() {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].requires_units = {"b.service"};
  units["b.service"] = make_unit("b.service");
  units["b.service"].after = {"a.service"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  REQUIRE_FALSE(plan.has_value());
  CHECK_NE(plan.error().message.find("cycle"), std::string::npos) << plan.error().message;
}

void test_PlanStart_DetectsSelfDependency() {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].after = {"a.service"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  REQUIRE_FALSE(plan.has_value());
  CHECK_NE(plan.error().message.find("itself"), std::string::npos) << plan.error().message;
}

void test_PlanStart_MissingRequiresIsAnError() {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].requires_units = {"ghost.service"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  REQUIRE_FALSE(plan.has_value());
  CHECK_EQ(plan.error().code, sparv::ErrorCode::not_found);
}

void test_PlanStart_MissingWantsIsAWarning() {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].wants = {"ghost.service"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  REQUIRE_TRUE(plan.has_value()) << plan.error().describe();
  CHECK_EQ(plan->order, (std::vector<std::string>{"a.service"}));
  REQUIRE_EQ(plan->warnings.size(), 1U);
  CHECK_NE(plan->warnings[0].find("ghost.service"), std::string::npos);
}

void test_PlanStart_UnknownRootIsAnError() {
  sparv::UnitMap units;
  auto roots = single_root("missing.service");
  auto plan = sparv::plan_start(units, roots);
  REQUIRE_FALSE(plan.has_value());
  CHECK_EQ(plan.error().code, sparv::ErrorCode::not_found);
}

void test_PlanStart_IndependentUnitsAreDeterministic() {
  sparv::UnitMap units;
  units["z.service"] = make_unit("z.service");
  units["a.service"] = make_unit("a.service");
  units["m.service"] = make_unit("m.service");
  units["hub.target"] = make_unit("hub.target");
  units["hub.target"].wants = {"z.service", "a.service", "m.service"};

  auto roots = single_root("hub.target");
  auto plan = sparv::plan_start(units, roots);
  REQUIRE_TRUE(plan.has_value()) << plan.error().describe();
  CHECK_EQ(plan->order,
            (std::vector<std::string>{"a.service", "m.service", "z.service", "hub.target"}));
}

void test_PlanStart_HonoursBeforeOrdering() {
  sparv::UnitMap units;
  units["b.service"] = make_unit("b.service");
  units["a.service"] = make_unit("a.service");
  units["a.service"].before = {"b.service"};
  units["hub.target"] = make_unit("hub.target");
  units["hub.target"].wants = {"b.service", "a.service"};

  auto roots = single_root("hub.target");
  auto plan = sparv::plan_start(units, roots);
  REQUIRE_TRUE(plan.has_value()) << plan.error().describe();
  CHECK_LT(position(plan->order, "a.service"), position(plan->order, "b.service"));
}

void test_PlanStart_IgnoresOrderingAgainstUnitsOutsideTheTransaction() {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].after = {"base.target"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  REQUIRE_TRUE(plan.has_value()) << plan.error().describe();
  CHECK_EQ(plan->order, (std::vector<std::string>{"a.service"}));
}

void test_PlanStop_ReversesStartOrder() {
  sparv::UnitMap units;
  units["db.service"] = make_unit("db.service");
  units["app.service"] = make_unit("app.service");
  units["app.service"].requires_units = {"db.service"};

  auto roots = single_root("app.service");
  auto start = sparv::plan_start(units, roots);
  REQUIRE_TRUE(start.has_value()) << start.error().describe();

  auto stop = sparv::plan_stop(units, roots);
  REQUIRE_TRUE(stop.has_value()) << stop.error().describe();
  CHECK_EQ(stop->order, (std::vector<std::string>{start->order.rbegin(), start->order.rend()}));
}


int main(int argc, char** argv) {
  return sparv_test::run(argc, argv, {
      {"PlanStart.OrdersDependenciesBeforeDependents",
       test_PlanStart_OrdersDependenciesBeforeDependents},
      {"PlanStart.DetectsDependencyCycles", test_PlanStart_DetectsDependencyCycles},
      {"PlanStart.DetectsSelfDependency", test_PlanStart_DetectsSelfDependency},
      {"PlanStart.MissingRequiresIsAnError", test_PlanStart_MissingRequiresIsAnError},
      {"PlanStart.MissingWantsIsAWarning", test_PlanStart_MissingWantsIsAWarning},
      {"PlanStart.UnknownRootIsAnError", test_PlanStart_UnknownRootIsAnError},
      {"PlanStart.IndependentUnitsAreDeterministic",
       test_PlanStart_IndependentUnitsAreDeterministic},
      {"PlanStart.HonoursBeforeOrdering", test_PlanStart_HonoursBeforeOrdering},
      {"PlanStart.IgnoresOrderingAgainstUnitsOutsideTheTransaction",
       test_PlanStart_IgnoresOrderingAgainstUnitsOutsideTheTransaction},
      {"PlanStop.ReversesStartOrder", test_PlanStop_ReversesStartOrder},
  });
}
