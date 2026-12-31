#include <gtest/gtest.h>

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

TEST(PlanStart, OrdersDependenciesBeforeDependents) {
  sparv::UnitMap units;
  units["db.service"] = make_unit("db.service");
  units["app.service"] = make_unit("app.service");
  units["app.service"].requires_units = {"db.service"};
  units["app.service"].after = {"db.service"};
  units["web.service"] = make_unit("web.service");
  units["web.service"].requires_units = {"app.service"};

  auto roots = single_root("web.service");
  auto plan = sparv::plan_start(units, roots);
  ASSERT_TRUE(plan.has_value()) << plan.error().describe();
  EXPECT_EQ(plan->order.size(), 3U);
  EXPECT_LT(position(plan->order, "db.service"), position(plan->order, "app.service"));
  EXPECT_LT(position(plan->order, "app.service"), position(plan->order, "web.service"));
  EXPECT_EQ(plan->required.size(), 3U);
}

TEST(PlanStart, DetectsDependencyCycles) {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].requires_units = {"b.service"};
  units["b.service"] = make_unit("b.service");
  units["b.service"].after = {"a.service"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  ASSERT_FALSE(plan.has_value());
  EXPECT_NE(plan.error().message.find("cycle"), std::string::npos) << plan.error().message;
}

TEST(PlanStart, DetectsSelfDependency) {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].after = {"a.service"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  ASSERT_FALSE(plan.has_value());
  EXPECT_NE(plan.error().message.find("itself"), std::string::npos) << plan.error().message;
}

TEST(PlanStart, MissingRequiresIsAnError) {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].requires_units = {"ghost.service"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  ASSERT_FALSE(plan.has_value());
  EXPECT_EQ(plan.error().code, sparv::ErrorCode::not_found);
}

TEST(PlanStart, MissingWantsIsAWarning) {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].wants = {"ghost.service"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  ASSERT_TRUE(plan.has_value()) << plan.error().describe();
  EXPECT_EQ(plan->order, (std::vector<std::string>{"a.service"}));
  ASSERT_EQ(plan->warnings.size(), 1U);
  EXPECT_NE(plan->warnings[0].find("ghost.service"), std::string::npos);
}

TEST(PlanStart, UnknownRootIsAnError) {
  sparv::UnitMap units;
  auto roots = single_root("missing.service");
  auto plan = sparv::plan_start(units, roots);
  ASSERT_FALSE(plan.has_value());
  EXPECT_EQ(plan.error().code, sparv::ErrorCode::not_found);
}

TEST(PlanStart, IndependentUnitsAreDeterministic) {
  sparv::UnitMap units;
  units["z.service"] = make_unit("z.service");
  units["a.service"] = make_unit("a.service");
  units["m.service"] = make_unit("m.service");
  units["hub.target"] = make_unit("hub.target");
  units["hub.target"].wants = {"z.service", "a.service", "m.service"};

  auto roots = single_root("hub.target");
  auto plan = sparv::plan_start(units, roots);
  ASSERT_TRUE(plan.has_value()) << plan.error().describe();
  EXPECT_EQ(plan->order,
            (std::vector<std::string>{"a.service", "m.service", "z.service", "hub.target"}));
}

TEST(PlanStart, HonoursBeforeOrdering) {
  sparv::UnitMap units;
  units["b.service"] = make_unit("b.service");
  units["a.service"] = make_unit("a.service");
  units["a.service"].before = {"b.service"};
  units["hub.target"] = make_unit("hub.target");
  units["hub.target"].wants = {"b.service", "a.service"};

  auto roots = single_root("hub.target");
  auto plan = sparv::plan_start(units, roots);
  ASSERT_TRUE(plan.has_value()) << plan.error().describe();
  EXPECT_LT(position(plan->order, "a.service"), position(plan->order, "b.service"));
}

TEST(PlanStart, IgnoresOrderingAgainstUnitsOutsideTheTransaction) {
  sparv::UnitMap units;
  units["a.service"] = make_unit("a.service");
  units["a.service"].after = {"base.target"};

  auto roots = single_root("a.service");
  auto plan = sparv::plan_start(units, roots);
  ASSERT_TRUE(plan.has_value()) << plan.error().describe();
  EXPECT_EQ(plan->order, (std::vector<std::string>{"a.service"}));
}

TEST(PlanStop, ReversesStartOrder) {
  sparv::UnitMap units;
  units["db.service"] = make_unit("db.service");
  units["app.service"] = make_unit("app.service");
  units["app.service"].requires_units = {"db.service"};

  auto roots = single_root("app.service");
  auto start = sparv::plan_start(units, roots);
  ASSERT_TRUE(start.has_value()) << start.error().describe();

  auto stop = sparv::plan_stop(units, roots);
  ASSERT_TRUE(stop.has_value()) << stop.error().describe();
  EXPECT_EQ(stop->order, (std::vector<std::string>{start->order.rbegin(), start->order.rend()}));
}
