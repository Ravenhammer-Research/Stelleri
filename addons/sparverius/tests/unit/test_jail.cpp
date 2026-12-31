#include <gtest/gtest.h>

#include <algorithm>
#include <string>

#include "sparv/jail.hpp"

namespace {

sparv::Unit make_jail_unit(std::string name) {
  sparv::Unit unit;
  unit.name = std::move(name);
  unit.kind = sparv::UnitKind::jail;
  return unit;
}

} // namespace

TEST(JailSpec, UsesUnitNameAsDefault) {
  auto unit = make_jail_unit("www.jail");
  unit.jail["path"] = "/usr/jails/www";

  auto spec = sparv::jail_spec_from_unit(unit);
  ASSERT_TRUE(spec.has_value()) << spec.error().describe();
  EXPECT_EQ(spec->name, "www");
  EXPECT_EQ(spec->path, "/usr/jails/www");
  // persist is implied so the jail survives without processes.
  const auto persist =
      std::find_if(spec->parameters.begin(), spec->parameters.end(),
                   [](const auto& parameter) { return parameter.first == "persist"; });
  ASSERT_NE(persist, spec->parameters.end());
  EXPECT_EQ(persist->second, "1");
}

TEST(JailSpec, PassesParametersThrough) {
  auto unit = make_jail_unit("db.jail");
  unit.jail["name"] = "database";
  unit.jail["path"] = "/usr/jails/db";
  unit.jail["host.hostname"] = "db.example.com";
  unit.jail["allow.raw_sockets"] = "1";
  unit.jail["persist"] = "0";

  auto spec = sparv::jail_spec_from_unit(unit);
  ASSERT_TRUE(spec.has_value()) << spec.error().describe();
  EXPECT_EQ(spec->name, "database");
  EXPECT_EQ(spec->parameters.size(), 3U);
  bool persist_seen = false;
  for (const auto& [key, value] : spec->parameters) {
    if (key == "persist") {
      persist_seen = true;
      EXPECT_EQ(value, "0");
    }
  }
  EXPECT_TRUE(persist_seen);
}

TEST(JailSpec, RequiresPath) {
  auto unit = make_jail_unit("broken.jail");
  auto spec = sparv::jail_spec_from_unit(unit);
  ASSERT_FALSE(spec.has_value());
  EXPECT_EQ(spec.error().code, sparv::ErrorCode::invalid_argument);
}

TEST(JailSpec, RejectsExecKeysForNow) {
  auto unit = make_jail_unit("legacy.jail");
  unit.jail["path"] = "/usr/jails/legacy";
  unit.jail["exec.start"] = "/bin/sh /etc/rc";
  auto spec = sparv::jail_spec_from_unit(unit);
  ASSERT_FALSE(spec.has_value());
  EXPECT_EQ(spec.error().code, sparv::ErrorCode::not_supported);
}
