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

TEST(JailSpec, ParsesMountsAndRctl) {
  auto unit = make_jail_unit("www.jail");
  unit.jail["path"] = "/usr/jails/www";
  unit.jail["mount.0.destination"] = "/dev";
  unit.jail["mount.0.source"] = "devfs";
  unit.jail["mount.0.fstype"] = "devfs";
  unit.jail["mount.1.destination"] = "/data";
  unit.jail["mount.1.source"] = "/tank/data";
  unit.jail["mount.1.option.0"] = "ro";
  unit.jail["rctl.0.resource"] = "maxproc";
  unit.jail["rctl.0.limit"] = "100";
  unit.jail["rctl.1.resource"] = "memoryuse";
  unit.jail["rctl.1.limit"] = "1G";
  auto spec = sparv::jail_spec_from_unit(unit);
  ASSERT_TRUE(spec.has_value()) << spec.error().describe();
  ASSERT_EQ(spec->mounts.size(), 2U);
  EXPECT_EQ(spec->mounts[0].fstype, "devfs");
  EXPECT_EQ(spec->mounts[1].options, (std::vector<std::string>{"ro"}));
  ASSERT_EQ(spec->rctl.size(), 2U);
  EXPECT_EQ(spec->rctl[1].limit, "1G");
  // Mount/rctl keys are not jail parameters.
  for (const auto& [key, value] : spec->parameters) {
    EXPECT_FALSE(key.starts_with("mount.")) << key;
    EXPECT_FALSE(key.starts_with("rctl.")) << key;
  }
}
