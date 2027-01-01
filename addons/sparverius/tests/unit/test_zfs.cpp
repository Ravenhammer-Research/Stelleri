#include <gtest/gtest.h>

#include <string>
#include <utility>

#include "sparv/zfs.hpp"

namespace {

sparv::Unit make_zfs_unit(std::string name) {
  sparv::Unit unit;
  unit.name = std::move(name);
  unit.kind = sparv::UnitKind::zfs;
  return unit;
}

} // namespace

TEST(DatasetSpec, ParsesUnitSection) {
  auto unit = make_zfs_unit("src.zfs");
  unit.dataset.dataset = "zroot/usr/src";
  unit.dataset.create = true;
  unit.dataset.mount = true;

  auto spec = sparv::dataset_spec_from_unit(unit);
  ASSERT_TRUE(spec.has_value()) << spec.error().describe();
  EXPECT_EQ(spec->dataset, "zroot/usr/src");
  EXPECT_TRUE(spec->create);
  EXPECT_TRUE(spec->mount);
}

TEST(DatasetSpec, RequiresADatasetName) {
  auto unit = make_zfs_unit("empty.zfs");
  auto spec = sparv::dataset_spec_from_unit(unit);
  ASSERT_FALSE(spec.has_value());
  EXPECT_EQ(spec.error().code, sparv::ErrorCode::invalid_argument);
}

TEST(DatasetSpec, RejectsMalformedDatasetNames) {
  auto unit = make_zfs_unit("bad.zfs");
  for (const char* name : {"zroot/usr src", "zroot/$(reboot)", "/zroot/usr", "zroot/usr/"}) {
    unit.dataset.dataset = name;
    EXPECT_FALSE(sparv::dataset_spec_from_unit(unit).has_value()) << name;
  }
}

TEST(PoolCreate, RequiresVdevLayout) {
  auto result = sparv::create_pool("nosuchpool", {});
  ASSERT_FALSE(result.has_value());
}
