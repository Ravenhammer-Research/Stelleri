#include "check.hpp"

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

void test_DatasetSpec_ParsesUnitSection() {
  auto unit = make_zfs_unit("src.zfs");
  unit.dataset.dataset = "zroot/usr/src";
  unit.dataset.create = true;
  unit.dataset.mount = true;

  auto spec = sparv::dataset_spec_from_unit(unit);
  REQUIRE_TRUE(spec.has_value()) << spec.error().describe();
  CHECK_EQ(spec->dataset, "zroot/usr/src");
  CHECK_TRUE(spec->create);
  CHECK_TRUE(spec->mount);
}

void test_DatasetSpec_RequiresADatasetName() {
  auto unit = make_zfs_unit("empty.zfs");
  auto spec = sparv::dataset_spec_from_unit(unit);
  REQUIRE_FALSE(spec.has_value());
  CHECK_EQ(spec.error().code, sparv::ErrorCode::invalid_argument);
}

void test_DatasetSpec_RejectsMalformedDatasetNames() {
  auto unit = make_zfs_unit("bad.zfs");
  for (const char* name : {"zroot/usr src", "zroot/$(reboot)", "/zroot/usr", "zroot/usr/"}) {
    unit.dataset.dataset = name;
    CHECK_FALSE(sparv::dataset_spec_from_unit(unit).has_value()) << name;
  }
}

void test_PoolCreate_RequiresVdevLayout() {
  auto result = sparv::create_pool("nosuchpool", {});
  REQUIRE_FALSE(result.has_value());
}


int main(int argc, char** argv) {
  return sparv_test::run(argc, argv, {
      {"DatasetSpec.ParsesUnitSection", test_DatasetSpec_ParsesUnitSection},
      {"DatasetSpec.RequiresADatasetName", test_DatasetSpec_RequiresADatasetName},
      {"DatasetSpec.RejectsMalformedDatasetNames", test_DatasetSpec_RejectsMalformedDatasetNames},
      {"PoolCreate.RequiresVdevLayout", test_PoolCreate_RequiresVdevLayout},
  });
}
