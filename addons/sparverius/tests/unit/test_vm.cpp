#include <gtest/gtest.h>

#include <string>

#include "sparv/vm.hpp"

namespace {

sparv::Unit make_vm_unit(std::string name) {
  sparv::Unit unit;
  unit.name = std::move(name);
  unit.kind = sparv::UnitKind::vm;
  return unit;
}

} // namespace

TEST(VmSpec, DefaultsAndParsing) {
  auto unit = make_vm_unit("db.vm");
  unit.vm["Memory"] = "2G";
  unit.vm["VCPUs"] = "4";
  unit.vm["Disk"] = "/dev/zvol/zroot/vm/db";
  unit.vm["Console"] = "/dev/nmdm1A";

  auto spec = sparv::vm_spec_from_unit(unit);
  ASSERT_TRUE(spec.has_value()) << spec.error().describe();
  EXPECT_EQ(spec->name, "db");
  EXPECT_EQ(spec->memory, "2G");
  EXPECT_EQ(spec->vcpus, 4U);
  EXPECT_EQ(spec->disk, "/dev/zvol/zroot/vm/db");
  EXPECT_EQ(spec->console, "/dev/nmdm1A");
  EXPECT_EQ(spec->bhyve, "/usr/sbin/bhyve");
}

TEST(VmSpec, BuildsBhyveCommandLine) {
  sparv::VmSpec spec;
  spec.name = "testvm";
  spec.memory = "512M";
  spec.vcpus = 2;
  spec.disk = "/tmp/disk.img";
  spec.firmware = "/usr/local/share/uefi-firmware/BHYVE_UEFI.fd";
  spec.console = "/dev/nmdm0A";

  auto argv = sparv::bhyve_argv(spec);
  ASSERT_TRUE(argv.has_value()) << argv.error().describe();

  const auto contains = [&argv](std::string_view needle) {
    for (const auto& argument : *argv) {
      if (argument == needle) {
        return true;
      }
    }
    return false;
  };
  EXPECT_TRUE(contains("-c"));
  EXPECT_TRUE(contains("2"));
  EXPECT_TRUE(contains("512M"));
  EXPECT_TRUE(contains("3:0,virtio-blk,/tmp/disk.img"));
  EXPECT_TRUE(contains("com1,/dev/nmdm0A"));
  EXPECT_TRUE(contains("bootrom,/usr/local/share/uefi-firmware/BHYVE_UEFI.fd"));
  EXPECT_EQ(argv->back(), "testvm");
}

TEST(VmSpec, RejectsInvalidVcpus) {
  auto unit = make_vm_unit("bad.vm");
  unit.vm["VCPUs"] = "0";
  auto spec = sparv::vm_spec_from_unit(unit);
  ASSERT_FALSE(spec.has_value());
  EXPECT_EQ(spec.error().code, sparv::ErrorCode::parse_error);
}

TEST(VmSpec, BuildsBhyvectlDestroyCommand) {
  sparv::VmSpec spec;
  spec.name = "testvm";
  spec.bhyvectl = "/usr/sbin/bhyvectl";
  auto argv = sparv::bhyvectl_destroy_argv(spec);
  ASSERT_TRUE(argv.has_value()) << argv.error().describe();
  EXPECT_EQ(*argv, (std::vector<std::string>{"/usr/sbin/bhyvectl", "--destroy", "--vm=testvm"}));
}

TEST(VmSpec, MultiDiskNetworkPassthrough) {
  auto unit = make_vm_unit("web.vm");
  unit.vm["Disk.0.path"] = "/dev/zvol/tank/web0";
  unit.vm["Disk.1.path"] = "/img/data.img";
  unit.vm["Disk.1.readonly"] = "true";
  unit.vm["Disk.1.boot"] = "true";
  unit.vm["Network.0.model"] = "virtio-net";
  unit.vm["Network.0.host-interface"] = "tap0";
  unit.vm["Network.0.mac-address"] = "52:54:00:12:34:56";
  unit.vm["Network.1.model"] = "e1000";
  unit.vm["Network.1.host-interface"] = "tap1";
  unit.vm["Passthrough.0"] = "5/0/0";
  auto spec = sparv::vm_spec_from_unit(unit);
  ASSERT_TRUE(spec.has_value()) << spec.error().describe();
  EXPECT_EQ(spec->disks.size(), 2U);
  EXPECT_EQ(spec->networks.size(), 2U);
  auto argv = sparv::bhyve_argv(*spec);
  ASSERT_TRUE(argv.has_value());
  const auto contains = [&argv](std::string_view needle) {
    for (const auto& a : *argv) if (a == needle) return true;
    return false;
  };
  EXPECT_TRUE(contains("3:0,virtio-blk,/img/data.img,ro")); // boot disk first
  EXPECT_TRUE(contains("4:0,virtio-blk,/dev/zvol/tank/web0"));
  EXPECT_TRUE(contains("5:0,virtio-net,tap0,mac=52:54:00:12:34:56"));
  EXPECT_TRUE(contains("6:0,e1000,tap1"));
  EXPECT_TRUE(contains("7:0,passthru,5/0/0"));
}
