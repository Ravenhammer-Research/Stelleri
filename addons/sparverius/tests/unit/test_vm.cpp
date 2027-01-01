#include "check.hpp"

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

void test_VmSpec_DefaultsAndParsing() {
  auto unit = make_vm_unit("db.vm");
  unit.vm["Memory"] = "2G";
  unit.vm["VCPUs"] = "4";
  unit.vm["Disk"] = "/dev/zvol/zroot/vm/db";
  unit.vm["Console"] = "/dev/nmdm1A";

  auto spec = sparv::vm_spec_from_unit(unit);
  REQUIRE_TRUE(spec.has_value()) << spec.error().describe();
  CHECK_EQ(spec->name, "db");
  CHECK_EQ(spec->memory, "2G");
  CHECK_EQ(spec->vcpus, 4U);
  CHECK_EQ(spec->disk, "/dev/zvol/zroot/vm/db");
  CHECK_EQ(spec->console, "/dev/nmdm1A");
  CHECK_EQ(spec->bhyve, "/usr/sbin/bhyve");
}

void test_VmSpec_BuildsBhyveCommandLine() {
  sparv::VmSpec spec;
  spec.name = "testvm";
  spec.memory = "512M";
  spec.vcpus = 2;
  spec.disk = "/tmp/disk.img";
  spec.firmware = "/usr/local/share/uefi-firmware/BHYVE_UEFI.fd";
  spec.console = "/dev/nmdm0A";

  auto argv = sparv::bhyve_argv(spec);
  REQUIRE_TRUE(argv.has_value()) << argv.error().describe();

  const auto contains = [&argv](std::string_view needle) {
    for (const auto& argument : *argv) {
      if (argument == needle) {
        return true;
      }
    }
    return false;
  };
  CHECK_TRUE(contains("-c"));
  CHECK_TRUE(contains("2"));
  CHECK_TRUE(contains("512M"));
  CHECK_TRUE(contains("3:0,virtio-blk,/tmp/disk.img"));
  CHECK_TRUE(contains("com1,/dev/nmdm0A"));
  CHECK_TRUE(contains("bootrom,/usr/local/share/uefi-firmware/BHYVE_UEFI.fd"));
  CHECK_EQ(argv->back(), "testvm");
}

void test_VmSpec_RejectsInvalidVcpus() {
  auto unit = make_vm_unit("bad.vm");
  unit.vm["VCPUs"] = "0";
  auto spec = sparv::vm_spec_from_unit(unit);
  REQUIRE_FALSE(spec.has_value());
  CHECK_EQ(spec.error().code, sparv::ErrorCode::parse_error);
}

void test_VmSpec_BuildsBhyvectlDestroyCommand() {
  sparv::VmSpec spec;
  spec.name = "testvm";
  spec.bhyvectl = "/usr/sbin/bhyvectl";
  auto argv = sparv::bhyvectl_destroy_argv(spec);
  REQUIRE_TRUE(argv.has_value()) << argv.error().describe();
  CHECK_EQ(*argv, (std::vector<std::string>{"/usr/sbin/bhyvectl", "--destroy", "--vm=testvm"}));
}

void test_VmSpec_MultiDiskNetworkPassthrough() {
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
  REQUIRE_TRUE(spec.has_value()) << spec.error().describe();
  CHECK_EQ(spec->disks.size(), 2U);
  CHECK_EQ(spec->networks.size(), 2U);
  auto argv = sparv::bhyve_argv(*spec);
  REQUIRE_TRUE(argv.has_value());
  const auto contains = [&argv](std::string_view needle) {
    for (const auto& a : *argv) if (a == needle) return true;
    return false;
  };
  CHECK_TRUE(contains("3:0,virtio-blk,/img/data.img,ro")); // boot disk first
  CHECK_TRUE(contains("4:0,virtio-blk,/dev/zvol/tank/web0"));
  CHECK_TRUE(contains("5:0,virtio-net,tap0,mac=52:54:00:12:34:56"));
  CHECK_TRUE(contains("6:0,e1000,tap1"));
  CHECK_TRUE(contains("7:0,passthru,5/0/0"));
}


int main(int argc, char** argv) {
  return sparv_test::run(argc, argv, {
      {"VmSpec.DefaultsAndParsing", test_VmSpec_DefaultsAndParsing},
      {"VmSpec.BuildsBhyveCommandLine", test_VmSpec_BuildsBhyveCommandLine},
      {"VmSpec.RejectsInvalidVcpus", test_VmSpec_RejectsInvalidVcpus},
      {"VmSpec.BuildsBhyvectlDestroyCommand", test_VmSpec_BuildsBhyvectlDestroyCommand},
      {"VmSpec.MultiDiskNetworkPassthrough", test_VmSpec_MultiDiskNetworkPassthrough},
  });
}
