#include "client/Netconf.hpp"

#include "client/DomainEditInternal.hpp"
#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>

#include <cstdlib>
#include <format>

namespace stelleri::client {
  namespace {

    const detail::Domain& vmDomain()
    {
      static const detail::Domain domain{"stelleri-vm", "virtual-machines",
        "virtual-machine",
        {"name", "enabled", "cpus", "memory-mib", "firmware", "bootrom",
          "uuid", "restart-policy", "console", "framebuffer",
          "framebuffer-resolution", "disk/name", "disk/source", "disk/path",
          "disk/dataset", "disk/format", "disk/readonly", "disk/boot",
          "network/name", "network/model", "network/host-interface",
          "network/mac-address"},
        {"depends", "passthrough"}};
      return domain;
    }

  } // namespace

  Result<std::vector<LeafEdit>> vmLeafEdits(const std::vector<VmEdit>& edits)
  {
    return detail::domainLeafEdits(vmDomain(), edits, "virtual machine");
  }

  std::vector<VirtualMachine> parseVirtualMachines(
    const libyang::DataNode& data)
  {
    std::vector<VirtualMachine> result;
    const detail::Domain& domain = vmDomain();
    auto container = detail::containerNode(data, domain);
    if (!container) {
      return result;
    }
    for (auto entry : yang::children(*container, domain.list, domain.module)) {
      VirtualMachine vm;
      vm.name = detail::leaf(entry, "name", domain.module);
      vm.enabled =
        yang::boolean(entry, "enabled", domain.module).value_or(true);
      vm.cpus = yang::u32(entry, "cpus", domain.module).value_or(0);
      vm.memoryMib = detail::u64Leaf(entry, "memory-mib", domain.module);
      if (auto state = yang::child(entry, "state", domain.module)) {
        vm.supervisor = detail::leaf(*state, "supervisor", domain.module);
        vm.pid = yang::u32(*state, "pid", domain.module);
        vm.consoleDevice =
          detail::leaf(*state, "console-device", domain.module);
        vm.error = detail::leaf(*state, "error", domain.module);
      }
      vm.entries = detail::flattened(entry);
      if (!vm.name.empty()) {
        result.push_back(std::move(vm));
      }
    }
    return result;
  }

  Result<std::vector<VirtualMachine>> NetconfSession::virtualMachines()
  {
    try {
      auto data = session_->getData(
        libnetconf::NmdaDatastore::Operational, std::nullopt);
      if (!data) {
        return std::vector<VirtualMachine>{};
      }
      return parseVirtualMachines(*data);
    } catch (const std::exception& exception) {
      return fail(
        std::format("cannot read virtual machines: {}", exception.what()));
    }
  }

  Result<> NetconfSession::applyVmEdits(
    const std::vector<VmEdit>& edits, bool commit)
  {
    auto leafEdits = vmLeafEdits(edits);
    if (!leafEdits) {
      return std::unexpected(leafEdits.error());
    }
    if (leafEdits->empty()) {
      return {};
    }
    return applyLeafEdits(*leafEdits, commit);
  }

} // namespace stelleri::client
