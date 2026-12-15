#include "client/Lldp.hpp"

// lldpd ships a C++ wrapper next to the C API (lldpctl.hpp); it throws
// std::system_error on lldpd errors, which is converted to Error here.
// <type_traits> is included first because the wrapper uses std::add_const_t
// without including it.
#include <type_traits>

#include "lldpctl.hpp"

#include <exception>
#include <filesystem>
#include <format>

namespace stelleri::client {

namespace {

Result<> requireLldpd()
{
    // lldpctl creates a connection even when the daemon is absent and then
    // returns empty results, which would look like "no neighbors".
    const std::string path(lldpcli::LldpCtl::get_default_transport());
    if (!std::filesystem::exists(path)) {
        return std::unexpected(
            Error{"lldpd is not running (no control socket at " + path + ")"});
    }
    return {};
}

std::string hexBytes(const std::vector<std::byte>& bytes)
{
    std::string text;
    text.reserve(bytes.size() * 2);
    for (const auto byte : bytes) {
        text += std::format("{:02x}", static_cast<unsigned>(byte));
    }
    return text;
}

} // namespace

bool looksLikeStelleri(const std::string& name, const std::string& description)
{
    return description.rfind(kStelleriDescriptionPrefix, 0) == 0
        || name.rfind(kStelleriDescriptionPrefix, 0) == 0;
}

Result<std::vector<Instance>> discoverInstances()
{
    if (auto ready = requireLldpd(); !ready) {
        return std::unexpected(ready.error());
    }
    try {
        lldpcli::LldpCtl ctl;
        std::vector<Instance> instances;
        for (auto& interface : ctl.GetInterfaces()) {
            // Interface atoms from lldpctl_get_interfaces() are deferred: they
            // have to be converted to a port atom before port data is available.
            auto port = interface.GetPort();
            for (auto& neighbor : port.GetAtomList(lldpctl_k_port_neighbors)) {
                auto chassis = neighbor.GetAtom(lldpctl_k_port_chassis);
                if (!chassis) {
                    continue;
                }
                Instance instance;
                instance.name = chassis->GetValue<std::string>(lldpctl_k_chassis_name).value_or("");
                instance.description
                    = chassis->GetValue<std::string>(lldpctl_k_chassis_descr).value_or("");
                instance.chassisId = hexBytes(
                    chassis->GetValue<lldpcli::LldpAtom::vector>(lldpctl_k_chassis_id));
                if (!looksLikeStelleri(instance.name, instance.description)) {
                    continue;
                }
                for (auto& mgmt : chassis->GetAtomList(lldpctl_k_chassis_mgmt)) {
                    if (auto address = mgmt.GetValue<std::string>(lldpctl_k_mgmt_ip)) {
                        instance.managementAddresses.push_back(*address);
                    }
                }
                instances.push_back(std::move(instance));
            }
        }
        return instances;
    } catch (const std::exception& exception) {
        return std::unexpected(Error{"cannot query lldpd: " + std::string(exception.what())});
    }
}

Result<> advertiseInstance(const std::string& name, const std::string& description,
    const std::string& managementPattern)
{
    if (auto ready = requireLldpd(); !ready) {
        return ready;
    }
    try {
        lldpcli::LldpCtl ctl;
        auto configuration = ctl.GetConfiguration();
        configuration.SetValue<std::string>(lldpctl_k_config_hostname, name);
        configuration.SetValue<std::string>(lldpctl_k_config_description, description);
        configuration.SetValue<int>(lldpctl_k_config_chassis_mgmt_advertise, 1);
        if (!managementPattern.empty()) {
            configuration.SetValue<std::string>(lldpctl_k_config_mgmt_pattern,
                managementPattern);
        }
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(Error{"cannot configure lldpd: " + std::string(exception.what())});
    }
}

} // namespace stelleri::client

