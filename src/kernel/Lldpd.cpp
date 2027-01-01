#include "kernel/Lldpd.hpp"

// lldpd ships a C++ wrapper next to the C API (lldpctl.hpp); it throws
// std::system_error on lldpd errors, which is converted to Error here.
// <type_traits> is included first because the wrapper uses std::add_const_t
// without including it.
#include <type_traits>

#include "lldpctl.hpp"

#include <exception>
#include <filesystem>
#include <format>

namespace stelleri::kernel {
namespace {

Result<> requireLldpd()
{
    // lldpctl creates a connection even when the daemon is absent and then
    // returns empty results, which would look like "no configuration".
    const std::string path(lldpcli::LldpCtl::get_default_transport());
    if (!std::filesystem::exists(path)) {
        return fail(std::format("lldpd is not running (no control socket at {})", path));
    }
    return {};
}

} // namespace

bool lldpdAvailable()
{
    const std::string path(lldpcli::LldpCtl::get_default_transport());
    return std::filesystem::exists(path);
}

Result<> applyLldpSettings(const LldpSettings& settings)
{
    if (auto ready = requireLldpd(); !ready) {
        return ready;
    }
    try {
        lldpcli::LldpCtl ctl;
        auto configuration = ctl.GetConfiguration();
        configuration.SetValue<int>(lldpctl_k_config_paused, settings.enabled ? 0 : 1);
        configuration.SetValue<int>(lldpctl_k_config_tx_interval, settings.helloTimer);
        const int hold = settings.helloTimer > 0 ? settings.ttl / settings.helloTimer : 4;
        configuration.SetValue<int>(lldpctl_k_config_tx_hold, hold < 1 ? 1 : hold);
        configuration.SetValue<std::optional<std::string>>(
            lldpctl_k_config_hostname, settings.systemName);
        configuration.SetValue<std::optional<std::string>>(
            lldpctl_k_config_description, settings.systemDescription);
        configuration.SetValue<std::optional<std::string>>(
            lldpctl_k_config_iface_pattern, settings.ifacePattern);
        configuration.SetValue<int>(
            lldpctl_k_config_chassis_mgmt_advertise, settings.advertiseManagement ? 1 : 0);
        configuration.SetValue<int>(
            lldpctl_k_config_chassis_cap_advertise, settings.advertiseCapabilities ? 1 : 0);
        if (settings.chassisId && !settings.chassisId->empty()) {
            return fail(
                "cannot configure lldpd: chassis-id is not supported by the vendored lldpd");
        }
        return {};
    } catch (const std::exception& exception) {
        return fail(std::string("cannot configure lldpd: ") + exception.what());
    }
}

Result<LldpSettings> readLldpSettings()
{
    if (auto ready = requireLldpd(); !ready) {
        return std::unexpected(ready.error());
    }
    try {
        lldpcli::LldpCtl ctl;
        auto configuration = ctl.GetConfiguration();
        LldpSettings settings;
        const auto paused = configuration.GetValue<int>(lldpctl_k_config_paused);
        settings.enabled = !(paused && *paused != 0);
        settings.helloTimer =
            configuration.GetValue<int>(lldpctl_k_config_tx_interval).value_or(30);
        const int hold = configuration.GetValue<int>(lldpctl_k_config_tx_hold).value_or(4);
        settings.ttl = settings.helloTimer * (hold > 0 ? hold : 4);
        settings.systemName = configuration.GetValue<std::string>(lldpctl_k_config_hostname);
        settings.systemDescription =
            configuration.GetValue<std::string>(lldpctl_k_config_description);
        settings.ifacePattern = configuration.GetValue<std::string>(lldpctl_k_config_iface_pattern);
        const auto advertise = configuration.GetValue<int>(lldpctl_k_config_chassis_mgmt_advertise);
        settings.advertiseManagement = !advertise || *advertise != 0;
        const auto advertiseCap =
            configuration.GetValue<int>(lldpctl_k_config_chassis_cap_advertise);
        settings.advertiseCapabilities = !advertiseCap || *advertiseCap != 0;
        return settings;
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read the lldpd configuration: ") + exception.what());
    }
}

Result<std::vector<LldpNeighbor>> listLldpNeighbors()
{
    if (auto ready = requireLldpd(); !ready) {
        return std::unexpected(ready.error());
    }
    try {
        lldpcli::LldpCtl ctl;
        std::vector<LldpNeighbor> result;
        for (const auto& iface : ctl.GetInterfaces()) {
            const auto ifName = iface.GetValue<std::string>(lldpctl_k_interface_name).value_or("");
            auto port = iface.GetPort();
            for (const auto& neighbor : port.GetAtomList(lldpctl_k_port_neighbors)) {
                LldpNeighbor out;
                out.interface = ifName;
                out.portId = neighbor.GetValue<std::string>(lldpctl_k_port_id);
                out.portIdType = neighbor.GetValue<std::string>(lldpctl_k_port_id_subtype);
                out.portDescription = neighbor.GetValue<std::string>(lldpctl_k_port_descr);
                if (auto chassis = neighbor.GetAtom(lldpctl_k_port_chassis)) {
                    out.chassisId = chassis->GetValue<std::string>(lldpctl_k_chassis_id);
                    out.chassisIdType =
                        chassis->GetValue<std::string>(lldpctl_k_chassis_id_subtype);
                    const int available =
                        chassis->GetValue<int>(lldpctl_k_chassis_cap_available).value_or(0);
                    const int enabled =
                        chassis->GetValue<int>(lldpctl_k_chassis_cap_enabled).value_or(0);
                    // LLDP_CAP_* bit order (lldpctl.h) mapped to the
                    // openconfig-lldp LLDP_SYSTEM_CAPABILITY identities.
                    static constexpr const char* kCapabilities[] = {
                        "OTHER",
                        "REPEATER",
                        "MAC_BRIDGE",
                        "WLAN_ACCESS_POINT",
                        "ROUTER",
                        "TELEPHONE",
                        "DOCSIS_CABLE_DEVICE",
                        "STATION_ONLY",
                        "C_VLAN",
                        "S_VLAN",
                        "TWO_PORT_MAC_RELAY",
                    };
                    for (int bit = 0; bit < 11; ++bit) {
                        if (available & (1 << bit)) {
                            out.capabilities.emplace_back(
                                kCapabilities[bit], (enabled & (1 << bit)) != 0);
                        }
                    }
                    out.systemName = chassis->GetValue<std::string>(lldpctl_k_chassis_name);
                    out.systemDescription = chassis->GetValue<std::string>(lldpctl_k_chassis_descr);
                    for (const auto& mgmt : chassis->GetAtomList(lldpctl_k_chassis_mgmt)) {
                        if (auto ip = mgmt.GetValue<std::string>(lldpctl_k_mgmt_ip)) {
                            out.managementAddresses.push_back(*ip);
                        }
                    }
                    if (!out.managementAddresses.empty()) {
                        out.managementAddress = out.managementAddresses.front();
                    }
                }
                if (auto ttl = neighbor.GetValue<int>(lldpctl_k_port_ttl)) {
                    out.ttl = static_cast<std::uint32_t>(*ttl);
                }
                if (auto age = neighbor.GetValue<int>(lldpctl_k_port_age)) {
                    out.ageSeconds = static_cast<std::uint32_t>(*age);
                }
                // A stable id for the YANG list key.
                out.id = std::format("{}:{}", out.chassisId.value_or(""), out.portId.value_or(""));
                if (out.id == ":") {
                    out.id = ifName;
                }
                result.push_back(std::move(out));
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read LLDP neighbors: ") + exception.what());
    }
}

} // namespace stelleri::kernel
