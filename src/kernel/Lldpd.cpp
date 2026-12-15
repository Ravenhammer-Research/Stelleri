#include "kernel/Lldpd.hpp"

// lldpd ships a C++ wrapper next to the C API (lldpctl.hpp); it throws
// std::system_error on lldpd errors, which is converted to Error here.
// <type_traits> is included first because the wrapper uses std::add_const_t
// without including it.
#include <type_traits>

#include "lldpctl.hpp"

#include <exception>
#include <filesystem>

namespace stelleri::kernel {
namespace {

Result<> requireLldpd()
{
    // lldpctl creates a connection even when the daemon is absent and then
    // returns empty results, which would look like "no configuration".
    const std::string path(lldpcli::LldpCtl::get_default_transport());
    if (!std::filesystem::exists(path)) {
        return fail("lldpd is not running (no control socket at " + path + ")");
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
        const int hold = settings.helloTimer > 0
            ? settings.ttl / settings.helloTimer
            : 4;
        configuration.SetValue<int>(lldpctl_k_config_tx_hold, hold < 1 ? 1 : hold);
        configuration.SetValue<std::optional<std::string>>(
            lldpctl_k_config_hostname, settings.systemName);
        configuration.SetValue<std::optional<std::string>>(
            lldpctl_k_config_description, settings.systemDescription);
        configuration.SetValue<std::optional<std::string>>(
            lldpctl_k_config_iface_pattern, settings.ifacePattern);
        configuration.SetValue<int>(lldpctl_k_config_chassis_mgmt_advertise,
            settings.advertiseManagement ? 1 : 0);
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
        settings.helloTimer = configuration.GetValue<int>(lldpctl_k_config_tx_interval)
            .value_or(30);
        const int hold = configuration.GetValue<int>(lldpctl_k_config_tx_hold).value_or(4);
        settings.ttl = settings.helloTimer * (hold > 0 ? hold : 4);
        settings.systemName = configuration.GetValue<std::string>(lldpctl_k_config_hostname);
        settings.systemDescription
            = configuration.GetValue<std::string>(lldpctl_k_config_description);
        settings.ifacePattern
            = configuration.GetValue<std::string>(lldpctl_k_config_iface_pattern);
        const auto advertise
            = configuration.GetValue<int>(lldpctl_k_config_chassis_mgmt_advertise);
        settings.advertiseManagement = !advertise || *advertise != 0;
        return settings;
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read the lldpd configuration: ") + exception.what());
    }
}

} // namespace stelleri::kernel
