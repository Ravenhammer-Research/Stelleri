#include "plugins/LldpPlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/Interface.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <fnmatch.h>

#include <algorithm>
#include <format>
#include <string>
#include <vector>

namespace stelleri {
namespace {

constexpr const char* kModule = "openconfig-lldp";
constexpr const char* kRootPath = "/openconfig-lldp:lldp";

/// lldpd's interface pattern semantics (see pattern.c upstream): a comma
/// list where `!name` denies, `!!name` allows exactly and anything else is
/// an fnmatch allowlist. Without a pattern every interface is allowed.
bool patternAllows(const std::optional<std::string>& pattern, const std::string& name)
{
    if (!pattern || pattern->empty()) {
        return true;
    }
    bool denied = false;
    bool allowed = false;
    std::size_t start = 0;
    while (start <= pattern->size()) {
        const auto comma = pattern->find(',', start);
        const std::string token =
            pattern->substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        if (token.rfind("!!", 0) == 0) {
            if (::fnmatch(token.c_str() + 2, name.c_str(), 0) == 0) {
                return true;
            }
        } else if (!token.empty() && token.front() == '!') {
            if (::fnmatch(token.c_str() + 1, name.c_str(), 0) == 0) {
                denied = true;
            }
        } else if (!denied && ::fnmatch(token.c_str(), name.c_str(), 0) == 0) {
            allowed = true;
        }
        if (comma == std::string::npos) {
            break;
        }
        start = comma + 1;
    }
    return allowed && !denied;
}

// Timer clamps: lldpd's tx_interval is an int number of seconds and
// the TTL is carried as interval * hold multiplier, so hello-timer is
// clamped to [1, 3600] and ttl to [1, 65535] (the TTL TLV is uint16).
// Non-positive values fall back to the defaults (30 / 120) rather than
// disabling transmission. The effective TTL reported back is
// hello * round(ttl / hello), which may differ from the configured
// ttl when it is not a multiple of the hello timer.
int clampTimer(long long value, int fallback, int maximum)
{
    if (value <= 0) {
        return fallback;
    }
    return static_cast<int>(value > maximum ? maximum : value);
}

// lldpd subtype strings to openconfig-lldp-types enum names.
std::string mapIdType(const std::string& lldpdType)
{
    if (lldpdType == "mac") return "MAC_ADDRESS";
    if (lldpdType == "local") return "LOCAL";
    if (lldpdType == "ifname") return "INTERFACE_NAME";
    if (lldpdType == "ifalias") return "INTERFACE_ALIAS";
    if (lldpdType == "ip" || lldpdType == "network") return "NETWORK_ADDRESS";
    if (lldpdType == "chassis") return "CHASSIS_COMPONENT";
    if (lldpdType == "port") return "PORT_COMPONENT";
    if (lldpdType == "circuit") return "AGENT_CIRCUIT_ID";
    return {};
}

std::optional<long long> integerValue(const libyang::DataNode& parent, const char* name)
{
    auto text = yang::value(parent, name, kModule);
    if (!text) {
        return std::nullopt;
    }
    try {
        return std::stoll(*text);
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace

std::vector<std::string> LldpPlugin::roots() const
{
    return {kRootPath};
}

kernel::LldpSettings LldpPlugin::desiredSettings(const std::optional<libyang::DataNode>& candidate)
{
    kernel::LldpSettings settings;
    // Advertised when the operator does not set a system description, so
    // peer Stelleri instances can be discovered (`show instances`).
    settings.systemDescription = "Stelleri";

    auto lldp = yang::subtree(candidate, kRootPath);
    if (!lldp) {
        return settings;
    }

    if (auto config = yang::child(*lldp, "config", kModule)) {
        if (auto enabled = yang::boolean(*config, "enabled", kModule)) {
            settings.enabled = *enabled;
        }
        if (auto hello = integerValue(*config, "hello-timer")) {
            settings.helloTimer = clampTimer(*hello, 30, 3600);
        }
        if (auto ttl = integerValue(*config, "ttl")) {
            settings.ttl = clampTimer(*ttl, 120, 65535);
        }
        if (auto name = yang::value(*config, "system-name", kModule); name && !name->empty()) {
            settings.systemName = *name;
        }
        if (auto description = yang::value(*config, "system-description", kModule);
            description && !description->empty()) {
            settings.systemDescription = *description;
        }
        if (auto chassisId = yang::value(*config, "chassis-id", kModule);
            chassisId && !chassisId->empty()) {
            settings.chassisId = *chassisId;
        }
        // advertiseManagement wiring: a management-interface means
        // advertise management addresses; suppressing the
        // MANAGEMENT_ADDRESS TLV means do not. Suppressing
        // SYSTEM_CAPABILITIES maps to lldpd's cap-advertise toggle.
        // Other suppress values are rejected in apply().
        if (yang::value(*config, "management-interface", kModule)) {
            settings.advertiseManagement = true;
        }
        for (const auto& suppressed :
            yang::values(*config, "suppress-tlv-advertisement", kModule)) {
            const auto suffix = suppressed.substr(suppressed.rfind(':') + 1);
            if (suffix == "MANAGEMENT_ADDRESS") {
                settings.advertiseManagement = false;
            } else if (suffix == "SYSTEM_CAPABILITIES") {
                settings.advertiseCapabilities = false;
            }
        }
    }

    // Per-interface overrides become one lldpd iface pattern: everything is
    // allowed unless denied, `!!name` pins an interface on.
    if (auto interfaces = yang::child(*lldp, "interfaces", kModule)) {
        std::string pattern;
        bool any = false;
        for (auto entry : yang::children(*interfaces, "interface", kModule)) {
            auto name = yang::value(entry, "name", kModule);
            if (!name || name->empty()) {
                continue;
            }
            bool enabled = true;
            if (auto config = yang::child(entry, "config", kModule)) {
                if (auto value = yang::boolean(*config, "enabled", kModule)) {
                    enabled = *value;
                }
            }
            if (!any) {
                pattern = "*";
                any = true;
            }
            pattern += enabled ? std::format(",!!{}", *name) : std::format(",!{}", *name);
        }
        if (any) {
            settings.ifacePattern = pattern;
        }
    }
    return settings;
}

Result<> LldpPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    auto lldp = yang::subtree(candidate, kRootPath);
    if (!lldp) {
        if (yang::subtree(running, kRootPath)) {
            // Deleting the whole /lldp subtree pauses lldpd instead of
            // re-applying defaults.
            kernel::LldpSettings paused;
            paused.enabled = false;
            return kernel::applyLldpSettings(paused);
        }
        return kernel::applyLldpSettings(desiredSettings(candidate));
    }
    if (auto config = yang::child(*lldp, "config", kModule)) {
        if (auto type = yang::value(*config, "chassis-id-type", kModule);
            type && *type != "LOCAL") {
            return fail(std::format(
                "LLDP chassis-id-type '{}' is not supported (lldpd chassis-id override is a local value; use LOCAL)",
                *type));
        }
        bool suppressMgmt = false;
        for (const auto& suppressed :
            yang::values(*config, "suppress-tlv-advertisement", kModule)) {
            const auto suffix = suppressed.substr(suppressed.rfind(':') + 1);
            if (suffix == "MANAGEMENT_ADDRESS") {
                suppressMgmt = true;
            } else if (suffix != "SYSTEM_CAPABILITIES") {
                return fail(std::format(
                    "LLDP suppress-tlv-advertisement '{}' is not supported (only MANAGEMENT_ADDRESS and SYSTEM_CAPABILITIES map to lldpd toggles)",
                    suffix));
            }
        }
        if (auto mgmt = yang::value(*config, "management-interface", kModule)) {
            if (suppressMgmt) {
                return fail(
                    "LLDP management-interface conflicts with suppressing MANAGEMENT_ADDRESS");
            }
            if (!kernel::Interface::exists(*mgmt)) {
                return fail(std::format("LLDP management-interface '{}' does not exist", *mgmt));
            }
            auto linkLocal = kernel::linkLocalAddresses();
            if (!linkLocal) {
                return fail(linkLocal.error().message);
            }
            const bool hasAddress = std::any_of(
                linkLocal->begin(), linkLocal->end(), [&mgmt](const std::string& entry) {
                    return entry.ends_with(std::format("%{}", *mgmt));
                });
            if (!hasAddress) {
                return fail(std::format(
                    "LLDP management-interface '{}' has no link-local address to advertise",
                    *mgmt));
            }
        }
    }
    if (auto custom = yang::child(*lldp, "custom-tlvs", kModule);
        custom && !yang::children(*custom, "tlv", kModule).empty()) {
        return fail("LLDP custom-tlvs is not supported (lldpd has no custom TLV configuration)");
    }
    if (auto interfaces = yang::child(*lldp, "interfaces", kModule)) {
        for (auto entry : yang::children(*interfaces, "interface", kModule)) {
            if (auto config = yang::child(entry, "config", kModule)) {
                if (yang::value(*config, "port-description", kModule)) {
                    return fail(
                        "LLDP per-interface port-description is not supported (lldpd advertises the interface alias)");
                }
                if (!yang::values(*config, "custom-tlv-names", kModule).empty()) {
                    return fail("LLDP per-interface custom-tlv-names is not supported");
                }
            }
        }
    }
    return kernel::applyLldpSettings(desiredSettings(candidate));
}

Result<> LldpPlugin::provideOperational(
    std::optional<libyang::DataNode>& root, libyang::Context& ctx)
{
    // Operational LLDP state is best-effort: without a running lldpd the
    // rest of the operational datastore must still answer.
    if (!kernel::lldpdAvailable()) {
        return {};
    }
    auto settings = kernel::readLldpSettings();
    if (!settings) {
        return {};
    }

    try {
        auto lldp = root ? yang::subtree(root, kRootPath) : std::nullopt;
        if (!lldp) {
            auto created = ctx.newPath(kRootPath);
            if (!root) {
                root = std::move(created);
            } else {
                root->mergeWithSiblings(std::move(created));
            }
            lldp = yang::subtree(root, kRootPath);
            if (!lldp) {
                return {};
            }
        }

        const auto update = [&lldp](const std::string& path, const std::string& value) {
            lldp->newPath(path, value, libyang::CreationOptions::Update);
        };
        update("state/enabled", settings->enabled ? "true" : "false");
        update("state/hello-timer", std::to_string(settings->helloTimer));
        update("state/ttl", std::to_string(settings->ttl));
        if (settings->systemName) {
            update("state/system-name", *settings->systemName);
        }
        if (settings->systemDescription) {
            update("state/system-description", *settings->systemDescription);
        }
        if (settings->chassisId) {
            update("state/chassis-id", *settings->chassisId);
            update("state/chassis-id-type", "LOCAL");
        }

        if (auto interfaces = yang::child(*lldp, "interfaces", kModule)) {
            for (auto entry : yang::children(*interfaces, "interface", kModule)) {
                auto name = yang::value(entry, "name", kModule);
                if (!name) {
                    continue;
                }
                const bool effective =
                    settings->enabled && patternAllows(settings->ifacePattern, *name);
                entry.newPath("state/enabled", effective ? "true" : "false",
                    libyang::CreationOptions::Update);
            }
        }

        auto neighbors = kernel::listLldpNeighbors();
        if (neighbors) {
            for (const auto& n : *neighbors) {
                if (n.interface.empty() || n.id.empty()) {
                    continue;
                }
                const std::string base =
                    std::format("interfaces/interface[name='{}']/neighbors/neighbor[id='{}']",
                        n.interface, n.id);
                lldp->newPath(std::format("{}/id", base), n.id, libyang::CreationOptions::Update);
                lldp->newPath(
                    std::format("{}/state/id", base), n.id, libyang::CreationOptions::Update);
                if (n.portId)
                    lldp->newPath(std::format("{}/state/port-id", base), *n.portId,
                        libyang::CreationOptions::Update);
                if (n.portDescription)
                    lldp->newPath(std::format("{}/state/port-description", base),
                        *n.portDescription, libyang::CreationOptions::Update);
                if (n.chassisId)
                    lldp->newPath(std::format("{}/state/chassis-id", base), *n.chassisId,
                        libyang::CreationOptions::Update);
                if (n.systemName)
                    lldp->newPath(std::format("{}/state/system-name", base), *n.systemName,
                        libyang::CreationOptions::Update);
                if (n.systemDescription)
                    lldp->newPath(std::format("{}/state/system-description", base),
                        *n.systemDescription, libyang::CreationOptions::Update);
                if (n.chassisIdType) {
                    const auto mapped = mapIdType(*n.chassisIdType);
                    if (!mapped.empty())
                        lldp->newPath(std::format("{}/state/chassis-id-type", base), mapped,
                            libyang::CreationOptions::Update);
                }
                if (n.portIdType) {
                    const auto mapped = mapIdType(*n.portIdType);
                    if (!mapped.empty())
                        lldp->newPath(std::format("{}/state/port-id-type", base), mapped,
                            libyang::CreationOptions::Update);
                }
                if (n.managementAddress)
                    lldp->newPath(std::format("{}/state/management-address", base),
                        *n.managementAddress, libyang::CreationOptions::Update);
                for (const auto& address : n.managementAddresses) {
                    lldp->newPath(
                        std::format("{}/mgmt-addresses/mgmt-address[address='{}']/state/address",
                            base, address),
                        address, libyang::CreationOptions::Update);
                }
                for (const auto& [capability, enabled] : n.capabilities) {
                    const std::string capBase =
                        std::format("{}/capabilities/capability[name='openconfig-lldp-types:{}']",
                            base, capability);
                    lldp->newPath(std::format("{}/state/name", capBase),
                        std::format("openconfig-lldp-types:{}", capability),
                        libyang::CreationOptions::Update);
                    lldp->newPath(std::format("{}/state/enabled", capBase),
                        enabled ? "true" : "false", libyang::CreationOptions::Update);
                }
                if (n.ttl)
                    lldp->newPath(std::format("{}/state/ttl", base), std::to_string(*n.ttl),
                        libyang::CreationOptions::Update);
                if (n.ageSeconds)
                    lldp->newPath(std::format("{}/state/age", base), std::to_string(*n.ageSeconds),
                        libyang::CreationOptions::Update);
            }
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::format("cannot add LLDP state: {}", e.what()));
    }
}

} // namespace stelleri
