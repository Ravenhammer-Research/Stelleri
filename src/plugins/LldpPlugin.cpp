#include "plugins/LldpPlugin.hpp"

#include "core/YangUtils.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <fnmatch.h>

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
        const std::string token = pattern->substr(
            start, comma == std::string::npos ? std::string::npos : comma - start);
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

int clampTimer(long long value, int fallback, int maximum)
{
    if (value <= 0) {
        return fallback;
    }
    return static_cast<int>(value > maximum ? maximum : value);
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

kernel::LldpSettings LldpPlugin::desiredSettings(
    const std::optional<libyang::DataNode>& candidate)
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
        if (auto name = yang::value(*config, "system-name", kModule);
            name && !name->empty()) {
            settings.systemName = *name;
        }
        if (auto description = yang::value(*config, "system-description", kModule);
            description && !description->empty()) {
            settings.systemDescription = *description;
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
            pattern += enabled ? ",!!" + *name : ",!" + *name;
        }
        if (any) {
            settings.ifacePattern = pattern;
        }
    }
    return settings;
}

Result<> LldpPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>&)
{
    auto lldp = yang::subtree(candidate, kRootPath);
    if (lldp) {
        if (auto config = yang::child(*lldp, "config", kModule)) {
            for (const char* name : {"chassis-id", "chassis-id-type", "suppress-tlv-advertisement"}) {
                if (yang::value(*config, name, kModule)) {
                    return fail(std::string("LLDP config leaf '") + name + "' is not supported");
                }
            }
        }
        if (yang::child(*lldp, "custom-tlvs", kModule)) {
            return fail("LLDP custom-tlvs is not supported");
        }
        if (auto interfaces = yang::child(*lldp, "interfaces", kModule)) {
            for (auto entry : yang::children(*interfaces, "interface", kModule)) {
                if (auto config = yang::child(entry, "config", kModule)) {
                    for (const char* name : {"management-address", "suppress-tlv-advertisement"}) {
                        if (yang::value(*config, name, kModule)) {
                            return fail(std::string("LLDP interface config leaf '") + name + "' is not supported");
                        }
                    }
                }
            }
        }
    }
    return kernel::applyLldpSettings(desiredSettings(candidate));
}

Result<> LldpPlugin::provideOperational(std::optional<libyang::DataNode>& root,
    libyang::Context& ctx)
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

        if (auto interfaces = yang::child(*lldp, "interfaces", kModule)) {
            for (auto entry : yang::children(*interfaces, "interface", kModule)) {
                auto name = yang::value(entry, "name", kModule);
                if (!name) {
                    continue;
                }
                const bool effective
                    = settings->enabled && patternAllows(settings->ifacePattern, *name);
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
                const std::string base = "interfaces/interface[name='" + n.interface + "']/neighbors/neighbor[id='" + n.id + "']";
                lldp->newPath(base + "/id", n.id, libyang::CreationOptions::Update);
                lldp->newPath(base + "/state/id", n.id, libyang::CreationOptions::Update);
                if (n.portId) lldp->newPath(base + "/state/port-id", *n.portId, libyang::CreationOptions::Update);
                if (n.portDescription) lldp->newPath(base + "/state/port-description", *n.portDescription, libyang::CreationOptions::Update);
                if (n.chassisId) lldp->newPath(base + "/state/chassis-id", *n.chassisId, libyang::CreationOptions::Update);
                if (n.systemName) lldp->newPath(base + "/state/system-name", *n.systemName, libyang::CreationOptions::Update);
                if (n.systemDescription) lldp->newPath(base + "/state/system-description", *n.systemDescription, libyang::CreationOptions::Update);
                if (n.ttl) lldp->newPath(base + "/state/ttl", std::to_string(*n.ttl), libyang::CreationOptions::Update);
                if (n.ageSeconds) lldp->newPath(base + "/state/age", std::to_string(*n.ageSeconds), libyang::CreationOptions::Update);
            }
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add LLDP state: ") + e.what());
    }
}

} // namespace stelleri
