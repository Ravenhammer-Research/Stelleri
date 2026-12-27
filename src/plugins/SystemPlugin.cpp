#include "plugins/SystemPlugin.hpp"

#include "core/YangUtils.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <algorithm>
#include <set>
#include <utility>

namespace stelleri {
namespace {

constexpr const char* kModule = "ietf-system";
constexpr const char* kRootPath = "/ietf-system:system";
constexpr const char* kStatePath = "/ietf-system:system-state";

std::optional<libyang::DataNode> ensureTree(std::optional<libyang::DataNode>& root,
    libyang::Context& ctx, const char* path)
{
    if (auto existing = yang::subtree(root, path)) {
        return existing;
    }
    auto created = ctx.newPath(path);
    if (!root) {
        root = std::move(created);
    } else {
        root->mergeWithSiblings(std::move(created));
    }
    return yang::subtree(root, path);
}

void unlinkChild(const libyang::DataNode& parent, const char* name)
{
    if (auto child = yang::child(parent, name, kModule)) {
        child->unlink();
    }
}

} // namespace

SystemPlugin::SystemPlugin(kernel::SystemPaths paths,
    HostnameBackend hostnameBackend,
    std::optional<std::string> sparveriusSocketPath,
    DaemonBackend daemonBackend)
    : m_paths(std::move(paths))
    , m_hostname(std::move(hostnameBackend))
    , m_daemons(std::move(daemonBackend))
    , m_sparveriusSocketPath(std::move(sparveriusSocketPath))
{
    // Default daemon backend: the kernel socket clients. Each
    // captures the paths by value so a test-injected backend is
    // the only way apply() avoids the real sockets.
    if (!m_daemons.applyDnsForwarders) {
        m_daemons.applyDnsForwarders = [paths = m_paths](const std::vector<std::string>& servers) {
            return kernel::unboundReconcileForwarders(paths, servers);
        };
    }
    if (!m_daemons.readDnsForwarders) {
        m_daemons.readDnsForwarders = [paths = m_paths] {
            return kernel::unboundRootForwarders(paths);
        };
    }
    if (!m_daemons.applyNtpSources) {
        m_daemons.applyNtpSources = [paths = m_paths](const std::vector<kernel::NtpServer>& servers) {
            return kernel::chronyReconcileSources(paths, servers);
        };
    }
    if (!m_daemons.readNtpSources) {
        m_daemons.readNtpSources = [paths = m_paths] {
            return kernel::chronyListSources(paths);
        };
    }
    if (!m_daemons.setGpsDevice) {
        m_daemons.setGpsDevice = [paths = m_paths](const std::string& device, bool add) {
            return kernel::gpsdSetDevice(paths, device, add);
        };
    }
    if (!m_daemons.readGpsFix) {
        m_daemons.readGpsFix = [paths = m_paths] {
            // Operational reads must not stall on a silent gpsd.
            return kernel::gpsdPollFix(paths, 250);
        };
    }
}

Result<> SystemPlugin::requestRestart(const std::string& user, std::uint32_t sessionId) const
{
    return kernel::requestSparveriusPowerAction(
        m_sparveriusSocketPath.value_or(""),
        kernel::SystemPowerAction::Restart, user, sessionId);
}

Result<> SystemPlugin::requestShutdown(const std::string& user, std::uint32_t sessionId) const
{
    return kernel::requestSparveriusPowerAction(
        m_sparveriusSocketPath.value_or(""),
        kernel::SystemPowerAction::Shutdown, user, sessionId);
}

std::vector<std::string> SystemPlugin::roots() const
{
    return {kRootPath};
}

SystemPlugin::Settings SystemPlugin::desiredSettings(
    const std::optional<libyang::DataNode>& candidate)
{
    Settings settings;
    auto system = yang::subtree(candidate, kRootPath);
    if (!system) {
        return settings;
    }
    settings.hostname = yang::value(*system, "hostname", kModule);
    settings.contact = yang::value(*system, "contact", kModule);
    settings.location = yang::value(*system, "location", kModule);
    settings.authenticationPresent = yang::child(*system, "authentication", kModule).has_value();
    settings.radiusPresent = yang::child(*system, "radius", kModule).has_value();

    if (auto clock = yang::child(*system, "clock", kModule)) {
        settings.timezoneName = yang::value(*clock, "timezone-name", kModule);
        settings.timezoneUtcOffsetPresent
            = yang::child(*clock, "timezone-utc-offset", kModule).has_value();
    }

    if (auto dns = yang::child(*system, "dns-resolver", kModule)) {
        kernel::DnsResolverConfig config;
        config.search = yang::values(*dns, "search", kModule);
        for (auto entry : yang::children(*dns, "server", kModule)) {
            if (auto transport = yang::child(entry, "udp-and-tcp", kModule)) {
                if (auto address = yang::value(*transport, "address", kModule)) {
                    config.servers.push_back(*address);
                }
            }
        }
        if (auto options = yang::child(*dns, "options", kModule)) {
            if (auto timeout = yang::u32(*options, "timeout", kModule)) {
                config.timeoutSeconds = static_cast<int>(*timeout);
            }
            if (auto attempts = yang::u32(*options, "attempts", kModule)) {
                config.attempts = static_cast<int>(*attempts);
            }
        }
        settings.dns = std::move(config);
    }

    if (auto ntp = yang::child(*system, "ntp", kModule)) {
        settings.ntpEnabled = yang::boolean(*ntp, "enabled", kModule).value_or(true);
        std::vector<kernel::NtpServer> servers;
        for (auto entry : yang::children(*ntp, "server", kModule)) {
            kernel::NtpServer server;
            if (auto transport = yang::child(entry, "udp", kModule)) {
                server.address = yang::value(*transport, "address", kModule).value_or("");
            }
            server.associationType
                = yang::value(entry, "association-type", kModule).value_or("server");
            server.iburst = yang::boolean(entry, "iburst", kModule).value_or(false);
            server.prefer = yang::boolean(entry, "prefer", kModule).value_or(false);
            servers.push_back(std::move(server));
        }
        settings.ntpServers = std::move(servers);
    }

    if (auto gps = yang::child(*system, "gps", "stelleri-system")) {
        std::vector<std::string> devices;
        for (auto entry : yang::children(*gps, "device", "stelleri-system")) {
            if (auto path = yang::value(entry, "path", "stelleri-system")) {
                devices.push_back(*path);
            }
        }
        settings.gpsDevices = std::move(devices);
    }
    return settings;
}

Result<> SystemPlugin::validateSettings(const Settings& settings) const
{
    if (settings.authenticationPresent || settings.radiusPresent) {
        // Unreachable through SchemaContext (the features are not
        // advertised, so the leaves are not in the schema); refuse
        // anyway rather than store user/password configuration nothing
        // applies.
        return fail("ietf-system authentication/radius configuration is not supported: "
                    "the authentication, local-users and radius features are not advertised "
                    "(no password-database management from stellerid)");
    }
    if (settings.timezoneUtcOffsetPresent) {
        return fail("ietf-system timezone-utc-offset is not supported: FreeBSD keeps the "
                    "timezone as a TZif zone file, use clock/timezone-name");
    }
    if (settings.hostname
        && (settings.hostname->empty() || settings.hostname->size() > 255)) {
        return fail("invalid hostname '" + *settings.hostname + "'");
    }
    if (settings.timezoneName) {
        if (auto valid = kernel::validateTimezone(m_paths, *settings.timezoneName); !valid) {
            return valid;
        }
    }
    if (settings.dns) {
        const auto& dns = *settings.dns;
        // Servers go to unbound as its root forward zone over the
        // control socket. search/timeout/attempts are libc stub
        // options (resolv.conf); unbound cannot apply them and
        // stelleri does not manage resolv.conf, so refuse plainly
        // instead of silently dropping them.
        if (!dns.search.empty() || dns.timeoutSeconds || dns.attempts) {
            return fail("ietf-system dns-resolver search/options are not supported: they are "
                        "stub-resolver (resolv.conf) settings, unbound forwarding has no "
                        "equivalent, and stelleri does not manage resolv.conf; configure "
                        "server addresses only");
        }
        std::set<std::string> seen;
        for (const auto& server : dns.servers) {
            if (!seen.insert(server).second) {
                return fail("dns-resolver server address '" + server + "' is listed twice");
            }
        }
    }
    if (settings.ntpServers) {
        // enabled=false reconciles chronyd to no sources (apply()).
        std::set<std::pair<std::string, std::string>> seen;
        for (const auto& server : *settings.ntpServers) {
            if (server.address.empty()
                || server.address.find_first_of(" \t\r\n#") != std::string::npos) {
                return fail("invalid NTP server address '" + server.address + "'");
            }
            if (!seen.emplace(server.associationType, server.address).second) {
                return fail("NTP " + server.associationType + " '" + server.address
                    + "' is listed twice");
            }
        }
    }
    if (settings.gpsDevices) {
        std::set<std::string> seen;
        for (const auto& device : *settings.gpsDevices) {
            if (device.empty()
                || device.find_first_of(" \t\r\n") != std::string::npos) {
                return fail("invalid gpsd device '" + device + "'");
            }
            if (!seen.insert(device).second) {
                return fail("gps device '" + device + "' is listed twice");
            }
        }
    }
    return {};
}

Result<> SystemPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    const auto desired = desiredSettings(candidate);
    const auto previous = desiredSettings(running);
    if (auto valid = validateSettings(desired); !valid) {
        return valid;
    }
    // contact/location are stored configuration only; the rest reconcile
    // against the host. Removing a domain that was previously configured
    // restores the baseline captured before stelleri first managed it;
    // a domain that was never configured is left alone.

    if (desired.hostname || previous.hostname) {
        if (!m_hostnameBaseline) {
            auto current = m_hostname.get();
            if (!current) {
                return std::unexpected(current.error());
            }
            m_hostnameBaseline = *current;
        }
        const auto& target = desired.hostname ? *desired.hostname : *m_hostnameBaseline;
        auto current = m_hostname.get();
        if (!current) {
            return std::unexpected(current.error());
        }
        if (*current != target) {
            if (auto set = m_hostname.set(target); !set) {
                return set;
            }
        }
    }

    if (desired.timezoneName || previous.timezoneName) {
        if (!m_timezoneBaseline) {
            auto state = kernel::readTimezoneState(m_paths);
            if (!state) {
                return std::unexpected(state.error());
            }
            m_timezoneBaseline = *state;
        }
        if (desired.timezoneName) {
            if (auto set = kernel::setTimezone(m_paths, *desired.timezoneName); !set) {
                return set;
            }
        } else if (auto restored = kernel::restoreTimezoneState(m_paths, *m_timezoneBaseline);
            !restored) {
            return restored;
        }
    }

    if (desired.dns || previous.dns) {
        // Removing dns-resolver removes unbound's root forward
        // zone (plain recursion); there is no file baseline.
        const std::vector<std::string> servers
            = desired.dns ? desired.dns->servers : std::vector<std::string>{};
        if (auto applied = m_daemons.applyDnsForwarders(servers); !applied) {
            return applied;
        }
    }

    if (desired.ntpServers || previous.ntpServers) {
        // enabled=false, or removing /system/ntp, reconciles
        // chronyd to no sources. Refclocks are never deleted
        // (kernel::chronyReconcileSources).
        const std::vector<kernel::NtpServer> servers
            = desired.ntpServers && desired.ntpEnabled ? *desired.ntpServers
                                                        : std::vector<kernel::NtpServer>{};
        if (auto applied = m_daemons.applyNtpSources(servers); !applied) {
            return applied;
        }
    }

    if (desired.gpsDevices || previous.gpsDevices) {
        const std::vector<std::string> want
            = desired.gpsDevices ? *desired.gpsDevices : std::vector<std::string>{};
        const std::vector<std::string> had
            = previous.gpsDevices ? *previous.gpsDevices : std::vector<std::string>{};
        for (const auto& device : had) {
            if (std::find(want.begin(), want.end(), device) == want.end()) {
                if (auto removed = m_daemons.setGpsDevice(device, false); !removed) {
                    return removed;
                }
            }
        }
        for (const auto& device : want) {
            if (std::find(had.begin(), had.end(), device) == had.end()) {
                if (auto added = m_daemons.setGpsDevice(device, true); !added) {
                    return added;
                }
            }
        }
    }
    return {};
}

Result<> SystemPlugin::provideOperational(std::optional<libyang::DataNode>& root,
    libyang::Context& ctx)
{
    try {
        auto system = ensureTree(root, ctx, kRootPath);
        auto state = ensureTree(root, ctx, kStatePath);
        if (!system || !state) {
            return fail("cannot create ietf-system operational trees");
        }
        const auto update = [](libyang::DataNode& parent, const std::string& path,
                                const std::string& value) {
            parent.newPath(path, value, libyang::CreationOptions::Update);
        };

        if (auto current = m_hostname.get()) {
            update(*system, "hostname", *current);
        }

        // Timezone: report the installed name, or drop a configured leaf
        // that no longer matches the files rather than claim it does.
        if (auto timezone = kernel::readTimezoneState(m_paths);
            timezone && timezone->name) {
            update(*system, "clock/timezone-name", *timezone->name);
        } else if (auto clock = yang::child(*system, "clock", kModule)) {
            unlinkChild(*clock, "timezone-name");
        }

        // DNS/NTP: replace the configured containers with what
        // the daemons actually have. A daemon that is not running
        // is skipped, not fatal to the whole operational
        // datastore, and its container is absent rather than
        // claiming the configured values are in effect.
        unlinkChild(*system, "dns-resolver");
        if (auto forwarders = m_daemons.readDnsForwarders();
            forwarders && !forwarders->empty()) {
            for (const auto& server : *forwarders) {
                const std::string base = "dns-resolver/server[name='" + server + "']";
                update(*system, base + "/udp-and-tcp/address", server);
            }
        }

        unlinkChild(*system, "ntp");
        if (auto sources = m_daemons.readNtpSources(); sources && !sources->empty()) {
            bool any = false;
            for (const auto& source : *sources) {
                if (source.associationType == "refclock") {
                    continue; // not an ietf-system association
                }
                any = true;
                const std::string base = "ntp/server[name='" + source.associationType + ":"
                    + source.name + "']";
                update(*system, base + "/udp/address", source.name);
                update(*system, base + "/association-type", source.associationType);
                if (source.prefer) {
                    update(*system, base + "/prefer", "true");
                }
            }
            if (!any) {
                unlinkChild(*system, "ntp");
            }
        }

        // GPS fix (stelleri-system augment on system-state). The
        // module may not be registered yet (coordinator wires
        // SchemaContext); a failed tree creation is skipped, not
        // fatal. gpsd not running likewise leaves it absent.
        if (auto fix = m_daemons.readGpsFix()) {
            try {
                const auto gps = "stelleri-system:gps";
                update(*state, std::string(gps) + "/fix-mode", std::to_string(fix->mode));
                if (fix->device) {
                    update(*state, std::string(gps) + "/device", *fix->device);
                }
                if (fix->time) {
                    update(*state, std::string(gps) + "/timestamp", *fix->time);
                }
                if (fix->latitude) {
                    update(*state, std::string(gps) + "/latitude",
                        std::to_string(*fix->latitude));
                }
                if (fix->longitude) {
                    update(*state, std::string(gps) + "/longitude",
                        std::to_string(*fix->longitude));
                }
                if (fix->height) {
                    update(*state, std::string(gps) + "/height", std::to_string(*fix->height));
                }
                if (fix->speed) {
                    update(*state, std::string(gps) + "/speed", std::to_string(*fix->speed));
                }
                if (fix->track) {
                    update(*state, std::string(gps) + "/track", std::to_string(*fix->track));
                }
            } catch (const std::exception&) {
                // stelleri-system not implemented in this context yet.
            }
        }

        if (auto platform = kernel::platformInfo()) {
            update(*state, "platform/os-name", platform->osName);
            update(*state, "platform/os-release", platform->osRelease);
            update(*state, "platform/os-version", platform->osVersion);
            update(*state, "platform/machine", platform->machine);
        }
        if (auto now = kernel::currentDateTime()) {
            update(*state, "clock/current-datetime", *now);
        }
        if (auto boot = kernel::bootDateTime(); boot && *boot) {
            update(*state, "clock/boot-datetime", **boot);
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add ietf-system state: ") + e.what());
    }
}

} // namespace stelleri
