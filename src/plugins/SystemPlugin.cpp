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
    std::optional<std::string> sparveriusSocketPath)
    : m_paths(std::move(paths))
    , m_hostname(std::move(hostnameBackend))
    , m_sparveriusSocketPath(std::move(sparveriusSocketPath))
{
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
        // FreeBSD libc limits (resolv.h): MAXNS nameservers are used,
        // search is capped, timeout/attempts are clamped. Reject what
        // would silently not take effect instead of clamping it here.
        if (dns.servers.size() > 3) {
            return fail("dns-resolver has more than 3 servers; the FreeBSD resolver uses "
                        "at most 3 nameservers");
        }
        if (dns.search.size() > 6) {
            return fail("dns-resolver search has more than 6 domains; the FreeBSD resolver "
                        "uses at most 6");
        }
        if (dns.timeoutSeconds && (*dns.timeoutSeconds < 1 || *dns.timeoutSeconds > 30)) {
            return fail("dns-resolver options/timeout must be 1..30 seconds "
                        "(the FreeBSD resolver clamps above 30)");
        }
        if (dns.attempts && (*dns.attempts < 1 || *dns.attempts > 5)) {
            return fail("dns-resolver options/attempts must be 1..5 "
                        "(the FreeBSD resolver clamps above 5)");
        }
        std::set<std::string> seen;
        for (const auto& server : dns.servers) {
            if (!seen.insert(server).second) {
                return fail("dns-resolver server address '" + server + "' is listed twice");
            }
        }
        if (auto writable = kernel::checkResolvConfWritable(m_paths); !writable) {
            return writable;
        }
    }
    if (settings.ntpServers) {
        if (!settings.ntpEnabled) {
            return fail("ietf-system ntp/enabled=false is not supported: stelleri writes "
                        "ntp.conf server lines but does not manage the ntpd service; "
                        "remove /system/ntp or stop ntpd through the service manager");
        }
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
        if (auto writable = kernel::checkNtpConfWritable(m_paths); !writable) {
            return writable;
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
        if (!m_resolvConfBaseline) {
            auto content = kernel::readFileIfExists(m_paths.resolvConf);
            if (!content) {
                return std::unexpected(content.error());
            }
            m_resolvConfBaseline = *content;
        }
        if (desired.dns) {
            if (auto written = kernel::writeResolvConf(m_paths, *desired.dns); !written) {
                return written;
            }
        } else if (*m_resolvConfBaseline) {
            if (auto written = kernel::writeFileAtomic(m_paths.resolvConf,
                    **m_resolvConfBaseline, 0644);
                !written) {
                return written;
            }
        } else if (auto removed = kernel::removeFileIfExists(m_paths.resolvConf); !removed) {
            return removed;
        }
    }

    if (desired.ntpServers || previous.ntpServers) {
        if (!m_ntpConfBaseline) {
            auto content = kernel::readFileIfExists(m_paths.ntpConf);
            if (!content) {
                return std::unexpected(content.error());
            }
            m_ntpConfBaseline = *content;
        }
        if (desired.ntpServers) {
            if (auto written = kernel::writeNtpConf(m_paths, *desired.ntpServers); !written) {
                return written;
            }
        } else if (*m_ntpConfBaseline) {
            if (auto written = kernel::writeFileAtomic(m_paths.ntpConf, **m_ntpConfBaseline, 0644);
                !written) {
                return written;
            }
        } else if (auto removed = kernel::removeFileIfExists(m_paths.ntpConf); !removed) {
            return removed;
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

        // DNS/NTP: replace the configured containers with what the files
        // actually say. A file that cannot be parsed is skipped, not
        // fatal to the whole operational datastore.
        unlinkChild(*system, "dns-resolver");
        if (auto resolv = kernel::readResolvConf(m_paths)) {
            const auto& dns = resolv->resolver;
            if (!dns.servers.empty() || !dns.search.empty() || dns.timeoutSeconds
                || dns.attempts) {
                for (const auto& domain : dns.search) {
                    system->newPath("dns-resolver/search", domain);
                }
                for (const auto& server : dns.servers) {
                    const std::string base = "dns-resolver/server[name='" + server + "']";
                    update(*system, base + "/udp-and-tcp/address", server);
                }
                if (dns.timeoutSeconds) {
                    update(*system, "dns-resolver/options/timeout",
                        std::to_string(*dns.timeoutSeconds));
                }
                if (dns.attempts) {
                    update(*system, "dns-resolver/options/attempts",
                        std::to_string(*dns.attempts));
                }
            }
        }

        unlinkChild(*system, "ntp");
        if (auto ntp = kernel::readNtpConf(m_paths); ntp && !ntp->servers.empty()) {
            for (const auto& server : ntp->servers) {
                // ntp.conf has no entry names; type:address is unique
                // where a bare address would collide between, say, a
                // server and a peer line for the same host. The enabled
                // leaf stays at its default: presence of the container
                // in operational data means servers are configured in
                // ntp.conf, not that ntpd is running.
                const std::string base = "ntp/server[name='" + server.associationType + ":"
                    + server.address + "']";
                update(*system, base + "/udp/address", server.address);
                update(*system, base + "/association-type", server.associationType);
                if (server.iburst) {
                    update(*system, base + "/iburst", "true");
                }
                if (server.prefer) {
                    update(*system, base + "/prefer", "true");
                }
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
