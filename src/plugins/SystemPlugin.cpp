#include "plugins/SystemPlugin.hpp"

#include "core/YangUtils.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <algorithm>
#include <cstdio>
#include <format>
#include <set>
#include <utility>

namespace stelleri {
  namespace {

    constexpr const char* kModule = "ietf-system";
    constexpr const char* kRootPath = "/ietf-system:system";
    constexpr const char* kStatePath = "/ietf-system:system-state";

    std::optional<libyang::DataNode> ensureTree(
      std::optional<libyang::DataNode>& root,
      libyang::Context& ctx,
      const char* path)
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

    // decimal64 leaf text at the YANG fraction-digits precision:
    // std::to_string(double) stops at 6 decimals, which truncates
    // latitude/longitude (fraction-digits 9, ~0.1 m at 6).
    std::string formatDecimal(double value, int fractionDigits)
    {
      char buffer[64];
      std::snprintf(buffer, sizeof(buffer), "%.*f", fractionDigits, value);
      return buffer;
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
      m_daemons.applyDnsForwarders =
        [paths = m_paths](const std::vector<std::string>& servers) {
          return kernel::unboundReconcileForwarders(paths, servers);
        };
    }
    if (!m_daemons.readDnsForwarders) {
      m_daemons.readDnsForwarders = [paths = m_paths] {
        return kernel::unboundRootForwarders(paths);
      };
    }
    if (!m_daemons.applyNtpSources) {
      m_daemons.applyNtpSources =
        [paths = m_paths](const std::vector<kernel::NtpServer>& servers) {
          return kernel::chronyReconcileSources(paths, servers);
        };
    }
    if (!m_daemons.readNtpSources) {
      m_daemons.readNtpSources = [paths = m_paths] {
        return kernel::chronyListSources(paths);
      };
    }
    if (!m_daemons.applyGpsDevices) {
      // Desired-vs-pool reconcile in the kernel client
      // (gpsdListDevices + ACK/ERROR parsing there); no
      // reply translation in the plugin.
      m_daemons.applyGpsDevices =
        [paths = m_paths](const std::vector<std::string>& desired,
          const std::vector<std::string>& previous) {
          return kernel::gpsdReconcileDevices(paths, desired, previous);
        };
    }
    if (!m_daemons.readGpsFix) {
      m_daemons.readGpsFix = [paths = m_paths] {
        // TPV reports stream at the receiver's rate (1 Hz
        // typical) after ?WATCH, so the wait must cover a
        // full report period or the fix is usually absent;
        // the 2 s cache in provideOperational() bounds how
        // often this wait is paid. A dead gpsd refuses the
        // connection at once and does not stall the read.
        return kernel::gpsdPollFix(paths, 1250);
      };
    }
  }

  Result<> SystemPlugin::requestRestart(
    const std::string& user, std::uint32_t sessionId) const
  {
    return kernel::requestSparveriusPowerAction(
      m_sparveriusSocketPath.value_or(""), kernel::SystemPowerAction::Restart,
      user, sessionId);
  }

  Result<> SystemPlugin::requestShutdown(
    const std::string& user, std::uint32_t sessionId) const
  {
    return kernel::requestSparveriusPowerAction(
      m_sparveriusSocketPath.value_or(""), kernel::SystemPowerAction::Shutdown,
      user, sessionId);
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
    settings.authenticationPresent =
      yang::child(*system, "authentication", kModule).has_value();
    settings.radiusPresent =
      yang::child(*system, "radius", kModule).has_value();

    if (auto clock = yang::child(*system, "clock", kModule)) {
      settings.timezoneName = yang::value(*clock, "timezone-name", kModule);
      settings.timezoneUtcOffsetPresent =
        yang::child(*clock, "timezone-utc-offset", kModule).has_value();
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
        // timeout/attempts carry YANG defaults (5/2); validation
        // materializes them into every candidate tree, so only an
        // explicitly configured value counts here. Treating the
        // defaults as configured rejected every commit.
        if (auto node = yang::child(*options, "timeout", kModule);
          node && !yang::isDefault(*node)) {
          if (auto timeout = yang::u32(*options, "timeout", kModule)) {
            config.timeoutSeconds = static_cast<int>(*timeout);
          }
        }
        if (auto node = yang::child(*options, "attempts", kModule);
          node && !yang::isDefault(*node)) {
          if (auto attempts = yang::u32(*options, "attempts", kModule)) {
            config.attempts = static_cast<int>(*attempts);
          }
        }
      }
      // A dns-resolver container holding only materialized
      // defaults is not configuration: reconciling it would
      // demand a running unbound on every unrelated commit.
      if (!config.servers.empty() || !config.search.empty() ||
        config.timeoutSeconds || config.attempts) {
        settings.dns = std::move(config);
      }
    }

    if (auto ntp = yang::child(*system, "ntp", kModule)) {
      settings.ntpEnabled =
        yang::boolean(*ntp, "enabled", kModule).value_or(true);
      std::vector<kernel::NtpServer> servers;
      for (auto entry : yang::children(*ntp, "server", kModule)) {
        kernel::NtpServer server;
        if (auto transport = yang::child(entry, "udp", kModule)) {
          server.address =
            yang::value(*transport, "address", kModule).value_or("");
        }
        server.associationType =
          yang::value(entry, "association-type", kModule).value_or("server");
        server.iburst =
          yang::boolean(entry, "iburst", kModule).value_or(false);
        server.prefer =
          yang::boolean(entry, "prefer", kModule).value_or(false);
        servers.push_back(std::move(server));
      }
      // Defaults-only ntp container (enabled=true, no servers)
      // is not configuration; reconciling it would demand a
      // running chronyd on every unrelated commit. Explicit
      // enabled=false still counts.
      if (!servers.empty() || !settings.ntpEnabled) {
        settings.ntpServers = std::move(servers);
      }
    }

    if (auto gps = yang::child(*system, "gps", "stelleri-system")) {
      std::vector<std::string> devices;
      for (auto entry : yang::children(*gps, "device", "stelleri-system")) {
        if (auto path = yang::value(entry, "path", "stelleri-system")) {
          devices.push_back(*path);
        }
      }
      if (!devices.empty()) {
        settings.gpsDevices = std::move(devices);
      }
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
      return fail(
        "ietf-system authentication/radius configuration is not supported: "
        "the authentication, local-users and radius features are not advertised "
        "(no password-database management from stellerid)");
    }
    if (settings.timezoneUtcOffsetPresent) {
      return fail(
        "ietf-system timezone-utc-offset is not supported: FreeBSD keeps the "
        "timezone as a TZif zone file, use clock/timezone-name");
    }
    if (settings.hostname &&
      (settings.hostname->empty() || settings.hostname->size() > 255)) {
      return fail(std::format("invalid hostname '{}'", *settings.hostname));
    }
    if (settings.timezoneName) {
      if (auto valid =
            kernel::validateTimezone(m_paths, *settings.timezoneName);
        !valid) {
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
        return fail(
          "ietf-system dns-resolver search/options are not supported: they are "
          "stub-resolver (resolv.conf) settings, unbound forwarding has no "
          "equivalent, and stelleri does not manage resolv.conf; configure "
          "server addresses only");
      }
      std::set<std::string> seen;
      for (const auto& server : dns.servers) {
        if (!seen.insert(server).second) {
          return fail(std::format(
            "dns-resolver server address '{}' is listed twice", server));
        }
      }
    }
    if (settings.ntpServers) {
      // enabled=false reconciles chronyd to no sources (apply()).
      std::set<std::pair<std::string, std::string>> seen;
      std::set<std::string> serverOrPool;
      for (const auto& server : *settings.ntpServers) {
        if (server.address.empty() ||
          server.address.find_first_of(" \t\r\n#") != std::string::npos) {
          return fail(
            std::format("invalid NTP server address '{}'", server.address));
        }
        if (!seen.emplace(server.associationType, server.address).second) {
          return fail(std::format("NTP {} '{}' is listed twice",
            server.associationType, server.address));
        }
        // chronyd cannot tell a pool member from a server, so
        // the same address as both is indistinguishable state.
        if (server.associationType != "peer" &&
          !serverOrPool.insert(server.address).second) {
          return fail(std::format(
            "NTP address '{}' is listed as both server and pool; chronyd cannot distinguish pool members from servers, configure one association for it",
            server.address));
        }
      }
    }
    if (settings.gpsDevices) {
      std::set<std::string> seen;
      for (const auto& device : *settings.gpsDevices) {
        if (device.empty() ||
          device.find_first_of(" \t\r\n") != std::string::npos) {
          return fail(std::format("invalid gpsd device '{}'", device));
        }
        if (!seen.insert(device).second) {
          return fail(std::format("gps device '{}' is listed twice", device));
        }
      }
    }
    return {};
  }

  Result<> SystemPlugin::apply(
    const std::optional<libyang::DataNode>& candidate,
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
      const auto& target =
        desired.hostname ? *desired.hostname : *m_hostnameBaseline;
      auto current = m_hostname.get();
      if (!current) {
        return std::unexpected(current.error());
      }
      // An empty baseline means the host had no hostname before
      // stelleri managed it; sethostname(3) cannot unset one, so
      // removing the leaf leaves the current name in place instead
      // of failing the commit with an invalid empty hostname.
      if (!target.empty() && *current != target) {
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
        if (auto set = kernel::setTimezone(m_paths, *desired.timezoneName);
          !set) {
          return set;
        }
      } else if (auto restored =
                   kernel::restoreTimezoneState(m_paths, *m_timezoneBaseline);
        !restored) {
        return restored;
      }
    }

    if (desired.dns || previous.dns) {
      // Removing dns-resolver removes unbound's root forward
      // zone (plain recursion); there is no file baseline.
      const std::vector<std::string> servers =
        desired.dns ? desired.dns->servers : std::vector<std::string>{};
      if (auto applied = m_daemons.applyDnsForwarders(servers); !applied) {
        return applied;
      }
    }

    if (desired.ntpServers || previous.ntpServers) {
      // enabled=false, or removing /system/ntp, reconciles
      // chronyd to no sources. Refclocks are never deleted
      // (kernel::chronyReconcileSources).
      const std::vector<kernel::NtpServer> servers =
        desired.ntpServers && desired.ntpEnabled
        ? *desired.ntpServers
        : std::vector<kernel::NtpServer>{};
      if (auto applied = m_daemons.applyNtpSources(servers); !applied) {
        return applied;
      }
    }

    if (desired.gpsDevices || previous.gpsDevices) {
      // Reconcile against gpsd's actual pool, not just the
      // previous configuration: a restarted gpsd has an empty
      // pool and an unchanged desired set must be re-added.
      // Removing the gps container reconciles to an empty pool.
      const std::vector<std::string> want =
        desired.gpsDevices ? *desired.gpsDevices : std::vector<std::string>{};
      const std::vector<std::string> had = previous.gpsDevices
        ? *previous.gpsDevices
        : std::vector<std::string>{};
      if (auto applied = m_daemons.applyGpsDevices(want, had); !applied) {
        return applied;
      }
    }
    return {};
  }

  Result<> SystemPlugin::provideOperational(
    std::optional<libyang::DataNode>& root, libyang::Context& ctx)
  {
    try {
      auto system = ensureTree(root, ctx, kRootPath);
      auto state = ensureTree(root, ctx, kStatePath);
      if (!system || !state) {
        return fail("cannot create ietf-system operational trees");
      }
      const auto update =
        [](libyang::DataNode& parent, const std::string& path,
          const std::string& value) {
          parent.newPath(path, value, libyang::CreationOptions::Update);
        };

      // An unset kernel hostname is empty, and ietf-system
      // hostname is a length-constrained string: reporting ""
      // fails creation and takes every operational read down
      // with it. Absent is the honest value then.
      if (auto current = m_hostname.get(); current && !current->empty()) {
        update(*system, "hostname", *current);
      } else {
        unlinkChild(*system, "hostname");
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
          const std::string base =
            std::format("dns-resolver/server[name='{}']", server);
          update(*system, std::format("{}/udp-and-tcp/address", base), server);
        }
      }

      unlinkChild(*system, "ntp");
      if (auto sources = m_daemons.readNtpSources();
        sources && !sources->empty()) {
        bool any = false;
        std::set<std::string> reported;
        for (const auto& source : *sources) {
          if (source.associationType == "refclock") {
            continue; // not an ietf-system association
          }
          // Pool members are several chrony sources under
          // one pool name; the ietf-system entry is the
          // pool, reported once.
          if (!reported
                .insert(
                  std::format("{}:{}", source.associationType, source.name))
                .second) {
            continue;
          }
          any = true;
          const std::string base = std::format(
            "ntp/server[name='{}:{}']", source.associationType, source.name);
          update(*system, std::format("{}/udp/address", base), source.name);
          update(*system, std::format("{}/association-type", base),
            source.associationType);
          if (source.prefer) {
            update(*system, std::format("{}/prefer", base), "true");
          }
          if (source.iburst) {
            update(*system, std::format("{}/iburst", base),
              *source.iburst ? "true" : "false");
          }
        }
        if (!any) {
          unlinkChild(*system, "ntp");
        }
      }

      // GPS fix (stelleri-system augment on system-state;
      // SchemaContext registers the module). gpsd not running
      // or no TPV yet leaves the fix absent, not fatal.
      std::optional<kernel::GpsFix> fix;
      {
        const auto now = std::chrono::steady_clock::now();
        if (!m_gpsFixCache || now - m_gpsFixPolled > std::chrono::seconds(2)) {
          if (auto polled = m_daemons.readGpsFix()) {
            m_gpsFixCache = *polled;
            m_gpsFixPolled = now;
          } else if (m_gpsFixCache &&
            now - m_gpsFixPolled > std::chrono::seconds(30)) {
            m_gpsFixCache.reset();
          }
        }
        fix = m_gpsFixCache;
      }
      if (fix) {
        try {
          const auto gps = "stelleri-system:gps";
          update(*state, std::format("{}/fix-mode", gps),
            std::to_string(fix->mode));
          if (fix->device) {
            update(*state, std::format("{}/device", gps), *fix->device);
          }
          if (fix->time) {
            update(*state, std::format("{}/timestamp", gps), *fix->time);
          }
          if (fix->latitude) {
            update(*state, std::format("{}/latitude", gps),
              formatDecimal(*fix->latitude, 9));
          }
          if (fix->longitude) {
            update(*state, std::format("{}/longitude", gps),
              formatDecimal(*fix->longitude, 9));
          }
          if (fix->height) {
            update(*state, std::format("{}/height", gps),
              formatDecimal(*fix->height, 3));
          }
          if (fix->speed) {
            update(*state, std::format("{}/speed", gps),
              formatDecimal(*fix->speed, 3));
          }
          if (fix->track) {
            update(*state, std::format("{}/track", gps),
              formatDecimal(*fix->track, 3));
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
      return fail(std::format("cannot add ietf-system state: {}", e.what()));
    }
  }

} // namespace stelleri
