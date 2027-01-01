#pragma once

#include "core/Plugin.hpp"
#include "kernel/System.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

namespace stelleri {

  /// Applies ietf-system (RFC 7317) to the host without managing
  /// any daemon configuration file (Paige): hostname through
  /// sethostname(3), timezone-name through the tzsetup(8) files
  /// (/etc/localtime + /var/db/zoneinfo -- FreeBSD has no timezone
  /// daemon/socket, those files are the mechanism), dns-resolver
  /// server addresses as unbound's root forward zone over its
  /// control socket, and ntp servers/peers/pools on chronyd over
  /// its command socket. GPS devices (stelleri-system:gps) are
  /// added/removed in gpsd's pool over its control socket and the
  /// current fix is operational state from gpsd's client socket.
  /// contact/location have no FreeBSD mechanism and are stored
  /// configuration only. The daemons are vendored
  /// (cmake/Chrony.cmake, cmake/Unbound.cmake, cmake/Gpsd.cmake)
  /// and started by the service manager; stellerid only connects.
  ///
  /// dns-resolver search/timeout/attempts are stub-resolver
  /// (resolv.conf) options with no unbound equivalent, so they are
  /// rejected at commit plainly rather than written to resolv.conf
  /// or dropped. ntp/enabled=false is supported now: it reconciles
  /// chronyd to no sources.
  ///
  /// system-restart / system-shutdown are not applied here and never
  /// through reboot(2) or a shell: requestRestart()/requestShutdown()
  /// ask sparverius (PID 1) over its control socket
  /// (kernel::requestSparveriusPowerAction, docs/sparverius-ipc.md),
  /// and refuse plainly when no socket is configured or present.
  ///
  /// Feature policy (SchemaContext): timezone-name and ntp are advertised;
  /// authentication, local-users, radius and radius-authentication are
  /// not. Password/user management through NETCONF would mean writing the
  /// password database (master.passwd/pwd_mkdb) and authorized_keys from a
  /// network daemon: not trivially safe, so the leaves do not exist in the
  /// schema at all. PAM, the DTLS client certificate and NACM remain the
  /// authentication story. ntp-udp-port and dns-udp-tcp-port are not
  /// advertised either (coordinator: SchemaContext comment still
  /// names the old files). timezone-utc-offset is in the schema but
  /// rejected at commit (see SystemPlugin.cpp).
  class SystemPlugin : public Plugin {
  public:
    /// Hostname backend, injectable so unit tests never set the real
    /// hostname of the machine running them.
    struct HostnameBackend {
      std::function<Result<std::string>()> get;
      std::function<Result<>(const std::string&)> set;

      HostnameBackend()
        : get([] { return kernel::hostname(); })
        , set(
            [](const std::string& name) { return kernel::setHostname(name); })
      {
      }
    };

    /// Daemon-socket backend, injectable so unit tests never talk
    /// to a real chronyd/unbound/gpsd. Defaults use the kernel
    /// socket clients with the plugin's SystemPaths (bound at
    /// construction; see SystemPlugin.cpp).
    struct DaemonBackend {
      std::function<Result<>(const std::vector<std::string>&)>
        applyDnsForwarders;
      std::function<Result<std::vector<std::string>>()> readDnsForwarders;
      std::function<Result<>(const std::vector<kernel::NtpServer>&)>
        applyNtpSources;
      std::function<Result<std::vector<kernel::ChronySource>>()>
        readNtpSources;
      std::function<Result<>(
        const std::vector<std::string>&, const std::vector<std::string>&)>
        applyGpsDevices;
      std::function<Result<kernel::GpsFix>()> readGpsFix;
    };

    explicit SystemPlugin(kernel::SystemPaths paths = {},
      HostnameBackend hostnameBackend = {},
      std::optional<std::string> sparveriusSocketPath = std::nullopt,
      DaemonBackend daemonBackend = {});

    /// Sparverius control socket for restart/shutdown requests.
    /// Unset (the default) refuses both RPCs; the daemon sets it
    /// from --sparverius-socket (see kernel::kDefaultSparveriusSocket).
    void setSparveriusSocketPath(std::optional<std::string> path)
    {
      m_sparveriusSocketPath = std::move(path);
    }
    const std::optional<std::string>& sparveriusSocketPath() const
    {
      return m_sparveriusSocketPath;
    }

    /// Ask sparverius to restart/shut down the system on behalf of
    /// the authenticated NETCONF `user`/`sessionId`. Success means
    /// sparverius accepted and owns the sequencing from there.
    Result<> requestRestart(
      const std::string& user, std::uint32_t sessionId) const;
    Result<> requestShutdown(
      const std::string& user, std::uint32_t sessionId) const;

    std::string name() const override { return "system"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
      const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

    /// The settings a candidate tree asks for. Pure translation, kept
    /// separate from the host calls so it can be unit tested.
    struct Settings {
      std::optional<std::string> hostname;
      std::optional<std::string> contact;
      std::optional<std::string> location;
      std::optional<std::string> timezoneName;
      bool timezoneUtcOffsetPresent{false};
      /// Present when /system/dns-resolver exists in the tree, even empty.
      std::optional<kernel::DnsResolverConfig> dns;
      /// Present when /system/ntp exists in the tree, even empty.
      std::optional<std::vector<kernel::NtpServer>> ntpServers;
      bool ntpEnabled{true};
      bool authenticationPresent{false};
      bool radiusPresent{false};
      /// Present when stelleri-system:gps exists, even empty:
      /// gpsd device source names, in list order.
      std::optional<std::vector<std::string>> gpsDevices;
    };
    static Settings desiredSettings(
      const std::optional<libyang::DataNode>& candidate);

    /// Everything apply() refuses, checked before the host is touched.
    Result<> validateSettings(const Settings& settings) const;

  private:
    kernel::SystemPaths m_paths;
    HostnameBackend m_hostname;
    DaemonBackend m_daemons;
    std::optional<std::string> m_sparveriusSocketPath;
    /// Last gpsd fix and when it was polled. Operational reads
    /// reuse it for up to 2 s instead of polling gpsd (250 ms
    /// cap) on every get; a failed poll keeps the last fix for
    /// up to 30 s, then the fix goes absent rather than stale.
    mutable std::optional<kernel::GpsFix> m_gpsFixCache;
    mutable std::chrono::steady_clock::time_point m_gpsFixPolled{};

    // Baselines captured lazily, just before stelleri first manages each
    // domain, so removing the configuration (or rolling a failed commit
    // back to a tree without it) restores what was there before.
    std::optional<std::string> m_hostnameBaseline;
    std::optional<kernel::TimezoneState> m_timezoneBaseline;
    // No DNS/NTP/GPS baselines: chronyd/unbound/gpsd are started
    // by the service manager with no sources/forwarders/devices
    // of their own, so removing the configuration reconciles the
    // daemon back to empty instead of restoring a file.
  };

} // namespace stelleri
