#pragma once

#include "core/Plugin.hpp"
#include "kernel/System.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace stelleri {

/// Applies ietf-system (RFC 7317) to the host: hostname through
/// sethostname(3), timezone-name through the tzsetup(8) files
/// (/etc/localtime + /var/db/zoneinfo), dns-resolver through an atomic
/// resolv.conf rewrite and ntp through an atomic ntp.conf rewrite
/// (server/peer/pool lines only; a running ntpd picks that up on its
/// next restart). contact/location have no FreeBSD mechanism and are
/// stored configuration only.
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
/// advertised either: neither ntp.conf nor resolv.conf has a per-server
/// port. timezone-utc-offset and ntp/enabled=false are in the schema but
/// rejected at commit (see SystemPlugin.cpp).
class SystemPlugin : public Plugin {
public:
    /// Hostname backend, injectable so unit tests never set the real
    /// hostname of the machine running them.
    struct HostnameBackend {
        std::function<Result<std::string>()> get = [] { return kernel::hostname(); };
        std::function<Result<>(const std::string&)> set
            = [](const std::string& name) { return kernel::setHostname(name); };
    };

    explicit SystemPlugin(kernel::SystemPaths paths = {},
        HostnameBackend hostnameBackend = {},
        std::optional<std::string> sparveriusSocketPath = std::nullopt);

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
    Result<> requestRestart(const std::string& user, std::uint32_t sessionId) const;
    Result<> requestShutdown(const std::string& user, std::uint32_t sessionId) const;

    std::string name() const override { return "system"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
        const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(std::optional<libyang::DataNode>& root,
        libyang::Context& ctx) override;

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
    };
    static Settings desiredSettings(const std::optional<libyang::DataNode>& candidate);

    /// Everything apply() refuses, checked before the host is touched.
    Result<> validateSettings(const Settings& settings) const;

private:
    kernel::SystemPaths m_paths;
    HostnameBackend m_hostname;
    std::optional<std::string> m_sparveriusSocketPath;

    // Baselines captured lazily, just before stelleri first manages each
    // domain, so removing the configuration (or rolling a failed commit
    // back to a tree without it) restores what was there before.
    std::optional<std::string> m_hostnameBaseline;
    std::optional<kernel::TimezoneState> m_timezoneBaseline;
    std::optional<std::optional<std::string>> m_resolvConfBaseline;
    std::optional<std::optional<std::string>> m_ntpConfBaseline;
};

} // namespace stelleri
