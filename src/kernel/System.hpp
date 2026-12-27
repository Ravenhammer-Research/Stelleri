#pragma once

#include "core/Error.hpp"

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace stelleri::kernel {

/// Files the ietf-system plugin reads and writes. Paths are injectable so
/// unit tests can point them at a temporary directory; production uses the
/// FreeBSD locations. No shell, sysrc or other tools are involved: the
/// hostname and clock go through libc/kernel calls and the files are
/// replaced atomically (temp file in the same directory, fsync, rename,
/// fsync of the directory).
struct SystemPaths {
    std::filesystem::path resolvConf{"/etc/resolv.conf"};
    std::filesystem::path ntpConf{"/etc/ntp.conf"};
    std::filesystem::path localtime{"/etc/localtime"};
    std::filesystem::path zoneinfoDb{"/var/db/zoneinfo"};
    std::filesystem::path zoneinfoDir{"/usr/share/zoneinfo"};
};

/// Read a whole file. std::nullopt when it does not exist.
Result<std::optional<std::string>> readFileIfExists(const std::filesystem::path& path);

/// Atomically replace `path` with `content` (mode applied to the new file).
/// A symlink at `path` is replaced, not followed; callers that must not
/// break a symlink check first (the DNS/NTP writers below refuse).
Result<> writeFileAtomic(const std::filesystem::path& path, std::string_view content,
    int mode = 0644);

/// Remove `path` if present, fsyncing the directory afterwards.
Result<> removeFileIfExists(const std::filesystem::path& path);

/// Current kernel hostname (gethostname(3)).
Result<std::string> hostname();

/// Set the kernel hostname (sethostname(3)). A no-op when already equal,
/// so reconciling an unchanged configuration needs no privilege.
Result<> setHostname(std::string_view name);

/// DNS resolver settings as modelled by ietf-system:dns-resolver.
struct DnsResolverConfig {
    std::vector<std::string> search;
    std::vector<std::string> servers; // IP addresses, in query order
    std::optional<int> timeoutSeconds;
    std::optional<int> attempts;

    bool operator==(const DnsResolverConfig&) const = default;
};

/// A parsed resolv.conf. Comment/blank lines and resolver options
/// ietf-system does not model (ndots, rotate, ...) are preserved across a
/// rewrite; directives that would change meaning if kept next to the
/// modelled ones (domain, sortlist, anything unknown) land in
/// `unmodeledLines` and make the config writer refuse rather than guess.
struct ResolvConf {
    DnsResolverConfig resolver;
    std::vector<std::string> preservedComments;
    std::vector<std::string> preservedOptions;
    std::vector<std::string> unmodeledLines;
};

Result<ResolvConf> parseResolvConf(std::string_view content);
std::string renderResolvConf(const ResolvConf& preserved, const DnsResolverConfig& resolver);

/// Read resolv.conf; an absent file is an empty configuration.
Result<ResolvConf> readResolvConf(const SystemPaths& paths);

/// The refusals writeResolvConf() would make, without writing: symlinked
/// file or unmodelled directives. Lets callers validate before touching
/// anything else on the host.
Result<> checkResolvConfWritable(const SystemPaths& paths);

/// Write `resolver` to resolv.conf atomically, preserving comments and
/// unmodelled options. Refuses when the file is a symlink (someone else
/// owns the target, e.g. resolvconf) or contains unmodelled directives.
Result<> writeResolvConf(const SystemPaths& paths, const DnsResolverConfig& resolver);

/// One NTP association as modelled by ietf-system:ntp/server.
struct NtpServer {
    std::string address; // host name or IP address
    std::string associationType{"server"}; // server | peer | pool
    bool iburst{false};
    bool prefer{false};

    bool operator==(const NtpServer&) const = default;
};

/// A parsed ntp.conf. Only server/peer/pool lines are modelled; every
/// other line (restrict, driftfile, tos, comments, ...) is preserved
/// verbatim across a rewrite. Server lines carrying options ietf-system
/// does not model (minpoll, key, ...) land in `unmodeledServerLines` and
/// make the config writer refuse rather than drop them silently.
struct NtpConf {
    std::vector<NtpServer> servers;
    std::vector<std::string> preservedLines;
    std::vector<std::string> unmodeledServerLines;
};

Result<NtpConf> parseNtpConf(std::string_view content);
std::string renderNtpConf(const NtpConf& preserved, const std::vector<NtpServer>& servers);

/// Read ntp.conf; an absent file is an empty configuration.
Result<NtpConf> readNtpConf(const SystemPaths& paths);

/// The refusals writeNtpConf() would make, without writing.
Result<> checkNtpConfWritable(const SystemPaths& paths);

/// Write the server/peer/pool lines of ntp.conf atomically, preserving
/// every other line. Refuses on a symlinked file or unmodelled server
/// options. Note ntpd reads ntp.conf at startup: a running ntpd picks the
/// change up on its next restart, which is the service manager's call,
/// not stelleri's.
Result<> writeNtpConf(const SystemPaths& paths, const std::vector<NtpServer>& servers);

/// Snapshot of the timezone files, for baseline capture/restore.
struct TimezoneState {
    std::optional<std::string> name; // from /var/db/zoneinfo, when valid
    std::optional<std::string> localtimeContent;
    std::optional<std::string> localtimeSymlink; // target, when a symlink
    std::optional<std::string> zoneinfoDbContent;
};

Result<TimezoneState> readTimezoneState(const SystemPaths& paths);

/// True for a syntactically safe TZ database name: relative, no empty,
/// "." or ".." components, plain name characters only.
bool validTimezoneName(std::string_view name);

/// Check that `name` names a real TZif file below the zoneinfo directory.
Result<> validateTimezone(const SystemPaths& paths, std::string_view name);

/// Install timezone `name` the tzsetup(8) way, without running it: copy
/// the zone file to /etc/localtime and record the name in
/// /var/db/zoneinfo, both atomically. A no-op when already installed.
Result<> setTimezone(const SystemPaths& paths, std::string_view name);

/// Put back a snapshot taken with readTimezoneState().
Result<> restoreTimezoneState(const SystemPaths& paths, const TimezoneState& state);

/// utsname(3) fields for ietf-system:system-state/platform.
struct PlatformInfo {
    std::string osName;
    std::string osRelease;
    std::string osVersion;
    std::string machine;
};

Result<PlatformInfo> platformInfo();

/// Format a time as a YANG date-and-time in UTC ("2026-12-27T18:45:58Z").
std::string formatDateTime(std::time_t seconds);

/// Parse a YANG date-and-time (RFC 3339 profile: mandatory offset, "Z"
/// allowed, fractional seconds allowed) into a timespec.
Result<std::timespec> parseDateTime(std::string_view text);

/// ietf-system:system-state/clock/current-datetime.
Result<std::string> currentDateTime();

/// ietf-system:system-state/clock/boot-datetime, from kern.boottime.
/// std::nullopt when the sysctl is unavailable.
Result<std::optional<std::string>> bootDateTime();

/// Set the system clock (clock_settime(CLOCK_REALTIME)) from a YANG
/// date-and-time value. The ietf-system-set-current-datetime RPC.
Result<> setCurrentDateTime(std::string_view text);

/// ietf-system system-restart / system-shutdown, requested from
/// sparverius (PID 1) over its control socket. stellerid never calls
/// reboot(2) and never runs a shutdown command: sparverius owns the
/// sequencing (service stop, sync, unmount, reboot/poweroff), this
/// is only the request client. The wire protocol is documented in
/// docs/sparverius-ipc.md: one LF-terminated request line per UNIX
/// stream connection, one LF-terminated reply line ("OK ..." when
/// sparverius accepted and has begun sequencing, "ERR <code> ..."
/// when it refused).
enum class SystemPowerAction {
    Restart,
    Shutdown,
};

/// Default sparverius control socket. The daemon's
/// --sparverius-socket flag overrides it; --no-sparverius-socket
/// disables the IPC, in which case restart/shutdown are refused.
inline constexpr std::string_view kDefaultSparveriusSocket = "/var/run/sparverius/control.sock";

/// Encode one sparverius request line, including its trailing LF.
/// `user` is the
/// authenticated NETCONF user the request is made for; it is
/// percent-encoded so no username can inject protocol fields.
/// Pure, for tests.
std::string encodeSparveriusRequest(SystemPowerAction action,
    std::string_view user,
    std::uint32_t sessionId);

/// Parse one sparverius reply line (LF optional). Success only for
/// an "OK" reply; an "ERR <code> <message>" reply and any malformed
/// reply are errors carrying sparverius's message when it sent one.
/// Pure, for tests.
Result<> parseSparveriusResponse(std::string_view line);

/// Ask sparverius, at the UNIX stream socket `socketPath`, to
/// restart or shut down the system. Refuses plainly, without
/// sending anything, when the socket path is empty or the socket
/// does not exist (sparverius is not running or does not offer the
/// IPC): the caller reports that refusal, it never falls back to
/// reboot(2) or a shell. Sends the request once and waits at most
/// `timeoutMs` for the reply; it never retries, because a request
/// whose reply was lost may already have been accepted.
Result<> requestSparveriusPowerAction(const std::filesystem::path& socketPath,
    SystemPowerAction action,
    std::string_view user,
    std::uint32_t sessionId,
    int timeoutMs = 5000);

} // namespace stelleri::kernel
