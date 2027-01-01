#pragma once

#include "core/Error.hpp"

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <format>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace stelleri::kernel {

  /// Host locations the ietf-system plugin uses. Paths are injectable so
  /// unit tests can point them at a temporary directory / fake daemon
  /// sockets. stelleri does NOT manage daemon configuration files
  /// (Paige): NTP is configured on the running chronyd over its Unix
  /// command socket, DNS forwarding on the running unbound over its
  /// control socket, and GPS devices/fixes through gpsd's control and
  /// client sockets -- the same pattern as lldpd. The daemons are
  /// vendored (cmake/Chrony.cmake, cmake/Unbound.cmake,
  /// cmake/Gpsd.cmake) and started by the service manager; stellerid
  /// never execs them. The only files left here are the timezone
  /// files: FreeBSD has no timezone daemon or socket, /etc/localtime
  /// (a TZif copy) plus /var/db/zoneinfo (its name) IS the mechanism
  /// tzsetup(8) uses, so those two are replaced atomically (temp file
  /// in the same directory, fsync, rename, fsync of the directory).
  struct SystemPaths {
    std::filesystem::path localtime{"/etc/localtime"};
    std::filesystem::path zoneinfoDb{"/var/db/zoneinfo"};
    std::filesystem::path zoneinfoDir{"/usr/share/zoneinfo"};
    /// chronyd Unix command socket (bindcmdaddress in the unit's
    /// command-line directives; chrony needs no config file).
    std::filesystem::path chronySocket{"/var/run/chrony/chronyd.sock"};
    /// unbound control socket (control-interface in the static
    /// bootstrap config the service ships). Decision, settled:
    /// unbound cannot be bootstrapped socket-only (it needs a
    /// config file naming the control interface before it will
    /// open one), so the static bootstrap config -- installed
    /// once, identical on every host, never generated or
    /// rewritten by stelleri -- is the accepted mechanism, not
    /// a placeholder. Everything configurable after that goes
    /// over this socket; stelleri manages no unbound config.
    std::filesystem::path unboundSocket{"/var/run/unbound/unbound.ctl"};
    /// gpsd control socket (gpsd -F), for device add/remove.
    std::filesystem::path gpsdControlSocket{"/var/run/gpsd.sock"};
    /// gpsd client socket (JSON protocol), loopback by default.
    std::string gpsdHost{"127.0.0.1"};
    int gpsdPort{2947};
  };

  /// Read a whole file. std::nullopt when it does not exist.
  Result<std::optional<std::string>> readFileIfExists(
    const std::filesystem::path& path);

  /// Atomically replace `path` with `content` (mode applied to the new file).
  /// A symlink at `path` is replaced, not followed. Only the timezone
  /// code below uses this; daemon configuration goes over sockets.
  Result<> writeFileAtomic(const std::filesystem::path& path,
    std::string_view content,
    int mode = 0644);

  /// Remove `path` if present, fsyncing the directory afterwards.
  Result<> removeFileIfExists(const std::filesystem::path& path);

  /// Current kernel hostname (gethostname(3)).
  Result<std::string> hostname();

  /// Set the kernel hostname (sethostname(3)). A no-op when already equal,
  /// so reconciling an unchanged configuration needs no privilege.
  Result<> setHostname(std::string_view name);

  /// DNS resolver settings as modelled by ietf-system:dns-resolver.
  /// `servers` becomes unbound's root (".") forward-zone addresses,
  /// set over the control socket. `search`/`timeoutSeconds`/`attempts`
  /// are stub-resolver (libc resolv.conf) options: unbound has no
  /// equivalent (search-domain expansion happens in the client, not
  /// the recursive server), so SystemPlugin rejects them plainly
  /// instead of writing resolv.conf or silently dropping them. The
  /// stub side is a static base-system resolv.conf pointing at
  /// 127.0.0.1, which stelleri does not manage.
  struct DnsResolverConfig {
    std::vector<std::string> search;
    std::vector<std::string> servers; // IP addresses, in query order
    std::optional<int> timeoutSeconds;
    std::optional<int> attempts;

    bool operator==(const DnsResolverConfig&) const = default;
  };

  /// One NTP association as modelled by ietf-system:ntp/server,
  /// applied to chronyd with REQ_ADD_SOURCE2 over its command socket.
  struct NtpServer {
    std::string address; // host name or IP address
    std::string associationType{"server"}; // server | peer | pool
    bool iburst{false};
    bool prefer{false};

    bool operator==(const NtpServer&) const = default;
  };

  /// A source chronyd currently has (REQ_N_SOURCES + REQ_SOURCE_DATA
  /// + REQ_NTP_SOURCE_NAME + REQ_SELECT_DATA). `associationType` is
  /// "peer" for peer mode and "server" otherwise: chrony does not
  /// distinguish a pool member from a server in source data (pool
  /// members appear as individual sources named by the pool host).
  /// When stelleri itself added the source as a pool in this
  /// daemon run, the tracked association is reported instead
  /// ("pool", and `iburst` as applied -- chrony reports neither);
  /// after a stellerid restart both are unknown again and a pool
  /// member reads as "server" with no iburst until the next
  /// reconcile re-adds it. Reference clocks (mode ref, e.g. a
  /// gpsd PPS refclock) are reported with associationType
  /// "refclock" and are never deleted by reconcile.
  struct ChronySource {
    std::string name;
    std::string address; // resolved IP, as chronyd reports it
    std::string associationType{"server"};
    bool prefer{false};
    std::optional<bool> iburst; // only when stelleri applied it

    bool operator==(const ChronySource&) const = default;
  };

  /// Encode one chrony command-socket request (protocol version 6,
  /// candm.h of the pinned chrony). Pure, for tests. `command` is a
  /// REQ_* code; only the commands stelleri uses are encodable
  /// (N_SOURCES, SOURCE_DATA, NTP_SOURCE_NAME, SELECT_DATA,
  /// ADD_SOURCE2, DEL_SOURCE) -- anything else is an error, never a
  /// hand-rolled guess at an unreviewed packet.
  Result<std::vector<std::uint8_t>> encodeChronyRequest(std::uint16_t command,
    std::uint32_t sequence,
    const NtpServer* addSource = nullptr,
    std::uint32_t index = 0,
    std::string_view deleteAddress = {});

  /// One decoded chrony reply header plus the raw payload bytes
  /// after it. Pure, for tests.
  struct ChronyReply {
    std::uint16_t command{0};
    std::uint16_t reply{0};
    std::uint16_t status{0}; // STT_*; 0 is success
    std::uint32_t sequence{0};
    std::vector<std::uint8_t> payload;
  };
  Result<ChronyReply> parseChronyReply(
    const std::vector<std::uint8_t>& packet);

  /// True when the chronyd command socket exists.
  bool chronyAvailable(const SystemPaths& paths);

  /// Sources chronyd currently has. Error (not empty) when chronyd
  /// is not reachable: callers must not read "no daemon" as "no
  /// sources configured".
  Result<std::vector<ChronySource>> chronyListSources(
    const SystemPaths& paths);

  /// Reconcile chronyd's NTP sources to exactly `servers` over the
  /// command socket: delete non-refclock sources that are not
  /// desired (or whose prefer flag changed), add the missing ones.
  /// chronyd is started by the service manager with no sources in
  /// its command-line directives, so every non-refclock source is
  /// stelleri's to manage. iburst and the pool/server distinction
  /// are add-time only (chrony has no readback for either), so
  /// stelleri tracks what it applied per source name: toggling
  /// iburst, or switching server<->pool for a name, delete+re-adds
  /// the source once instead of silently doing nothing. A server
  /// and a pool with the same address cannot be told apart in
  /// chronyd at all and are refused by SystemPlugin validation.
  Result<> chronyReconcileSources(
    const SystemPaths& paths, const std::vector<NtpServer>& servers);

  /// Encode one unbound-control command line ("UBCT1 <command>\n",
  /// UNBOUND_CONTROL_VERSION 1). Pure, for tests.
  std::string encodeUnboundCommand(std::string_view command);

  /// Parse `list_forwards` output ("<zone> IN forward [+i] <addr>...")
  /// into zone -> addresses. Pure, for tests.
  Result<std::vector<std::pair<std::string, std::vector<std::string>>>>
  parseUnboundForwards(std::string_view reply);

  /// True when the unbound control socket exists.
  bool unboundAvailable(const SystemPaths& paths);

  /// Addresses of unbound's root (".") forward zone, empty when
  /// unbound recurses from the root hints itself.
  Result<std::vector<std::string>> unboundRootForwarders(
    const SystemPaths& paths);

  /// Reconcile unbound's root forward zone to exactly `servers`
  /// (forward_remove + forward_add over the control socket); an
  /// empty list removes the forward zone (plain recursion). Other
  /// forward/stub zones are left alone.
  Result<> unboundReconcileForwarders(
    const SystemPaths& paths, const std::vector<std::string>& servers);

  /// One gpsd TPV (time-position-velocity) report.
  struct GpsFix {
    int mode{0}; // 0 unknown, 1 no fix, 2 2D, 3 3D
    std::optional<std::string> device;
    std::optional<std::string> time; // ISO8601 UTC, as gpsd sent it
    std::optional<double> latitude;
    std::optional<double> longitude;
    std::optional<double> height; // altHAE, metres above ellipsoid
    std::optional<double> speed; // m/s
    std::optional<double> track; // degrees true
  };

  /// Parse one gpsd JSON report line; std::nullopt when it is not a
  /// TPV object. Pure, for tests.
  Result<std::optional<GpsFix>> parseGpsdTpv(std::string_view line);

  /// Parse one gpsd JSON report line; when it is a POLL object,
  /// the first TPV in its tpv array. std::nullopt for other
  /// classes and for a POLL with no TPV yet. Pure, for tests.
  Result<std::optional<GpsFix>> parseGpsdPoll(std::string_view line);

  /// True when the gpsd control socket exists.
  bool gpsdAvailable(const SystemPaths& paths);

  /// Ask gpsd, over its client socket, for the current fix:
  /// ?WATCH (JSON) plus ?POLL, so a fix gpsd already has returns
  /// at once instead of after the receiver's next report period,
  /// then streamed TPV reports until one arrives. `timeoutMs` is
  /// a total deadline for the whole exchange, not a per-read
  /// timeout: a gpsd streaming non-TPV reports (SKY, GST, ...)
  /// cannot stretch the wait past it.
  Result<GpsFix> gpsdPollFix(const SystemPaths& paths, int timeoutMs = 2000);

  /// Device source names currently in gpsd's pool, read over the
  /// control socket ("?devices": one name per line, empty lines
  /// for free slots, then {"class":"OK"}). Names are gpsd's
  /// path_obf form: credentials in ntrip:// URLs are masked, so a
  /// credentialed source never string-matches its configured name.
  Result<std::vector<std::string>> gpsdListDevices(const SystemPaths& paths);

  /// Add (`add` true, "+<device>") or remove ("-<device>") a device
  /// in gpsd's pool over its control socket. `device` is a gpsd
  /// source name (/dev/cuaU0, tcp://..., ntrip://...); whitespace
  /// and control characters are refused (one command per line).
  /// Idempotent: gpsd replies {"class":"ERROR"} both for adding an
  /// already-active device and removing an absent one, so the pool
  /// is listed first and an already-satisfied request is a no-op.
  Result<> gpsdSetDevice(
    const SystemPaths& paths, std::string_view device, bool add);

  /// Desired-vs-pool reconcile plan for gpsd devices. `pool` is
  /// gpsdListDevices() output (credentialed ntrip:// names in
  /// path_obf masked form), `desired`/`previous` are configured
  /// names. Pure, for tests.
  struct GpsdReconcilePlan {
    std::vector<std::string> add;
    std::vector<std::string> remove;
    bool operator==(const GpsdReconcilePlan&) const = default;
  };
  GpsdReconcilePlan gpsdReconcilePlan(const std::vector<std::string>& pool,
    const std::vector<std::string>& desired,
    const std::vector<std::string>& previous);

  /// Reconcile gpsd's pool to `desired`: list the pool, remove
  /// what is not desired (foreign entries included -- gpsd is
  /// started with no devices and stelleri owns the pool while
  /// gps is configured), add what is missing. Re-asserting an
  /// unchanged desired set after a gpsd restart re-adds it,
  /// because the plan is against the pool, not the previous
  /// configuration. Removals run before additions so a changed
  /// ntrip password (same host, masked pool name) replaces the
  /// old entry instead of colliding with it.
  Result<> gpsdReconcileDevices(const SystemPaths& paths,
    const std::vector<std::string>& desired,
    const std::vector<std::string>& previous);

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
  Result<> restoreTimezoneState(
    const SystemPaths& paths, const TimezoneState& state);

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
  inline constexpr std::string_view kDefaultSparveriusSocket =
    "/var/run/sparverius/control.sock";

  /// Encode one sparverius request line, including its trailing LF.
  /// `user` is the
  /// authenticated NETCONF user the request is made for; it is
  /// percent-encoded so no username can inject protocol fields.
  /// Pure, for tests.
  std::string encodeSparveriusRequest(
    SystemPowerAction action, std::string_view user, std::uint32_t sessionId);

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
  Result<> requestSparveriusPowerAction(
    const std::filesystem::path& socketPath,
    SystemPowerAction action,
    std::string_view user,
    std::uint32_t sessionId,
    int timeoutMs = 5000);

} // namespace stelleri::kernel
