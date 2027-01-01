#pragma once

#include "core/Error.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <format>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace stelleri::kernel {

  /// Client for the sparverius (PID 1) control socket, protocol
  /// version 2 (docs/sparverius-ipc.md). Version 1 (RESTART /
  /// SHUTDOWN, in kernel/System) is unchanged; version 2 adds the
  /// jail/VM/ZFS lifecycle verbs.
  ///
  /// Ownership split, stated plainly: sparverius owns process
  /// supervision (jail prison create/start/stop, bhyve processes,
  /// pool import/export and dataset mounting sequenced with boot)
  /// and performs the operations on its side through kernel
  /// interfaces (jail_set, execve of bhyve, libzfs). stelleri owns
  /// configuration and the datastore and never execs jail/bhyve/
  /// zpool/zfs commands, never calls jail_set, and does not link
  /// libzfs. This client is the whole stelleri side of that
  /// boundary: one request per connection, percent-encoded
  /// key=value fields, no shell anywhere, no retries (a lost reply
  /// may mean the request was accepted).
  ///
  /// A request is a verb plus ordered fields. Repeated keys are
  /// lists; indexed keys (mount.0.destination) are sub-entries.
  /// The encoding is a pure function so it is unit-testable without
  /// a socket; sparverius must ignore unknown keys within version
  /// 2, and stelleri ignores unknown reply fields likewise.
  struct SparveriusRequest {
    std::string verb; // JAIL_ENSURE, VM_REMOVE, ZFS_POOL_STATUS, ...
    std::vector<std::pair<std::string, std::string>> fields;
  };

  /// Reply: OK with fields (status queries return their state as
  /// fields), or an error carrying sparverius's code and message.
  struct SparveriusReply {
    std::map<std::string, std::string> fields;
    std::vector<std::pair<std::string, std::string>> repeated;

    std::optional<std::string> field(std::string_view key) const;
    std::vector<std::string> list(std::string_view key) const;
  };

  /// Percent-encode one field value: everything outside
  /// A-Za-z0-9._@/- becomes %XX, so no value can inject fields or
  /// lines. '/' stays literal so paths and dataset names stay
  /// readable in sparverius's log; it has no separator meaning.
  std::string sparveriusEncodeValue(std::string_view value);
  /// Inverse of sparveriusEncodeValue; nullopt on a bad % escape.
  std::optional<std::string> sparveriusDecodeValue(std::string_view value);

  /// Encode one request line, including the trailing LF. Field
  /// keys must match [a-z0-9_.-]+; an invalid verb or key is an
  /// error here rather than a malformed line on the socket.
  Result<std::string> encodeSparveriusRequest(
    const SparveriusRequest& request);

  /// Parse reply lines (LF-terminated, the last line is "END" for
  /// status replies; a single OK/ERR line is also accepted).
  /// Success only for OK; ERR becomes an Error carrying the code
  /// and message; anything else is malformed.
  Result<SparveriusReply> parseSparveriusReply(std::string_view text);

  /// Send one request to the sparverius control socket and wait
  /// for the reply. `socketPath` empty/unset is the
  /// --no-sparverius-socket case: refused plainly, nothing is
  /// emulated locally. `timeoutSeconds` bounds connect+reply;
  /// lifecycle ensures get a long timeout from the plugins
  /// because sparverius may create a prison, import a pool or
  /// start a guest before replying. Never retries.
  Result<SparveriusReply> sparveriusRequest(
    const std::optional<std::filesystem::path>& socketPath,
    const SparveriusRequest& request,
    int timeoutSeconds = 120);

  /// True when the socket path is configured and exists. Plugins
  /// use this to fail a commit plainly before changing anything
  /// when lifecycle work is needed but sparverius is absent;
  /// existence is not proof sparverius speaks version 2 (that is
  /// the ERR unsupported reply, surfaced as-is).
  bool sparveriusSocketPresent(
    const std::optional<std::filesystem::path>& socketPath);

} // namespace stelleri::kernel
