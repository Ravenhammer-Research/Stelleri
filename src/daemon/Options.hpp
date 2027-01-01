#pragma once

#include "core/Log.hpp"
#include "kernel/System.hpp"
#include "netconf/Server.hpp"

#include <cstdint>
#include <filesystem>
#include <format>
#include <optional>
#include <string>
#include <vector>

namespace stelleri::daemon {

  /// stellerid command-line options. The --sctp/--dtls-*/--sctp-pam
  /// flags are bootstrap only: they populate stelleri-sctp-server
  /// endpoints (see SctpEndpointConfig) so the daemon can serve
  /// before any configuration exists. Once endpoints are configured
  /// in the running datastore under
  /// /ietf-netconf-server:netconf-server, they replace the bootstrap
  /// endpoints entirely, certificate material included: it is
  /// resolved from their tls-server-parameters through the central
  /// ietf-keystore/ietf-truststore (or inline definitions) and
  /// materialized as PEM files under --dtls-material-dir, because
  /// libnetconf2's SCTP listener takes paths. There is no
  /// plain-SCTP flag and no SSH flag, by policy.
  struct Options {
    std::filesystem::path yangDir;
    std::filesystem::path dataDir = "/var/lib/stelleri";
    std::optional<std::filesystem::path> startupOverride;
    std::filesystem::path startupPath;
    std::filesystem::path operationalPath;
    bool netconf = true;
    // --debug (or STELLERI_DEBUG=1): log to stdout/stderr at
    // debug level instead of syslog. Normal runs log to
    // syslog; see core/Log.hpp.
    bool debug = false;
    // --log-level, when given; unset means info (debug with
    // --debug).
    std::optional<LogLevel> logLevel;
    bool waitOnline = false;
    bool help = false;
    // 0 = wait forever; bounding is the service manager's job
    // (TimeoutStartSec on the wait-online unit), not the daemon's.
    std::uint32_t waitTimeoutSeconds = 0;
    NetconfOptions netconfOptions;
  };

  inline std::optional<std::uint32_t> parseUnsigned(
    const std::string& text, std::uint32_t max)
  {
    if (text.empty()) {
      return std::nullopt;
    }
    std::uint64_t value = 0;
    for (const char c : text) {
      if (c < '0' || c > '9') {
        return std::nullopt;
      }
      value = value * 10 + static_cast<std::uint64_t>(c - '0');
      if (value > max) {
        return std::nullopt;
      }
    }
    return static_cast<std::uint32_t>(value);
  }

  /// Parse ADDR:PORT or [IPv6]:PORT. Returns address and port.
  inline std::optional<std::pair<std::string, std::uint16_t>> parseSctpTarget(
    const std::string& value)
  {
    std::string address;
    std::string portText;
    if (!value.empty() && value.front() == '[') {
      const auto close = value.find(']');
      if (close == std::string::npos || close + 1 >= value.size() ||
        value[close + 1] != ':') {
        return std::nullopt;
      }
      address = value.substr(1, close - 1);
      portText = value.substr(close + 2);
    } else {
      const auto colon = value.rfind(':');
      if (colon == std::string::npos) {
        return std::nullopt;
      }
      address = value.substr(0, colon);
      portText = value.substr(colon + 1);
    }
    auto port = parseUnsigned(portText, 65535);
    if (address.empty() || !port || *port == 0) {
      return std::nullopt;
    }
    return std::make_pair(address, static_cast<std::uint16_t>(*port));
  }

  /// Parse argv (without the program name). On error returns no value
  /// and sets `error`.
  inline std::optional<Options> parseOptions(
    const std::vector<std::string>& args,
    std::filesystem::path yangDir,
    std::string& error)
  {
    Options options;
    options.yangDir = std::move(yangDir);
    // The daemon listens on a local UNIX socket; network transports
    // are configured separately.
    options.netconfOptions.unixSocketPath = "/var/run/stelleri/netconf.sock";
    // ietf-system restart/shutdown are requested from sparverius
    // (PID 1) over its control socket; absent socket = plain
    // refusal, never reboot(2). See docs/sparverius-ipc.md.
    options.netconfOptions.sparveriusSocketPath =
      std::string(kernel::kDefaultSparveriusSocket);

    std::optional<std::string> dtlsCert;
    std::optional<std::string> dtlsKey;
    std::optional<std::string> dtlsCa;
    std::optional<std::string> pamService;

    for (std::size_t i = 0; i < args.size(); ++i) {
      const std::string& arg = args[i];
      auto next = [&]() -> std::optional<std::string> {
        if (i + 1 >= args.size()) {
          error = std::format("missing value for {}", arg);
          return std::nullopt;
        }
        return args[++i];
      };

      if (arg == "--help" || arg == "-h") {
        options.help = true;
        return options;
      } else if (arg == "--yang-dir") {
        auto value = next();
        if (!value) return std::nullopt;
        options.yangDir = *value;
      } else if (arg == "--data-dir") {
        auto value = next();
        if (!value) return std::nullopt;
        options.dataDir = *value;
      } else if (arg == "--startup") {
        auto value = next();
        if (!value) return std::nullopt;
        options.startupOverride = *value;
      } else if (arg == "--debug") {
        options.debug = true;
      } else if (arg == "--log-level") {
        auto value = next();
        if (!value) return std::nullopt;
        auto level = logLevelFromString(*value);
        if (!level) {
          error = std::format(
            "bad --log-level value {} (debug, info, warning or error)",
            *value);
          return std::nullopt;
        }
        options.logLevel = *level;
      } else if (arg == "--no-netconf") {
        options.netconf = false;
      } else if (arg == "--unix-socket") {
        auto value = next();
        if (!value) return std::nullopt;
        options.netconfOptions.unixSocketPath = *value;
      } else if (arg == "--no-unix-socket") {
        options.netconfOptions.unixSocketPath.reset();
      } else if (arg == "--unix-pam") {
        auto value = next();
        if (!value) return std::nullopt;
        if (value->empty()) {
          error = "empty --unix-pam service";
          return std::nullopt;
        }
        options.netconfOptions.unixPamService = *value;
      } else if (arg == "--sparverius-socket") {
        auto value = next();
        if (!value) return std::nullopt;
        if (value->empty()) {
          error = "empty --sparverius-socket path";
          return std::nullopt;
        }
        options.netconfOptions.sparveriusSocketPath = *value;
      } else if (arg == "--no-sparverius-socket") {
        options.netconfOptions.sparveriusSocketPath.reset();
      } else if (arg == "--sctp") {
        auto value = next();
        if (!value) return std::nullopt;
        auto target = parseSctpTarget(*value);
        if (!target) {
          error = std::format(
            "bad --sctp address {} (expected ADDR:PORT or [IPv6]:PORT)",
            *value);
          return std::nullopt;
        }
        SctpEndpointConfig endpoint;
        endpoint.address = target->first;
        endpoint.port = target->second;
        options.netconfOptions.sctpEndpoints.push_back(std::move(endpoint));
      } else if (arg == "--dtls-cert") {
        auto value = next();
        if (!value) return std::nullopt;
        dtlsCert = *value;
      } else if (arg == "--dtls-key") {
        auto value = next();
        if (!value) return std::nullopt;
        dtlsKey = *value;
      } else if (arg == "--dtls-ca") {
        auto value = next();
        if (!value) return std::nullopt;
        dtlsCa = *value;
      } else if (arg == "--sctp-pam") {
        auto value = next();
        if (!value) return std::nullopt;
        pamService = *value;
      } else if (arg == "--dtls-material-dir") {
        auto value = next();
        if (!value) return std::nullopt;
        if (value->empty()) {
          error = "empty --dtls-material-dir path";
          return std::nullopt;
        }
        options.netconfOptions.dtlsMaterialDir = *value;
      } else if (arg == "--max-sessions") {
        auto value = next();
        if (!value) return std::nullopt;
        auto parsed = parseUnsigned(*value, 65535);
        if (!parsed) {
          error = std::format("bad --max-sessions value {}", *value);
          return std::nullopt;
        }
        options.netconfOptions.maxSessions =
          static_cast<std::uint16_t>(*parsed);
      } else if (arg == "--idle-timeout") {
        auto value = next();
        if (!value) return std::nullopt;
        auto parsed = parseUnsigned(*value, 0xffffffffu);
        if (!parsed) {
          error = std::format("bad --idle-timeout value {}", *value);
          return std::nullopt;
        }
        options.netconfOptions.idleTimeoutSeconds = *parsed;
      } else if (arg == "--wait-online") {
        options.waitOnline = true;
      } else if (arg == "--wait-timeout") {
        auto value = next();
        if (!value) return std::nullopt;
        auto parsed = parseUnsigned(*value, 0xffffffffu);
        if (!parsed) {
          error = std::format("bad --wait-timeout value {}", *value);
          return std::nullopt;
        }
        options.waitTimeoutSeconds = *parsed;
      } else {
        error = std::format("unknown option {}", arg);
        return std::nullopt;
      }
    }

    for (auto& endpoint : options.netconfOptions.sctpEndpoints) {
      endpoint.certPath = dtlsCert;
      endpoint.keyPath = dtlsKey;
      endpoint.caPath = dtlsCa;
      endpoint.pamService = pamService;
    }
    if (!options.netconfOptions.dtlsMaterialDir) {
      // Materialized private keys live with the rest of the
      // daemon's state, never in a world-readable temp dir.
      options.netconfOptions.dtlsMaterialDir =
        (options.dataDir / "dtls").string();
    }
    options.startupPath =
      options.startupOverride.value_or(options.dataDir / "startup.json");
    options.operationalPath = options.dataDir / "operational";
    return options;
  }

} // namespace stelleri::daemon
