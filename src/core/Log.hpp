#pragma once

#include <mutex>
#include <optional>
#include <string_view>

namespace stelleri {

  /// Severity, in increasing order. Mirrors the sparverius
  /// libsparv Logger (addons/sparverius/include/sparv/log.hpp):
  /// same four levels, same syslog priorities.
  enum class LogLevel {
    Debug,
    Info,
    Warning,
    Error,
  };

  /// Where log records go. Syslog is the daemon's normal sink;
  /// Console (stdout for debug/info, stderr for warning/error)
  /// is for tests and debug runs, where the person who started
  /// the process is watching its output.
  enum class LogSink {
    Console,
    Syslog,
  };

  std::string_view toString(LogLevel level) noexcept;

  /// "debug", "info", "warning"/"warn" or "error"; no value for
  /// anything else, so a bad --log-level is an error, not a
  /// silent fallback.
  std::optional<LogLevel> logLevelFromString(std::string_view name);

  /// True for the usual truthy spellings ("1", "true", "yes",
  /// "on", case-insensitive); false for no value, empty, "0",
  /// "false", "no" and "off".
  bool envFlagEnabled(std::optional<std::string_view> value);

  /// STELLERI_DEBUG in the environment asks for console logging
  /// at debug level, the env spelling of stellerid --debug.
  bool consoleLoggingFromEnvironment();

  /// One logger: a minimum level and a sink. The default sink
  /// is Console, so code that never configures logging (the
  /// unit tests, --wait-online, option-parse errors) writes to
  /// stdout/stderr and never touches syslog; stellerid's main
  /// switches the default logger to syslog for a normal run.
  class Logger {
  public:
    explicit Logger(LogLevel level = LogLevel::Info)
      : m_level(level)
    {
    }

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    void setLevel(LogLevel level);
    LogLevel level() const;

    /// Route records to syslog(3) under `ident` (LOG_PID,
    /// LOG_DAEMON), like sparvd. openlog(3) keeps the ident
    /// pointer, so it is copied into storage that outlives
    /// the process.
    void useSyslog(std::string_view ident);

    /// Route records to stdout (debug/info) and stderr
    /// (warning/error), prefixed "stellerid: ".
    void useConsole();

    LogSink sink() const;

    /// Emit one record unless `level` is below the minimum.
    /// A message with embedded newlines is emitted as one
    /// record per line, so syslog never sees a raw newline.
    void log(LogLevel level, std::string_view message);

    void debug(std::string_view message) { log(LogLevel::Debug, message); }
    void info(std::string_view message) { log(LogLevel::Info, message); }
    void warning(std::string_view message)
    {
      log(LogLevel::Warning, message);
    }
    void error(std::string_view message) { log(LogLevel::Error, message); }

  private:
    mutable std::mutex m_mutex;
    LogLevel m_level;
    LogSink m_sink = LogSink::Console;
  };

  /// The process-wide logger the free functions below use.
  Logger& defaultLogger();

  void logDebug(std::string_view message);
  void logInfo(std::string_view message);
  void logWarning(std::string_view message);
  void logError(std::string_view message);

} // namespace stelleri
