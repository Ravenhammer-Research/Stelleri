#include "core/Log.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <format>
#include <string>
#include <syslog.h>

namespace stelleri {

  std::string_view toString(LogLevel level) noexcept
  {
    switch (level) {
      case LogLevel::Debug:
        return "debug";
      case LogLevel::Info:
        return "info";
      case LogLevel::Warning:
        return "warning";
      case LogLevel::Error:
        return "error";
    }
    return "info";
  }

  std::optional<LogLevel> logLevelFromString(std::string_view name)
  {
    if (name == "debug") {
      return LogLevel::Debug;
    }
    if (name == "info") {
      return LogLevel::Info;
    }
    if (name == "warning" || name == "warn") {
      return LogLevel::Warning;
    }
    if (name == "error") {
      return LogLevel::Error;
    }
    return std::nullopt;
  }

  bool envFlagEnabled(std::optional<std::string_view> value)
  {
    if (!value) {
      return false;
    }
    std::string lowered(*value);
    std::ranges::transform(lowered, lowered.begin(), [](unsigned char c) {
      return static_cast<char>(std::tolower(c));
    });
    return lowered == "1" || lowered == "true" || lowered == "yes" ||
      lowered == "on";
  }

  bool consoleLoggingFromEnvironment()
  {
    const char* value = std::getenv("STELLERI_DEBUG");
    return envFlagEnabled(value ? std::optional<std::string_view>(value)
                                 : std::nullopt);
  }

  void Logger::setLevel(LogLevel level)
  {
    const std::lock_guard lock(m_mutex);
    m_level = level;
  }

  LogLevel Logger::level() const
  {
    const std::lock_guard lock(m_mutex);
    return m_level;
  }

  void Logger::useSyslog(std::string_view ident)
  {
    // openlog(3) keeps the pointer: the ident has to outlive
    // the process (same pattern as libsparv's Logger).
    static std::string syslogIdent;
    const std::lock_guard lock(m_mutex);
    syslogIdent.assign(ident);
    ::openlog(syslogIdent.c_str(), LOG_PID, LOG_DAEMON);
    m_sink = LogSink::Syslog;
  }

  void Logger::useConsole()
  {
    const std::lock_guard lock(m_mutex);
    m_sink = LogSink::Console;
  }

  LogSink Logger::sink() const
  {
    const std::lock_guard lock(m_mutex);
    return m_sink;
  }

  void Logger::log(LogLevel level, std::string_view message)
  {
    const std::lock_guard lock(m_mutex);
    if (static_cast<int>(level) < static_cast<int>(m_level)) {
      return;
    }
    // One record per line: a trailing newline adds no empty
    // record, and an empty message still logs one empty line.
    std::string_view rest = message;
    for (;;) {
      const auto newline = rest.find('\n');
      const std::string_view line = rest.substr(0, newline);
      if (m_sink == LogSink::Syslog) {
        int priority = LOG_INFO;
        switch (level) {
          case LogLevel::Debug:
            priority = LOG_DEBUG;
            break;
          case LogLevel::Info:
            priority = LOG_INFO;
            break;
          case LogLevel::Warning:
            priority = LOG_WARNING;
            break;
          case LogLevel::Error:
            priority = LOG_ERR;
            break;
        }
        // %.*s, never the message as the format string: log
        // text carries interface names, paths and peer input.
        ::syslog(priority, "%.*s", static_cast<int>(line.size()),
          line.data());
      } else {
        std::FILE* output =
          level == LogLevel::Warning || level == LogLevel::Error ? stderr
                                                                  : stdout;
        const std::string text =
          level == LogLevel::Info
          ? std::format("stellerid: {}\n", line)
          : std::format("stellerid: {}: {}\n", toString(level), line);
        std::fwrite(text.data(), 1, text.size(), output);
        std::fflush(output);
      }
      if (newline == std::string_view::npos) {
        break;
      }
      rest = rest.substr(newline + 1);
      if (rest.empty()) {
        break;
      }
    }
  }

  Logger& defaultLogger()
  {
    static Logger logger;
    return logger;
  }

  void logDebug(std::string_view message)
  {
    defaultLogger().debug(message);
  }

  void logInfo(std::string_view message)
  {
    defaultLogger().info(message);
  }

  void logWarning(std::string_view message)
  {
    defaultLogger().warning(message);
  }

  void logError(std::string_view message)
  {
    defaultLogger().error(message);
  }

} // namespace stelleri
