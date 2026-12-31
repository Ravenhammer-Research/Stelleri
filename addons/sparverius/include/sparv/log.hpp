#pragma once

#include <filesystem>
#include <string_view>

#include "sparv/error.hpp"

namespace sparv {

enum class LogLevel {
  debug,
  info,
  warning,
  error,
};

[[nodiscard]] LogLevel log_level_from_string(std::string_view name);
[[nodiscard]] std::string_view to_string(LogLevel level) noexcept;

class Logger {
public:
  explicit Logger(LogLevel level = LogLevel::info) : level_(level) {}

  void set_level(LogLevel level) noexcept { level_ = level; }
  [[nodiscard]] LogLevel level() const noexcept { return level_; }

  // Routes messages to syslog(3) instead of stderr. The console then stays
  // clean for getty when the daemon runs as PID 1.
  void use_syslog(std::string_view ident);

  void log(LogLevel level, std::string_view message) const;

  void debug(std::string_view message) const { log(LogLevel::debug, message); }
  void info(std::string_view message) const { log(LogLevel::info, message); }
  void warning(std::string_view message) const { log(LogLevel::warning, message); }
  void error(std::string_view message) const { log(LogLevel::error, message); }

private:
  LogLevel level_;
  bool syslog_{false};
};

// Opens (and creates) "<directory>/<unit>.log" for appending. The returned fd is
// meant to be handed to a child as stdout/stderr.
[[nodiscard]] Result<int> open_unit_log(const std::filesystem::path& directory,
                                        std::string_view unit_name);

} // namespace sparv
