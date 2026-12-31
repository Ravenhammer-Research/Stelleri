#include "sparv/log.hpp"

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <format>
#include <syslog.h>
#include <unistd.h>

namespace sparv {

LogLevel log_level_from_string(std::string_view name) {
  if (name == "debug")
    return LogLevel::debug;
  if (name == "warning" || name == "warn")
    return LogLevel::warning;
  if (name == "error")
    return LogLevel::error;
  return LogLevel::info;
}

std::string_view to_string(LogLevel level) noexcept {
  switch (level) {
  case LogLevel::debug:
    return "debug";
  case LogLevel::info:
    return "info";
  case LogLevel::warning:
    return "warning";
  case LogLevel::error:
    return "error";
  }
  return "info";
}

void Logger::use_syslog(std::string_view ident) {
  // openlog(3) keeps the pointer: the ident has to outlive the process.
  static std::string syslog_ident;
  syslog_ident.assign(ident);
  ::openlog(syslog_ident.c_str(), LOG_PID, LOG_DAEMON);
  syslog_ = true;
}

void Logger::log(LogLevel level, std::string_view message) const {
  if (static_cast<int>(level) < static_cast<int>(level_)) {
    return;
  }
  if (syslog_) {
    int priority = LOG_INFO;
    switch (level) {
    case LogLevel::debug:
      priority = LOG_DEBUG;
      break;
    case LogLevel::info:
      priority = LOG_INFO;
      break;
    case LogLevel::warning:
      priority = LOG_WARNING;
      break;
    case LogLevel::error:
      priority = LOG_ERR;
      break;
    }
    ::syslog(priority, "%.*s", static_cast<int>(message.size()), message.data());
    return;
  }
  const auto now = std::chrono::system_clock::now();
  const auto seconds = std::chrono::system_clock::to_time_t(now);
  std::tm broken_down{};
  ::gmtime_r(&seconds, &broken_down);
  char stamp[32]{};
  (void)std::strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &broken_down);
  std::fprintf(stderr, "%s [%s] %.*s\n", stamp, to_string(level).data(),
               static_cast<int>(message.size()), message.data());
  std::fflush(stderr);
}

Result<int> open_unit_log(const std::filesystem::path& directory, std::string_view unit_name) {
  std::error_code error;
  std::filesystem::create_directories(directory, error);
  if (error) {
    return fail(ErrorCode::io_error, std::format("cannot create log directory '{}': {}",
                                                 directory.string(), error.message()));
  }
  std::string safe_name(unit_name);
  for (char& character : safe_name) {
    if (character == '/' || character == '\0') {
      character = '_';
    }
  }
  const auto path = directory / (safe_name + ".log");
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
  if (fd < 0) {
    return fail(ErrorCode::io_error,
                std::format("cannot open '{}': {}", path.string(), std::strerror(errno)));
  }
  return fd;
}

} // namespace sparv
