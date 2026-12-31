#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "sparv/error.hpp"

namespace sparv::raven {

// Priorities follow syslog(3): an entry stores the full priority byte
// (facility * 8 + severity). Lower severity numbers are more severe.
inline constexpr std::uint8_t severity_emerg = 0;
inline constexpr std::uint8_t severity_alert = 1;
inline constexpr std::uint8_t severity_crit = 2;
inline constexpr std::uint8_t severity_err = 3;
inline constexpr std::uint8_t severity_warning = 4;
inline constexpr std::uint8_t severity_notice = 5;
inline constexpr std::uint8_t severity_info = 6;
inline constexpr std::uint8_t severity_debug = 7;

// Parses a severity name ("emerg", "err", "warning", ...) into a severity.
[[nodiscard]] Result<std::uint8_t> parse_severity(std::string_view name);
[[nodiscard]] std::string_view to_string(std::uint8_t severity) noexcept;

// One journal entry.
struct Entry {
  std::uint64_t realtime_usec{0};
  std::uint64_t monotonic_usec{0};
  std::uint32_t pid{0};
  // Full syslog priority (facility * 8 + severity).
  std::uint8_t priority{severity_info};
  // Sender: a unit name ("sshd.service"), a syslog tag ("sshd") or "kernel".
  std::string unit;
  std::string message;
};

// Journal files are a fixed header followed by length-prefixed records.
// All integers are little-endian. See docs/RAVEN.md.
inline constexpr std::uint32_t file_version = 1;
inline constexpr std::uint32_t file_header_size = 128;
inline constexpr std::uint32_t max_unit_size = 256;
inline constexpr std::uint32_t max_message_size = 1024 * 1024;

struct FileHeader {
  std::uint64_t created_usec{0};
  std::array<std::uint8_t, 16> machine_id{};
  std::array<std::uint8_t, 16> boot_id{};
};

// A parsed "<PRI>tag[pid]: message" line from a datagram socket.
struct ParsedMessage {
  std::uint8_t priority{severity_info};
  std::uint32_t pid{0};
  std::string unit;
  std::string tag;
  std::string message;
};

// Parses a syslog-style message. The optional RFC 3164 timestamp and hostname
// are skipped; a tag ending in a unit suffix is kept verbatim as the unit.
[[nodiscard]] ParsedMessage parse_syslog_message(std::string_view text);

// Formats an entry as an RFC 3164 datagram (without the trailing newline).
[[nodiscard]] std::string format_syslog_message(const Entry& entry, std::string_view hostname);

struct Filter {
  // Glob patterns matched against Entry::unit (empty = any).
  std::vector<std::string> units;
  // Only entries with severity <= max_severity.
  std::optional<std::uint8_t> max_severity;
  std::optional<std::uint64_t> since_usec;
  std::optional<std::uint64_t> until_usec;
};

[[nodiscard]] bool matches(const Filter& filter, const Entry& entry);

// Appends entries to one journal file.
class FileWriter {
public:
  FileWriter() = default;
  FileWriter(const FileWriter&) = delete;
  FileWriter& operator=(const FileWriter&) = delete;
  FileWriter(FileWriter&& other) noexcept;
  FileWriter& operator=(FileWriter&& other) noexcept;
  ~FileWriter();

  [[nodiscard]] static Result<FileWriter> create(const std::filesystem::path& path,
                                                 const FileHeader& header);

  [[nodiscard]] VoidResult append(const Entry& entry);
  [[nodiscard]] std::uint64_t size() const noexcept { return size_; }
  [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
  int fd_{-1};
  std::uint64_t size_{0};
  std::filesystem::path path_;
};

[[nodiscard]] Result<FileHeader> read_header(const std::filesystem::path& path);

struct FileContents {
  std::vector<Entry> entries;
  // A short or corrupt record at the end was ignored (e.g. after a crash).
  bool truncated{false};
};

[[nodiscard]] Result<FileContents> read_entries(const std::filesystem::path& path);

} // namespace sparv::raven
