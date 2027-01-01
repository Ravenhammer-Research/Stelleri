#include "sparv/raven.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <fnmatch.h>
#include <format>
#include <sys/stat.h>
#include <unistd.h>

namespace sparv::raven {
namespace {

constexpr std::string_view magic{"RAVEN1\0\0", 8};
// magic(8) + version(4) + header size(4) + created(8) + machine id(16) + boot id(16)
constexpr std::uint32_t record_fixed_size = 40;

void put_u32(std::string& out, std::uint32_t value) {
  for (int shift = 0; shift < 32; shift += 8) {
    out.push_back(static_cast<char>((value >> shift) & 0xffU));
  }
}

void put_u64(std::string& out, std::uint64_t value) {
  for (int shift = 0; shift < 64; shift += 8) {
    out.push_back(static_cast<char>((value >> shift) & 0xffU));
  }
}

std::uint32_t get_u32(std::string_view data, std::size_t offset) {
  std::uint32_t value = 0;
  for (int index = 3; index >= 0; --index) {
    value =
        (value << 8) | static_cast<std::uint8_t>(data[offset + static_cast<std::size_t>(index)]);
  }
  return value;
}

std::uint64_t get_u64(std::string_view data, std::size_t offset) {
  std::uint64_t value = 0;
  for (int index = 7; index >= 0; --index) {
    value =
        (value << 8) | static_cast<std::uint8_t>(data[offset + static_cast<std::size_t>(index)]);
  }
  return value;
}

[[nodiscard]] VoidResult write_all(int fd, std::string_view data) {
  std::size_t written = 0;
  while (written < data.size()) {
    const ssize_t result = ::write(fd, data.data() + written, data.size() - written);
    if (result < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(ErrorCode::io_error, std::format("write: {}", std::strerror(errno)));
    }
    written += static_cast<std::size_t>(result);
  }
  return {};
}

[[nodiscard]] Result<std::string> read_file(const std::filesystem::path& path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return fail(ErrorCode::io_error,
                std::format("cannot open '{}': {}", path.string(), std::strerror(errno)));
  }
  struct stat status{};
  if (::fstat(fd, &status) != 0) {
    const int error = errno;
    ::close(fd);
    return fail(ErrorCode::io_error,
                std::format("fstat '{}': {}", path.string(), std::strerror(error)));
  }
  std::string data(static_cast<std::size_t>(status.st_size), '\0');
  std::size_t read = 0;
  while (read < data.size()) {
    const ssize_t result = ::read(fd, data.data() + read, data.size() - read);
    if (result < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int error = errno;
      ::close(fd);
      return fail(ErrorCode::io_error,
                  std::format("read '{}': {}", path.string(), std::strerror(error)));
    }
    if (result == 0) {
      break;
    }
    read += static_cast<std::size_t>(result);
  }
  ::close(fd);
  data.resize(read);
  return data;
}

[[nodiscard]] bool is_digit(char character) {
  return character >= '0' && character <= '9';
}

// Parses a decimal pid; rejects empty, non-digit and overflowing text
// instead of wrapping around to a small, plausible-looking pid.
[[nodiscard]] bool parse_pid(std::string_view text, std::uint32_t& pid) {
  if (text.empty()) {
    return false;
  }
  std::uint64_t value = 0;
  for (const char character : text) {
    if (!is_digit(character)) {
      return false;
    }
    value = value * 10 + static_cast<std::uint64_t>(character - '0');
    if (value > 0xffffffffULL) {
      return false;
    }
  }
  pid = static_cast<std::uint32_t>(value);
  return true;
}

[[nodiscard]] bool is_month(std::string_view text) {
  static constexpr std::array<std::string_view, 12> months{
      "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  return std::any_of(months.begin(), months.end(),
                     [text](std::string_view month) { return month == text; });
}

// RFC 3164 timestamp: "Mmm dd hh:mm:ss " (day may be space padded, as
// strftime("%e") -- and therefore format_syslog_message -- produces).
[[nodiscard]] bool starts_with_timestamp(std::string_view text) {
  if (text.size() < 16 || !is_month(text.substr(0, 3)) || text[3] != ' ' ||
      !(is_digit(text[4]) || text[4] == ' ') || !is_digit(text[5]) || text[6] != ' ' ||
      !is_digit(text[7]) || !is_digit(text[8]) ||
      text[9] != ':' || !is_digit(text[10]) || !is_digit(text[11]) || text[12] != ':' ||
      !is_digit(text[13]) || !is_digit(text[14]) || text[15] != ' ') {
    return false;
  }
  return true;
}

// RFC 5424: "VERSION SP TIMESTAMP SP HOSTNAME SP APP SP PROCID SP MSGID SP SD [SP MSG]".
[[nodiscard]] bool parse_rfc5424(std::string_view text, ParsedMessage& parsed) {
  const auto field = [&text](std::size_t& index, std::string_view& value) {
    const auto space = text.find(' ', index);
    if (space == std::string_view::npos) {
      value = text.substr(index);
      index = text.size();
      return true;
    }
    value = text.substr(index, space - index);
    index = space + 1;
    return true;
  };

  std::size_t index = 0;
  std::string_view version;
  field(index, version);
  if (version != "1") {
    return false;
  }
  std::string_view timestamp;
  std::string_view hostname;
  std::string_view app;
  std::string_view procid;
  std::string_view msgid;
  field(index, timestamp);
  field(index, hostname);
  field(index, app);
  field(index, procid);
  field(index, msgid);
  // "-" is the RFC 5424 NILVALUE and is legal for the timestamp (and the
  // other header fields); anything else must look like a timestamp.
  if ((timestamp != "-" && timestamp.find('T') == std::string_view::npos) || app.empty()) {
    return false;
  }

  // Structured data: "-" or one or more "[...]" elements.
  if (index < text.size() && text[index] == '-') {
    index += 1;
  } else {
    while (index < text.size() && text[index] == '[') {
      bool escaped = false;
      std::size_t position = index + 1;
      bool closed = false;
      for (; position < text.size(); ++position) {
        const char character = text[position];
        if (escaped) {
          escaped = false;
        } else if (character == '\\') {
          escaped = true;
        } else if (character == ']') {
          closed = true;
          break;
        }
      }
      if (!closed) {
        return false;
      }
      index = position + 1;
    }
  }
  if (index < text.size() && text[index] == ' ') {
    index += 1;
  }

  parsed.tag = app == "-" ? std::string{} : std::string(app);
  parsed.unit = parsed.tag;
  std::uint32_t pid = 0;
  if (parse_pid(procid, pid)) {
    parsed.pid = pid;
  }
  parsed.message = std::string(text.substr(index));
  return true;
}

void append_sanitized(std::string& out, std::string_view text) {
  for (const char character : text) {
    if (character == '\n' || character == '\r') {
      out.push_back(' ');
    } else if ((static_cast<unsigned char>(character) < 0x20 && character != '\t') ||
               character == 0x7f) {
      out.push_back('?');
    } else {
      out.push_back(character);
    }
  }
}

// Hostname and unit are single space-separated tokens in an RFC 3164
// datagram, and the unit is the tag before "[pid]:": whitespace, controls
// or tag punctuation in either would break (or forge) the framing.
void append_sanitized_token(std::string& out, std::string_view text) {
  for (const char character : text) {
    if (static_cast<unsigned char>(character) <= 0x20 || character == 0x7f ||
        character == ':' || character == '[' || character == ']') {
      out.push_back('?');
    } else {
      out.push_back(character);
    }
  }
}

// Validates the fixed header shared by read_header and read_entries, so
// both reject the same foreign or future-format files.
[[nodiscard]] Result<FileHeader> parse_header(std::string_view data,
                                              const std::filesystem::path& path) {
  if (data.size() < file_header_size) {
    return fail(ErrorCode::parse_error,
                std::format("'{}' is too short to be a journal file", path.string()));
  }
  if (data.substr(0, magic.size()) != magic) {
    return fail(ErrorCode::parse_error,
                std::format("'{}' has an invalid journal magic", path.string()));
  }
  const auto version = get_u32(data, 8);
  const auto header_size = get_u32(data, 12);
  if (version != file_version || header_size != file_header_size) {
    return fail(ErrorCode::parse_error,
                std::format("'{}' has an unsupported journal version {}", path.string(), version));
  }
  FileHeader header;
  header.created_usec = get_u64(data, 16);
  std::copy_n(data.begin() + 24, 16, header.machine_id.begin());
  std::copy_n(data.begin() + 40, 16, header.boot_id.begin());
  return header;
}

} // namespace

Result<std::uint8_t> parse_severity(std::string_view name) {
  const auto text = name;
  if (text == "emerg" || text == "panic") {
    return severity_emerg;
  }
  if (text == "alert") {
    return severity_alert;
  }
  if (text == "crit") {
    return severity_crit;
  }
  if (text == "err" || text == "error") {
    return severity_err;
  }
  if (text == "warning" || text == "warn") {
    return severity_warning;
  }
  if (text == "notice") {
    return severity_notice;
  }
  if (text == "info") {
    return severity_info;
  }
  if (text == "debug") {
    return severity_debug;
  }
  if (text.size() == 1 && text[0] >= '0' && text[0] <= '7') {
    return static_cast<std::uint8_t>(text[0] - '0');
  }
  return fail(ErrorCode::invalid_argument, std::format("unknown severity '{}'", name));
}

std::string_view to_string(std::uint8_t severity) noexcept {
  switch (severity & 7U) {
  case severity_emerg:
    return "emerg";
  case severity_alert:
    return "alert";
  case severity_crit:
    return "crit";
  case severity_err:
    return "err";
  case severity_warning:
    return "warning";
  case severity_notice:
    return "notice";
  case severity_info:
    return "info";
  case severity_debug:
    return "debug";
  default:
    return "info";
  }
}

ParsedMessage parse_syslog_message(std::string_view text) {
  ParsedMessage parsed;
  std::string_view rest = text;
  while (!rest.empty() && (rest.back() == '\n' || rest.back() == '\r')) {
    rest.remove_suffix(1);
  }

  if (rest.starts_with('<')) {
    const auto close = rest.find('>');
    if (close != std::string_view::npos && close <= 4 && close > 1) {
      std::uint32_t value = 0;
      bool digits = true;
      for (std::size_t index = 1; index < close; ++index) {
        if (!is_digit(rest[index])) {
          digits = false;
          break;
        }
        value = value * 10 + static_cast<std::uint32_t>(rest[index] - '0');
      }
      if (digits && value <= 191) {
        parsed.priority = static_cast<std::uint8_t>(value);
        rest.remove_prefix(close + 1);
      }
    }
  }

  bool had_timestamp = false;
  if (!rest.empty() && is_digit(rest.front()) && parse_rfc5424(rest, parsed)) {
    return parsed;
  }
  if (starts_with_timestamp(rest)) {
    rest.remove_prefix(16);
    had_timestamp = true;
  }
  if (had_timestamp) {
    // Skip the hostname that follows the timestamp.
    const auto space = rest.find(' ');
    if (space != std::string_view::npos) {
      rest.remove_prefix(space + 1);
    }
  }

  // "tag[pid]: message" or "tag: message".
  const auto colon = rest.find(':');
  const auto bracket = rest.find('[');
  std::string_view tag;
  std::string_view after;
  if (bracket != std::string_view::npos && (colon == std::string_view::npos || bracket < colon)) {
    tag = rest.substr(0, bracket);
    const auto close = rest.find(']', bracket);
    if (close != std::string_view::npos) {
      std::uint32_t pid = 0;
      if (parse_pid(rest.substr(bracket + 1, close - bracket - 1), pid)) {
        parsed.pid = pid;
      }
      after = rest.substr(close + 1);
      if (after.starts_with(':')) {
        after.remove_prefix(1);
      }
    }
  } else if (colon != std::string_view::npos) {
    tag = rest.substr(0, colon);
    after = rest.substr(colon + 1);
  } else {
    after = rest;
  }

  if (tag.find_first_of(" <>") != std::string_view::npos || tag.size() > 64) {
    // Not a tag: the whole text is the message.
    tag = {};
    after = rest;
  }
  if (after.starts_with(' ')) {
    after.remove_prefix(1);
  }
  parsed.tag = std::string(tag);
  parsed.unit = parsed.tag;
  parsed.message = std::string(after);
  return parsed;
}

std::string format_syslog_message(const Entry& entry, std::string_view hostname) {
  const auto seconds = static_cast<time_t>(entry.realtime_usec / 1'000'000ULL);
  std::tm local{};
  ::localtime_r(&seconds, &local);
  char stamp[32]{};
  (void)std::strftime(stamp, sizeof(stamp), "%b %e %H:%M:%S", &local);

  const auto unit = entry.unit.empty() ? std::string_view("unknown") : std::string_view(entry.unit);
  const auto host = hostname.empty() ? std::string_view("unknown") : hostname;
  // A stored priority byte can name a facility above 23, which is not a
  // legal PRI; clamp the facility and keep the severity.
  const auto priority = static_cast<std::uint8_t>(
      std::min<std::uint8_t>(static_cast<std::uint8_t>(entry.priority >> 3U), 23) * 8 +
      (entry.priority & 7U));
  std::string line = std::format("<{}>{} ", priority, stamp);
  append_sanitized_token(line, host);
  line.push_back(' ');
  append_sanitized_token(line, unit);
  if (entry.pid != 0) {
    line += std::format("[{}]", entry.pid);
  }
  line += ": ";
  append_sanitized(line, entry.message);
  // Keep the datagram small enough for any UDP path, without leaving half
  // of a multi-byte UTF-8 sequence at the cut.
  constexpr std::size_t max_datagram = 1024;
  if (line.size() > max_datagram) {
    line.resize(max_datagram);
    std::size_t tail = line.size();
    while (tail > 0 && (static_cast<unsigned char>(line[tail - 1]) & 0xc0U) == 0x80U) {
      --tail;
    }
    if (tail > 0) {
      const auto lead = static_cast<unsigned char>(line[tail - 1]);
      const std::size_t expected = lead >= 0xf0U ? 4 : lead >= 0xe0U ? 3 : lead >= 0xc0U ? 2 : 1;
      if (line.size() - (tail - 1) < expected) {
        line.resize(tail - 1);
      }
    }
  }
  return line;
}

bool matches(const Filter& filter, const Entry& entry) {
  if (!filter.units.empty()) {
    const bool any =
        std::any_of(filter.units.begin(), filter.units.end(), [&entry](const std::string& pattern) {
          return ::fnmatch(pattern.c_str(), entry.unit.c_str(), 0) == 0;
        });
    if (!any) {
      return false;
    }
  }
  if (filter.max_severity && (entry.priority & 7U) > *filter.max_severity) {
    return false;
  }
  if (filter.since_usec && entry.realtime_usec < *filter.since_usec) {
    return false;
  }
  if (filter.until_usec && entry.realtime_usec > *filter.until_usec) {
    return false;
  }
  return true;
}

FileWriter::FileWriter(FileWriter&& other) noexcept
    : fd_(other.fd_), size_(other.size_), path_(std::move(other.path_)) {
  other.fd_ = -1;
  other.size_ = 0;
}

FileWriter& FileWriter::operator=(FileWriter&& other) noexcept {
  if (this != &other) {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = other.fd_;
    size_ = other.size_;
    path_ = std::move(other.path_);
    other.fd_ = -1;
    other.size_ = 0;
  }
  return *this;
}

FileWriter::~FileWriter() {
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

Result<FileWriter> FileWriter::create(const std::filesystem::path& path, const FileHeader& header) {
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
  if (fd < 0) {
    return fail(ErrorCode::io_error,
                std::format("cannot create '{}': {}", path.string(), std::strerror(errno)));
  }

  std::string data(file_header_size, '\0');
  std::copy(magic.begin(), magic.end(), data.begin());
  data[6] = '\0';
  data[7] = '\0';
  std::string fields;
  put_u32(fields, file_version);
  put_u32(fields, file_header_size);
  put_u64(fields, header.created_usec);
  std::copy(fields.begin(), fields.end(), data.begin() + 8);
  std::copy(header.machine_id.begin(), header.machine_id.end(), data.begin() + 24);
  std::copy(header.boot_id.begin(), header.boot_id.end(), data.begin() + 40);

  if (auto written = write_all(fd, data); !written) {
    ::close(fd);
    (void)::unlink(path.c_str());
    return std::unexpected(written.error());
  }

  FileWriter writer;
  writer.fd_ = fd;
  writer.size_ = data.size();
  writer.path_ = path;
  return writer;
}

VoidResult FileWriter::append(const Entry& entry) {
  if (fd_ < 0) {
    return fail(ErrorCode::invalid_argument, "journal file is not open");
  }
  const auto unit_size =
      static_cast<std::uint32_t>(std::min<std::size_t>(entry.unit.size(), max_unit_size));
  const auto message_size =
      static_cast<std::uint32_t>(std::min<std::size_t>(entry.message.size(), max_message_size));

  std::string record;
  record.reserve(record_fixed_size + unit_size + message_size);
  put_u32(record, record_fixed_size + unit_size + message_size);
  put_u32(record, 1); // record type: entry
  put_u64(record, entry.realtime_usec);
  put_u64(record, entry.monotonic_usec);
  put_u32(record, entry.pid);
  record.push_back(static_cast<char>(entry.priority));
  record.push_back('\0');
  record.push_back('\0');
  record.push_back('\0');
  put_u32(record, unit_size);
  put_u32(record, message_size);
  record.append(entry.unit, 0, unit_size);
  record.append(entry.message, 0, message_size);

  if (auto written = write_all(fd_, record); !written) {
    return written;
  }
  size_ += record.size();
  return {};
}

Result<FileHeader> read_header(const std::filesystem::path& path) {
  auto data = read_file(path);
  if (!data) {
    return std::unexpected(data.error());
  }
  return parse_header(*data, path);
}

Result<FileContents> read_entries(const std::filesystem::path& path) {
  auto data = read_file(path);
  if (!data) {
    return std::unexpected(data.error());
  }
  if (auto header = parse_header(*data, path); !header) {
    return std::unexpected(header.error());
  }

  FileContents contents;
  std::size_t offset = file_header_size;
  while (offset + 4 <= data->size()) {
    const auto length = get_u32(*data, offset);
    if (length < record_fixed_size ||
        length > record_fixed_size + max_unit_size + max_message_size ||
        offset + length > data->size()) {
      contents.truncated = true;
      break;
    }
    const std::string_view record(data->data() + offset, length);
    const auto type = get_u32(record, 4);
    if (type != 1) {
      contents.truncated = true;
      break;
    }
    const auto unit_size = get_u32(record, 32);
    const auto message_size = get_u32(record, 36);
    if (unit_size > max_unit_size || message_size > max_message_size ||
        record_fixed_size + static_cast<std::uint64_t>(unit_size) + message_size != length) {
      contents.truncated = true;
      break;
    }
    Entry entry;
    entry.realtime_usec = get_u64(record, 8);
    entry.monotonic_usec = get_u64(record, 16);
    entry.pid = get_u32(record, 24);
    entry.priority = static_cast<std::uint8_t>(record[28]);
    entry.unit = std::string(record.substr(record_fixed_size, unit_size));
    entry.message = std::string(record.substr(record_fixed_size + unit_size, message_size));
    contents.entries.push_back(std::move(entry));
    offset += length;
  }
  if (offset != data->size()) {
    contents.truncated = true;
  }
  return contents;
}

} // namespace sparv::raven
