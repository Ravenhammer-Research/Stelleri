#include "check.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <limits>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

#include "sparv/raven.hpp"

namespace {

class TempDir {
public:
  TempDir() {
    path_ = std::filesystem::temp_directory_path() /
            std::format("sparv-raven-{}-{}", ::getpid(), counter_++);
    std::filesystem::create_directories(path_);
  }
  ~TempDir() {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
  }
  TempDir(const TempDir&) = delete;
  TempDir& operator=(const TempDir&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const { return path_; }

private:
  std::filesystem::path path_;
  static inline int counter_{0};
};

sparv::raven::Entry make_entry(std::string unit, std::string message) {
  sparv::raven::Entry entry;
  entry.realtime_usec = 1'700'000'000'000'000ULL;
  entry.monotonic_usec = 1234;
  entry.pid = 42;
  entry.priority = sparv::raven::severity_err;
  entry.unit = std::move(unit);
  entry.message = std::move(message);
  return entry;
}

// Writes a journal holding `entries` and returns its path.
std::filesystem::path write_journal(const TempDir& temporary, const std::string& name,
                                    const std::vector<sparv::raven::Entry>& entries) {
  const auto path = temporary.path() / name;
  sparv::raven::FileHeader header;
  header.created_usec = 1'700'000'000'000'000ULL;
  auto writer = sparv::raven::FileWriter::create(path, header);
  CHECK_TRUE(writer.has_value()) << (writer ? "" : writer.error().describe());
  for (const auto& entry : entries) {
    CHECK_TRUE(writer->append(entry).has_value());
  }
  return path;
}

void append_raw(const std::filesystem::path& path, std::string_view data) {
  std::ofstream output(path, std::ios::binary | std::ios::app);
  output.write(data.data(), static_cast<std::streamsize>(data.size()));
  REQUIRE_TRUE(output.good());
}

void patch_bytes(const std::filesystem::path& path, std::streamoff offset, std::string_view data) {
  std::fstream output(path, std::ios::binary | std::ios::in | std::ios::out);
  output.seekp(offset);
  output.write(data.data(), static_cast<std::streamsize>(data.size()));
  REQUIRE_TRUE(output.good());
}

void patch_u32(const std::filesystem::path& path, std::streamoff offset, std::uint32_t value) {
  std::string data;
  for (int shift = 0; shift < 32; shift += 8) {
    data.push_back(static_cast<char>((value >> shift) & 0xffU));
  }
  patch_bytes(path, offset, data);
}

// A hand-built record, for shapes FileWriter would never produce (oversized
// fields, unknown types). Layout per docs/RAVEN.md.
std::string raw_record(const std::string& unit, const std::string& message,
                       std::uint32_t type = 1) {
  std::string record(40, '\0');
  const auto put_u32 = [&record](std::size_t offset, std::uint32_t value) {
    for (int shift = 0; shift < 32; shift += 8) {
      record[offset + static_cast<std::size_t>(shift / 8)] =
          static_cast<char>((value >> shift) & 0xffU);
    }
  };
  put_u32(0, static_cast<std::uint32_t>(40 + unit.size() + message.size()));
  put_u32(4, type);
  put_u32(32, static_cast<std::uint32_t>(unit.size()));
  put_u32(36, static_cast<std::uint32_t>(message.size()));
  record += unit;
  record += message;
  return record;
}

} // namespace

void test_RavenSeverity_ParsesNames() {
  CHECK_EQ(*sparv::raven::parse_severity("err"), sparv::raven::severity_err);
  CHECK_EQ(*sparv::raven::parse_severity("warning"), sparv::raven::severity_warning);
  CHECK_EQ(*sparv::raven::parse_severity("debug"), sparv::raven::severity_debug);
  CHECK_EQ(*sparv::raven::parse_severity("3"), sparv::raven::severity_err);
  CHECK_FALSE(sparv::raven::parse_severity("loud").has_value());
  CHECK_EQ(sparv::raven::to_string(sparv::raven::severity_err), "err");
}

void test_RavenSyslog_ParsesTagAndPid() {
  const auto parsed = sparv::raven::parse_syslog_message("<30>sshd[42]: hello raven\n");
  CHECK_EQ(parsed.priority, 30);
  CHECK_EQ(parsed.pid, 42U);
  CHECK_EQ(parsed.tag, "sshd");
  CHECK_EQ(parsed.unit, "sshd");
  CHECK_EQ(parsed.message, "hello raven");
}

void test_RavenSyslog_SkipsRfc3164TimestampAndHostname() {
  const auto parsed = sparv::raven::parse_syslog_message("<13>Dec 15 10:00:00 host app[7]: hello");
  CHECK_EQ(parsed.priority, 13);
  CHECK_EQ(parsed.tag, "app");
  CHECK_EQ(parsed.pid, 7U);
  CHECK_EQ(parsed.message, "hello");
}

void test_RavenSyslog_HandlesMessagesWithoutPriorityOrTag() {
  const auto plain = sparv::raven::parse_syslog_message("just a message");
  CHECK_EQ(plain.priority, sparv::raven::severity_info);
  CHECK_TRUE(plain.tag.empty());
  CHECK_EQ(plain.message, "just a message");

  const auto bad = sparv::raven::parse_syslog_message("<999>not a priority");
  CHECK_EQ(bad.priority, sparv::raven::severity_info);
  CHECK_EQ(bad.message, "<999>not a priority");
}

void test_RavenSyslog_ParsesRfc5424() {
  const auto parsed = sparv::raven::parse_syslog_message(
      "<118>1 2026-12-15T11:23:00.273549+00:00 - sshd 25 - - Server listening on :: port 22.");
  CHECK_EQ(parsed.priority, 118);
  CHECK_EQ(parsed.tag, "sshd");
  CHECK_EQ(parsed.unit, "sshd");
  CHECK_EQ(parsed.pid, 25U);
  CHECK_EQ(parsed.message, "Server listening on :: port 22.");

  const auto with_sd = sparv::raven::parse_syslog_message(
      "<13>1 2026-12-15T11:23:00Z host app 7 ID47 [exampleSDID@32473 iut=\"3\"] hello");
  CHECK_EQ(with_sd.tag, "app");
  CHECK_EQ(with_sd.pid, 7U);
  CHECK_EQ(with_sd.message, "hello");
}

void test_RavenSyslog_FormatsRfc3164Datagram() {
  const auto entry = make_entry("sshd.service", "hello");
  const auto line = sparv::raven::format_syslog_message(entry, "sparv");
  CHECK_TRUE(line.starts_with("<3>"));
  CHECK_NE(line.find(" sparv sshd.service[42]: hello"), std::string::npos);
  CHECK_EQ(line.find('\n'), std::string::npos);
}

void test_RavenSyslog_FormatKeepsDatagramSingleLine() {
  auto entry = make_entry("app", "line one\nline two");
  const auto line = sparv::raven::format_syslog_message(entry, "host");
  CHECK_EQ(line.find('\n'), std::string::npos);
  CHECK_NE(line.find("line one line two"), std::string::npos);
}

void test_RavenFilter_MatchesUnitsSeverityAndTime() {
  const auto entry = make_entry("sshd.service", "hello");

  sparv::raven::Filter filter;
  CHECK_TRUE(sparv::raven::matches(filter, entry));

  filter.units = {"sshd*"};
  CHECK_TRUE(sparv::raven::matches(filter, entry));
  filter.units = {"nginx.service"};
  CHECK_FALSE(sparv::raven::matches(filter, entry));

  filter = {};
  filter.max_severity = sparv::raven::severity_warning;
  CHECK_TRUE(sparv::raven::matches(filter, entry)); // err (3) <= warning (4)
  filter.max_severity = sparv::raven::severity_crit;
  CHECK_FALSE(sparv::raven::matches(filter, entry));

  filter = {};
  filter.since_usec = entry.realtime_usec;
  CHECK_TRUE(sparv::raven::matches(filter, entry));
  filter.since_usec = entry.realtime_usec + 1;
  CHECK_FALSE(sparv::raven::matches(filter, entry));
  filter = {};
  filter.until_usec = entry.realtime_usec - 1;
  CHECK_FALSE(sparv::raven::matches(filter, entry));
}

void test_RavenFile_WritesAndReadsEntries() {
  TempDir temporary;
  const auto path = temporary.path() / "raven-1.log";
  sparv::raven::FileHeader header;
  header.created_usec = 1'700'000'000'000'000ULL;
  header.boot_id[0] = 0xab;

  auto writer = sparv::raven::FileWriter::create(path, header);
  REQUIRE_TRUE(writer.has_value()) << writer.error().describe();
  REQUIRE_TRUE(writer->append(make_entry("sshd", "first")).has_value());
  REQUIRE_TRUE(writer->append(make_entry("kernel", "second")).has_value());

  auto read_header = sparv::raven::read_header(path);
  REQUIRE_TRUE(read_header.has_value()) << read_header.error().describe();
  CHECK_EQ(read_header->created_usec, header.created_usec);
  CHECK_EQ(read_header->boot_id, header.boot_id);

  auto contents = sparv::raven::read_entries(path);
  REQUIRE_TRUE(contents.has_value()) << contents.error().describe();
  REQUIRE_EQ(contents->entries.size(), 2U);
  CHECK_EQ(contents->entries[0].unit, "sshd");
  CHECK_EQ(contents->entries[0].message, "first");
  CHECK_EQ(contents->entries[0].pid, 42U);
  CHECK_EQ(contents->entries[1].unit, "kernel");
  CHECK_FALSE(contents->truncated);
}

void test_RavenFile_IgnoresTruncatedTail() {
  TempDir temporary;
  const auto path = temporary.path() / "raven-2.log";
  sparv::raven::FileHeader header;
  header.created_usec = 5;
  {
    auto writer = sparv::raven::FileWriter::create(path, header);
    REQUIRE_TRUE(writer.has_value());
    REQUIRE_TRUE(writer->append(make_entry("a", "complete")).has_value());
  }

  {
    std::ofstream output(path, std::ios::binary | std::ios::app);
    output << "short";
  }
  auto contents = sparv::raven::read_entries(path);
  REQUIRE_TRUE(contents.has_value()) << contents.error().describe();
  REQUIRE_EQ(contents->entries.size(), 1U);
  CHECK_TRUE(contents->truncated);
}

void test_RavenFile_RejectsExistingFileAndForeignData() {
  TempDir temporary;
  const auto path = temporary.path() / "raven-3.log";
  sparv::raven::FileHeader header;
  auto writer = sparv::raven::FileWriter::create(path, header);
  REQUIRE_TRUE(writer.has_value());
  CHECK_FALSE(sparv::raven::FileWriter::create(path, header).has_value());

  const auto foreign = temporary.path() / "foreign.log";
  {
    std::ofstream output(foreign);
    output << "not a journal";
  }
  CHECK_FALSE(sparv::raven::read_header(foreign).has_value());
  CHECK_FALSE(sparv::raven::read_entries(foreign).has_value());
}

void test_RavenSeverity_ParsesEveryNameAliasAndDigit() {
  using namespace sparv::raven;
  const std::array<std::pair<std::string_view, std::uint8_t>, 11> names{{
      {"emerg", severity_emerg}, {"panic", severity_emerg}, {"alert", severity_alert},
      {"crit", severity_crit},   {"err", severity_err},     {"error", severity_err},
      {"warning", severity_warning}, {"warn", severity_warning},
      {"notice", severity_notice},   {"info", severity_info}, {"debug", severity_debug},
  }};
  for (const auto& [name, severity] : names) {
    CHECK_EQ(*parse_severity(name), severity) << name;
  }
  for (std::uint8_t severity = 0; severity <= 7; ++severity) {
    CHECK_EQ(*parse_severity(std::format("{}", severity)), severity);
    CHECK_EQ(*parse_severity(to_string(severity)), severity);
  }
  for (const std::string_view bad : {"", "8", "10", "-1", "errr", " err", "err "}) {
    CHECK_FALSE(parse_severity(bad).has_value()) << bad;
  }
}

void test_RavenSeverity_ToStringMasksFacility() {
  using namespace sparv::raven;
  CHECK_EQ(to_string(30), "info");   // daemon.info
  CHECK_EQ(to_string(27), "err");    // daemon.err
  CHECK_EQ(to_string(191), "debug"); // local7.debug, the largest legal PRI
  CHECK_EQ(to_string(0), "emerg");
}

void test_RavenSyslog_PriorityBoundaries() {
  const auto lowest = sparv::raven::parse_syslog_message("<0>app: hello");
  CHECK_EQ(lowest.priority, 0);
  CHECK_EQ(lowest.tag, "app");
  const auto highest = sparv::raven::parse_syslog_message("<191>app: hello");
  CHECK_EQ(highest.priority, 191);
  CHECK_EQ(highest.message, "hello");
  // 192 and up are not legal priorities: the text is the message.
  const auto too_big = sparv::raven::parse_syslog_message("<192>app: hello");
  CHECK_EQ(too_big.priority, sparv::raven::severity_info);
  CHECK_EQ(too_big.message, "<192>app: hello");
  for (const std::string_view bad : {"<>app: hello", "<x>app: hello", "<1234>app: hello"}) {
    const auto parsed = sparv::raven::parse_syslog_message(bad);
    CHECK_EQ(parsed.priority, sparv::raven::severity_info) << bad;
    CHECK_EQ(parsed.message, bad) << bad;
  }
  CHECK_EQ(sparv::raven::parse_syslog_message("<013>app: hello").priority, 13);
}

void test_RavenSyslog_SpacePaddedDayTimestamp() {
  // strftime("%e") -- used by format_syslog_message -- pads single-digit
  // days with a space, so the parser must accept its own output.
  const auto parsed = sparv::raven::parse_syslog_message("<3>Dec  5 10:00:00 host app[42]: hello");
  CHECK_EQ(parsed.priority, 3);
  CHECK_EQ(parsed.tag, "app");
  CHECK_EQ(parsed.pid, 42U);
  CHECK_EQ(parsed.message, "hello");

  const auto zero_padded =
      sparv::raven::parse_syslog_message("<3>Dec 05 10:00:00 host app[42]: hello");
  CHECK_EQ(zero_padded.tag, "app");
  CHECK_EQ(zero_padded.message, "hello");

  const auto no_pid = sparv::raven::parse_syslog_message("<13>Jan  1 00:00:01 host cron: tick");
  CHECK_EQ(no_pid.tag, "cron");
  CHECK_EQ(no_pid.pid, 0U);
  CHECK_EQ(no_pid.message, "tick");

  // A non-month is not a timestamp and is kept as message text.
  const auto bad_month =
      sparv::raven::parse_syslog_message("<13>Xyz 15 10:00:00 host app: hello");
  CHECK_TRUE(bad_month.tag.empty());
  CHECK_EQ(bad_month.message, "Xyz 15 10:00:00 host app: hello");
}

void test_RavenSyslog_TagShapes() {
  const auto unit = sparv::raven::parse_syslog_message("<30>sshd.service[42]: hello");
  CHECK_EQ(unit.unit, "sshd.service"); // unit suffix kept verbatim
  CHECK_EQ(unit.tag, "sshd.service");

  const auto no_colon = sparv::raven::parse_syslog_message("<13>app[7] hello");
  CHECK_EQ(no_colon.tag, "app");
  CHECK_EQ(no_colon.pid, 7U);
  CHECK_EQ(no_colon.message, "hello");

  const auto tight_colon = sparv::raven::parse_syslog_message("<13>app:hello");
  CHECK_EQ(tight_colon.tag, "app");
  CHECK_EQ(tight_colon.message, "hello");

  const auto colons = sparv::raven::parse_syslog_message("<13>app: a:b:c");
  CHECK_EQ(colons.message, "a:b:c");

  for (const std::string_view text : {"<13>app[abc]: hello", "<13>app[]: hello",
                                      "<13>app[-1]: hello"}) {
    const auto parsed = sparv::raven::parse_syslog_message(text);
    CHECK_EQ(parsed.tag, "app") << text;
    CHECK_EQ(parsed.pid, 0U) << text;
    CHECK_EQ(parsed.message, "hello") << text;
  }

  const auto max_pid = sparv::raven::parse_syslog_message("<13>app[4294967295]: hello");
  CHECK_EQ(max_pid.pid, std::numeric_limits<std::uint32_t>::max());
  // Overflowing pids must not wrap into a small, plausible pid.
  const auto wrapped = sparv::raven::parse_syslog_message("<13>app[18446744073709551658]: hello");
  CHECK_EQ(wrapped.tag, "app");
  CHECK_EQ(wrapped.pid, 0U);
  CHECK_EQ(wrapped.message, "hello");

  const auto tag64 = sparv::raven::parse_syslog_message("<13>" + std::string(64, 'a') + ": hello");
  CHECK_EQ(tag64.tag, std::string(64, 'a'));
  const auto tag65 = sparv::raven::parse_syslog_message("<13>" + std::string(65, 'a') + ": hello");
  CHECK_TRUE(tag65.tag.empty());
  CHECK_EQ(tag65.message, std::string(65, 'a') + ": hello");

  // Words before a colon are a message, not a tag.
  const auto sentence = sparv::raven::parse_syslog_message("<13>hello [world]: hi");
  CHECK_TRUE(sentence.tag.empty());
  CHECK_EQ(sentence.message, "hello [world]: hi");
}

void test_RavenSyslog_EmptyAndTrivialMessages() {
  const auto empty = sparv::raven::parse_syslog_message("");
  CHECK_EQ(empty.priority, sparv::raven::severity_info);
  CHECK_TRUE(empty.tag.empty());
  CHECK_TRUE(empty.message.empty());

  const auto only_priority = sparv::raven::parse_syslog_message("<13>");
  CHECK_EQ(only_priority.priority, 13);
  CHECK_TRUE(only_priority.message.empty());

  const auto crlf = sparv::raven::parse_syslog_message("<13>app: hello\r\n");
  CHECK_EQ(crlf.message, "hello");
  // Only the line ending is stripped; other trailing space is message text.
  const auto trailing = sparv::raven::parse_syslog_message("<13>app: hello  \n");
  CHECK_EQ(trailing.message, "hello  ");
}

void test_RavenSyslog_Rfc5424NilValuesAndStructuredData() {
  const auto nil_timestamp = sparv::raven::parse_syslog_message("<13>1 - host app 7 - - hello");
  CHECK_EQ(nil_timestamp.tag, "app");
  CHECK_EQ(nil_timestamp.pid, 7U);
  CHECK_EQ(nil_timestamp.message, "hello");

  const auto nil_app =
      sparv::raven::parse_syslog_message("<13>1 2026-12-15T11:23:00Z - - - - - hello");
  CHECK_TRUE(nil_app.tag.empty());
  CHECK_TRUE(nil_app.unit.empty());
  CHECK_EQ(nil_app.pid, 0U);
  CHECK_EQ(nil_app.message, "hello");

  const auto multi_sd = sparv::raven::parse_syslog_message(
      "<13>1 2026-12-15T11:23:00Z host app 7 ID [a@1 x=\"1 2\"][b@2 y=\"\\]\"] hello");
  CHECK_EQ(multi_sd.tag, "app");
  CHECK_EQ(multi_sd.message, "hello");

  const auto no_message =
      sparv::raven::parse_syslog_message("<13>1 2026-12-15T11:23:00Z host app 7 - -");
  CHECK_EQ(no_message.tag, "app");
  CHECK_TRUE(no_message.message.empty());

  const auto overflow_pid = sparv::raven::parse_syslog_message(
      "<13>1 2026-12-15T11:23:00Z host app 18446744073709551658 - - hello");
  CHECK_EQ(overflow_pid.tag, "app");
  CHECK_EQ(overflow_pid.pid, 0U);
  CHECK_EQ(overflow_pid.message, "hello");

  // Unclosed structured data and unknown versions are not RFC 5424; the
  // whole text survives as the message instead of being mangled.
  for (const std::string_view text :
       {"<13>1 2026-12-15T11:23:00Z host app 7 - [abc hello",
        "<13>2 2026-12-15T11:23:00Z host app 7 - - hello"}) {
    const auto parsed = sparv::raven::parse_syslog_message(text);
    CHECK_TRUE(parsed.tag.empty()) << text;
    CHECK_EQ(parsed.message, text.substr(4)) << text;
  }
}

void test_RavenSyslog_FormatDefaultsAndRoundTrip() {
  auto entry = make_entry("", "hello");
  entry.pid = 0;
  const auto line = sparv::raven::format_syslog_message(entry, "");
  CHECK_NE(line.find(" unknown unknown: hello"), std::string::npos) << line;
  CHECK_EQ(line.find('['), std::string::npos) << line;

  const auto original = make_entry("sshd.service", "hello raven");
  const auto parsed =
      sparv::raven::parse_syslog_message(sparv::raven::format_syslog_message(original, "sparv"));
  CHECK_EQ(parsed.priority, original.priority);
  CHECK_EQ(parsed.unit, original.unit);
  CHECK_EQ(parsed.pid, original.pid);
  CHECK_EQ(parsed.message, original.message);
}

void test_RavenSyslog_FormatSanitizesTokensAndControls() {
  auto entry = make_entry("my unit[9]:x", std::string("a\x7f""b\x01""c\td\re"));
  const auto line = sparv::raven::format_syslog_message(entry, "ho st\nname");
  CHECK_EQ(line.find('\n'), std::string::npos) << line;
  CHECK_EQ(line.find('\r'), std::string::npos) << line;
  CHECK_NE(line.find(" ho?st?name my?unit?9??x[42]: a?b?c\td e"), std::string::npos) << line;
  // The sanitized datagram still parses back as one entry.
  const auto parsed = sparv::raven::parse_syslog_message(line);
  CHECK_EQ(parsed.unit, "my?unit?9??x");
  CHECK_EQ(parsed.pid, 42U);
}

void test_RavenSyslog_FormatClampsFacilityAndTruncates() {
  auto entry = make_entry("app", "hello");
  entry.priority = 255; // facility 31 does not exist
  CHECK_TRUE(sparv::raven::format_syslog_message(entry, "host").starts_with("<191>"));
  entry.priority = 192; // facility 24, severity emerg: severity is kept
  CHECK_TRUE(sparv::raven::format_syslog_message(entry, "host").starts_with("<184>"));

  entry.priority = sparv::raven::severity_info;
  entry.message = std::string(4096, 'x');
  const auto line = sparv::raven::format_syslog_message(entry, "host");
  CHECK_EQ(line.size(), 1024U);

  // Truncation must not leave half a UTF-8 sequence at the cut.
  entry.message.clear();
  for (int index = 0; index < 600; ++index) {
    entry.message += "\xc3\xa9"; // é
  }
  const auto utf8 = sparv::raven::format_syslog_message(entry, "host");
  // The 33-byte prefix puts a lead byte at offset 1023; it is dropped
  // rather than sent without its continuation byte.
  CHECK_EQ(utf8.size(), 1023U);
  CHECK_NE(utf8.back(), '\xc3');
  CHECK_EQ(sparv::raven::parse_syslog_message(utf8).unit, "app");
}

void test_RavenFilter_GlobShapesAndCombinations() {
  const auto entry = make_entry("sshd.service", "hello");

  sparv::raven::Filter filter;
  filter.units = {"ssh?.service"};
  CHECK_TRUE(sparv::raven::matches(filter, entry));
  filter.units = {"[s]shd*"};
  CHECK_TRUE(sparv::raven::matches(filter, entry));
  filter.units = {"[!s]shd*"};
  CHECK_FALSE(sparv::raven::matches(filter, entry));
  filter.units = {"["}; // invalid pattern matches nothing, not everything
  CHECK_FALSE(sparv::raven::matches(filter, entry));
  filter.units = {"nginx", "sshd*"}; // patterns are alternatives
  CHECK_TRUE(sparv::raven::matches(filter, entry));
  filter.units = {""};
  CHECK_FALSE(sparv::raven::matches(filter, entry));
  CHECK_TRUE(sparv::raven::matches(filter, make_entry("", "hello")));

  // Facility does not affect the severity threshold.
  auto daemon_err = make_entry("sshd", "hello");
  daemon_err.priority = 27; // daemon.err
  filter = {};
  filter.max_severity = sparv::raven::severity_err;
  CHECK_TRUE(sparv::raven::matches(filter, daemon_err));
  daemon_err.priority = 30; // daemon.info
  CHECK_FALSE(sparv::raven::matches(filter, daemon_err));

  // Both time bounds are inclusive.
  filter = {};
  filter.since_usec = entry.realtime_usec;
  filter.until_usec = entry.realtime_usec;
  CHECK_TRUE(sparv::raven::matches(filter, entry));
  filter.since_usec = entry.realtime_usec + 1;
  filter.until_usec = entry.realtime_usec - 1;
  CHECK_FALSE(sparv::raven::matches(filter, entry));

  // Unit, severity and time must all hold at once.
  filter = {};
  filter.units = {"sshd*"};
  filter.max_severity = sparv::raven::severity_err;
  filter.since_usec = entry.realtime_usec - 1;
  filter.until_usec = entry.realtime_usec + 1;
  CHECK_TRUE(sparv::raven::matches(filter, entry));
  filter.max_severity = sparv::raven::severity_crit;
  CHECK_FALSE(sparv::raven::matches(filter, entry));
}

void test_RavenFile_RoundTripsEveryFieldAndBinaryText() {
  TempDir temporary;
  auto entry = make_entry(std::string("unit\0name", 9),
                          std::string("line one\nline two\0\x01\xc3\xa9", 22));
  entry.realtime_usec = std::numeric_limits<std::uint64_t>::max();
  entry.monotonic_usec = 0;
  entry.pid = std::numeric_limits<std::uint32_t>::max();
  entry.priority = 191;
  const auto path = write_journal(temporary, "raven-full.log", {entry, make_entry("", "")});

  auto contents = sparv::raven::read_entries(path);
  REQUIRE_TRUE(contents.has_value()) << contents.error().describe();
  REQUIRE_EQ(contents->entries.size(), 2U);
  CHECK_FALSE(contents->truncated);
  const auto& read = contents->entries[0];
  CHECK_EQ(read.realtime_usec, entry.realtime_usec);
  CHECK_EQ(read.monotonic_usec, entry.monotonic_usec);
  CHECK_EQ(read.pid, entry.pid);
  CHECK_EQ(read.priority, entry.priority);
  CHECK_EQ(read.unit, entry.unit);
  CHECK_EQ(read.message, entry.message);
  CHECK_TRUE(contents->entries[1].unit.empty());
  CHECK_TRUE(contents->entries[1].message.empty());
}

void test_RavenFile_HeaderOnlyAndSizeAccounting() {
  TempDir temporary;
  const auto path = temporary.path() / "raven-empty.log";
  sparv::raven::FileHeader header;
  header.created_usec = 99;
  header.machine_id.fill(0x11);
  header.boot_id.fill(0x22);
  auto writer = sparv::raven::FileWriter::create(path, header);
  REQUIRE_TRUE(writer.has_value()) << writer.error().describe();
  CHECK_EQ(writer->path(), path);
  CHECK_EQ(writer->size(), sparv::raven::file_header_size);
  REQUIRE_TRUE(writer->append(make_entry("sshd", "hello")).has_value());
  CHECK_EQ(writer->size(), sparv::raven::file_header_size + 40 + 4 + 5);
  CHECK_EQ(std::filesystem::file_size(path), writer->size());
  writer = sparv::raven::FileWriter{}; // closing keeps what was appended

  auto read_header = sparv::raven::read_header(path);
  REQUIRE_TRUE(read_header.has_value());
  CHECK_EQ(read_header->machine_id, header.machine_id);
  CHECK_EQ(read_header->boot_id, header.boot_id);

  const auto empty = write_journal(temporary, "raven-none.log", {});
  auto contents = sparv::raven::read_entries(empty);
  REQUIRE_TRUE(contents.has_value());
  CHECK_TRUE(contents->entries.empty());
  CHECK_FALSE(contents->truncated);
}

void test_RavenFile_MoveSemantics() {
  TempDir temporary;
  const auto first = temporary.path() / "raven-move-1.log";
  const auto second = temporary.path() / "raven-move-2.log";
  sparv::raven::FileHeader header;
  auto writer = sparv::raven::FileWriter::create(first, header);
  REQUIRE_TRUE(writer.has_value());
  REQUIRE_TRUE(writer->append(make_entry("a", "before move")).has_value());

  sparv::raven::FileWriter moved(std::move(*writer));
  CHECK_EQ(writer->size(), 0U);
  CHECK_FALSE(writer->append(make_entry("a", "nowhere")).has_value());
  CHECK_EQ(moved.path(), first);
  REQUIRE_TRUE(moved.append(make_entry("a", "after move")).has_value());

  // Move-assigning over an open writer closes its file first.
  auto other = sparv::raven::FileWriter::create(second, header);
  REQUIRE_TRUE(other.has_value());
  REQUIRE_TRUE(other->append(make_entry("b", "second file")).has_value());
  moved = std::move(*other);
  CHECK_EQ(moved.path(), second);
  REQUIRE_TRUE(moved.append(make_entry("b", "still second")).has_value());

  // Self move-assignment leaves the writer usable.
  auto& alias = moved;
  moved = std::move(alias);
  REQUIRE_TRUE(moved.append(make_entry("b", "after self move")).has_value());
  moved = sparv::raven::FileWriter{};

  auto first_contents = sparv::raven::read_entries(first);
  REQUIRE_TRUE(first_contents.has_value());
  REQUIRE_EQ(first_contents->entries.size(), 2U);
  CHECK_EQ(first_contents->entries[1].message, "after move");
  auto second_contents = sparv::raven::read_entries(second);
  REQUIRE_TRUE(second_contents.has_value());
  REQUIRE_EQ(second_contents->entries.size(), 3U);
  CHECK_EQ(second_contents->entries[2].message, "after self move");
}

void test_RavenFile_AppendTruncatesAtDocumentedLimits() {
  TempDir temporary;
  const auto exact = make_entry(std::string(sparv::raven::max_unit_size, 'u'),
                                std::string(sparv::raven::max_message_size, 'm'));
  const auto over = make_entry(std::string(sparv::raven::max_unit_size + 10, 'u'),
                               std::string(sparv::raven::max_message_size + 10, 'm'));
  const auto path = write_journal(temporary, "raven-limits.log", {exact, over});

  auto contents = sparv::raven::read_entries(path);
  REQUIRE_TRUE(contents.has_value()) << contents.error().describe();
  REQUIRE_EQ(contents->entries.size(), 2U);
  CHECK_FALSE(contents->truncated);
  CHECK_EQ(contents->entries[0].unit, exact.unit);
  CHECK_EQ(contents->entries[0].message, exact.message);
  CHECK_EQ(contents->entries[1].unit, exact.unit);
  CHECK_EQ(contents->entries[1].message, exact.message);
}

void test_RavenFile_CreateAndReadFailures() {
  TempDir temporary;
  sparv::raven::FileHeader header;
  CHECK_FALSE(
      sparv::raven::FileWriter::create(temporary.path() / "missing" / "raven.log", header)
          .has_value());
  CHECK_FALSE(sparv::raven::read_header(temporary.path() / "missing.log").has_value());
  CHECK_FALSE(sparv::raven::read_entries(temporary.path() / "missing.log").has_value());

  for (const std::string_view name : {"empty.log", "short.log"}) {
    const auto path = temporary.path() / name;
    append_raw(path, name == "empty.log" ? "" : std::string(127, 'x'));
    CHECK_FALSE(sparv::raven::read_header(path).has_value()) << name;
    CHECK_FALSE(sparv::raven::read_entries(path).has_value()) << name;
  }
}

void test_RavenFile_HeaderValidationIsShared() {
  TempDir temporary;
  // read_entries must reject exactly what read_header rejects: a future
  // format version, a different header size, or a damaged magic tail.
  const std::array<std::pair<std::streamoff, std::uint32_t>, 2> patches{{
      {8, sparv::raven::file_version + 1},
      {12, sparv::raven::file_header_size / 2},
  }};
  int index = 0;
  for (const auto& [offset, value] : patches) {
    const auto name = std::format("raven-header-{}.log", index++);
    const auto path = write_journal(temporary, name, {make_entry("a", "b")});
    patch_u32(path, offset, value);
    CHECK_FALSE(sparv::raven::read_header(path).has_value()) << offset;
    CHECK_FALSE(sparv::raven::read_entries(path).has_value()) << offset;
  }

  const auto magic_path = write_journal(temporary, "raven-magic.log", {make_entry("a", "b")});
  patch_bytes(magic_path, 6, "XX"); // magic is "RAVEN1\0\0", all 8 bytes
  CHECK_FALSE(sparv::raven::read_header(magic_path).has_value());
  CHECK_FALSE(sparv::raven::read_entries(magic_path).has_value());
}

void test_RavenFile_CorruptTailsStopAtFirstBadRecord() {
  TempDir temporary;
  const auto good = make_entry("a", "complete");

  // Trailing bytes too short to hold a record length.
  for (const std::size_t tail : {1U, 2U, 3U}) {
    const auto path =
        write_journal(temporary, std::format("raven-tail-{}.log", tail), {good});
    append_raw(path, std::string(tail, 'x'));
    auto contents = sparv::raven::read_entries(path);
    REQUIRE_TRUE(contents.has_value()) << tail;
    CHECK_EQ(contents->entries.size(), 1U) << tail;
    CHECK_TRUE(contents->truncated) << tail;
  }

  // Lengths that are too small, absurd, or beyond the end of the file.
  for (const std::uint32_t length : {0U, 39U, 100000U, 0xffffffffU}) {
    const auto path =
        write_journal(temporary, std::format("raven-length-{}.log", length), {good});
    std::string tail(40, '\0');
    for (int shift = 0; shift < 32; shift += 8) {
      tail[static_cast<std::size_t>(shift / 8)] =
          static_cast<char>((length >> shift) & 0xffU);
    }
    append_raw(path, tail);
    auto contents = sparv::raven::read_entries(path);
    REQUIRE_TRUE(contents.has_value()) << length;
    CHECK_EQ(contents->entries.size(), 1U) << length;
    CHECK_TRUE(contents->truncated) << length;
  }

  // Unknown record type, then a valid record after it: reading stops at
  // the bad record and does not resynchronize onto the later one.
  const auto typed = write_journal(temporary, "raven-type.log", {good});
  append_raw(typed, raw_record("a", "mystery", 2));
  append_raw(typed, raw_record("a", "unreachable"));
  auto typed_contents = sparv::raven::read_entries(typed);
  REQUIRE_TRUE(typed_contents.has_value());
  REQUIRE_EQ(typed_contents->entries.size(), 1U);
  CHECK_TRUE(typed_contents->truncated);

  // Unit/message lengths that do not add up to the record length.
  const auto mismatched = write_journal(temporary, "raven-mismatch.log", {good});
  std::string record = raw_record("unit", "message");
  record[32] = 3; // unit length 4 -> 3
  append_raw(mismatched, record);
  auto mismatched_contents = sparv::raven::read_entries(mismatched);
  REQUIRE_TRUE(mismatched_contents.has_value());
  CHECK_EQ(mismatched_contents->entries.size(), 1U);
  CHECK_TRUE(mismatched_contents->truncated);
}

void test_RavenFile_OversizedFieldsAreCorruptRecords() {
  TempDir temporary;
  const auto good = make_entry("a", "complete");

  // A unit past the documented limit, even with a consistent length.
  const auto unit_path = write_journal(temporary, "raven-big-unit.log", {good});
  append_raw(unit_path, raw_record(std::string(sparv::raven::max_unit_size + 1, 'u'), "hi"));
  auto unit_contents = sparv::raven::read_entries(unit_path);
  REQUIRE_TRUE(unit_contents.has_value());
  CHECK_EQ(unit_contents->entries.size(), 1U);
  CHECK_TRUE(unit_contents->truncated);

  // Same for a message one byte past the limit.
  const auto message_path = write_journal(temporary, "raven-big-message.log", {good});
  append_raw(message_path,
             raw_record("a", std::string(sparv::raven::max_message_size + 1, 'm')));
  auto message_contents = sparv::raven::read_entries(message_path);
  REQUIRE_TRUE(message_contents.has_value());
  CHECK_EQ(message_contents->entries.size(), 1U);
  CHECK_TRUE(message_contents->truncated);
}

void test_RavenFile_ManyEntriesKeepOrder() {
  TempDir temporary;
  std::vector<sparv::raven::Entry> entries;
  for (int index = 0; index < 200; ++index) {
    auto entry = make_entry(std::format("unit-{}", index % 7), std::format("entry {}", index));
    entry.realtime_usec += static_cast<std::uint64_t>(index);
    entry.pid = static_cast<std::uint32_t>(index);
    entries.push_back(entry);
  }
  const auto path = write_journal(temporary, "raven-many.log", entries);
  auto contents = sparv::raven::read_entries(path);
  REQUIRE_TRUE(contents.has_value());
  REQUIRE_EQ(contents->entries.size(), entries.size());
  CHECK_FALSE(contents->truncated);
  for (std::size_t index = 0; index < entries.size(); ++index) {
    CHECK_EQ(contents->entries[index].message, entries[index].message);
    CHECK_EQ(contents->entries[index].pid, entries[index].pid);
    CHECK_EQ(contents->entries[index].realtime_usec, entries[index].realtime_usec);
  }
}


int main(int argc, char** argv) {
  return sparv_test::run(argc, argv, {
      {"RavenSeverity.ParsesNames", test_RavenSeverity_ParsesNames},
      {"RavenSyslog.ParsesTagAndPid", test_RavenSyslog_ParsesTagAndPid},
      {"RavenSyslog.SkipsRfc3164TimestampAndHostname",
       test_RavenSyslog_SkipsRfc3164TimestampAndHostname},
      {"RavenSyslog.HandlesMessagesWithoutPriorityOrTag",
       test_RavenSyslog_HandlesMessagesWithoutPriorityOrTag},
      {"RavenSyslog.ParsesRfc5424", test_RavenSyslog_ParsesRfc5424},
      {"RavenSyslog.FormatsRfc3164Datagram", test_RavenSyslog_FormatsRfc3164Datagram},
      {"RavenSyslog.FormatKeepsDatagramSingleLine", test_RavenSyslog_FormatKeepsDatagramSingleLine},
      {"RavenFilter.MatchesUnitsSeverityAndTime", test_RavenFilter_MatchesUnitsSeverityAndTime},
      {"RavenFile.WritesAndReadsEntries", test_RavenFile_WritesAndReadsEntries},
      {"RavenFile.IgnoresTruncatedTail", test_RavenFile_IgnoresTruncatedTail},
      {"RavenFile.RejectsExistingFileAndForeignData",
       test_RavenFile_RejectsExistingFileAndForeignData},
      {"RavenSeverity.ParsesEveryNameAliasAndDigit",
       test_RavenSeverity_ParsesEveryNameAliasAndDigit},
      {"RavenSeverity.ToStringMasksFacility", test_RavenSeverity_ToStringMasksFacility},
      {"RavenSyslog.PriorityBoundaries", test_RavenSyslog_PriorityBoundaries},
      {"RavenSyslog.SpacePaddedDayTimestamp", test_RavenSyslog_SpacePaddedDayTimestamp},
      {"RavenSyslog.TagShapes", test_RavenSyslog_TagShapes},
      {"RavenSyslog.EmptyAndTrivialMessages", test_RavenSyslog_EmptyAndTrivialMessages},
      {"RavenSyslog.Rfc5424NilValuesAndStructuredData",
       test_RavenSyslog_Rfc5424NilValuesAndStructuredData},
      {"RavenSyslog.FormatDefaultsAndRoundTrip", test_RavenSyslog_FormatDefaultsAndRoundTrip},
      {"RavenSyslog.FormatSanitizesTokensAndControls",
       test_RavenSyslog_FormatSanitizesTokensAndControls},
      {"RavenSyslog.FormatClampsFacilityAndTruncates",
       test_RavenSyslog_FormatClampsFacilityAndTruncates},
      {"RavenFilter.GlobShapesAndCombinations", test_RavenFilter_GlobShapesAndCombinations},
      {"RavenFile.RoundTripsEveryFieldAndBinaryText",
       test_RavenFile_RoundTripsEveryFieldAndBinaryText},
      {"RavenFile.HeaderOnlyAndSizeAccounting", test_RavenFile_HeaderOnlyAndSizeAccounting},
      {"RavenFile.MoveSemantics", test_RavenFile_MoveSemantics},
      {"RavenFile.AppendTruncatesAtDocumentedLimits",
       test_RavenFile_AppendTruncatesAtDocumentedLimits},
      {"RavenFile.CreateAndReadFailures", test_RavenFile_CreateAndReadFailures},
      {"RavenFile.HeaderValidationIsShared", test_RavenFile_HeaderValidationIsShared},
      {"RavenFile.CorruptTailsStopAtFirstBadRecord",
       test_RavenFile_CorruptTailsStopAtFirstBadRecord},
      {"RavenFile.OversizedFieldsAreCorruptRecords",
       test_RavenFile_OversizedFieldsAreCorruptRecords},
      {"RavenFile.ManyEntriesKeepOrder", test_RavenFile_ManyEntriesKeepOrder},
  });
}
