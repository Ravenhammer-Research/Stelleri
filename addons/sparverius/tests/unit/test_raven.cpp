#include <gtest/gtest.h>

#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <unistd.h>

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

} // namespace

TEST(RavenSeverity, ParsesNames) {
  EXPECT_EQ(*sparv::raven::parse_severity("err"), sparv::raven::severity_err);
  EXPECT_EQ(*sparv::raven::parse_severity("warning"), sparv::raven::severity_warning);
  EXPECT_EQ(*sparv::raven::parse_severity("debug"), sparv::raven::severity_debug);
  EXPECT_EQ(*sparv::raven::parse_severity("3"), sparv::raven::severity_err);
  EXPECT_FALSE(sparv::raven::parse_severity("loud").has_value());
  EXPECT_EQ(sparv::raven::to_string(sparv::raven::severity_err), "err");
}

TEST(RavenSyslog, ParsesTagAndPid) {
  const auto parsed = sparv::raven::parse_syslog_message("<30>sshd[42]: hello raven\n");
  EXPECT_EQ(parsed.priority, 30);
  EXPECT_EQ(parsed.pid, 42U);
  EXPECT_EQ(parsed.tag, "sshd");
  EXPECT_EQ(parsed.unit, "sshd");
  EXPECT_EQ(parsed.message, "hello raven");
}

TEST(RavenSyslog, SkipsRfc3164TimestampAndHostname) {
  const auto parsed = sparv::raven::parse_syslog_message("<13>Dec 15 10:00:00 host app[7]: hello");
  EXPECT_EQ(parsed.priority, 13);
  EXPECT_EQ(parsed.tag, "app");
  EXPECT_EQ(parsed.pid, 7U);
  EXPECT_EQ(parsed.message, "hello");
}

TEST(RavenSyslog, HandlesMessagesWithoutPriorityOrTag) {
  const auto plain = sparv::raven::parse_syslog_message("just a message");
  EXPECT_EQ(plain.priority, sparv::raven::severity_info);
  EXPECT_TRUE(plain.tag.empty());
  EXPECT_EQ(plain.message, "just a message");

  const auto bad = sparv::raven::parse_syslog_message("<999>not a priority");
  EXPECT_EQ(bad.priority, sparv::raven::severity_info);
  EXPECT_EQ(bad.message, "<999>not a priority");
}

TEST(RavenSyslog, ParsesRfc5424) {
  const auto parsed = sparv::raven::parse_syslog_message(
      "<118>1 2026-12-15T11:23:00.273549+00:00 - sshd 25 - - Server listening on :: port 22.");
  EXPECT_EQ(parsed.priority, 118);
  EXPECT_EQ(parsed.tag, "sshd");
  EXPECT_EQ(parsed.unit, "sshd");
  EXPECT_EQ(parsed.pid, 25U);
  EXPECT_EQ(parsed.message, "Server listening on :: port 22.");

  const auto with_sd = sparv::raven::parse_syslog_message(
      "<13>1 2026-12-15T11:23:00Z host app 7 ID47 [exampleSDID@32473 iut=\"3\"] hello");
  EXPECT_EQ(with_sd.tag, "app");
  EXPECT_EQ(with_sd.pid, 7U);
  EXPECT_EQ(with_sd.message, "hello");
}

TEST(RavenSyslog, FormatsRfc3164Datagram) {
  const auto entry = make_entry("sshd.service", "hello");
  const auto line = sparv::raven::format_syslog_message(entry, "sparv");
  EXPECT_TRUE(line.starts_with("<3>"));
  EXPECT_NE(line.find(" sparv sshd.service[42]: hello"), std::string::npos);
  EXPECT_EQ(line.find('\n'), std::string::npos);
}

TEST(RavenSyslog, FormatKeepsDatagramSingleLine) {
  auto entry = make_entry("app", "line one\nline two");
  const auto line = sparv::raven::format_syslog_message(entry, "host");
  EXPECT_EQ(line.find('\n'), std::string::npos);
  EXPECT_NE(line.find("line one line two"), std::string::npos);
}

TEST(RavenFilter, MatchesUnitsSeverityAndTime) {
  const auto entry = make_entry("sshd.service", "hello");

  sparv::raven::Filter filter;
  EXPECT_TRUE(sparv::raven::matches(filter, entry));

  filter.units = {"sshd*"};
  EXPECT_TRUE(sparv::raven::matches(filter, entry));
  filter.units = {"nginx.service"};
  EXPECT_FALSE(sparv::raven::matches(filter, entry));

  filter = {};
  filter.max_severity = sparv::raven::severity_warning;
  EXPECT_TRUE(sparv::raven::matches(filter, entry)); // err (3) <= warning (4)
  filter.max_severity = sparv::raven::severity_crit;
  EXPECT_FALSE(sparv::raven::matches(filter, entry));

  filter = {};
  filter.since_usec = entry.realtime_usec;
  EXPECT_TRUE(sparv::raven::matches(filter, entry));
  filter.since_usec = entry.realtime_usec + 1;
  EXPECT_FALSE(sparv::raven::matches(filter, entry));
  filter = {};
  filter.until_usec = entry.realtime_usec - 1;
  EXPECT_FALSE(sparv::raven::matches(filter, entry));
}

TEST(RavenFile, WritesAndReadsEntries) {
  TempDir temporary;
  const auto path = temporary.path() / "raven-1.log";
  sparv::raven::FileHeader header;
  header.created_usec = 1'700'000'000'000'000ULL;
  header.boot_id[0] = 0xab;

  auto writer = sparv::raven::FileWriter::create(path, header);
  ASSERT_TRUE(writer.has_value()) << writer.error().describe();
  ASSERT_TRUE(writer->append(make_entry("sshd", "first")).has_value());
  ASSERT_TRUE(writer->append(make_entry("kernel", "second")).has_value());

  auto read_header = sparv::raven::read_header(path);
  ASSERT_TRUE(read_header.has_value()) << read_header.error().describe();
  EXPECT_EQ(read_header->created_usec, header.created_usec);
  EXPECT_EQ(read_header->boot_id, header.boot_id);

  auto contents = sparv::raven::read_entries(path);
  ASSERT_TRUE(contents.has_value()) << contents.error().describe();
  ASSERT_EQ(contents->entries.size(), 2U);
  EXPECT_EQ(contents->entries[0].unit, "sshd");
  EXPECT_EQ(contents->entries[0].message, "first");
  EXPECT_EQ(contents->entries[0].pid, 42U);
  EXPECT_EQ(contents->entries[1].unit, "kernel");
  EXPECT_FALSE(contents->truncated);
}

TEST(RavenFile, IgnoresTruncatedTail) {
  TempDir temporary;
  const auto path = temporary.path() / "raven-2.log";
  sparv::raven::FileHeader header;
  header.created_usec = 5;
  {
    auto writer = sparv::raven::FileWriter::create(path, header);
    ASSERT_TRUE(writer.has_value());
    ASSERT_TRUE(writer->append(make_entry("a", "complete")).has_value());
  }

  {
    std::ofstream output(path, std::ios::binary | std::ios::app);
    output << "short";
  }
  auto contents = sparv::raven::read_entries(path);
  ASSERT_TRUE(contents.has_value()) << contents.error().describe();
  ASSERT_EQ(contents->entries.size(), 1U);
  EXPECT_TRUE(contents->truncated);
}

TEST(RavenFile, RejectsExistingFileAndForeignData) {
  TempDir temporary;
  const auto path = temporary.path() / "raven-3.log";
  sparv::raven::FileHeader header;
  auto writer = sparv::raven::FileWriter::create(path, header);
  ASSERT_TRUE(writer.has_value());
  EXPECT_FALSE(sparv::raven::FileWriter::create(path, header).has_value());

  const auto foreign = temporary.path() / "foreign.log";
  {
    std::ofstream output(foreign);
    output << "not a journal";
  }
  EXPECT_FALSE(sparv::raven::read_header(foreign).has_value());
  EXPECT_FALSE(sparv::raven::read_entries(foreign).has_value());
}
