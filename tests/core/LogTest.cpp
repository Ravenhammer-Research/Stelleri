#include "core/Log.hpp"

#include <gtest/gtest.h>

#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>

using namespace stelleri;

namespace {

  // Console records land on stdout (debug/info) and stderr
  // (warning/error), so a test can capture both streams.
  struct Captured {
    std::string out;
    std::string err;
  };

  template <typename Fn>
  Captured capture(Fn&& fn)
  {
    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    fn();
    return {testing::internal::GetCapturedStdout(),
      testing::internal::GetCapturedStderr()};
  }

} // namespace

TEST(Log, LevelNamesAndParsing)
{
  EXPECT_EQ(toString(LogLevel::Debug), "debug");
  EXPECT_EQ(toString(LogLevel::Info), "info");
  EXPECT_EQ(toString(LogLevel::Warning), "warning");
  EXPECT_EQ(toString(LogLevel::Error), "error");

  EXPECT_EQ(logLevelFromString("debug"), LogLevel::Debug);
  EXPECT_EQ(logLevelFromString("info"), LogLevel::Info);
  EXPECT_EQ(logLevelFromString("warning"), LogLevel::Warning);
  EXPECT_EQ(logLevelFromString("warn"), LogLevel::Warning);
  EXPECT_EQ(logLevelFromString("error"), LogLevel::Error);
  EXPECT_EQ(logLevelFromString("verbose"), std::nullopt);
  EXPECT_EQ(logLevelFromString(""), std::nullopt);
}

TEST(Log, EnvFlagSpellings)
{
  for (const char* value : {"1", "true", "TRUE", "yes", "on"}) {
    EXPECT_TRUE(envFlagEnabled(std::string_view(value))) << value;
  }
  for (const char* value : {"", "0", "false", "no", "off", "2"}) {
    EXPECT_FALSE(envFlagEnabled(std::string_view(value))) << value;
  }
  EXPECT_FALSE(envFlagEnabled(std::nullopt));
}

TEST(Log, ConsoleSinkSplitsStdoutAndStderr)
{
  Logger logger(LogLevel::Debug);
  EXPECT_EQ(logger.sink(), LogSink::Console);
  const auto captured = capture([&] {
    logger.debug("starting");
    logger.info("loaded 3 YANG modules");
    logger.warning("endpoint did not resolve");
    logger.error("datastore maintenance failed");
  });
  EXPECT_EQ(captured.out,
    "stellerid: debug: starting\n"
    "stellerid: loaded 3 YANG modules\n");
  EXPECT_EQ(captured.err,
    "stellerid: warning: endpoint did not resolve\n"
    "stellerid: error: datastore maintenance failed\n");
}

TEST(Log, MinimumLevelFilters)
{
  Logger logger(LogLevel::Warning);
  EXPECT_EQ(logger.level(), LogLevel::Warning);
  const auto captured = capture([&] {
    logger.debug("dropped");
    logger.info("dropped");
    logger.warning("kept");
  });
  EXPECT_TRUE(captured.out.empty());
  EXPECT_EQ(captured.err, "stellerid: warning: kept\n");

  logger.setLevel(LogLevel::Error);
  const auto after = capture([&] { logger.warning("now dropped"); });
  EXPECT_TRUE(after.out.empty());
  EXPECT_TRUE(after.err.empty());
}

TEST(Log, MultilineMessageIsOneRecordPerLine)
{
  Logger logger;
  const auto captured = capture([&] {
    logger.error("first line\nsecond line\n");
  });
  EXPECT_EQ(captured.err,
    "stellerid: error: first line\n"
    "stellerid: error: second line\n");
}

TEST(Log, MessageIsNotAFormatString)
{
  Logger logger;
  const auto captured = capture([&] {
    logger.warning("100% %s %n done");
  });
  EXPECT_EQ(captured.err, "stellerid: warning: 100% %s %n done\n");
}

TEST(Log, SyslogSinkLeavesConsoleAlone)
{
  Logger logger(LogLevel::Debug);
  logger.useSyslog("stellerid-test");
  EXPECT_EQ(logger.sink(), LogSink::Syslog);
  const auto captured = capture([&] {
    logger.info("to syslog, not the console");
    logger.error("also syslog");
  });
  EXPECT_TRUE(captured.out.empty());
  EXPECT_TRUE(captured.err.empty());

  logger.useConsole();
  EXPECT_EQ(logger.sink(), LogSink::Console);
  const auto console = capture([&] { logger.info("back on console"); });
  EXPECT_EQ(console.out, "stellerid: back on console\n");
}

TEST(Log, DefaultLoggerIsConsoleUntilConfigured)
{
  // Tests never configure the default logger, so library
  // warnings stay on stderr instead of vanishing into syslog.
  // (Other tests in this binary do not switch it either.)
  EXPECT_EQ(defaultLogger().sink(), LogSink::Console);
  const auto captured = capture([] { logWarning("default logger"); });
  EXPECT_EQ(captured.err, "stellerid: warning: default logger\n");
}

TEST(Log, DebugEnvironmentRequestsConsole)
{
  // setenv is process-wide; restore whatever was there.
  const char* before = std::getenv("STELLERI_DEBUG");
  const std::optional<std::string> saved =
    before ? std::optional<std::string>(before) : std::nullopt;

  ASSERT_EQ(::setenv("STELLERI_DEBUG", "1", 1), 0);
  EXPECT_TRUE(consoleLoggingFromEnvironment());
  ASSERT_EQ(::setenv("STELLERI_DEBUG", "0", 1), 0);
  EXPECT_FALSE(consoleLoggingFromEnvironment());
  ASSERT_EQ(::unsetenv("STELLERI_DEBUG"), 0);
  EXPECT_FALSE(consoleLoggingFromEnvironment());

  if (saved) {
    ASSERT_EQ(::setenv("STELLERI_DEBUG", saved->c_str(), 1), 0);
  }
}
