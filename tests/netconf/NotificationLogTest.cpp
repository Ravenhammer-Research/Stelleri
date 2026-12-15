#include "netconf/NotificationLog.hpp"

#include <gtest/gtest.h>

#include <ctime>

using namespace stelleri::netconf;

TEST(DateTime, ParsesUtc) {
    auto value = parseDateTime("2026-12-13T12:34:56Z");
    ASSERT_TRUE(value.has_value());
    std::tm tm{};
    ::gmtime_r(&*value, &tm);
    EXPECT_EQ(tm.tm_year + 1900, 2026);
    EXPECT_EQ(tm.tm_mon + 1, 12);
    EXPECT_EQ(tm.tm_mday, 13);
    EXPECT_EQ(tm.tm_hour, 12);
    EXPECT_EQ(tm.tm_min, 34);
    EXPECT_EQ(tm.tm_sec, 56);
}

TEST(DateTime, OffsetEqualsUtc) {
    auto utc = parseDateTime("2026-12-13T12:00:00Z");
    auto offset = parseDateTime("2026-12-13T14:00:00+02:00");
    ASSERT_TRUE(utc.has_value());
    ASSERT_TRUE(offset.has_value());
    EXPECT_EQ(*utc, *offset);
}

TEST(DateTime, RejectsInvalid) {
    EXPECT_FALSE(parseDateTime("nope").has_value());
    EXPECT_FALSE(parseDateTime("2026-13-01T00:00:00Z").has_value());
    EXPECT_FALSE(parseDateTime("2026-01-01T00:00:00X").has_value());
}

TEST(DateTime, FormatsEpoch) {
    EXPECT_EQ(formatDateTime(0), "1970-01-01T00:00:00Z");
    auto parsed = parseDateTime(formatDateTime(1700000000));
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(*parsed, 1700000000);
}

TEST(NotificationLog, ReplaysRangeAndEvicts) {
    NotificationLog log(2);
    log.record(100, "a");
    log.record(200, "b");
    log.record(300, "c");
    EXPECT_EQ(log.size(), 2u);

    auto entries = log.replay(150, std::nullopt);
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].xml, "b");
    EXPECT_EQ(entries[1].xml, "c");

    auto bounded = log.replay(0, 250);
    ASSERT_EQ(bounded.size(), 1u);
    EXPECT_EQ(bounded[0].xml, "b");
}
