#include "core/SchemaContext.hpp"
#include "netconf/NotificationLog.hpp"
#include "netconf/Notifications.hpp"

#include <gtest/gtest.h>

#include <ctime>
#include <format>
#include <string>

using namespace stelleri;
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
    SchemaContext schema(STELLERI_YANG_DIR);
    auto first = sessionStart(schema.context(), "alice", 1, "127.0.0.1");
    auto second = sessionStart(schema.context(), "bob", 2, "127.0.0.1");
    auto third = sessionStart(schema.context(), "carol", 3, "127.0.0.1");
    ASSERT_TRUE(first.has_value() && second.has_value() && third.has_value());

    NotificationLog log(2);
    log.record(100, *first);
    log.record(200, *second);
    log.record(300, *third);
    EXPECT_EQ(log.size(), 2u);
    ASSERT_TRUE(log.agedTime().has_value());
    EXPECT_EQ(*log.agedTime(), 200);

    auto entries = log.replay(150, std::nullopt);
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].timestamp, 200);
    EXPECT_EQ(entries[0].tree.path(), "/ietf-netconf-notifications:netconf-session-start");
    const auto json = entries[0].tree.printStr(libyang::DataFormat::JSON,
                                          libyang::PrintFlags::Siblings)
                          .value_or(std::string{});
    EXPECT_NE(json.find("bob"), std::string::npos);
    EXPECT_EQ(entries[1].timestamp, 300);

    auto bounded = log.replay(0, 250);
    ASSERT_EQ(bounded.size(), 1u);
    EXPECT_EQ(bounded[0].timestamp, 200);
}
