#include <gtest/gtest.h>

#include <string>

#include "sparv/device.hpp"

TEST(DevdEvent, ParsesSystemEvent) {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=CREATE cdev=da0");
  ASSERT_TRUE(event.has_value());
  EXPECT_EQ(event->fields.at("system"), "DEVFS");
  EXPECT_EQ(event->fields.at("subsystem"), "CDEV");
  EXPECT_EQ(event->fields.at("cdev"), "da0");
  EXPECT_TRUE(event->attach);
}

TEST(DevdEvent, DestroyIsADetach) {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=DESTROY cdev=da0");
  ASSERT_TRUE(event.has_value());
  EXPECT_FALSE(event->attach);
}

TEST(DevdEvent, IgnoresVendorMessagesAndGarbage) {
  EXPECT_FALSE(sparv::parse_devd_event("+uhid0").has_value());
  EXPECT_FALSE(sparv::parse_devd_event("-uhid0").has_value());
  EXPECT_FALSE(sparv::parse_devd_event("").has_value());
  EXPECT_FALSE(sparv::parse_devd_event("!").has_value());
}

TEST(DevdEvent, HandlesQuotedValues) {
  auto event = sparv::parse_devd_event(
      R"(!system=CAM subsystem=periph type=error device=da0 error="CAM status: Command timeout")");
  ASSERT_TRUE(event.has_value());
  EXPECT_EQ(event->fields.at("error"), "CAM status: Command timeout");
}

TEST(DevdMatch, RequiresEveryPattern) {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=CREATE cdev=da0");
  ASSERT_TRUE(event.has_value());

  EXPECT_TRUE(sparv::devd_event_matches({"system=DEVFS", "cdev=da*"}, *event));
  EXPECT_TRUE(sparv::devd_event_matches({"event=attach"}, *event));
  EXPECT_FALSE(sparv::devd_event_matches({"system=USB"}, *event));
  EXPECT_FALSE(sparv::devd_event_matches({"cdev=ada*"}, *event));
  // An empty pattern list never matches: every event would toggle the unit.
  EXPECT_FALSE(sparv::devd_event_matches({}, *event));
}

TEST(DevdMatch, DetachPseudoField) {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=DESTROY cdev=da0");
  ASSERT_TRUE(event.has_value());
  EXPECT_TRUE(sparv::devd_event_matches({"event=detach"}, *event));
  EXPECT_FALSE(sparv::devd_event_matches({"event=attach"}, *event));
}

TEST(DevdMatch, RejectsMalformedPatterns) {
  auto event = sparv::parse_devd_event("!system=DEVFS");
  ASSERT_TRUE(event.has_value());
  EXPECT_FALSE(sparv::devd_event_matches({"no-equals-sign"}, *event));
  EXPECT_FALSE(sparv::devd_event_matches({"=empty-key"}, *event));
}

TEST(DevdMatch, UsbDetachAndLinkDownAreDetach) {
  for (const char* line : {"!system=USB subsystem=DEVICE type=DETACH device=ugen0.2",
                           "!system=IFNET subsystem=vtnet0 type=LINK_DOWN"}) {
    auto event = sparv::parse_devd_event(line);
    ASSERT_TRUE(event.has_value());
    EXPECT_FALSE(event->attach);
    EXPECT_TRUE(sparv::devd_event_matches({"event=detach"}, *event));
  }
}

TEST(Device, DetachMatchesDespiteCreatePattern) {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=DESTROY cdev=da0");
  ASSERT_TRUE(event.has_value());
  EXPECT_FALSE(sparv::devd_event_matches({"type=CREATE", "cdev=da*"}, *event));
  EXPECT_TRUE(sparv::devd_detach_matches({"type=CREATE", "cdev=da*"}, *event));
  EXPECT_FALSE(sparv::devd_detach_matches({"cdev=ada*"}, *event));
}
