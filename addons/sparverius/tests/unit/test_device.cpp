#include "check.hpp"

#include <string>

#include "sparv/device.hpp"

void test_DevdEvent_ParsesSystemEvent() {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=CREATE cdev=da0");
  REQUIRE_TRUE(event.has_value());
  CHECK_EQ(event->fields.at("system"), "DEVFS");
  CHECK_EQ(event->fields.at("subsystem"), "CDEV");
  CHECK_EQ(event->fields.at("cdev"), "da0");
  CHECK_TRUE(event->attach);
}

void test_DevdEvent_DestroyIsADetach() {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=DESTROY cdev=da0");
  REQUIRE_TRUE(event.has_value());
  CHECK_FALSE(event->attach);
}

void test_DevdEvent_IgnoresVendorMessagesAndGarbage() {
  CHECK_FALSE(sparv::parse_devd_event("+uhid0").has_value());
  CHECK_FALSE(sparv::parse_devd_event("-uhid0").has_value());
  CHECK_FALSE(sparv::parse_devd_event("").has_value());
  CHECK_FALSE(sparv::parse_devd_event("!").has_value());
}

void test_DevdEvent_HandlesQuotedValues() {
  auto event = sparv::parse_devd_event(
      R"(!system=CAM subsystem=periph type=error device=da0 error="CAM status: Command timeout")");
  REQUIRE_TRUE(event.has_value());
  CHECK_EQ(event->fields.at("error"), "CAM status: Command timeout");
}

void test_DevdMatch_RequiresEveryPattern() {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=CREATE cdev=da0");
  REQUIRE_TRUE(event.has_value());

  CHECK_TRUE(sparv::devd_event_matches({"system=DEVFS", "cdev=da*"}, *event));
  CHECK_TRUE(sparv::devd_event_matches({"event=attach"}, *event));
  CHECK_FALSE(sparv::devd_event_matches({"system=USB"}, *event));
  CHECK_FALSE(sparv::devd_event_matches({"cdev=ada*"}, *event));
  // An empty pattern list never matches: every event would toggle the unit.
  CHECK_FALSE(sparv::devd_event_matches({}, *event));
}

void test_DevdMatch_DetachPseudoField() {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=DESTROY cdev=da0");
  REQUIRE_TRUE(event.has_value());
  CHECK_TRUE(sparv::devd_event_matches({"event=detach"}, *event));
  CHECK_FALSE(sparv::devd_event_matches({"event=attach"}, *event));
}

void test_DevdMatch_RejectsMalformedPatterns() {
  auto event = sparv::parse_devd_event("!system=DEVFS");
  REQUIRE_TRUE(event.has_value());
  CHECK_FALSE(sparv::devd_event_matches({"no-equals-sign"}, *event));
  CHECK_FALSE(sparv::devd_event_matches({"=empty-key"}, *event));
}

void test_DevdMatch_UsbDetachAndLinkDownAreDetach() {
  for (const char* line : {"!system=USB subsystem=DEVICE type=DETACH device=ugen0.2",
                           "!system=IFNET subsystem=vtnet0 type=LINK_DOWN"}) {
    auto event = sparv::parse_devd_event(line);
    REQUIRE_TRUE(event.has_value());
    CHECK_FALSE(event->attach);
    CHECK_TRUE(sparv::devd_event_matches({"event=detach"}, *event));
  }
}

void test_Device_DetachMatchesDespiteCreatePattern() {
  auto event = sparv::parse_devd_event("!system=DEVFS subsystem=CDEV type=DESTROY cdev=da0");
  REQUIRE_TRUE(event.has_value());
  CHECK_FALSE(sparv::devd_event_matches({"type=CREATE", "cdev=da*"}, *event));
  CHECK_TRUE(sparv::devd_detach_matches({"type=CREATE", "cdev=da*"}, *event));
  CHECK_FALSE(sparv::devd_detach_matches({"cdev=ada*"}, *event));
}


int main(int argc, char** argv) {
  return sparv_test::run(argc, argv, {
      {"DevdEvent.ParsesSystemEvent", test_DevdEvent_ParsesSystemEvent},
      {"DevdEvent.DestroyIsADetach", test_DevdEvent_DestroyIsADetach},
      {"DevdEvent.IgnoresVendorMessagesAndGarbage", test_DevdEvent_IgnoresVendorMessagesAndGarbage},
      {"DevdEvent.HandlesQuotedValues", test_DevdEvent_HandlesQuotedValues},
      {"DevdMatch.RequiresEveryPattern", test_DevdMatch_RequiresEveryPattern},
      {"DevdMatch.DetachPseudoField", test_DevdMatch_DetachPseudoField},
      {"DevdMatch.RejectsMalformedPatterns", test_DevdMatch_RejectsMalformedPatterns},
      {"DevdMatch.UsbDetachAndLinkDownAreDetach", test_DevdMatch_UsbDetachAndLinkDownAreDetach},
      {"Device.DetachMatchesDespiteCreatePattern", test_Device_DetachMatchesDespiteCreatePattern},
  });
}
