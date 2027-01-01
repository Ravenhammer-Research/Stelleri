#include <gtest/gtest.h>

#include "sparv/text_protocol.hpp"

using namespace sparv::text_protocol;

TEST(TextProtocol, ParsesV1Restart) {
  auto request = parse("SPARVERIUS/1 RESTART source=stellerid user=paige session=7");
  ASSERT_TRUE(request.has_value());
  EXPECT_EQ(request->version, 1);
  EXPECT_EQ(request->verb, "RESTART");
  EXPECT_EQ(request->field("source"), "stellerid");
  EXPECT_EQ(request->field("user"), "paige");
  EXPECT_EQ(request->field("session"), "7");
}

TEST(TextProtocol, ParsesV2RepeatedAndIndexedFields) {
  auto request = parse("SPARVERIUS/2 JAIL_ENSURE source=stellerid name=web "
                       "exec-start.0=/bin/sh exec-start.1=-c path=/srv/jails/web%20root");
  ASSERT_TRUE(request.has_value());
  EXPECT_EQ(request->version, 2);
  EXPECT_EQ(request->verb, "JAIL_ENSURE");
  EXPECT_EQ(request->fields.at("exec-start.0").front(), "/bin/sh");
  EXPECT_EQ(request->field("path"), "/srv/jails/web root");
}

TEST(TextProtocol, RejectsUnknownVersion) {
  auto request = parse("SPARVERIUS/9 RESTART source=stellerid");
  ASSERT_FALSE(request.has_value());
  EXPECT_EQ(request.error().code, sparv::ErrorCode::not_supported);
}

TEST(TextProtocol, RejectsBadFields) {
  EXPECT_FALSE(parse("SPARVERIUS/1 RESTART source").has_value());
  EXPECT_FALSE(parse("SPARVERIUS/1 RESTART Source=stellerid").has_value());
  EXPECT_FALSE(parse("SPARVERIUS/1 RESTART user=%zz").has_value());
  EXPECT_FALSE(parse("SPARVERIUS/1 restart source=stellerid").has_value());
}

TEST(TextProtocol, LooksLikeText) {
  EXPECT_TRUE(looks_like_text(""));
  EXPECT_TRUE(looks_like_text("SPAR"));
  EXPECT_TRUE(looks_like_text("SPARVERIUS/1 RESTART"));
  EXPECT_FALSE(looks_like_text(std::string("\x00\x00\x00\x10", 4)));
  EXPECT_FALSE(looks_like_text("SPARX"));
}

TEST(TextProtocol, RepliesAreSingleLine) {
  EXPECT_EQ(ok_reply("restart accepted"), "OK restart accepted\n");
  EXPECT_EQ(error_reply("unsupported", "unknown verb\ninjected"), "ERR unsupported unknown verb injected\n");
}
