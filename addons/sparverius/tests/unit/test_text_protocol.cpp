#include "check.hpp"

#include "sparv/text_protocol.hpp"

using namespace sparv::text_protocol;

void test_TextProtocol_ParsesV1Restart() {
  auto request = parse("SPARVERIUS/1 RESTART source=stellerid user=paige session=7");
  REQUIRE_TRUE(request.has_value());
  CHECK_EQ(request->version, 1);
  CHECK_EQ(request->verb, "RESTART");
  CHECK_EQ(request->field("source"), "stellerid");
  CHECK_EQ(request->field("user"), "paige");
  CHECK_EQ(request->field("session"), "7");
}

void test_TextProtocol_ParsesV2RepeatedAndIndexedFields() {
  auto request = parse("SPARVERIUS/2 JAIL_ENSURE source=stellerid name=web "
                       "exec-start.0=/bin/sh exec-start.1=-c path=/srv/jails/web%20root");
  REQUIRE_TRUE(request.has_value());
  CHECK_EQ(request->version, 2);
  CHECK_EQ(request->verb, "JAIL_ENSURE");
  CHECK_EQ(request->fields.at("exec-start.0").front(), "/bin/sh");
  CHECK_EQ(request->field("path"), "/srv/jails/web root");
}

void test_TextProtocol_RejectsUnknownVersion() {
  auto request = parse("SPARVERIUS/9 RESTART source=stellerid");
  REQUIRE_FALSE(request.has_value());
  CHECK_EQ(request.error().code, sparv::ErrorCode::not_supported);
}

void test_TextProtocol_RejectsBadFields() {
  CHECK_FALSE(parse("SPARVERIUS/1 RESTART source").has_value());
  CHECK_FALSE(parse("SPARVERIUS/1 RESTART Source=stellerid").has_value());
  CHECK_FALSE(parse("SPARVERIUS/1 RESTART user=%zz").has_value());
  CHECK_FALSE(parse("SPARVERIUS/1 restart source=stellerid").has_value());
}

void test_TextProtocol_LooksLikeText() {
  CHECK_TRUE(looks_like_text(""));
  CHECK_TRUE(looks_like_text("SPAR"));
  CHECK_TRUE(looks_like_text("SPARVERIUS/1 RESTART"));
  CHECK_FALSE(looks_like_text(std::string("\x00\x00\x00\x10", 4)));
  CHECK_FALSE(looks_like_text("SPARX"));
}

void test_TextProtocol_RepliesAreSingleLine() {
  CHECK_EQ(ok_reply("restart accepted"), "OK restart accepted\n");
  CHECK_EQ(error_reply("unsupported", "unknown verb\ninjected"), "ERR unsupported unknown verb injected\n");
}


int main(int argc, char** argv) {
  return sparv_test::run(argc, argv, {
      {"TextProtocol.ParsesV1Restart", test_TextProtocol_ParsesV1Restart},
      {"TextProtocol.ParsesV2RepeatedAndIndexedFields",
       test_TextProtocol_ParsesV2RepeatedAndIndexedFields},
      {"TextProtocol.RejectsUnknownVersion", test_TextProtocol_RejectsUnknownVersion},
      {"TextProtocol.RejectsBadFields", test_TextProtocol_RejectsBadFields},
      {"TextProtocol.LooksLikeText", test_TextProtocol_LooksLikeText},
      {"TextProtocol.RepliesAreSingleLine", test_TextProtocol_RepliesAreSingleLine},
  });
}
