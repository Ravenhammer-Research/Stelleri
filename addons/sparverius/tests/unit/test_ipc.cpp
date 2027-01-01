#include "check.hpp"

#include <chrono>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

#include "sparv/ipc.hpp"
#include "sparv/value.hpp"

namespace {

sparv::ipc::Request sample_request() {
  sparv::ipc::Request request;
  request.id = 42;
  request.method = "start-unit";
  request.params.set("name", "demo.service").set("force", true).set("attempt", 3);
  request.params.set("negative", -7);
  return request;
}

} // namespace

void test_Value_StoresAndFindsTypes() {
  sparv::Value value;
  value.set("name", "demo").set("count", 3).set("enabled", true);
  REQUIRE_TRUE(value.is_object());
  REQUIRE_NE(value.find("name"), nullptr);
  CHECK_EQ(*value.find("name"), sparv::Value("demo"));
  CHECK_EQ(*value.find("count"), sparv::Value(3));
  CHECK_EQ(*value.find("enabled"), sparv::Value(true));
  CHECK_EQ(value.find("missing"), nullptr);
}

void test_Value_NullBecomesContainerOnFirstUse() {
  sparv::Value array;
  array.push(1).push("two");
  CHECK_TRUE(array.is_array());
  REQUIRE_EQ(array.get_array()->size(), 2U);
}

void test_Ipc_RequestRoundtrips() {
  const auto request = sample_request();
  auto payload = sparv::ipc::encode(request);
  REQUIRE_TRUE(payload.has_value()) << payload.error().describe();

  auto decoded = sparv::ipc::decode_request(*payload);
  REQUIRE_TRUE(decoded.has_value()) << decoded.error().describe();
  CHECK_EQ(decoded->id, 42U);
  CHECK_EQ(decoded->method, "start-unit");
  REQUIRE_NE(decoded->params.find("name"), nullptr);
  CHECK_EQ(*decoded->params.find("name")->get_string(), "demo.service");
  REQUIRE_NE(decoded->params.find("force"), nullptr);
  CHECK_TRUE(*decoded->params.find("force")->get_if<bool>());
  REQUIRE_NE(decoded->params.find("negative"), nullptr);
  CHECK_EQ(*decoded->params.find("negative")->get_if<std::int64_t>(), -7);
}

void test_Ipc_ResponseRoundtripsSuccess() {
  sparv::ipc::Response response;
  response.id = 7;
  response.ok = true;
  response.result.set("started", sparv::Value::Array{}).set("pid", 1234);
  (*response.result.find("started")).push("a.service");

  auto payload = sparv::ipc::encode(response);
  REQUIRE_TRUE(payload.has_value()) << payload.error().describe();
  auto decoded = sparv::ipc::decode_response(*payload);
  REQUIRE_TRUE(decoded.has_value()) << decoded.error().describe();
  CHECK_EQ(decoded->id, 7U);
  CHECK_TRUE(decoded->ok);
  REQUIRE_NE(decoded->result.find("pid"), nullptr);
  CHECK_EQ(*decoded->result.find("pid")->get_if<std::int64_t>(), 1234);
}

void test_Ipc_ResponseRoundtripsError() {
  sparv::ipc::Response response;
  response.id = 8;
  response.ok = false;
  response.error_code = "not_found";
  response.error_message = "unit 'x.service' not found";

  auto payload = sparv::ipc::encode(response);
  REQUIRE_TRUE(payload.has_value()) << payload.error().describe();
  auto decoded = sparv::ipc::decode_response(*payload);
  REQUIRE_TRUE(decoded.has_value()) << decoded.error().describe();
  CHECK_FALSE(decoded->ok);
  CHECK_EQ(decoded->error_code, "not_found");
  CHECK_EQ(decoded->error_message, "unit 'x.service' not found");
}

void test_Ipc_RejectsTruncatedPayload() {
  auto payload = sparv::ipc::encode(sample_request());
  REQUIRE_TRUE(payload.has_value());
  const std::string truncated = payload->substr(0, payload->size() - 1);
  CHECK_FALSE(sparv::ipc::decode_request(truncated).has_value());
}

void test_Ipc_RejectsTrailingBytes() {
  auto payload = sparv::ipc::encode(sample_request());
  REQUIRE_TRUE(payload.has_value());
  std::string extended = *payload;
  extended.push_back('\0');
  CHECK_FALSE(sparv::ipc::decode_request(extended).has_value());
}

void test_Ipc_FramesAreLengthPrefixed() {
  auto payload = sparv::ipc::encode(sample_request());
  REQUIRE_TRUE(payload.has_value());
  auto framed = sparv::ipc::frame(*payload);
  REQUIRE_TRUE(framed.has_value()) << framed.error().describe();

  std::string buffer = *framed;
  auto extracted = sparv::ipc::extract_frame(buffer);
  REQUIRE_TRUE(extracted.has_value()) << extracted.error().describe();
  REQUIRE_TRUE(extracted->has_value());
  CHECK_EQ(**extracted, *payload);
  CHECK_TRUE(buffer.empty());
}

void test_Ipc_IncompleteFrameReturnsNullopt() {
  auto payload = sparv::ipc::encode(sample_request());
  REQUIRE_TRUE(payload.has_value());
  auto framed = sparv::ipc::frame(*payload);
  REQUIRE_TRUE(framed.has_value());

  std::string buffer = framed->substr(0, framed->size() - 1);
  auto extracted = sparv::ipc::extract_frame(buffer);
  REQUIRE_TRUE(extracted.has_value()) << extracted.error().describe();
  CHECK_FALSE(extracted->has_value());
}

void test_Ipc_RejectsOversizedLengthPrefix() {
  std::string buffer;
  buffer.push_back(static_cast<char>(0x7f));
  buffer.push_back(static_cast<char>(0xff));
  buffer.push_back(static_cast<char>(0xff));
  buffer.push_back(static_cast<char>(0xff));
  auto extracted = sparv::ipc::extract_frame(buffer);
  REQUIRE_FALSE(extracted.has_value());
  CHECK_EQ(extracted.error().code, sparv::ErrorCode::protocol_error);
}

void test_Ipc_ReadsFromASocket() {
  int sockets[2] = {-1, -1};
  REQUIRE_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);

  auto payload = sparv::ipc::encode(sample_request());
  REQUIRE_TRUE(payload.has_value());
  REQUIRE_TRUE(sparv::ipc::write_frame(sockets[0], *payload).has_value());

  std::string buffer;
  auto received = sparv::ipc::read_frame(sockets[1], buffer, std::chrono::seconds(1));
  REQUIRE_TRUE(received.has_value()) << received.error().describe();
  CHECK_EQ(*received, *payload);

  ::close(sockets[0]);
  ::close(sockets[1]);
}


int main(int argc, char** argv) {
  return sparv_test::run(argc, argv, {
      {"Value.StoresAndFindsTypes", test_Value_StoresAndFindsTypes},
      {"Value.NullBecomesContainerOnFirstUse", test_Value_NullBecomesContainerOnFirstUse},
      {"Ipc.RequestRoundtrips", test_Ipc_RequestRoundtrips},
      {"Ipc.ResponseRoundtripsSuccess", test_Ipc_ResponseRoundtripsSuccess},
      {"Ipc.ResponseRoundtripsError", test_Ipc_ResponseRoundtripsError},
      {"Ipc.RejectsTruncatedPayload", test_Ipc_RejectsTruncatedPayload},
      {"Ipc.RejectsTrailingBytes", test_Ipc_RejectsTrailingBytes},
      {"Ipc.FramesAreLengthPrefixed", test_Ipc_FramesAreLengthPrefixed},
      {"Ipc.IncompleteFrameReturnsNullopt", test_Ipc_IncompleteFrameReturnsNullopt},
      {"Ipc.RejectsOversizedLengthPrefix", test_Ipc_RejectsOversizedLengthPrefix},
      {"Ipc.ReadsFromASocket", test_Ipc_ReadsFromASocket},
  });
}
