#include <gtest/gtest.h>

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

TEST(Value, StoresAndFindsTypes) {
  sparv::Value value;
  value.set("name", "demo").set("count", 3).set("enabled", true);
  ASSERT_TRUE(value.is_object());
  ASSERT_NE(value.find("name"), nullptr);
  EXPECT_EQ(*value.find("name"), sparv::Value("demo"));
  EXPECT_EQ(*value.find("count"), sparv::Value(3));
  EXPECT_EQ(*value.find("enabled"), sparv::Value(true));
  EXPECT_EQ(value.find("missing"), nullptr);
}

TEST(Value, NullBecomesContainerOnFirstUse) {
  sparv::Value array;
  array.push(1).push("two");
  EXPECT_TRUE(array.is_array());
  ASSERT_EQ(array.get_array()->size(), 2U);
}

TEST(Ipc, RequestRoundtrips) {
  const auto request = sample_request();
  auto payload = sparv::ipc::encode(request);
  ASSERT_TRUE(payload.has_value()) << payload.error().describe();

  auto decoded = sparv::ipc::decode_request(*payload);
  ASSERT_TRUE(decoded.has_value()) << decoded.error().describe();
  EXPECT_EQ(decoded->id, 42U);
  EXPECT_EQ(decoded->method, "start-unit");
  ASSERT_NE(decoded->params.find("name"), nullptr);
  EXPECT_EQ(*decoded->params.find("name")->get_string(), "demo.service");
  ASSERT_NE(decoded->params.find("force"), nullptr);
  EXPECT_TRUE(*decoded->params.find("force")->get_if<bool>());
  ASSERT_NE(decoded->params.find("negative"), nullptr);
  EXPECT_EQ(*decoded->params.find("negative")->get_if<std::int64_t>(), -7);
}

TEST(Ipc, ResponseRoundtripsSuccess) {
  sparv::ipc::Response response;
  response.id = 7;
  response.ok = true;
  response.result.set("started", sparv::Value::Array{}).set("pid", 1234);
  (*response.result.find("started")).push("a.service");

  auto payload = sparv::ipc::encode(response);
  ASSERT_TRUE(payload.has_value()) << payload.error().describe();
  auto decoded = sparv::ipc::decode_response(*payload);
  ASSERT_TRUE(decoded.has_value()) << decoded.error().describe();
  EXPECT_EQ(decoded->id, 7U);
  EXPECT_TRUE(decoded->ok);
  ASSERT_NE(decoded->result.find("pid"), nullptr);
  EXPECT_EQ(*decoded->result.find("pid")->get_if<std::int64_t>(), 1234);
}

TEST(Ipc, ResponseRoundtripsError) {
  sparv::ipc::Response response;
  response.id = 8;
  response.ok = false;
  response.error_code = "not_found";
  response.error_message = "unit 'x.service' not found";

  auto payload = sparv::ipc::encode(response);
  ASSERT_TRUE(payload.has_value()) << payload.error().describe();
  auto decoded = sparv::ipc::decode_response(*payload);
  ASSERT_TRUE(decoded.has_value()) << decoded.error().describe();
  EXPECT_FALSE(decoded->ok);
  EXPECT_EQ(decoded->error_code, "not_found");
  EXPECT_EQ(decoded->error_message, "unit 'x.service' not found");
}

TEST(Ipc, RejectsTruncatedPayload) {
  auto payload = sparv::ipc::encode(sample_request());
  ASSERT_TRUE(payload.has_value());
  const std::string truncated = payload->substr(0, payload->size() - 1);
  EXPECT_FALSE(sparv::ipc::decode_request(truncated).has_value());
}

TEST(Ipc, RejectsTrailingBytes) {
  auto payload = sparv::ipc::encode(sample_request());
  ASSERT_TRUE(payload.has_value());
  std::string extended = *payload;
  extended.push_back('\0');
  EXPECT_FALSE(sparv::ipc::decode_request(extended).has_value());
}

TEST(Ipc, FramesAreLengthPrefixed) {
  auto payload = sparv::ipc::encode(sample_request());
  ASSERT_TRUE(payload.has_value());
  auto framed = sparv::ipc::frame(*payload);
  ASSERT_TRUE(framed.has_value()) << framed.error().describe();

  std::string buffer = *framed;
  auto extracted = sparv::ipc::extract_frame(buffer);
  ASSERT_TRUE(extracted.has_value()) << extracted.error().describe();
  ASSERT_TRUE(extracted->has_value());
  EXPECT_EQ(**extracted, *payload);
  EXPECT_TRUE(buffer.empty());
}

TEST(Ipc, IncompleteFrameReturnsNullopt) {
  auto payload = sparv::ipc::encode(sample_request());
  ASSERT_TRUE(payload.has_value());
  auto framed = sparv::ipc::frame(*payload);
  ASSERT_TRUE(framed.has_value());

  std::string buffer = framed->substr(0, framed->size() - 1);
  auto extracted = sparv::ipc::extract_frame(buffer);
  ASSERT_TRUE(extracted.has_value()) << extracted.error().describe();
  EXPECT_FALSE(extracted->has_value());
}

TEST(Ipc, RejectsOversizedLengthPrefix) {
  std::string buffer;
  buffer.push_back(static_cast<char>(0x7f));
  buffer.push_back(static_cast<char>(0xff));
  buffer.push_back(static_cast<char>(0xff));
  buffer.push_back(static_cast<char>(0xff));
  auto extracted = sparv::ipc::extract_frame(buffer);
  ASSERT_FALSE(extracted.has_value());
  EXPECT_EQ(extracted.error().code, sparv::ErrorCode::protocol_error);
}

TEST(Ipc, ReadsFromASocket) {
  int sockets[2] = {-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);

  auto payload = sparv::ipc::encode(sample_request());
  ASSERT_TRUE(payload.has_value());
  ASSERT_TRUE(sparv::ipc::write_frame(sockets[0], *payload).has_value());

  std::string buffer;
  auto received = sparv::ipc::read_frame(sockets[1], buffer, std::chrono::seconds(1));
  ASSERT_TRUE(received.has_value()) << received.error().describe();
  EXPECT_EQ(*received, *payload);

  ::close(sockets[0]);
  ::close(sockets[1]);
}
