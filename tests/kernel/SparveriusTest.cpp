#include "kernel/Sparverius.hpp"

#include <gtest/gtest.h>

using namespace stelleri::kernel;

TEST(SparveriusIpc, EncodeRequestPercentEncodesValues)
{
    SparveriusRequest request;
    request.verb = "JAIL_ENSURE";
    request.fields = {{"name", "web"},
        {"path", "/srv/jails/web"},
        {"exec-start.0", "/bin/sh"},
        {"exec-start.1", "-c"},
        {"exec-start.2", "echo hi; rm -rf /"}};
    auto line = encodeSparveriusRequest(request);
    ASSERT_TRUE(line.has_value()) << line.error().message;
    EXPECT_EQ(*line,
        "SPARVERIUS/2 JAIL_ENSURE source=stellerid name=web "
        "path=/srv/jails/web exec-start.0=/bin/sh exec-start.1=-c "
        "exec-start.2=echo%20hi%3B%20rm%20-rf%20/\n");
}

TEST(SparveriusIpc, EncodeRejectsBadVerbAndKey)
{
    SparveriusRequest badVerb;
    badVerb.verb = "jail ensure";
    EXPECT_FALSE(encodeSparveriusRequest(badVerb).has_value());
    SparveriusRequest badKey;
    badKey.verb = "JAIL_ENSURE";
    badKey.fields = {{"name injected=1", "web"}};
    EXPECT_FALSE(encodeSparveriusRequest(badKey).has_value());
}

TEST(SparveriusIpc, ParseOkAndStatusFields)
{
    auto bare = parseSparveriusReply("OK\n");
    ASSERT_TRUE(bare.has_value()) << bare.error().message;
    EXPECT_TRUE(bare->fields.empty());

    auto status = parseSparveriusReply(
        "OK supervisor=running pid=4242\n"
        "FIELD console-device=/dev/nmdm0B error=\n"
        "FIELD dataset.0.name=tank/jails/web dataset.0.present=true\n"
        "END\n");
    ASSERT_TRUE(status.has_value()) << status.error().message;
    EXPECT_EQ(status->field("supervisor"), "running");
    EXPECT_EQ(status->field("pid"), "4242");
    EXPECT_EQ(status->field("console-device"), "/dev/nmdm0B");
    EXPECT_EQ(status->field("dataset.0.name"), "tank/jails/web");
}

TEST(SparveriusIpc, ParseErrAndMalformed)
{
    auto refused = parseSparveriusReply(
        "ERR unsupported unknown verb JAIL_ENSURE\n");
    ASSERT_FALSE(refused.has_value());
    EXPECT_NE(refused.error().message.find("unsupported"),
        std::string::npos);
    EXPECT_FALSE(parseSparveriusReply("").has_value());
    EXPECT_FALSE(parseSparveriusReply("HELLO\n").has_value());
    EXPECT_FALSE(parseSparveriusReply("OK supervisor=%zz\n").has_value());
    EXPECT_FALSE(
        parseSparveriusReply("OK\nEND\nextra\n").has_value());
}

TEST(SparveriusIpc, ValueRoundTrip)
{
    const std::string value = "a b;c=d%e/f@g.h_i-j";
    auto decoded = sparveriusDecodeValue(sparveriusEncodeValue(value));
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(*decoded, value);
    EXPECT_FALSE(sparveriusDecodeValue("%2").has_value());
}
