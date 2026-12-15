#include "core/SchemaContext.hpp"
#include "netconf/Notifications.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <sys/socket.h>

using namespace stelleri;

TEST(RouteNotification, SerializesAndParses)
{
    SchemaContext schema(STELLERI_YANG_DIR);

    kernel::RouteEvent event;
    event.type = kernel::RouteEventType::Added;
    event.fib = 10;
    event.family = AF_INET;
    event.destination = kernel::Address{};
    event.destination->family = AF_INET;
    event.destination->prefixLength = 24;
    event.destination->bytes[0] = 203;
    event.destination->bytes[1] = 0;
    event.destination->bytes[2] = 113;
    event.gateway = kernel::Address{};
    event.gateway->family = AF_INET;
    event.gateway->prefixLength = 32;
    event.gateway->bytes[0] = 192;
    event.gateway->bytes[1] = 0;
    event.gateway->bytes[2] = 2;
    event.gateway->bytes[3] = 1;
    event.interface = "em0";
    event.flags = 0x801;

    const auto xml = netconf::routeChangeXml(schema.context(), event);
    ASSERT_TRUE(xml.has_value());
    auto parsed = schema.context().parseOp(*xml,
        libyang::DataFormat::XML,
        libyang::OperationType::NotificationYang);
    ASSERT_TRUE(parsed.tree.has_value());
    EXPECT_EQ(parsed.tree->path(), "/stelleri:route-change");

    const auto json = parsed.tree->printStr(libyang::DataFormat::JSON,
        libyang::PrintFlags::Siblings)
                          .value_or("");
    EXPECT_NE(json.find("203.0.113.0"), std::string::npos);
    EXPECT_NE(json.find("192.0.2.1"), std::string::npos);
    EXPECT_NE(json.find("em0"), std::string::npos);
    EXPECT_NE(json.find("\"added\""), std::string::npos);
}

TEST(RouteNotification, EscapesInterfaceNames)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    kernel::RouteEvent event;
    event.type = kernel::RouteEventType::Deleted;
    event.interface = "a<b&c";
    const auto xml = netconf::routeChangeXml(schema.context(), event);
    ASSERT_TRUE(xml.has_value());
    EXPECT_NE(xml->find("a&lt;b&amp;c"), std::string::npos);
}
