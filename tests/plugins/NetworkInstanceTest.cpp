#include "core/SchemaContext.hpp"
#include "plugins/NetworkInstance.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

using namespace stelleri;

TEST(NetworkInstance, FibMapping)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto data = R"({
      "ietf-network-instance:network-instances": {
        "network-instance": [
          {
            "name": "red",
            "enabled": true,
            "stelleri:fib-root": {},
            "stelleri:fib": 10
          },
          {
            "name": "blue",
            "enabled": true,
            "stelleri:fib-root": {}
          }
        ]
      }
    })";

    auto tree = schema.context().parseData(std::string(data),
        libyang::DataFormat::JSON,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
    ASSERT_TRUE(tree.has_value());

    const auto map = networkInstanceFibs(tree);
    ASSERT_EQ(map.size(), 2u);
    EXPECT_EQ(map.at("red"), 10u);
    EXPECT_EQ(map.at("blue"), 0u);
}
