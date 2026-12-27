#include "core/SchemaContext.hpp"
#include "core/YangLibrary.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <algorithm>
#include <string>

using namespace stelleri;

TEST(YangLibrary, DependencyOrder)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const auto order = dependencyOrder(schema.context(),
        {"ietf-ipv4-unicast-routing", "ietf-routing", "ietf-interfaces", "ietf-ip"});
    ASSERT_TRUE(order.has_value());
    ASSERT_EQ(order->size(), 4u);

    auto indexOf = [&order](const std::string& name) {
        return std::find(order->begin(), order->end(), name) - order->begin();
    };
    EXPECT_LT(indexOf("ietf-interfaces"), indexOf("ietf-routing"));
    EXPECT_LT(indexOf("ietf-interfaces"), indexOf("ietf-ip"));
    EXPECT_LT(indexOf("ietf-routing"), indexOf("ietf-ipv4-unicast-routing"));
}

TEST(YangLibrary, GeneratesSupportedDatastores)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto yangLibrary = generateYangLibrary(schema.context());
    ASSERT_TRUE(yangLibrary.has_value());

    for (const char* datastore : {"running", "candidate", "startup", "operational"}) {
        const std::string path = std::string("/ietf-yang-library:yang-library/datastore[name='ietf-datastores:")
            + datastore + "']";
        EXPECT_TRUE(yangLibrary->findPath(path).has_value()) << datastore;
    }
    EXPECT_TRUE(yangLibrary->findPath("/ietf-yang-library:yang-library/content-id").has_value());
}
