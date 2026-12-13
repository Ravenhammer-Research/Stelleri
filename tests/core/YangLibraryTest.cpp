#include "core/SchemaContext.hpp"
#include "core/YangLibrary.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <string>

using namespace netrepo;

TEST(YangLibrary, GeneratesSupportedDatastores)
{
    SchemaContext schema(NETREPO_YANG_DIR);
    auto yangLibrary = generateYangLibrary(schema.context());
    ASSERT_TRUE(yangLibrary.has_value());

    for (const char* datastore : {"running", "candidate", "startup", "operational"}) {
        const std::string path = std::string("/ietf-yang-library:yang-library/datastore[name='ietf-datastores:")
            + datastore + "']";
        EXPECT_TRUE(yangLibrary->findPath(path).has_value()) << datastore;
    }
    EXPECT_TRUE(yangLibrary->findPath("/ietf-yang-library:yang-library/content-id").has_value());
}
