#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/RoutingPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <string>

using namespace stelleri;

TEST(RoutingOperational, AddsStandardRibs)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    RoutingPlugin plugin;

    std::optional<libyang::DataNode> root;
    auto res = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_TRUE(root.has_value());

    auto rib = root->findPath(
        "/ietf-routing:routing/ribs/rib[name='fib0-ipv4']");
    ASSERT_TRUE(rib.has_value());
    EXPECT_EQ(yang::value(*rib, "address-family", "ietf-routing"),
        "ietf-routing:ipv4");
    EXPECT_EQ(yang::value(*rib, "fib", "stelleri-routing"), "0");
    auto routes = rib->findPath("ietf-routing:routes");
    ASSERT_TRUE(routes.has_value());
    EXPECT_TRUE(routes->child().has_value());
    // The deleted local container must not come back.
    EXPECT_FALSE(root->findPath("/stelleri:kernel-routes").has_value());
}

TEST(RoutingOperational, ReportsMultipathAndLookupAlgorithms)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    RoutingPlugin plugin;

    std::optional<libyang::DataNode> root;
    auto res = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_TRUE(root.has_value());

    auto routing = root->findPath("/ietf-routing:routing");
    ASSERT_TRUE(routing.has_value());
    const auto multipath = yang::value(*routing, "multipath-state",
        "stelleri-routing");
    ASSERT_TRUE(multipath.has_value());
    EXPECT_TRUE(*multipath == "true" || *multipath == "false");

    // A kernel without FIB_ALGO has no algo sysctls and the leaves are
    // omitted; when present, the current algorithm is one of the
    // available ones, per FIB and family.
    for (const char* ribName : {"fib0-ipv4", "fib0-ipv6"}) {
        auto rib = root->findPath(
            std::string("/ietf-routing:routing/ribs/rib[name='")
            + ribName + "']");
        ASSERT_TRUE(rib.has_value()) << ribName;
        const auto current = yang::value(*rib,
            "current-lookup-algorithm", "stelleri-routing");
        if (!current) {
            continue;
        }
        EXPECT_FALSE(current->empty());
        bool listed = false;
        for (auto node : rib->immediateChildren()) {
            if (node.schema().name()
                    == "available-lookup-algorithms"
                && node.isTerm()
                && node.asTerm().valueStr() == *current) {
                listed = true;
            }
        }
        EXPECT_TRUE(listed) << ribName << " current " << *current;
    }
}

TEST(RoutingApply, RejectsUnavailableLookupAlgorithm)
{
    // bsearch is IPv4-only; fixing it on the IPv6 RIB must fail
    // validation before anything is written to the kernel.
    SchemaContext schema(STELLERI_YANG_DIR);
    RoutingPlugin plugin;
    std::optional<libyang::DataNode> candidate = schema.context().newPath(
        "/ietf-routing:routing/ribs/rib[name='fib0-ipv6']"
        "/stelleri-routing:lookup-algorithm",
        "bsearch");
    // Walk to the top-level node, as apply() receives whole trees.
    while (candidate->parent()) {
        candidate = candidate->parent();
    }
    auto res = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(res.has_value());
    EXPECT_NE(res.error().message.find("lookup-algorithm"),
        std::string::npos)
        << res.error().message;
}

TEST(RoutingApply, RejectsLookupAlgorithmOnUserRib)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    RoutingPlugin plugin;
    std::optional<libyang::DataNode> candidate = schema.context().newPath(
        "/ietf-routing:routing/ribs/rib[name='mine']"
        "/stelleri-routing:lookup-algorithm",
        "radix");
    // Walk to the top-level node, as apply() receives whole trees.
    while (candidate->parent()) {
        candidate = candidate->parent();
    }
    auto res = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(res.has_value());
    EXPECT_NE(res.error().message.find("system RIBs"),
        std::string::npos)
        << res.error().message;
}
