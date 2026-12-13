#include "core/SchemaContext.hpp"
#include "kernel/Ipfw.hpp"
#include "plugins/FirewallPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>

using namespace netrepo;

namespace {

bool privileged()
{
    return std::getenv("NETREPO_PRIVILEGED_TESTS") && ::geteuid() == 0;
}

} // namespace

TEST(PrivilegedFirewall, AppliesAclExample)
{
    if (!privileged()) {
        GTEST_SKIP() << "set NETREPO_PRIVILEGED_TESTS=1 and run as root";
    }

    SchemaContext schema(NETREPO_YANG_DIR);
    std::ifstream in(std::string(NETREPO_EXAMPLES_DIR) + "/firewall.xml");
    ASSERT_TRUE(in);
    const std::string xml((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    auto candidate = schema.context().parseData(xml,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
    ASSERT_TRUE(candidate.has_value());

    FirewallPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto socket = kernel::IpfwSocket::open();
    ASSERT_TRUE(socket.has_value()) << socket.error().message;
    auto rules = socket->listRules();
    ASSERT_TRUE(rules.has_value()) << rules.error().message;
    const auto count = std::count_if(rules->begin(), rules->end(), [](const kernel::IpfwRuleState& rule) {
        return rule.set == 10 && rule.number != 65535;
    });
    EXPECT_EQ(count, 2);

    EXPECT_TRUE(socket->deleteSet(10).has_value());
}
