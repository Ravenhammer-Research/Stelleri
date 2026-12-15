#include "core/SchemaContext.hpp"
#include "kernel/Route.hpp"
#include "plugins/RoutingPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdlib>
#include <string>

using namespace stelleri;

namespace {

bool privileged()
{
    return std::getenv("STELLERI_PRIVILEGED_TESTS") && ::geteuid() == 0;
}

bool hasRoute(int fib, const char* destination)
{
    auto routes = kernel::RouteSocket::list(fib);
    if (!routes) {
        return false;
    }
    for (const auto& route : *routes) {
        if (route.family != AF_INET || route.destination.prefixLength != 24) {
            continue;
        }
        char text[INET_ADDRSTRLEN] = {};
        ::inet_ntop(AF_INET, route.destination.bytes.data(), text, sizeof(text));
        if (std::string(text) == destination) {
            return true;
        }
    }
    return false;
}

} // namespace

TEST(PrivilegedRouting, AppliesMountedVrfRoute)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string xml = R"(
<network-instances xmlns="urn:ietf:params:xml:ns:yang:ietf-network-instance">
  <network-instance>
    <name>red</name>
    <vrf-root>
      <routing xmlns="urn:ietf:params:xml:ns:yang:ietf-routing">
        <control-plane-protocols>
          <control-plane-protocol>
            <type xmlns:rt="urn:ietf:params:xml:ns:yang:ietf-routing">rt:static</type>
            <name>static-red</name>
            <static-routes>
              <ipv4 xmlns="urn:ietf:params:xml:ns:yang:ietf-ipv4-unicast-routing">
                <route>
                  <destination-prefix>198.51.100.0/24</destination-prefix>
                  <next-hop>
                    <next-hop-address>127.0.0.1</next-hop-address>
                  </next-hop>
                </route>
              </ipv4>
            </static-routes>
          </control-plane-protocol>
        </control-plane-protocols>
      </routing>
    </vrf-root>
    <fib xmlns="urn:stelleri:params:xml:ns:yang:stelleri">10</fib>
  </network-instance>
</network-instances>)";

    auto candidate = schema.context().parseData(xml,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
    ASSERT_TRUE(candidate.has_value());

    RoutingPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    const bool installed = hasRoute(10, "198.51.100.0");
    auto removed = plugin.apply(std::nullopt, candidate);
    EXPECT_TRUE(removed.has_value()) << removed.error().message;
    EXPECT_TRUE(installed);
    EXPECT_FALSE(hasRoute(10, "198.51.100.0"));
}
