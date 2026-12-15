#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <string>

using namespace stelleri;

namespace {

std::optional<libyang::DataNode> parseWithMount()
{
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
            <name>static</name>
            <static-routes>
              <ipv4 xmlns="urn:ietf:params:xml:ns:yang:ietf-ipv4-unicast-routing">
                <route>
                  <destination-prefix>198.51.100.0/24</destination-prefix>
                  <next-hop>
                    <next-hop-address>192.0.2.1</next-hop-address>
                  </next-hop>
                </route>
              </ipv4>
            </static-routes>
          </control-plane-protocol>
        </control-plane-protocols>
      </routing>
    </vrf-root>
  </network-instance>
</network-instances>)";

    auto parsed = schema.context().parseData(xml,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
    if (!parsed) {
        return std::nullopt;
    }

    auto vrf = parsed->findPath("/ietf-network-instance:network-instances/network-instance[name='red']/vrf-root");
    if (!vrf) {
        return std::nullopt;
    }
    bool found = false;
    for (auto node : vrf->childrenDfs()) {
        if (node.schema().name() == "route" && node.schema().module().name() == "ietf-ipv4-unicast-routing") {
            if (yang::value(node, "destination-prefix", "ietf-ipv4-unicast-routing") == "198.51.100.0/24") {
                found = true;
            }
        }
    }
    return found ? vrf : std::nullopt;
}

} // namespace

TEST(SchemaMount, InlineAcceptsMountedRoutingData)
{
    EXPECT_TRUE(parseWithMount().has_value());
}
