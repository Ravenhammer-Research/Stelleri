#include "core/SchemaContext.hpp"

#include "core/SchemaMount.hpp"

#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/Module.hpp>

#include <array>
#include <string_view>
#include <vector>

namespace stelleri {

namespace {

constexpr std::array kModules{
    "ietf-yang-types",
    "ietf-inet-types",
    "ietf-datastores",
    "ietf-yang-library",
    "ietf-netconf",
    "ietf-netconf-acm",
    "ietf-netconf-monitoring",
    "ietf-netconf-nmda",
    "ietf-netconf-notifications",
    "ietf-netconf-with-defaults",
    "ietf-interfaces",
    "ietf-ip",
    "ietf-routing",
    "ietf-routing-types",
    "ietf-ipv4-unicast-routing",
    "ietf-ipv6-unicast-routing",
    "ietf-network-instance",
    "ietf-yang-schema-mount",
    "ietf-access-control-list",
    "iana-if-type",
    "iana-routing-types",
    "openconfig-lldp",
    "stelleri",
    "stelleri-notifications",
};

std::vector<std::string> featuresFor(std::string_view module)
{
    if (module == "ietf-netconf") {
        return {"candidate", "startup", "validate", "xpath", "confirmed-commit"};
    }
    if (module == "ietf-netconf-nmda") {
        return {"origin", "with-defaults"};
    }
    if (module == "ietf-interfaces") {
        return {"if-mib"};
    }
    if (module == "ietf-routing") {
        return {"multiple-ribs"};
    }
    if (module == "ietf-access-control-list") {
        return {"ipv4", "ipv6", "match-on-ipv4", "match-on-ipv6",
            "match-on-tcp", "match-on-udp", "match-on-icmp", "acl-aggregate-stats", "interface-attachment"};
    }
    return {};
}

} // namespace

SchemaContext::SchemaContext(std::filesystem::path yangDir)
    : m_yangDir(std::move(yangDir))
    , m_context(m_yangDir / "libyang",
          libyang::ContextOptions::DisableSearchCwd)
{
    m_context.setSearchDir(m_yangDir / "ietf");
    m_context.setSearchDir(m_yangDir / "iana");
    m_context.setSearchDir(m_yangDir / "libnetconf2");
    m_context.setSearchDir(m_yangDir / "openconfig");
    m_context.setSearchDir(m_yangDir);
    installSchemaMountCallback(m_context);

    m_loaded.reserve(kModules.size());
    for (const auto* name : kModules) {
        m_context.loadModule(name, std::nullopt, featuresFor(name));
        m_loaded.emplace_back(name);
    }

    // loadModule() alone does not implement the module, and the ipv4/ipv6
    // augments into ietf-interfaces only resolve once ietf-ip is
    // implemented. Do it here, before any data trees exist in this context
    // (implementing a module afterwards invalidates schema pointers).
    if (auto ipModule = m_context.getModuleLatest("ietf-ip"); ipModule && !ipModule->implemented()) {
        ipModule->setImplemented();
    }
}

} // namespace stelleri
