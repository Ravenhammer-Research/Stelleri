#include "core/SchemaContext.hpp"

#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/Module.hpp>

#include <array>

namespace netrepo {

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
    "ietf-interfaces",
    "ietf-ip",
    "ietf-routing",
    "ietf-routing-types",
    "ietf-ipv4-unicast-routing",
    "ietf-ipv6-unicast-routing",
    "ietf-network-instance",
    "ietf-access-control-list",
    "iana-if-type",
    "iana-routing-types",
    "netrepo",
};

} // namespace

SchemaContext::SchemaContext(std::filesystem::path yangDir)
    : m_yangDir(std::move(yangDir))
    , m_context(m_yangDir / "libyang",
          libyang::ContextOptions::DisableSearchCwd)
{
    m_context.setSearchDir(m_yangDir / "ietf");
    m_context.setSearchDir(m_yangDir / "iana");
    m_context.setSearchDir(m_yangDir);

    m_loaded.reserve(kModules.size());
    for (const auto* name : kModules) {
        m_context.loadModule(name);
        m_loaded.emplace_back(name);
    }
}

} // namespace netrepo
