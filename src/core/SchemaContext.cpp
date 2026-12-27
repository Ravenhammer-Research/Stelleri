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
    "ietf-system",
    "iana-if-type",
    "iana-routing-types",
    "openconfig-lldp",
    "openconfig-wifi-types",
    "stelleri-wireless",
    "stelleri-if-type",
    "stelleri-interfaces",
    "stelleri-routing",
    "stelleri-network-instance",
    "stelleri-ipfw",
    "ietf-subscribed-notifications",
    "ietf-yang-push",
    "ietf-system-capabilities",
    "ietf-notification-capabilities",
    "stelleri-sctp-server",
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
    if (module == "ietf-system") {
        // Hostname/timezone/DNS/NTP are implemented by SystemPlugin.
        // authentication/local-users/radius are deliberately not
        // advertised: no password-database management from stellerid.
        // ntp-udp-port/dns-udp-tcp-port neither: ntp.conf and
        // resolv.conf have no per-server port.
        return {"timezone-name", "ntp"};
    }
    if (module == "ietf-subscribed-notifications") {
        // Dynamic subscriptions only: no configured subscriptions,
        // no JSON encoding, no DSCP/QoS (features not implemented).
        return {"encode-xml", "replay", "subtree", "xpath"};
    }
    if (module == "ietf-yang-push") {
        return {"on-change"};
    }
    if (module == "stelleri-sctp-server") {
        return {"sctp-listen"};
    }
    if (module == "stelleri-ipfw") {
        // NAT44 instances and dummynet pipes/queues are configured by
        // FirewallPlugin from /stelleri-ipfw:ipfw; the action leaves
        // compile to O_NAT/O_PIPE/O_QUEUE.
        return {"ipfw-nat", "ipfw-dummynet"};
    }
    return {};
}

} // namespace

SchemaContext::SchemaContext(std::filesystem::path yangDir)
    : m_context(yangDir / "libyang",
          libyang::ContextOptions::DisableSearchCwd)
{
    m_context.setSearchDir(yangDir / "ietf");
    m_context.setSearchDir(yangDir / "iana");
    m_context.setSearchDir(yangDir / "libnetconf2");
    m_context.setSearchDir(yangDir / "openconfig");
    m_context.setSearchDir(yangDir);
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
    // Subscription/SCTP modules likewise: their notifications, RPCs
    // and operational trees must exist before any data trees do.
    for (const auto* name : {"ietf-subscribed-notifications", "ietf-yang-push",
             "ietf-system-capabilities", "ietf-notification-capabilities",
             "ietf-system", "stelleri-sctp-server",
             "openconfig-wifi-types", "stelleri-wireless"}) {
        if (auto module = m_context.getModuleLatest(name); module && !module->implemented()) {
            module->setImplemented();
        }
    }
}

} // namespace stelleri
