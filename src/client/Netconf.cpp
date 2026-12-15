#include "client/Netconf.hpp"

#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>
#include <nc_client.h>
#include <pwd.h>
#include <unistd.h>

#include <cstdlib>
#include <exception>
#include <filesystem>
#include <optional>
#include <string_view>

namespace stelleri::client {
namespace {

Error wrap(std::string_view action, const std::exception& exception)
{
    return Error{std::string(action) + ": " + exception.what()};
}

std::string leaf(const libyang::DataNode& parent, std::string_view name,
    std::string_view module)
{
    return yang::value(parent, name, module).value_or("");
}

std::uint32_t number(const libyang::DataNode& parent, std::string_view name,
    std::string_view module)
{
    const auto text = leaf(parent, name, module);
    return text.empty() ? 0 : static_cast<std::uint32_t>(std::strtoul(text.c_str(), nullptr, 10));
}

std::uint64_t number64(const libyang::DataNode& parent, std::string_view name,
    std::string_view module)
{
    const auto text = leaf(parent, name, module);
    return text.empty() ? 0 : std::strtoull(text.c_str(), nullptr, 10);
}

std::string escapeXml(const std::string& text)
{
    std::string result;
    result.reserve(text.size());
    for (const char character : text) {
        switch (character) {
        case '&': result += "&amp;"; break;
        case '<': result += "&lt;"; break;
        case '>': result += "&gt;"; break;
        case '"': result += "&quot;"; break;
        default: result.push_back(character); break;
        }
    }
    return result;
}

std::vector<std::string> leafList(const libyang::DataNode& parent, std::string_view name,
    std::string_view module)
{
    std::vector<std::string> result;
    for (auto node : yang::children(parent, name, module)) {
        if (node.isTerm()) {
            result.push_back(node.asTerm().valueStr());
        }
    }
    return result;
}

// Top-level data trees are siblings; find one by schema name.
std::optional<libyang::DataNode> findTopLevel(const libyang::DataNode& start,
    std::string_view name, std::string_view module)
{
    for (auto sibling : start.siblings()) {
        if (sibling.schema().name() == name && sibling.schema().module().name() == module) {
            return sibling;
        }
    }
    return std::nullopt;
}

} // namespace

NetconfSession::NetconfSession(std::unique_ptr<libnetconf::client::Session> session,
    std::optional<libyang::Context> context)
    : context_(std::move(context))
    , session_(std::move(session))
{
}

NetconfSession::~NetconfSession() = default;
NetconfSession::NetconfSession(NetconfSession&& other) noexcept = default;
NetconfSession& NetconfSession::operator=(NetconfSession&& other) noexcept = default;

Result<NetconfSession> NetconfSession::connectUnix(const std::string& path,
    const std::string& yangDir)
{
    try {
        // The unix client sends its user name to the server before the NETCONF
        // hello; the server waits for it (nc_accept_unix_read_username).
        passwd* pw = ::getpwuid(::geteuid());
        if (pw == nullptr) {
            return fail("cannot determine the user name");
        }
        if (nc_client_unix_set_username(pw->pw_name) != 0) {
            return fail("cannot set the NETCONF unix user name");
        }

        // The client context needs the instance's modules: its default search
        // paths do not exist on a system without installed YANG modules, and
        // the NETCONF hello names every module the server implements.
        std::optional<libyang::Context> context;
        if (!yangDir.empty()) {
            const std::filesystem::path directory(yangDir);
            if (nc_client_set_schema_searchpath(directory.c_str()) != 0) {
                return fail("cannot set the NETCONF schema search path");
            }
            const auto libyangModules = directory / "libyang";
            context.emplace(
                std::filesystem::exists(libyangModules)
                    ? std::make_optional(libyangModules)
                    : std::nullopt,
                libyang::ContextOptions::DisableSearchCwd);
            for (const auto* subdirectory : {"ietf", "iana", "libnetconf2", "openconfig"}) {
                if (std::filesystem::exists(directory / subdirectory)) {
                    context->setSearchDir(directory / subdirectory);
                }
            }
            context->setSearchDir(directory);
        }

        // A copy of the context is kept: the session holds a raw ly_ctx
        // pointer that must stay valid until the session is destroyed.
        auto session = libnetconf::client::Session::connectSocket(path, context);
        if (!session) {
            return fail("cannot connect to NETCONF socket '" + path + "'");
        }
        return NetconfSession(std::move(session), std::move(context));
    } catch (const std::exception& exception) {
        return std::unexpected(
            wrap("cannot connect to NETCONF socket '" + path + "'", exception));
    }
}

Result<std::vector<Interface>> NetconfSession::interfaces()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        std::vector<Interface> result;
        if (!data) {
            return result;
        }
        auto interfaces = findTopLevel(*data, "interfaces", "ietf-interfaces");
        if (!interfaces) {
            return result;
        }
        for (auto node : yang::children(*interfaces, "interface", "ietf-interfaces")) {
            Interface interface;
            interface.name = leaf(node, "name", "ietf-interfaces");
            interface.type = leaf(node, "type", "ietf-interfaces");
            interface.operStatus = leaf(node, "oper-status", "ietf-interfaces");
            interface.physAddress = leaf(node, "phys-address", "ietf-interfaces");
            interface.ifIndex = number(node, "if-index", "ietf-interfaces");
            interface.speed = std::strtoull(leaf(node, "speed", "ietf-interfaces").c_str(), nullptr, 10);
            interface.media = leaf(node, "media-state", "stelleri");
            interface.networkInstance = leaf(node, "network-instance", "stelleri");
            if (auto mediaState = yang::child(node, "media-state", "stelleri")) {
                interface.media = yang::value(*mediaState, "current", "stelleri").value_or("");
                interface.mediaActive
                    = yang::value(*mediaState, "active", "stelleri").value_or("");
                interface.mediaSupported = leafList(*mediaState, "supported", "stelleri");
            }
            if (auto capabilityState = yang::child(node, "capability-state", "stelleri")) {
                interface.capabilitiesEnabled
                    = leafList(*capabilityState, "enabled", "stelleri");
                interface.capabilitiesSupported
                    = leafList(*capabilityState, "supported", "stelleri");
            }
            if (auto statistics = yang::child(node, "statistics", "ietf-interfaces")) {
                interface.inOctets = number64(*statistics, "in-octets", "ietf-interfaces");
                interface.outOctets = number64(*statistics, "out-octets", "ietf-interfaces");
                interface.inPackets
                    = number64(*statistics, "in-unicast-pkts", "ietf-interfaces");
                interface.outPackets
                    = number64(*statistics, "out-unicast-pkts", "ietf-interfaces");
                interface.inMulticast
                    = number64(*statistics, "in-multicast-pkts", "ietf-interfaces");
                interface.outMulticast
                    = number64(*statistics, "out-multicast-pkts", "ietf-interfaces");
                interface.inErrors = number64(*statistics, "in-errors", "ietf-interfaces");
                interface.outErrors = number64(*statistics, "out-errors", "ietf-interfaces");
                interface.inDrops = number64(*statistics, "in-discards", "ietf-interfaces");
                interface.outDrops = number64(*statistics, "out-discards", "ietf-interfaces");
            }
            const auto managed = yang::value(node, "managed", "stelleri");
            interface.managed = !managed || *managed != "false";
            for (const auto* family : {"ipv4", "ipv6"}) {
                auto addresses = yang::child(node, family, "ietf-ip");
                if (!addresses) {
                    continue;
                }
                for (auto address : yang::children(*addresses, "address", "ietf-ip")) {
                    auto ip = yang::value(address, "ip", "ietf-ip");
                    if (!ip) {
                        continue;
                    }
                    const auto prefix = yang::value(address, "prefix-length", "ietf-ip");
                    interface.addresses.push_back(
                        prefix ? *ip + "/" + *prefix : *ip);
                }
            }
            if (!interface.name.empty()) {
                result.push_back(std::move(interface));
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read interfaces", exception));
    }
}

Result<std::vector<Route>> NetconfSession::routes()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, std::nullopt);
        std::vector<Route> result;
        if (!data) {
            return result;
        }
        auto routes = findTopLevel(*data, "kernel-routes", "stelleri");
        if (!routes) {
            return result;
        }
        for (auto node : yang::children(*routes, "route", "stelleri")) {
            Route route;
            route.fib = number(node, "fib", "stelleri");
            route.family = leaf(node, "family", "stelleri");
            route.destination = leaf(node, "destination", "stelleri");
            route.prefixLength = static_cast<std::uint8_t>(number(node, "prefix-length", "stelleri"));
            route.gateway = leaf(node, "gateway", "stelleri");
            route.interface = leaf(node, "interface", "stelleri");
            route.flags = number(node, "flags", "stelleri");
            result.push_back(std::move(route));
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read routes", exception));
    }
}

Result<std::vector<NetworkInstance>> NetconfSession::networkInstances()
{
    try {
        auto data = session_->get();
        std::vector<NetworkInstance> result;
        if (!data) {
            return result;
        }
        auto instances = findTopLevel(*data, "network-instances", "ietf-network-instance");
        if (!instances) {
            return result;
        }
        for (auto node : yang::children(*instances, "network-instance", "ietf-network-instance")) {
            NetworkInstance instance;
            instance.name = leaf(node, "name", "ietf-network-instance");
            instance.fib = number(node, "fib", "stelleri");
            if (!instance.name.empty()) {
                result.push_back(std::move(instance));
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read network instances", exception));
    }
}

Result<std::vector<ConfigEntry>> NetconfSession::runningConfig()
{
    try {
        auto data = session_->get();
        std::vector<ConfigEntry> result;
        if (!data) {
            return result;
        }
        for (auto node : data->childrenDfs()) {
            if (!node.isTerm()) {
                continue;
            }
            result.push_back(ConfigEntry{node.path(), node.asTerm().valueStr()});
        }
        return result;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read the running configuration", exception));
    }
}

Result<std::string> NetconfSession::runningConfigXml()
{
    try {
        auto data = session_->get();
        if (!data) {
            return std::string{};
        }
        return data->printStr(libyang::DataFormat::XML,
                   libyang::PrintFlags::Siblings | libyang::PrintFlags::WithDefaultsAll)
            .value_or(std::string{});
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read the running configuration", exception));
    }
}

Result<> NetconfSession::applyConfig(const std::string& xml)
{
    try {
        session_->editConfig(libnetconf::Datastore::Candidate,
            libnetconf::EditDefaultOp::Merge, libnetconf::EditTestOpt::TestSet,
            libnetconf::EditErrorOpt::Stop, xml);
        session_->commit();
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot apply the configuration", exception));
    }
}

Result<> NetconfSession::applyInterfaceEdits(const std::vector<InterfaceEdit>& edits)
{
    if (edits.empty()) {
        return {};
    }
    // The type leaf is mandatory, so the interfaces are looked up first.
    auto known = interfaces();
    if (!known) {
        return std::unexpected(known.error());
    }
    const auto typeOf = [&known](const std::string& name) -> std::string {
        for (const auto& interface : *known) {
            if (interface.name == name && !interface.type.empty()) {
                return interface.type;
            }
        }
        return "iana-if-type:ethernetCsmacd";
    };

    // The NETCONF edit payload is XML by protocol definition; it is built
    // here so callers never handle XML.
    std::string xml = "<interfaces xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\""
                      " xmlns:iana-if-type=\"urn:ietf:params:xml:ns:yang:iana-if-type\">";
    for (const auto& edit : edits) {
        // The value keeps the module-name prefix that is declared above.
        xml += "<interface><name>" + edit.name + "</name><type>" + typeOf(edit.name)
            + "</type>";
        if (edit.description) {
            xml += "<description>" + escapeXml(*edit.description) + "</description>";
        }
        if (edit.enabled) {
            xml += std::string("<enabled>") + (*edit.enabled ? "true" : "false")
                + "</enabled>";
        }
        if (edit.mtu) {
            xml += "<mtu>" + std::to_string(*edit.mtu) + "</mtu>";
        }
        xml += "</interface>";
    }
    xml += "</interfaces>";
    return applyConfig(xml);
}

Result<> NetconfSession::discard()
{
    try {
        session_->discard();
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot discard the candidate configuration", exception));
    }
}

} // namespace stelleri::client
