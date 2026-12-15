#include "netconf/Notifications.hpp"

#include <libyang-cpp/Enum.hpp>

#include <arpa/inet.h>
#include <sys/socket.h>

#include <optional>
#include <string>

namespace stelleri::netconf {

namespace {

const char* eventName(kernel::RouteEventType type)
{
    switch (type) {
    case kernel::RouteEventType::Added:
        return "added";
    case kernel::RouteEventType::Deleted:
        return "deleted";
    case kernel::RouteEventType::Changed:
        return "changed";
    case kernel::RouteEventType::AddressAdded:
        return "address-added";
    case kernel::RouteEventType::AddressRemoved:
        return "address-removed";
    case kernel::RouteEventType::InterfaceInfo:
        return "interface-info";
    }
    return "changed";
}

std::string addressText(const kernel::Address& address)
{
    char buffer[INET6_ADDRSTRLEN] = {};
    if (address.family == AF_INET) {
        ::inet_ntop(AF_INET, address.bytes.data(), buffer, sizeof(buffer));
    } else if (address.family == AF_INET6) {
        ::inet_ntop(AF_INET6, address.bytes.data(), buffer, sizeof(buffer));
    }
    return buffer;
}

} // namespace

std::optional<std::string> routeChangeXml(libyang::Context& ctx, const kernel::RouteEvent& event)
{
    try {
        auto root = ctx.newPath("/stelleri:route-change");
        root.newPath("event", eventName(event.type));
        root.newPath("fib", std::to_string(event.fib));
        if (event.family == AF_INET) {
            root.newPath("family", "ipv4");
        } else if (event.family == AF_INET6) {
            root.newPath("family", "ipv6");
        }
        if (event.destination) {
            root.newPath("destination", addressText(*event.destination));
            root.newPath("prefix-length", std::to_string(event.destination->prefixLength));
        }
        if (event.gateway) {
            root.newPath("gateway", addressText(*event.gateway));
        }
        if (!event.interface.empty()) {
            root.newPath("interface", event.interface);
        }
        root.newPath("flags", std::to_string(static_cast<std::uint32_t>(event.flags)));
        return root.printStr(libyang::DataFormat::XML, libyang::PrintFlags::Siblings);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

} // namespace stelleri::netconf
