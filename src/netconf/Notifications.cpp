#include "netconf/Notifications.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>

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

std::string escape(const std::string& value)
{
    std::string result;
    result.reserve(value.size());
    for (const char c : value) {
        switch (c) {
        case '&':
            result += "&amp;";
            break;
        case '<':
            result += "&lt;";
            break;
        case '>':
            result += "&gt;";
            break;
        case '"':
            result += "&quot;";
            break;
        default:
            result += c;
        }
    }
    return result;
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

std::string routeChangeXml(const kernel::RouteEvent& event)
{
    std::string xml = R"(<route-change xmlns="urn:stelleri:params:xml:ns:yang:stelleri">)";
    xml += std::string("<event>") + eventName(event.type) + "</event>";
    xml += "<fib>" + std::to_string(event.fib) + "</fib>";
    if (event.family == AF_INET) {
        xml += "<family>ipv4</family>";
    } else if (event.family == AF_INET6) {
        xml += "<family>ipv6</family>";
    }
    if (event.destination) {
        xml += "<destination>" + addressText(*event.destination) + "</destination>";
        xml += "<prefix-length>" + std::to_string(event.destination->prefixLength) + "</prefix-length>";
    }
    if (event.gateway) {
        xml += "<gateway>" + addressText(*event.gateway) + "</gateway>";
    }
    if (!event.interface.empty()) {
        xml += "<interface>" + escape(event.interface) + "</interface>";
    }
    xml += "<flags>" + std::to_string(static_cast<std::uint32_t>(event.flags)) + "</flags>";
    xml += "</route-change>";
    return xml;
}

} // namespace stelleri::netconf
