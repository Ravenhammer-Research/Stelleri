#pragma once

#include "core/Error.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace stelleri::kernel {

struct Address {
    int family = 0; // AF_INET or AF_INET6
    std::array<std::uint8_t, 16> bytes{};
    std::uint8_t prefixLength = 0;

    bool operator==(const Address&) const = default;
};

struct InterfaceCounters {
    std::uint64_t inOctets = 0;
    std::uint64_t outOctets = 0;
    std::uint64_t inPackets = 0;
    std::uint64_t outPackets = 0;
    std::uint64_t inMulticast = 0;
    std::uint64_t outMulticast = 0;
    std::uint64_t inErrors = 0;
    std::uint64_t outErrors = 0;
    std::uint64_t inDrops = 0;
    std::uint64_t outDrops = 0;
    std::uint64_t unknownProtocols = 0;
    std::uint64_t collisions = 0;
    std::uint64_t discontinuityTime = 0; // epoch seconds when counters were reset
};

/// Media as reported by SIOCGIFMEDIA (words from net/if_media.h).
struct MediaState {
    std::uint32_t current = 0;
    std::uint32_t active = 0;
    std::uint32_t mask = 0;
    int status = 0; // IFM_AVALID / IFM_ACTIVE
    std::vector<std::uint32_t> supported;

    bool carrier() const;
    bool activeNow() const;
};

/// Interface capabilities from SIOCGIFCAP.
struct InterfaceCapabilities {
    int enabled = 0;
    int supported = 0;
};

struct InterfaceState {
    std::string name;
    unsigned flags = 0;
    unsigned mtu = 0;
    unsigned ifIndex = 0;
    std::uint64_t speed = 0; // bits per second
    std::uint8_t ifType = 0;
    std::string physAddress;
    std::string description;
    std::vector<Address> addresses;
    InterfaceCounters counters;

    bool enabled() const;
};

/// ioctl-based configuration of a single network interface.
class Interface {
public:
    explicit Interface(std::string name);

    const std::string& name() const { return m_name; }

    Result<> setEnabled(bool enabled);
    Result<> setMtu(std::uint32_t mtu);
    Result<> setDescription(std::string_view description);
    Result<> setFib(std::uint32_t fib);
    Result<std::uint32_t> getFib() const;

    /// Current/active/supported media (SIOCGIFMEDIA).
    Result<MediaState> getMedia() const;
    /// Select media (SIOCSIFMEDIA). The interface must be down.
    Result<> setMedia(std::uint32_t media);

    /// Enabled/supported interface capabilities (SIOCGIFCAP).
    Result<InterfaceCapabilities> getCapabilities() const;
    /// Request capabilities (SIOCSIFCAP); unsupported bits are ignored.
    Result<> setCapabilities(int enabled);

    Result<> addAddress(const Address& address);
    Result<> removeAddress(const Address& address);

    /// Create a clone interface (SIOCIFCREATE2). `name` is the name passed to
    /// the clone driver, e.g. "vlan100" or "epair0".
    static Result<> create(const std::string& name);
    /// Destroy this clone interface (SIOCIFDESTROY).
    Result<> destroy() const;
    /// Configure this VLAN interface's parent and tag (SIOCSETVLAN).
    Result<> setVlan(const std::string& parent, std::uint16_t tag);

    static bool exists(const std::string& name);


    static Result<InterfaceState> get(const std::string& name);
    static Result<std::vector<InterfaceState>> list();

private:
    std::string m_name;
};

std::string formatAddress(const Address& address);

/// Link-local IPv6 addresses of every interface as "fe80::...%ifname",
/// suitable for getaddrinfo(3) (NETCONF listeners) and LLDP management
/// addresses.
Result<std::vector<std::string>> linkLocalAddresses();

/// ifconfig(8)-style name of a media word, e.g. "1000baseT full-duplex".
std::string mediaName(std::uint32_t media);
/// Media subtype named `name` (e.g. "1000baseT"), as the raw if_media.h
/// word. Case-insensitive.
std::optional<std::uint32_t> parseMediaSubtype(const std::string& name);
/// Media option named `name` (e.g. "full-duplex"), as the raw if_media.h
/// word. Case-insensitive.
std::optional<std::uint32_t> parseMediaOption(const std::string& name);

/// Media word for `subtype` (optional) and `options` on top of `current`.
/// Options named "-x" are cleared instead of set.
Result<std::uint32_t> composeMedia(std::uint32_t current,
    const std::optional<std::string>& subtype,
    const std::vector<std::string>& options);

/// Apply "name"/"-name" capability changes to `enabled`, bounded by
/// `supported`.
Result<int> applyCapabilityChanges(int enabled, int supported,
    const std::vector<std::string>& changes);

/// ifconfig(8)-style names of the capability bits in `capabilities`.
std::vector<std::string> capabilityNames(int capabilities);
/// Capability bit named `name` (e.g. "rxcsum"), or nullopt when unknown.
std::optional<int> parseCapabilityName(const std::string& name);

} // namespace stelleri::kernel
