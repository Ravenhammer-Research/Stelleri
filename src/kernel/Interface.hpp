#pragma once

#include "core/Error.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace netrepo::kernel {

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

struct InterfaceState {
    std::string name;
    unsigned flags = 0;
    unsigned mtu = 0;
    unsigned ifIndex = 0;
    std::uint64_t speed = 0; // bits per second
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

} // namespace netrepo::kernel
