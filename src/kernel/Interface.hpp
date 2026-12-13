#pragma once

#include "core/Error.hpp"

#include <array>
#include <cstdint>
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

struct InterfaceState {
    std::string name;
    unsigned flags = 0;
    unsigned mtu = 0;
    std::string description;
    std::vector<Address> addresses;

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

    Result<> addAddress(const Address& address);
    Result<> removeAddress(const Address& address);

    static Result<InterfaceState> get(const std::string& name);
    static Result<std::vector<InterfaceState>> list();

private:
    std::string m_name;
};

std::string formatAddress(const Address& address);

} // namespace netrepo::kernel
