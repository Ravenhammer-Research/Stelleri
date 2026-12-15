#pragma once

#include "core/Error.hpp"
#include "kernel/Interface.hpp"
#include "kernel/UniqueFd.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace stelleri::kernel {

struct NeighborEntry {
    Address ip;
    std::array<std::uint8_t, 6> mac{};
    std::string interface;
};

/// ARP/NDP neighbor entries through the FreeBSD netlink route API.
class NeighborSocket {
public:
    static Result<NeighborSocket> open();

    NeighborSocket(NeighborSocket&&) noexcept = default;
    NeighborSocket& operator=(NeighborSocket&&) noexcept = default;
    NeighborSocket(const NeighborSocket&) = delete;
    NeighborSocket& operator=(const NeighborSocket&) = delete;

    Result<> add(const std::string& interface, const Address& ip,
        const std::array<std::uint8_t, 6>& mac);
    Result<> remove(const std::string& interface, const Address& ip);
    Result<std::vector<NeighborEntry>> list();

private:
    explicit NeighborSocket(UniqueFd fd)
        : m_fd(std::move(fd))
    {
    }

    Result<> request(std::uint16_t type, std::uint16_t flags, const std::string& interface,
        const Address& ip, const std::optional<std::array<std::uint8_t, 6>>& mac);

    UniqueFd m_fd;
    std::uint32_t m_seq = 0;
};

} // namespace stelleri::kernel
