#pragma once

#include "core/Error.hpp"
#include "kernel/Interface.hpp"
#include "kernel/UniqueFd.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::kernel {

  struct NeighborEntry {
    Address ip;
    std::array<std::uint8_t, 6> mac{};
    std::string interface;
    bool hasMac = false;
    std::uint16_t state = 0; // NUD_* from netlink/route/neigh.h
    std::uint8_t flags = 0; // NTF_* (NTF_ROUTER, NTF_STICKY, ...)
    bool isRouter = false;
    bool permanent = false; // NTF_STICKY / NUD_PERMANENT
  };

  /// ietf-ip neighbor state enum for a netlink NUD_* value:
  /// incomplete/reachable/stale/delay/probe (RFC 8344). Permanent and
  /// noarp entries report "reachable"; unknown values report "incomplete"
  /// only when there is no link-layer address, else "stale" is wrong, so
  /// they are returned as-is via neighborStateName() returning nullopt.
  std::optional<std::string> neighborStateName(
    std::uint16_t nudState, bool hasMac);

  /// ARP/NDP neighbor entries through the FreeBSD netlink route API.
  class NeighborSocket {
  public:
    static Result<NeighborSocket> open();

    NeighborSocket(NeighborSocket&&) noexcept = default;
    NeighborSocket& operator=(NeighborSocket&&) noexcept = default;
    NeighborSocket(const NeighborSocket&) = delete;
    NeighborSocket& operator=(const NeighborSocket&) = delete;

    Result<> add(const std::string& interface,
      const Address& ip,
      const std::array<std::uint8_t, 6>& mac);
    Result<> remove(const std::string& interface, const Address& ip);
    Result<std::vector<NeighborEntry>> list();

  private:
    explicit NeighborSocket(UniqueFd fd)
      : m_fd(std::move(fd))
    {
    }

    Result<> request(std::uint16_t type,
      std::uint16_t flags,
      const std::string& interface,
      const Address& ip,
      const std::optional<std::array<std::uint8_t, 6>>& mac);

    UniqueFd m_fd;
    std::uint32_t m_seq = 0;
  };

} // namespace stelleri::kernel
