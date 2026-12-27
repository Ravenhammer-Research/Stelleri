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

struct Route {
    int family = 0; // AF_INET or AF_INET6
    Address destination; // prefixLength is the route prefix
    std::optional<Address> gateway;
    std::string interface;
    bool blackhole = false;
    bool reject = false;

    bool operator==(const Route&) const = default;
};

/// One entry from a FIB dump.
struct RouteEntry {
    int family = 0;
    Address destination;
    std::optional<Address> gateway;
    std::string interface;
    int flags = 0;
    int fib = 0;
};

enum class RouteEventType {
    Added,
    Deleted,
    Changed,
    AddressAdded,
    AddressRemoved,
    InterfaceInfo,
};

/// One asynchronous message from the routing socket.
struct RouteEvent {
    RouteEventType type = RouteEventType::Added;
    int fib = 0;
    int family = 0;
    std::optional<Address> destination;
    std::optional<Address> gateway;
    std::string interface;
    int flags = 0;
};

/// PF_ROUTE socket bound to one FIB (routing table) at creation time.
///
/// FreeBSD's FIB is a process property at socket creation, so the socket is
/// created under a process-wide FIB lock and keeps its FIB afterwards.
class RouteSocket {
public:
    static Result<RouteSocket> open(int fib = 0);

    RouteSocket(RouteSocket&&) noexcept = default;
    RouteSocket& operator=(RouteSocket&&) noexcept = default;
    RouteSocket(const RouteSocket&) = delete;
    RouteSocket& operator=(const RouteSocket&) = delete;

    Result<> add(const Route& route);
    Result<> remove(const Route& route);

    /// Dump one FIB through sysctl(NET_RT_DUMP). Needs no privileges.
    static Result<std::vector<RouteEntry>> list(int fib = 0);


private:
    RouteSocket(UniqueFd fd, int fib)
        : m_fd(std::move(fd))
        , m_fib(fib)
    {
    }

    Result<> send(int type, const Route& route);
    Result<> exchange(const char* data, std::size_t size, int sequence);

    UniqueFd m_fd;
    int m_fib = 0;
    int m_seq = 0;
};

/// Non-blocking listener for kernel routing/address/interface events.
class RouteMonitor {
public:
    static Result<RouteMonitor> open(int fib = 0);

    RouteMonitor(RouteMonitor&&) noexcept = default;
    RouteMonitor& operator=(RouteMonitor&&) noexcept = default;
    RouteMonitor(const RouteMonitor&) = delete;
    RouteMonitor& operator=(const RouteMonitor&) = delete;

    /// Read all queued messages. Returns an empty vector when nothing is pending.
    Result<std::vector<RouteEvent>> drain();

private:
    RouteMonitor(UniqueFd fd, int fib)
        : m_fd(std::move(fd))
        , m_fib(fib)
    {
    }

    UniqueFd m_fd;
    int m_fib = 0;
};

} // namespace stelleri::kernel
