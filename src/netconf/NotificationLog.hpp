#pragma once

#include <cstddef>
#include <ctime>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace stelleri::netconf {

/// Parse a YANG date-and-time (RFC 3339). Fractional seconds are ignored.
std::optional<std::time_t> parseDateTime(const std::string& value);

/// Format a timestamp as a YANG date-and-time in UTC.
std::string formatDateTime(std::time_t value);

struct LoggedNotification {
    std::time_t timestamp = 0;
    std::string xml;
};

/// Bounded history of sent notifications for RFC 5277 replay.
class NotificationLog {
public:
    explicit NotificationLog(std::size_t capacity = 1024)
        : m_capacity(capacity)
    {
    }

    void record(std::time_t timestamp, std::string xml);
    std::vector<LoggedNotification> replay(std::time_t start, std::optional<std::time_t> stop) const;
    std::size_t size() const;
    void clear();

private:
    mutable std::mutex m_mutex;
    std::size_t m_capacity;
    std::deque<LoggedNotification> m_entries;
};

} // namespace stelleri::netconf
