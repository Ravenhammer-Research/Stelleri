#pragma once

#include <libyang-cpp/DataNode.hpp>

#include <cstddef>
#include <ctime>
#include <deque>
#include <mutex>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::netconf {

  /// Parse a YANG date-and-time (RFC 3339). Fractional seconds are ignored.
  std::optional<std::time_t> parseDateTime(const std::string& value);

  /// Format a timestamp as a YANG date-and-time in UTC.
  std::string formatDateTime(std::time_t value);

  struct LoggedNotification {
    std::time_t timestamp = 0;
    /// Owned duplicate of the notification tree (never serialized XML:
    /// replay re-sends the data node itself).
    libyang::DataNode tree;
  };

  /// Bounded history of stream notifications for RFC 8639 replay
  /// (ietf-subscribed-notifications 'replay' feature).
  class NotificationLog {
  public:
    explicit NotificationLog(std::size_t capacity = 1024)
      : m_capacity(capacity)
    {
    }

    void record(std::time_t timestamp, const libyang::DataNode& notification);
    std::vector<LoggedNotification> replay(
      std::time_t start, std::optional<std::time_t> stop) const;
    std::size_t size() const;
    void clear();

    /// When this log started recording (replay-log-creation-time).
    std::time_t creationTime() const { return m_creationTime; }
    /// Timestamp of the oldest retained record, if any
    /// (replay-log-aged-time).
    std::optional<std::time_t> agedTime() const;

  private:
    mutable std::mutex m_mutex;
    std::size_t m_capacity;
    std::time_t m_creationTime = std::time(nullptr);
    std::deque<LoggedNotification> m_entries;
  };

} // namespace stelleri::netconf
