#include "netconf/NotificationLog.hpp"

#include <cstdio>
#include <format>
#include <cstring>
#include <ctime>

namespace stelleri::netconf {

std::optional<std::time_t> parseDateTime(const std::string& value)
{
    std::tm tm{};
    int year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    int consumed = 0;
    if (std::sscanf(value.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%n", &year, &month, &day, &hour, &minute,
            &second, &consumed)
        != 6) {
        return std::nullopt;
    }
    if (year < 1970 || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59
        || second > 60) {
        return std::nullopt;
    }
    std::string rest = value.substr(static_cast<std::size_t>(consumed));
    if (!rest.empty() && rest.front() == '.') {
        rest.erase(0, rest.find_first_not_of("0123456789", 1));
    }

    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;

    long offset = 0;
    if (rest == "Z" || rest == "z") {
        offset = 0;
    } else if (rest.size() == 6 && (rest[0] == '+' || rest[0] == '-') && rest[3] == ':') {
        const int hours = std::stoi(rest.substr(1, 2));
        const int minutes = std::stoi(rest.substr(4, 2));
        offset = (hours * 3600L + minutes * 60L) * (rest[0] == '-' ? -1 : 1);
    } else if (rest.empty()) {
        offset = 0;
    } else {
        return std::nullopt;
    }

    const std::time_t utc = ::timegm(&tm);
    if (utc == static_cast<std::time_t>(-1)) {
        return std::nullopt;
    }
    return utc - offset;
}

std::string formatDateTime(std::time_t value)
{
    std::tm tm{};
    ::gmtime_r(&value, &tm);
    char buffer[32] = {};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buffer;
}

void NotificationLog::record(std::time_t timestamp, const libyang::DataNode& notification)
{
    std::lock_guard lock(m_mutex);
    if (m_capacity == 0) {
        return;
    }
    m_entries.push_back(
        {timestamp, notification.duplicate(libyang::DuplicationOptions::Recursive)});
    while (m_entries.size() > m_capacity) {
        m_entries.pop_front();
    }
}

std::optional<std::time_t> NotificationLog::agedTime() const
{
    std::lock_guard lock(m_mutex);
    if (m_entries.empty()) {
        return std::nullopt;
    }
    return m_entries.front().timestamp;
}

std::vector<LoggedNotification> NotificationLog::replay(
    std::time_t start, std::optional<std::time_t> stop) const
{
    std::lock_guard lock(m_mutex);
    std::vector<LoggedNotification> result;
    for (const auto& entry : m_entries) {
        if (entry.timestamp < start) {
            continue;
        }
        if (stop && entry.timestamp > *stop) {
            continue;
        }
        result.push_back(entry);
    }
    return result;
}

std::size_t NotificationLog::size() const
{
    std::lock_guard lock(m_mutex);
    return m_entries.size();
}

void NotificationLog::clear()
{
    std::lock_guard lock(m_mutex);
    m_entries.clear();
}

} // namespace stelleri::netconf
