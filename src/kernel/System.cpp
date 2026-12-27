#include "kernel/System.hpp"

#include "kernel/UniqueFd.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

namespace stelleri::kernel {
namespace {

std::unexpected<Error> errnoFail(const std::string& what)
{
    const int code = errno;
    return fail(what + ": " + std::strerror(code), code);
}

std::string trim(std::string_view text)
{
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(" \t\r\n");
    return std::string(text.substr(first, last - first + 1));
}

std::vector<std::string> splitLines(std::string_view content)
{
    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start < content.size()) {
        const auto newline = content.find('\n', start);
        if (newline == std::string_view::npos) {
            lines.emplace_back(content.substr(start));
            break;
        }
        lines.emplace_back(content.substr(start, newline - start));
        start = newline + 1;
    }
    for (auto& line : lines) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
    }
    return lines;
}

std::vector<std::string> splitWhitespace(std::string_view line)
{
    std::vector<std::string> tokens;
    std::istringstream stream{std::string(line)};
    for (std::string token; stream >> token;) {
        tokens.push_back(token);
    }
    return tokens;
}

bool contains(const std::vector<std::string>& values, const std::string& value)
{
    return std::find(values.begin(), values.end(), value) != values.end();
}

Result<> fsyncDirectory(const std::filesystem::path& path)
{
    const auto parent = path.parent_path().empty() ? std::filesystem::path(".")
                                                    : path.parent_path();
    UniqueFd dir(::open(parent.c_str(), O_RDONLY | O_DIRECTORY));
    if (!dir) {
        return errnoFail("cannot open directory " + parent.string());
    }
    if (::fsync(dir.get()) < 0) {
        return errnoFail("cannot fsync directory " + parent.string());
    }
    return {};
}

std::filesystem::path tempPathFor(const std::filesystem::path& path)
{
    const auto parent = path.parent_path().empty() ? std::filesystem::path(".")
                                                    : path.parent_path();
    return parent / (path.filename().string() + ".stelleri-XXXXXX");
}

bool isIpAddress(const std::string& text)
{
    in_addr addr4{};
    in6_addr addr6{};
    return ::inet_pton(AF_INET, text.c_str(), &addr4) == 1
        || ::inet_pton(AF_INET6, text.c_str(), &addr6) == 1;
}

std::optional<int> parsePositiveInt(std::string_view text)
{
    if (text.empty() || text.size() > 9) {
        return std::nullopt;
    }
    int value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        value = value * 10 + (c - '0');
    }
    if (value <= 0) {
        return std::nullopt;
    }
    return value;
}

// Howard Hinnant's civil-date algorithms: exact, no timezone database,
// no timegm() portability question.
std::int64_t daysFromCivil(std::int64_t year, unsigned month, unsigned day)
{
    year -= month <= 2;
    const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
    const unsigned yearOfEra = static_cast<unsigned>(year - era * 400);
    const unsigned dayOfYear = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    const unsigned dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;
    return era * 146097 + static_cast<std::int64_t>(dayOfEra) - 719468;
}

void civilFromDays(std::int64_t days, std::int64_t& year, unsigned& month, unsigned& day)
{
    days += 719468;
    const std::int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    const unsigned dayOfEra = static_cast<unsigned>(days - era * 146097);
    const unsigned yearOfEra
        = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) / 365;
    year = static_cast<std::int64_t>(yearOfEra) + era * 400;
    const unsigned dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
    const unsigned monthPrime = (5 * dayOfYear + 2) / 153;
    day = dayOfYear - (153 * monthPrime + 2) / 5 + 1;
    month = monthPrime + (monthPrime < 10 ? 3 : -9);
    year += month <= 2;
}

} // namespace

Result<std::optional<std::string>> readFileIfExists(const std::filesystem::path& path)
{
    std::error_code error;
    if (!std::filesystem::exists(path, error)) {
        if (error) {
            return fail("cannot stat " + path.string() + ": " + error.message());
        }
        return std::nullopt;
    }
    if (std::filesystem::is_directory(path, error)) {
        return fail(path.string() + " is a directory");
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return fail("cannot read " + path.string());
    }
    std::ostringstream content;
    content << in.rdbuf();
    if (in.bad()) {
        return fail("cannot read " + path.string());
    }
    return content.str();
}

Result<> writeFileAtomic(const std::filesystem::path& path, std::string_view content, int mode)
{
    auto temp = tempPathFor(path);
    std::string tempName = temp.string();
    UniqueFd fd(::mkstemp(tempName.data()));
    if (!fd) {
        return errnoFail("cannot create temporary file for " + path.string());
    }
    const auto discard = [&tempName] { ::unlink(tempName.c_str()); };

    std::size_t written = 0;
    while (written < content.size()) {
        const auto result = ::write(fd.get(), content.data() + written, content.size() - written);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            discard();
            return errnoFail("cannot write " + path.string());
        }
        written += static_cast<std::size_t>(result);
    }
    if (::fchmod(fd.get(), static_cast<mode_t>(mode)) < 0 || ::fsync(fd.get()) < 0) {
        discard();
        return errnoFail("cannot finish writing " + path.string());
    }
    fd.reset();
    if (::rename(tempName.c_str(), path.c_str()) < 0) {
        discard();
        return errnoFail("cannot replace " + path.string());
    }
    return fsyncDirectory(path);
}

Result<> removeFileIfExists(const std::filesystem::path& path)
{
    if (::unlink(path.c_str()) < 0) {
        if (errno == ENOENT) {
            return {};
        }
        return errnoFail("cannot remove " + path.string());
    }
    return fsyncDirectory(path);
}

Result<std::string> hostname()
{
    std::array<char, 256> buffer{};
    if (::gethostname(buffer.data(), buffer.size() - 1) < 0) {
        return errnoFail("gethostname");
    }
    buffer.back() = '\0';
    return std::string(buffer.data());
}

Result<> setHostname(std::string_view name)
{
    if (name.empty() || name.size() > 255
        || name.find_first_of(" \t\r\n") != std::string_view::npos) {
        return fail("invalid hostname '" + std::string(name) + "'");
    }
    auto current = hostname();
    if (current && *current == name) {
        return {};
    }
    if (::sethostname(name.data(), static_cast<int>(name.size())) < 0) {
        return errnoFail("sethostname '" + std::string(name) + "'");
    }
    return {};
}

Result<ResolvConf> parseResolvConf(std::string_view content)
{
    ResolvConf parsed;
    for (const auto& line : splitLines(content)) {
        const auto stripped = trim(line);
        if (stripped.empty() || stripped.front() == '#' || stripped.front() == ';') {
            parsed.preservedComments.push_back(line);
            continue;
        }
        const auto tokens = splitWhitespace(stripped);
        if (tokens.front() == "nameserver") {
            if (tokens.size() != 2 || !isIpAddress(tokens[1])) {
                return fail("malformed resolv.conf nameserver line: " + line);
            }
            if (!contains(parsed.resolver.servers, tokens[1])) {
                parsed.resolver.servers.push_back(tokens[1]);
            }
        } else if (tokens.front() == "search") {
            if (tokens.size() < 2) {
                return fail("malformed resolv.conf search line: " + line);
            }
            for (std::size_t i = 1; i < tokens.size(); ++i) {
                if (!contains(parsed.resolver.search, tokens[i])) {
                    parsed.resolver.search.push_back(tokens[i]);
                }
            }
        } else if (tokens.front() == "options") {
            for (std::size_t i = 1; i < tokens.size(); ++i) {
                const auto& option = tokens[i];
                if (option.starts_with("timeout:")) {
                    auto value = parsePositiveInt(std::string_view(option).substr(8));
                    if (!value) {
                        return fail("malformed resolv.conf option: " + option);
                    }
                    parsed.resolver.timeoutSeconds = value;
                } else if (option.starts_with("attempts:")) {
                    auto value = parsePositiveInt(std::string_view(option).substr(9));
                    if (!value) {
                        return fail("malformed resolv.conf option: " + option);
                    }
                    parsed.resolver.attempts = value;
                } else if (!contains(parsed.preservedOptions, option)) {
                    parsed.preservedOptions.push_back(option);
                }
            }
        } else {
            // domain, sortlist and anything else: keeping it next to the
            // modelled directives could change what the resolver does,
            // so the writer refuses instead of guessing.
            parsed.unmodeledLines.push_back(line);
        }
    }
    return parsed;
}

std::string renderResolvConf(const ResolvConf& preserved, const DnsResolverConfig& resolver)
{
    std::string out;
    for (const auto& comment : preserved.preservedComments) {
        out += comment + "\n";
    }
    if (!resolver.search.empty()) {
        out += "search";
        for (const auto& domain : resolver.search) {
            out += " " + domain;
        }
        out += "\n";
    }
    for (const auto& server : resolver.servers) {
        out += "nameserver " + server + "\n";
    }
    std::vector<std::string> options = preserved.preservedOptions;
    if (resolver.timeoutSeconds) {
        options.push_back("timeout:" + std::to_string(*resolver.timeoutSeconds));
    }
    if (resolver.attempts) {
        options.push_back("attempts:" + std::to_string(*resolver.attempts));
    }
    if (!options.empty()) {
        out += "options";
        for (const auto& option : options) {
            out += " " + option;
        }
        out += "\n";
    }
    return out;
}

Result<ResolvConf> readResolvConf(const SystemPaths& paths)
{
    auto content = readFileIfExists(paths.resolvConf);
    if (!content) {
        return std::unexpected(content.error());
    }
    if (!*content) {
        return ResolvConf{};
    }
    return parseResolvConf(**content);
}

Result<> checkResolvConfWritable(const SystemPaths& paths)
{
    std::error_code error;
    if (std::filesystem::is_symlink(paths.resolvConf, error)) {
        return fail(paths.resolvConf.string()
            + " is a symlink; whoever owns its target (resolvconf, DHCP) owns the resolver configuration");
    }
    auto parsed = readResolvConf(paths);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    if (!parsed->unmodeledLines.empty()) {
        return fail(paths.resolvConf.string() + " contains a directive ietf-system does not model ('"
            + trim(parsed->unmodeledLines.front())
            + "'); refusing to rewrite it");
    }
    return {};
}

Result<> writeResolvConf(const SystemPaths& paths, const DnsResolverConfig& resolver)
{
    if (auto writable = checkResolvConfWritable(paths); !writable) {
        return writable;
    }
    auto content = readFileIfExists(paths.resolvConf);
    if (!content) {
        return std::unexpected(content.error());
    }
    ResolvConf preserved;
    if (*content) {
        auto parsed = parseResolvConf(**content);
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        preserved = *parsed;
    }
    const auto rendered = renderResolvConf(preserved, resolver);
    if (*content && **content == rendered) {
        return {};
    }
    return writeFileAtomic(paths.resolvConf, rendered, 0644);
}

Result<NtpConf> parseNtpConf(std::string_view content)
{
    NtpConf parsed;
    for (const auto& line : splitLines(content)) {
        auto tokens = splitWhitespace(trim(line));
        // A # comment ends the directive.
        const auto comment = std::find_if(tokens.begin(), tokens.end(),
            [](const std::string& token) { return token.starts_with('#'); });
        tokens.erase(comment, tokens.end());
        if (tokens.empty()
            || (tokens.front() != "server" && tokens.front() != "peer" && tokens.front() != "pool")) {
            parsed.preservedLines.push_back(line);
            continue;
        }
        if (tokens.size() < 2) {
            return fail("malformed ntp.conf line: " + line);
        }
        NtpServer server;
        server.associationType = tokens.front();
        server.address = tokens[1];
        bool unmodeled = false;
        for (std::size_t i = 2; i < tokens.size(); ++i) {
            if (tokens[i] == "iburst") {
                server.iburst = true;
            } else if (tokens[i] == "prefer") {
                server.prefer = true;
            } else {
                unmodeled = true;
            }
        }
        if (unmodeled) {
            parsed.unmodeledServerLines.push_back(line);
        }
        parsed.servers.push_back(server);
    }
    return parsed;
}

std::string renderNtpConf(const NtpConf& preserved, const std::vector<NtpServer>& servers)
{
    std::string out;
    auto lines = preserved.preservedLines;
    while (!lines.empty() && trim(lines.back()).empty()) {
        lines.pop_back();
    }
    for (const auto& line : lines) {
        out += line + "\n";
    }
    for (const auto& server : servers) {
        out += server.associationType + " " + server.address;
        if (server.iburst) {
            out += " iburst";
        }
        if (server.prefer) {
            out += " prefer";
        }
        out += "\n";
    }
    return out;
}

Result<NtpConf> readNtpConf(const SystemPaths& paths)
{
    auto content = readFileIfExists(paths.ntpConf);
    if (!content) {
        return std::unexpected(content.error());
    }
    if (!*content) {
        return NtpConf{};
    }
    return parseNtpConf(**content);
}

Result<> checkNtpConfWritable(const SystemPaths& paths)
{
    std::error_code error;
    if (std::filesystem::is_symlink(paths.ntpConf, error)) {
        return fail(paths.ntpConf.string() + " is a symlink; refusing to replace it");
    }
    auto parsed = readNtpConf(paths);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    if (!parsed->unmodeledServerLines.empty()) {
        return fail(paths.ntpConf.string()
            + " contains a server line with options ietf-system does not model ('"
            + trim(parsed->unmodeledServerLines.front())
            + "'); refusing to rewrite it");
    }
    return {};
}

Result<> writeNtpConf(const SystemPaths& paths, const std::vector<NtpServer>& servers)
{
    if (auto writable = checkNtpConfWritable(paths); !writable) {
        return writable;
    }
    auto content = readFileIfExists(paths.ntpConf);
    if (!content) {
        return std::unexpected(content.error());
    }
    NtpConf preserved;
    if (*content) {
        auto parsed = parseNtpConf(**content);
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        preserved = *parsed;
    }
    const auto rendered = renderNtpConf(preserved, servers);
    if (*content && **content == rendered) {
        return {};
    }
    return writeFileAtomic(paths.ntpConf, rendered, 0644);
}

bool validTimezoneName(std::string_view name)
{
    if (name.empty() || name.size() > 128 || name.front() == '/' || name.back() == '/') {
        return false;
    }
    std::size_t start = 0;
    while (start < name.size()) {
        const auto slash = name.find('/', start);
        const auto component = name.substr(
            start, slash == std::string_view::npos ? std::string_view::npos : slash - start);
        if (component.empty() || component == "." || component == "..") {
            return false;
        }
        const char first = component.front();
        if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z')
                || (first >= '0' && first <= '9'))) {
            return false;
        }
        for (const char c : component) {
            const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '+' || c == '-';
            if (!ok) {
                return false;
            }
        }
        if (slash == std::string_view::npos) {
            break;
        }
        start = slash + 1;
    }
    return true;
}

Result<TimezoneState> readTimezoneState(const SystemPaths& paths)
{
    TimezoneState state;
    std::error_code error;
    if (std::filesystem::is_symlink(paths.localtime, error)) {
        auto target = std::filesystem::read_symlink(paths.localtime, error);
        if (!error) {
            state.localtimeSymlink = target.string();
        }
    }
    auto localtime = readFileIfExists(paths.localtime);
    if (!localtime) {
        return std::unexpected(localtime.error());
    }
    state.localtimeContent = *localtime;
    auto db = readFileIfExists(paths.zoneinfoDb);
    if (!db) {
        return std::unexpected(db.error());
    }
    state.zoneinfoDbContent = *db;
    if (state.zoneinfoDbContent) {
        const auto name = trim(splitLines(*state.zoneinfoDbContent).empty()
                ? std::string{}
                : splitLines(*state.zoneinfoDbContent).front());
        if (validTimezoneName(name)) {
            state.name = name;
        }
    }
    return state;
}

Result<> validateTimezone(const SystemPaths& paths, std::string_view name)
{
    if (!validTimezoneName(name)) {
        return fail("invalid timezone name '" + std::string(name) + "'");
    }
    const auto zoneFile = paths.zoneinfoDir / std::string(name);
    auto content = readFileIfExists(zoneFile);
    if (!content) {
        return std::unexpected(content.error());
    }
    if (!*content) {
        return fail("timezone '" + std::string(name) + "' does not exist below "
            + paths.zoneinfoDir.string());
    }
    if ((*content)->size() < 4 || (*content)->compare(0, 4, "TZif") != 0) {
        return fail("'" + std::string(name) + "' below " + paths.zoneinfoDir.string()
            + " is not a TZif zone file");
    }
    return {};
}

Result<> setTimezone(const SystemPaths& paths, std::string_view name)
{
    if (auto valid = validateTimezone(paths, name); !valid) {
        return valid;
    }
    auto zone = readFileIfExists(paths.zoneinfoDir / std::string(name));
    if (!zone || !*zone) {
        return fail("cannot read zone file for '" + std::string(name) + "'");
    }
    auto previous = readTimezoneState(paths);
    if (!previous) {
        return std::unexpected(previous.error());
    }
    if (previous->name && *previous->name == name
        && previous->localtimeContent && *previous->localtimeContent == **zone) {
        return {};
    }
    if (auto written = writeFileAtomic(paths.localtime, **zone, 0444); !written) {
        return written;
    }
    if (auto written = writeFileAtomic(paths.zoneinfoDb, std::string(name) + "\n", 0644);
        !written) {
        std::string message = written.error().message;
        if (auto restored = restoreTimezoneState(paths, *previous); !restored) {
            message += "; restoring the previous timezone also failed: "
                + restored.error().message;
        }
        return fail(message);
    }
    return {};
}

Result<> restoreTimezoneState(const SystemPaths& paths, const TimezoneState& state)
{
    if (state.localtimeSymlink) {
        auto temp = tempPathFor(paths.localtime);
        std::string tempName = temp.string();
        ::unlink(tempName.c_str());
        if (::symlink(state.localtimeSymlink->c_str(), tempName.c_str()) < 0) {
            return errnoFail("cannot recreate symlink " + paths.localtime.string());
        }
        if (::rename(tempName.c_str(), paths.localtime.c_str()) < 0) {
            ::unlink(tempName.c_str());
            return errnoFail("cannot replace " + paths.localtime.string());
        }
        if (auto synced = fsyncDirectory(paths.localtime); !synced) {
            return synced;
        }
    } else if (state.localtimeContent) {
        if (auto written = writeFileAtomic(paths.localtime, *state.localtimeContent, 0444);
            !written) {
            return written;
        }
    } else if (auto removed = removeFileIfExists(paths.localtime); !removed) {
        return removed;
    }
    if (state.zoneinfoDbContent) {
        return writeFileAtomic(paths.zoneinfoDb, *state.zoneinfoDbContent, 0644);
    }
    return removeFileIfExists(paths.zoneinfoDb);
}

Result<PlatformInfo> platformInfo()
{
    utsname info{};
    if (::uname(&info) < 0) {
        return errnoFail("uname");
    }
    return PlatformInfo{info.sysname, info.release, info.version, info.machine};
}

std::string formatDateTime(std::time_t seconds)
{
    const std::int64_t total = static_cast<std::int64_t>(seconds);
    std::int64_t days = total / 86400;
    std::int64_t daySeconds = total % 86400;
    if (daySeconds < 0) {
        daySeconds += 86400;
        --days;
    }
    std::int64_t year = 0;
    unsigned month = 0;
    unsigned day = 0;
    civilFromDays(days, year, month, day);
    std::array<char, 32> buffer{};
    std::snprintf(buffer.data(), buffer.size(), "%04lld-%02u-%02uT%02lld:%02lld:%02lldZ",
        static_cast<long long>(year), month, day,
        static_cast<long long>(daySeconds / 3600),
        static_cast<long long>((daySeconds % 3600) / 60),
        static_cast<long long>(daySeconds % 60));
    return buffer.data();
}

Result<std::timespec> parseDateTime(std::string_view text)
{
    const auto invalid = [&text] {
        return fail("invalid date-and-time '" + std::string(text) + "'");
    };
    // YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)
    if (text.size() < 20 || text[4] != '-' || text[7] != '-' || text[10] != 'T'
        || text[13] != ':' || text[16] != ':') {
        return invalid();
    }
    const auto number = [&text](std::size_t pos, std::size_t length) -> std::optional<int> {
        int value = 0;
        for (std::size_t i = 0; i < length; ++i) {
            const char c = text[pos + i];
            if (c < '0' || c > '9') {
                return std::nullopt;
            }
            value = value * 10 + (c - '0');
        }
        return value;
    };
    const auto year = number(0, 4);
    const auto month = number(5, 2);
    const auto day = number(8, 2);
    const auto hour = number(11, 2);
    const auto minute = number(14, 2);
    const auto second = number(17, 2);
    if (!year || !month || !day || !hour || !minute || !second || *month < 1 || *month > 12
        || *day < 1 || *day > 31 || *hour > 23 || *minute > 59 || *second > 59) {
        return invalid();
    }
    static constexpr std::array<int, 12> daysInMonth{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int maxDay = daysInMonth[static_cast<std::size_t>(*month - 1)];
    if (*month == 2 && ((*year % 4 == 0 && *year % 100 != 0) || *year % 400 == 0)) {
        maxDay = 29;
    }
    if (*day > maxDay) {
        return invalid();
    }

    std::size_t pos = 19;
    long nanoseconds = 0;
    if (pos < text.size() && text[pos] == '.') {
        ++pos;
        const std::size_t firstDigit = pos;
        long scale = 100'000'000;
        while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
            if (scale > 0) {
                nanoseconds += (text[pos] - '0') * scale;
                scale /= 10;
            }
            ++pos;
        }
        if (pos == firstDigit) {
            return invalid();
        }
    }

    std::int64_t offsetSeconds = 0;
    if (pos < text.size() && text[pos] == 'Z') {
        ++pos;
    } else if (pos + 6 == text.size() && (text[pos] == '+' || text[pos] == '-')
        && text[pos + 3] == ':') {
        const auto offsetHour = number(pos + 1, 2);
        const auto offsetMinute = number(pos + 4, 2);
        if (!offsetHour || !offsetMinute || *offsetHour > 23 || *offsetMinute > 59) {
            return invalid();
        }
        offsetSeconds = *offsetHour * 3600 + *offsetMinute * 60;
        if (text[pos] == '-') {
            offsetSeconds = -offsetSeconds;
        }
        pos += 6;
    } else {
        return invalid();
    }
    if (pos != text.size()) {
        return invalid();
    }

    const std::int64_t epoch = daysFromCivil(*year, static_cast<unsigned>(*month),
                                     static_cast<unsigned>(*day))
            * 86400
        + *hour * 3600 + *minute * 60 + *second - offsetSeconds;
    return std::timespec{static_cast<std::time_t>(epoch), nanoseconds};
}

Result<std::string> currentDateTime()
{
    std::timespec now{};
    if (::clock_gettime(CLOCK_REALTIME, &now) < 0) {
        return errnoFail("clock_gettime");
    }
    return formatDateTime(now.tv_sec);
}

Result<std::optional<std::string>> bootDateTime()
{
    timeval boot{};
    std::size_t length = sizeof(boot);
    if (::sysctlbyname("kern.boottime", &boot, &length, nullptr, 0) < 0
        || length < sizeof(boot)) {
        return std::nullopt;
    }
    return formatDateTime(boot.tv_sec);
}

Result<> setCurrentDateTime(std::string_view text)
{
    auto parsed = parseDateTime(text);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    if (::clock_settime(CLOCK_REALTIME, &*parsed) < 0) {
        return errnoFail("clock_settime");
    }
    return {};
}

namespace {

constexpr std::size_t kSparveriusMaxLine = 1024;

std::string percentEncode(std::string_view value)
{
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string encoded;
    for (const unsigned char c : value) {
        const bool plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '@' || c == '-';
        if (plain) {
            encoded.push_back(static_cast<char>(c));
        } else {
            encoded.push_back('%');
            encoded.push_back(kHex[c >> 4]);
            encoded.push_back(kHex[c & 0x0f]);
        }
    }
    return encoded;
}

std::string printableOnly(std::string_view text)
{
    std::string clean;
    for (const unsigned char c : text) {
        clean.push_back(c >= 0x20 && c < 0x7f ? static_cast<char>(c) : '?');
    }
    return clean;
}

const char* powerActionName(SystemPowerAction action)
{
    return action == SystemPowerAction::Restart ? "system-restart" : "system-shutdown";
}

} // namespace

std::string encodeSparveriusRequest(SystemPowerAction action,
    std::string_view user,
    std::uint32_t sessionId)
{
    std::string request = "SPARVERIUS/1 ";
    request += action == SystemPowerAction::Restart ? "RESTART" : "SHUTDOWN";
    request += " source=stellerid";
    if (!user.empty()) {
        request += " user=" + percentEncode(user);
    }
    request += " session=" + std::to_string(sessionId);
    request += '\n';
    return request;
}

Result<> parseSparveriusResponse(std::string_view line)
{
    const std::string text = trim(line);
    if (text == "OK" || text.starts_with("OK ")) {
        return {};
    }
    if (text == "ERR" || text.starts_with("ERR ")) {
        const auto rest = trim(std::string_view(text).substr(3));
        if (rest.empty()) {
            return fail("sparverius refused the request");
        }
        const auto split = rest.find(' ');
        const std::string code = rest.substr(0, split);
        const bool codeShape = !code.empty()
            && std::all_of(code.begin(), code.end(), [](unsigned char c) {
                   return (c >= 'a' && c <= 'z') || c == '-';
               });
        if (!codeShape) {
            return fail("malformed reply from the sparverius control socket");
        }
        const std::string message = split == std::string::npos
            ? std::string{}
            : printableOnly(trim(std::string_view(rest).substr(split + 1)));
        return fail("sparverius refused the request (" + code + ")"
            + (message.empty() ? std::string{} : ": " + message));
    }
    return fail("malformed reply from the sparverius control socket");
}

Result<> requestSparveriusPowerAction(const std::filesystem::path& socketPath,
    SystemPowerAction action,
    std::string_view user,
    std::uint32_t sessionId,
    int timeoutMs)
{
    const std::string name = powerActionName(action);
    if (socketPath.empty()) {
        return fail(name + " is not available: no sparverius control socket is configured "
                           "(PID 1 owns shutdown sequencing)");
    }
    if (timeoutMs <= 0) {
        return fail(name + ": invalid sparverius IPC timeout");
    }
    struct stat st {};
    if (::stat(socketPath.c_str(), &st) < 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return fail(name + " is not available: sparverius control socket "
                + socketPath.string()
                + " does not exist (PID 1 owns shutdown sequencing and no "
                  "sparverius IPC is present)");
        }
        return errnoFail("stat sparverius control socket " + socketPath.string());
    }
    if (!S_ISSOCK(st.st_mode)) {
        return fail(name + " is not available: " + socketPath.string()
            + " is not a UNIX socket");
    }

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (socketPath.string().size() >= sizeof(address.sun_path)) {
        return fail(name + ": sparverius control socket path is too long: "
            + socketPath.string());
    }
    std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);

    UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM, 0));
    if (!fd) {
        return errnoFail("socket for sparverius control connection");
    }
    const int flags = ::fcntl(fd.get(), F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
        return errnoFail("fcntl sparverius control socket");
    }
    if (::connect(fd.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0
        && errno != EINPROGRESS) {
        return errnoFail("connect to sparverius control socket " + socketPath.string());
    }
    pollfd pfd{.fd = fd.get(), .events = POLLOUT, .revents = 0};
    int polled = 0;
    do {
        polled = ::poll(&pfd, 1, timeoutMs);
    } while (polled < 0 && errno == EINTR);
    if (polled == 0) {
        return fail(name + ": timed out connecting to the sparverius control socket "
            + socketPath.string());
    }
    if (polled < 0) {
        return errnoFail("poll sparverius control socket");
    }
    int socketError = 0;
    socklen_t errorLength = sizeof(socketError);
    if (::getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &socketError, &errorLength) < 0) {
        return errnoFail("getsockopt sparverius control socket");
    }
    if (socketError != 0) {
        errno = socketError;
        return errnoFail("connect to sparverius control socket " + socketPath.string());
    }
    if (::fcntl(fd.get(), F_SETFL, flags) < 0) {
        return errnoFail("fcntl sparverius control socket");
    }
    timeval timeout{};
    timeout.tv_sec = timeoutMs / 1000;
    timeout.tv_usec = (timeoutMs % 1000) * 1000;
    if (::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0
        || ::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
        return errnoFail("setsockopt sparverius control socket");
    }

    const std::string request = encodeSparveriusRequest(action, user, sessionId);
    std::size_t sent = 0;
    while (sent < request.size()) {
#ifdef MSG_NOSIGNAL
        const auto written = ::send(fd.get(), request.data() + sent,
            request.size() - sent, MSG_NOSIGNAL);
#else
        const auto written = ::send(fd.get(), request.data() + sent,
            request.size() - sent, 0);
#endif
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return errnoFail("send to sparverius control socket");
        }
        sent += static_cast<std::size_t>(written);
    }
    // One request per connection: half-close so sparverius sees the
    // request is complete even if it reads to EOF.
    ::shutdown(fd.get(), SHUT_WR);

    std::string reply;
    std::array<char, 256> buffer{};
    while (reply.find('\n') == std::string::npos) {
        const auto received = ::recv(fd.get(), buffer.data(), buffer.size(), 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return fail(name + ": timed out waiting for sparverius to reply; "
                                   "the request may already have been accepted");
            }
            return errnoFail("recv from sparverius control socket");
        }
        if (received == 0) {
            break;
        }
        reply.append(buffer.data(), static_cast<std::size_t>(received));
        if (reply.size() > kSparveriusMaxLine) {
            return fail("malformed reply from the sparverius control socket (too long)");
        }
    }
    if (trim(reply).empty()) {
        return fail(name + ": sparverius closed the control connection without "
                           "replying; the request may already have been accepted");
    }
    return parseSparveriusResponse(reply.substr(0, reply.find('\n')));
}

} // namespace stelleri::kernel
