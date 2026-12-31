#include "kernel/Sparverius.hpp"

#include "kernel/UniqueFd.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <format>

namespace stelleri::kernel {
namespace {

constexpr std::size_t kMaxLine = 64 * 1024;
constexpr std::size_t kMaxReply = 1024 * 1024;

std::unexpected<Error> errnoFail(const std::string& what)
{
    const int code = errno;
    return fail(std::format("{}: {}", what, std::strerror(code)), code);
}

bool plainValueChar(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '@'
        || c == '-' || c == '/';
}

bool validVerb(std::string_view verb)
{
    return !verb.empty()
        && std::all_of(verb.begin(), verb.end(), [](unsigned char c) {
               return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                   || c == '_';
           });
}

bool validKey(std::string_view key)
{
    return !key.empty()
        && std::all_of(key.begin(), key.end(), [](unsigned char c) {
               return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                   || c == '_' || c == '.' || c == '-';
           });
}

std::string printableOnly(std::string_view text)
{
    std::string clean;
    for (const unsigned char c : text) {
        clean.push_back(c >= 0x20 && c < 0x7f ? static_cast<char>(c) : '?');
    }
    return clean;
}

} // namespace

std::optional<std::string> SparveriusReply::field(std::string_view key) const
{
    const auto it = fields.find(std::string(key));
    if (it == fields.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::vector<std::string> SparveriusReply::list(std::string_view key) const
{
    std::vector<std::string> result;
    for (const auto& [name, value] : repeated) {
        if (name == key) {
            result.push_back(value);
        }
    }
    return result;
}

std::string sparveriusEncodeValue(std::string_view value)
{
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string encoded;
    for (const unsigned char c : value) {
        if (plainValueChar(c)) {
            encoded.push_back(static_cast<char>(c));
        } else {
            encoded.push_back('%');
            encoded.push_back(kHex[c >> 4]);
            encoded.push_back(kHex[c & 0x0f]);
        }
    }
    return encoded;
}

std::optional<std::string> sparveriusDecodeValue(std::string_view value)
{
    const auto hexValue = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        return -1;
    };
    std::string decoded;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '%') {
            decoded.push_back(value[i]);
            continue;
        }
        if (i + 2 >= value.size()) {
            return std::nullopt;
        }
        const int hi = hexValue(value[i + 1]);
        const int lo = hexValue(value[i + 2]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        decoded.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
    }
    return decoded;
}

Result<std::string> encodeSparveriusRequest(const SparveriusRequest& request)
{
    if (!validVerb(request.verb)) {
        return fail(std::format("invalid sparverius IPC verb '{}'", request.verb));
    }
    std::string line = std::format("SPARVERIUS/2 {} source=stellerid", request.verb);
    for (const auto& [key, value] : request.fields) {
        if (!validKey(key)) {
            return fail(std::format("invalid sparverius IPC field key '{}'", key));
        }
        line.append(std::format(" {}={}", key, sparveriusEncodeValue(value)));
    }
    line += '\n';
    if (line.size() > kMaxLine) {
        return fail(std::format("sparverius IPC request for {} is too long ({} bytes)",
            request.verb, line.size()));
    }
    return line;
}

Result<SparveriusReply> parseSparveriusReply(std::string_view text)
{
    // Lines: first is OK [key=value ...] or ERR <code> [message];
    // status replies may add FIELD key=value lines and end with
    // END. A single OK/ERR line with no END is also complete
    // (the connection closes after it).
    std::vector<std::string_view> lines;
    std::size_t start = 0;
    while (start < text.size()) {
        const auto newline = text.find('\n', start);
        const auto line = text.substr(start,
            newline == std::string_view::npos ? std::string_view::npos
                                              : newline - start);
        if (!line.empty() && line.back() == '\r') {
            lines.push_back(line.substr(0, line.size() - 1));
        } else if (!line.empty()) {
            lines.push_back(line);
        }
        if (newline == std::string_view::npos) {
            break;
        }
        start = newline + 1;
    }
    if (lines.empty()) {
        return fail("malformed reply from the sparverius control socket " "(empty)");
    }
    const std::string_view first = lines.front();
    if (first == "ERR" || first.starts_with("ERR ")) {
        const auto rest = first.size() > 3 ? first.substr(4) : std::string_view{};
        const auto split = rest.find(' ');
        const std::string code(rest.substr(0, split));
        const bool codeShape = !code.empty()
            && std::all_of(code.begin(), code.end(), [](unsigned char c) {
                   return (c >= 'a' && c <= 'z') || c == '-';
               });
        if (!codeShape) {
            return fail("malformed reply from the sparverius control socket");
        }
        const std::string message = split == std::string_view::npos
            ? std::string{}
            : printableOnly(rest.substr(split + 1));
        return fail(std::format("sparverius refused the request ({}){}",
            code, message.empty() ? std::string{} : std::format(": {}", message)));
    }
    if (first != "OK" && !first.starts_with("OK ")) {
        return fail("malformed reply from the sparverius control socket");
    }
    SparveriusReply reply;
    const auto addFields = [&reply](std::string_view rest) -> Result<> {
        while (!rest.empty()) {
            const auto split = rest.find(' ');
            const auto token = rest.substr(0, split);
            rest = split == std::string_view::npos
                ? std::string_view{}
                : rest.substr(split + 1);
            if (token.empty()) {
                continue;
            }
            const auto equals = token.find('=');
            if (equals == std::string_view::npos
                || !validKey(token.substr(0, equals))) {
                return fail(std::format("malformed field in sparverius reply: {}", printableOnly(token)));
            }
            auto value = sparveriusDecodeValue(token.substr(equals + 1));
            if (!value) {
                return fail(std::format("malformed percent-encoding in sparverius reply field {}", std::string(token.substr(0, equals))));
            }
            const std::string key(token.substr(0, equals));
            reply.repeated.emplace_back(key, *value);
            reply.fields[key] = *value;
        }
        return {};
    };
    if (first.size() > 2) {
        if (auto res = addFields(first.substr(3)); !res) {
            return std::unexpected(res.error());
        }
    }
    for (std::size_t i = 1; i < lines.size(); ++i) {
        const std::string_view line = lines[i];
        if (line == "END") {
            if (i + 1 != lines.size()) {
                return fail("malformed reply from the sparverius control " "socket (data after END)");
            }
            break;
        }
        if (!line.starts_with("FIELD ")) {
            return fail("malformed reply from the sparverius control socket");
        }
        if (auto res = addFields(line.substr(6)); !res) {
            return std::unexpected(res.error());
        }
    }
    return reply;
}

bool sparveriusSocketPresent(
    const std::optional<std::filesystem::path>& socketPath)
{
    if (!socketPath || socketPath->empty()) {
        return false;
    }
    struct stat st {};
    return ::stat(socketPath->c_str(), &st) == 0 && S_ISSOCK(st.st_mode);
}

Result<SparveriusReply> sparveriusRequest(
    const std::optional<std::filesystem::path>& socketPath,
    const SparveriusRequest& request, int timeoutSeconds)
{
    if (!socketPath || socketPath->empty()) {
        return fail(std::format(
            "{} is not available: no sparverius control socket is configured (sparverius supervises jails, VMs and ZFS; stelleri does not emulate it locally)",
            request.verb));
    }
    if (timeoutSeconds <= 0) {
        return fail(std::format("{}: invalid sparverius IPC timeout", request.verb));
    }
    auto encoded = encodeSparveriusRequest(request);
    if (!encoded) {
        return std::unexpected(encoded.error());
    }
    struct stat st {};
    if (::stat(socketPath->c_str(), &st) < 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return fail(std::format(
                "{} is not available: sparverius control socket {} does not exist (sparverius supervises jails, VMs and ZFS and no sparverius IPC is present)",
                request.verb, socketPath->string()));
        }
        return errnoFail(std::format("stat sparverius control socket {}", socketPath->string()));
    }
    if (!S_ISSOCK(st.st_mode)) {
        return fail(std::format("{} is not available: {} is not a UNIX socket",
            request.verb, socketPath->string()));
    }

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (socketPath->string().size() >= sizeof(address.sun_path)) {
        return fail(std::format("{}: sparverius control socket path is too long: {}",
            request.verb, socketPath->string()));
    }
    std::strncpy(address.sun_path, socketPath->c_str(),
        sizeof(address.sun_path) - 1);

    UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM, 0));
    if (!fd) {
        return errnoFail("socket for sparverius control connection");
    }
    const int flags = ::fcntl(fd.get(), F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
        return errnoFail("fcntl sparverius control socket");
    }
    if (::connect(fd.get(), reinterpret_cast<sockaddr*>(&address),
            sizeof(address))
            < 0
        && errno != EINPROGRESS) {
        return errnoFail(std::format("connect to sparverius control socket {}",
            socketPath->string()));
    }
    pollfd pfd{.fd = fd.get(), .events = POLLOUT, .revents = 0};
    int polled = 0;
    do {
        polled = ::poll(&pfd, 1, timeoutSeconds * 1000);
    } while (polled < 0 && errno == EINTR);
    if (polled == 0) {
        return fail(std::format(
            "{}: timed out connecting to the sparverius control socket {}",
            request.verb, socketPath->string()));
    }
    if (polled < 0) {
        return errnoFail("poll sparverius control socket");
    }
    int socketError = 0;
    socklen_t errorLength = sizeof(socketError);
    if (::getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &socketError,
            &errorLength)
        < 0) {
        return errnoFail("getsockopt sparverius control socket");
    }
    if (socketError != 0) {
        errno = socketError;
        return errnoFail(std::format("connect to sparverius control socket {}", socketPath->string()));
    }
    if (::fcntl(fd.get(), F_SETFL, flags) < 0) {
        return errnoFail("fcntl sparverius control socket");
    }
    timeval timeout{};
    timeout.tv_sec = timeoutSeconds;
    if (::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
            sizeof(timeout))
            < 0
        || ::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout,
               sizeof(timeout))
            < 0) {
        return errnoFail("setsockopt sparverius control socket");
    }

    std::size_t sent = 0;
    while (sent < encoded->size()) {
#ifdef MSG_NOSIGNAL
        const auto written = ::send(fd.get(), encoded->data() + sent,
            encoded->size() - sent, MSG_NOSIGNAL);
#else
        const auto written = ::send(fd.get(), encoded->data() + sent,
            encoded->size() - sent, 0);
#endif
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return errnoFail("send to sparverius control socket");
        }
        sent += static_cast<std::size_t>(written);
    }
    ::shutdown(fd.get(), SHUT_WR);

    std::string reply;
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto received = ::recv(fd.get(), buffer.data(), buffer.size(), 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return fail(std::format(
                    "{}: timed out waiting for sparverius to reply; the request may already have been accepted",
                    request.verb));
            }
            return errnoFail("recv from sparverius control socket");
        }
        if (received == 0) {
            break;
        }
        reply.append(buffer.data(), static_cast<std::size_t>(received));
        if (reply.size() > kMaxReply) {
            return fail("malformed reply from the sparverius control " "socket (too long)");
        }
        if (reply.ends_with("\nEND\n") || reply == "END\n") {
            break;
        }
    }
    if (reply.empty()) {
        return fail(std::format(
            "{}: sparverius closed the control connection without replying; the request may already have been accepted",
            request.verb));
    }
    return parseSparveriusReply(reply);
}

} // namespace stelleri::kernel
