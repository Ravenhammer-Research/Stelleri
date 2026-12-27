#include "kernel/Jail.hpp"

#include "kernel/UniqueFd.hpp"

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <net/if.h>

#include <ifaddrs.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <set>

namespace stelleri::kernel {
namespace {

Error errnoError(std::string_view what)
{
    return Error(std::string(what) + ": " + std::strerror(errno), errno);
}

/// One jail_get(2) call. The search key is exactly one of `name`
/// (by name) or `lastJid` (the jail above that JID, for listing);
/// the other key parameters are cleared, as jail(2) requires.
/// Parameters read: jid, name, path, host.hostname, persist and,
/// when `withVnet`, vnet. The vnet parameter only exists on a
/// VIMAGE kernel; asking for it there fails with EINVAL, which
/// the caller turns into a retry without it so the error it
/// reports can say so instead of failing obscurely.
///
/// Returns the JID, or -1 with errno set (ENOENT = no such jail /
/// no jail above lastJid).
int jailGet(const std::optional<std::string>& name,
    const std::optional<int>& lastJid, bool withVnet, JailInfo& info)
{
    // Buffers the kernel writes into. Sizes are the parameter
    // maxima: jail names and hostnames fit MAXHOSTNAMELEN, path
    // is a filesystem path.
    std::array<char, 256> nameBuffer{};
    std::array<char, MAXPATHLEN> pathBuffer{};
    std::array<char, 256> hostnameBuffer{};
    if (name) {
        ::strlcpy(nameBuffer.data(), name->c_str(), nameBuffer.size());
    }
    int jid = 0;
    int last = lastJid.value_or(0);
    int persist = 0;
    int vnet = 0;

    // Parameter names are passed as NUL-terminated strings in
    // alternating name/value iovecs. The string literals outlive
    // the call; the value buffers above do too.
    auto param = [](const char* paramName, void* value, std::size_t len) {
        return std::array<iovec, 2>{
            iovec{const_cast<char*>(paramName), std::strlen(paramName) + 1},
            iovec{value, len},
        };
    };
    std::vector<std::array<iovec, 2>> params;
    if (lastJid) {
        params.push_back(param("lastjid", &last, sizeof(last)));
    }
    params.push_back(param("jid", &jid, sizeof(jid)));
    params.push_back(param("name", nameBuffer.data(), nameBuffer.size()));
    params.push_back(param("path", pathBuffer.data(), pathBuffer.size()));
    params.push_back(
        param("host.hostname", hostnameBuffer.data(), hostnameBuffer.size()));
    params.push_back(param("persist", &persist, sizeof(persist)));
    if (withVnet) {
        params.push_back(param("vnet", &vnet, sizeof(vnet)));
    }
    std::vector<iovec> iov;
    for (auto& pair : params) {
        iov.push_back(pair[0]);
        iov.push_back(pair[1]);
    }

    const int result = ::jail_get(iov.data(),
        static_cast<u_int>(iov.size()), 0);
    if (result < 0) {
        return result;
    }
    info.jid = result;
    // The kernel NUL-terminates what it writes; force it anyway so
    // a full buffer can never run past the end.
    nameBuffer.back() = '\0';
    pathBuffer.back() = '\0';
    hostnameBuffer.back() = '\0';
    info.name = nameBuffer.data();
    info.path = pathBuffer.data();
    info.hostname = hostnameBuffer.data();
    info.persist = persist != 0;
    info.vnetKnown = withVnet;
    info.vnet = withVnet && vnet != 0;
    return result;
}

/// jailGet with the no-VIMAGE fallback: a kernel without the vnet
/// parameter rejects the whole call with EINVAL, so retry without
/// it and mark vnetKnown=false.
int jailGetAny(const std::optional<std::string>& name,
    const std::optional<int>& lastJid, JailInfo& info)
{
    const int result = jailGet(name, lastJid, true, info);
    if (result >= 0 || errno != EINVAL) {
        return result;
    }
    return jailGet(name, lastJid, false, info);
}

Result<> vnetIoctl(const std::string& interface, int jid, u_long request,
    const char* what)
{
    if (interface.empty() || interface.size() >= IFNAMSIZ) {
        return fail(std::string(what) + ": interface name '" + interface
            + "' does not fit IFNAMSIZ");
    }
    if (jid <= 0) {
        return fail(std::string(what) + ": invalid jail id "
            + std::to_string(jid));
    }
    UniqueFd socket(::socket(AF_INET, SOCK_DGRAM, 0));
    if (!socket) {
        return std::unexpected(errnoError("socket for vnet ioctl"));
    }
    ifreq req{};
    ::strlcpy(req.ifr_name, interface.c_str(), IFNAMSIZ);
    req.ifr_jid = jid;
    if (::ioctl(socket.get(), request, &req) != 0) {
        return std::unexpected(errnoError(std::string(what) + " " + interface
            + " jail " + std::to_string(jid)));
    }
    return {};
}

} // namespace

Result<std::optional<JailInfo>> findJail(const std::string& name)
{
    JailInfo info;
    if (jailGetAny(name, std::nullopt, info) < 0) {
        if (errno == ENOENT) {
            return std::optional<JailInfo>{};
        }
        return std::unexpected(errnoError("jail_get name=" + name));
    }
    return info;
}

Result<std::vector<JailInfo>> listJails()
{
    std::vector<JailInfo> result;
    int lastJid = 0;
    for (;;) {
        JailInfo info;
        if (jailGetAny(std::nullopt, lastJid, info) < 0) {
            if (errno == ENOENT) {
                return result;
            }
            return std::unexpected(errnoError("jail_get lastjid="
                + std::to_string(lastJid)));
        }
        lastJid = info.jid;
        result.push_back(std::move(info));
    }
}

Result<> moveInterfaceToJail(const std::string& interface, int jid)
{
    // SIOCSIFVNET: if_vmove_loan() in the kernel. The interface
    // must be in the caller's (host) vnet and the jail a child
    // prison with its own vnet; anything else is the kernel's
    // error, reported as-is.
    return vnetIoctl(interface, jid, SIOCSIFVNET, "SIOCSIFVNET");
}

Result<> reclaimInterfaceFromJail(const std::string& interface, int jid)
{
    // SIOCSIFRVNET: if_vmove_reclaim(). Issued from the host with
    // the interface name as it is inside the jail.
    return vnetIoctl(interface, jid, SIOCSIFRVNET, "SIOCSIFRVNET");
}

Result<std::vector<std::string>> listJailInterfaces(int jid)
{
    if (jid <= 0) {
        return fail("listJailInterfaces: invalid jail id "
            + std::to_string(jid));
    }
    int pipeFds[2];
    if (::pipe(pipeFds) != 0) {
        return std::unexpected(errnoError("pipe for jail interface list"));
    }
    UniqueFd readEnd(pipeFds[0]);
    UniqueFd writeEnd(pipeFds[1]);

    const pid_t child = ::fork();
    if (child < 0) {
        return std::unexpected(errnoError("fork for jail interface list"));
    }
    if (child == 0) {
        // Child: attach to the jail (irreversible, which is why
        // this is a child), list interfaces, write one name per
        // line, _exit. No C++ destructors, no return into the
        // daemon. Exit codes: 1 attach failed, 2 list failed,
        // 3 write failed; errno is written as a first line
        // "errno <n>" on failure so the parent can report it.
        readEnd.reset();
        const int out = writeEnd.release();
        auto failChild = [out](int code) [[noreturn]] {
            const std::string line = "errno " + std::to_string(errno) + "\n";
            [[maybe_unused]] const auto written
                = ::write(out, line.data(), line.size());
            ::_exit(code);
        };
        if (::jail_attach(jid) != 0) {
            failChild(1);
        }
        ifaddrs* addresses = nullptr;
        if (::getifaddrs(&addresses) != 0) {
            failChild(2);
        }
        std::set<std::string> names;
        for (ifaddrs* entry = addresses; entry != nullptr;
             entry = entry->ifa_next) {
            if (entry->ifa_name != nullptr) {
                names.emplace(entry->ifa_name);
            }
        }
        std::string text;
        for (const auto& name : names) {
            text += name;
            text += '\n';
        }
        std::size_t offset = 0;
        while (offset < text.size()) {
            const auto written = ::write(out, text.data() + offset,
                text.size() - offset);
            if (written <= 0) {
                ::_exit(3);
            }
            offset += static_cast<std::size_t>(written);
        }
        ::_exit(0);
    }

    writeEnd.reset();
    std::string text;
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto count = ::read(readEnd.get(), buffer.data(), buffer.size());
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            const Error error = errnoError("read jail interface list");
            int status = 0;
            while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
            return std::unexpected(error);
        }
        if (count == 0) {
            break;
        }
        text.append(buffer.data(), static_cast<std::size_t>(count));
        if (text.size() > 1024 * 1024) {
            // A jail with a megabyte of interface names is not a
            // jail, it is a bug; do not buffer without bound.
            int status = 0;
            while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
            return fail("jail interface list is implausibly large");
        }
    }
    int status = 0;
    while (::waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            return std::unexpected(errnoError("waitpid for jail interface list"));
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        int childErrno = 0;
        if (text.starts_with("errno ")) {
            childErrno = std::atoi(text.c_str() + 6);
        }
        const char* what = WIFEXITED(status) && WEXITSTATUS(status) == 1
            ? "jail_attach"
            : "getifaddrs in jail";
        return fail(std::string(what) + " for jail " + std::to_string(jid)
                + (childErrno != 0
                        ? ": " + std::string(std::strerror(childErrno))
                        : " failed"),
            childErrno);
    }
    std::vector<std::string> result;
    std::size_t start = 0;
    while (start < text.size()) {
        const auto newline = text.find('\n', start);
        const auto line = text.substr(start,
            newline == std::string::npos ? std::string::npos : newline - start);
        if (!line.empty()) {
            result.push_back(line);
        }
        if (newline == std::string::npos) {
            break;
        }
        start = newline + 1;
    }
    std::sort(result.begin(), result.end());
    return result;
}

bool validJailName(const std::string& name)
{
    if (name.empty() || name.size() > 64) {
        return false;
    }
    return std::none_of(name.begin(), name.end(), [](char c) {
        return c == '.' || c == '/' || c == ' ' || c == '\t' || c == '\n'
            || c == '\'' || c == '"';
    });
}

bool validEpairPairName(const std::string& name)
{
    if (!name.starts_with("epair") || name.size() <= 5) {
        return false;
    }
    // epair<N> with N a unit number; the ends epair<N>a/b must
    // still fit IFNAMSIZ.
    if (name.size() + 1 >= IFNAMSIZ) {
        return false;
    }
    return std::all_of(name.begin() + 5, name.end(),
        [](char c) { return c >= '0' && c <= '9'; });
}

std::optional<std::pair<std::string, std::string>> epairEnds(
    const std::string& name)
{
    if (!validEpairPairName(name)) {
        return std::nullopt;
    }
    return std::pair{name + "a", name + "b"};
}


Result<> applyInJail(int jid, const JailNetworkOps& ops)
{
    if (jid <= 0) {
        return fail("applyInJail: invalid jail id " + std::to_string(jid));
    }
    if (ops.empty()) {
        return {};
    }
    int pipeFds[2];
    if (::pipe(pipeFds) != 0) {
        return std::unexpected(errnoError("pipe for in-jail apply"));
    }
    UniqueFd readEnd(pipeFds[0]);
    UniqueFd writeEnd(pipeFds[1]);

    const pid_t child = ::fork();
    if (child < 0) {
        return std::unexpected(errnoError("fork for in-jail apply"));
    }
    if (child == 0) {
        // Child: attach (irreversible, hence a child), apply with
        // the ordinary kernel wrappers -- they now operate on the
        // jail's stack -- report one line, _exit. No destructors,
        // no return into the daemon.
        readEnd.reset();
        const int out = writeEnd.release();
        auto report = [out](const std::string& line, int code) [[noreturn]] {
            std::size_t offset = 0;
            while (offset < line.size()) {
                const auto written
                    = ::write(out, line.data() + offset, line.size() - offset);
                if (written <= 0) {
                    break;
                }
                offset += static_cast<std::size_t>(written);
            }
            ::_exit(code);
        };
        if (::jail_attach(jid) != 0) {
            report("ERR jail_attach jail " + std::to_string(jid) + ": "
                    + std::strerror(errno) + "\n",
                1);
        }
        const auto ignored = [](const Result<>& res, int code) {
            return res || res.error().code == code;
        };
        for (const auto& [interface, address] : ops.removeAddresses) {
            auto res = Interface(interface).removeAddress(address);
            // EADDRNOTAVAIL: already gone, which is the goal.
            if (!ignored(res, EADDRNOTAVAIL)) {
                report("ERR remove address from " + interface + " in jail "
                        + std::to_string(jid) + ": " + res.error().message
                        + "\n",
                    2);
            }
        }
        if (!ops.removeRoutes.empty() || !ops.addRoutes.empty()) {
            auto socket = RouteSocket::open(0);
            if (!socket) {
                report("ERR open route socket in jail "
                        + std::to_string(jid) + ": " + socket.error().message
                        + "\n",
                    2);
            }
            for (const auto& route : ops.removeRoutes) {
                auto res = socket->remove(route);
                if (!ignored(res, ESRCH)) {
                    report("ERR remove route in jail " + std::to_string(jid)
                            + ": " + res.error().message + "\n",
                        2);
                }
            }
            for (const auto& route : ops.addRoutes) {
                auto res = socket->add(route);
                if (!ignored(res, EEXIST)) {
                    report("ERR add route in jail " + std::to_string(jid)
                            + ": " + res.error().message + "\n",
                        2);
                }
            }
        }
        for (const auto& interface : ops.interfaces) {
            Interface target(interface.name);
            if (interface.mtu) {
                if (auto res = target.setMtu(*interface.mtu); !res) {
                    report("ERR set mtu on " + interface.name + " in jail "
                            + std::to_string(jid) + ": " + res.error().message
                            + "\n",
                        2);
                }
            }
            for (const auto& address : interface.addresses) {
                auto res = target.addAddress(address);
                if (!ignored(res, EEXIST)) {
                    report("ERR add address to " + interface.name
                            + " in jail " + std::to_string(jid) + ": "
                            + res.error().message + "\n",
                        2);
                }
            }
            if (interface.enabled) {
                if (auto res = target.setEnabled(*interface.enabled); !res) {
                    report("ERR set enabled on " + interface.name
                            + " in jail " + std::to_string(jid) + ": "
                            + res.error().message + "\n",
                        2);
                }
            }
        }
        report("OK\n", 0);
    }

    writeEnd.reset();
    std::string text;
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto count = ::read(readEnd.get(), buffer.data(), buffer.size());
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            const Error error = errnoError("read in-jail apply result");
            int status = 0;
            while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
            return std::unexpected(error);
        }
        if (count == 0) {
            break;
        }
        text.append(buffer.data(), static_cast<std::size_t>(count));
        if (text.size() > 64 * 1024) {
            int status = 0;
            while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
            return fail("in-jail apply result is implausibly large");
        }
    }
    int status = 0;
    while (::waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            return std::unexpected(errnoError("waitpid for in-jail apply"));
        }
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0
        && text.starts_with("OK")) {
        return {};
    }
    if (text.starts_with("ERR ")) {
        std::string message = text.substr(4);
        while (!message.empty()
            && (message.back() == '\n' || message.back() == '\r')) {
            message.pop_back();
        }
        return fail(message);
    }
    return fail("in-jail apply for jail " + std::to_string(jid)
        + " failed without a report (child status "
        + std::to_string(status) + ")");
}

} // namespace stelleri::kernel
