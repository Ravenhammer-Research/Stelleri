#include "kernel/System.hpp"

#include "kernel/UniqueFd.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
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
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <sstream>

namespace stelleri::kernel {
  namespace {

    std::unexpected<Error> errnoFail(const std::string& what)
    {
      const int code = errno;
      return fail(std::format("{}: {}", what, std::strerror(code)), code);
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

    bool contains(
      const std::vector<std::string>& values, const std::string& value)
    {
      return std::find(values.begin(), values.end(), value) != values.end();
    }

    Result<> fsyncDirectory(const std::filesystem::path& path)
    {
      const auto parent = path.parent_path().empty()
        ? std::filesystem::path(".")
        : path.parent_path();
      UniqueFd dir(::open(parent.c_str(), O_RDONLY | O_DIRECTORY));
      if (!dir) {
        return errnoFail(
          std::format("cannot open directory {}", parent.string()));
      }
      if (::fsync(dir.get()) < 0) {
        return errnoFail(
          std::format("cannot fsync directory {}", parent.string()));
      }
      return {};
    }

    std::filesystem::path tempPathFor(const std::filesystem::path& path)
    {
      const auto parent = path.parent_path().empty()
        ? std::filesystem::path(".")
        : path.parent_path();
      return parent /
        std::format("{}.stelleri-XXXXXX", path.filename().string());
    }

    bool isIpAddress(const std::string& text)
    {
      in_addr addr4{};
      in6_addr addr6{};
      return ::inet_pton(AF_INET, text.c_str(), &addr4) == 1 ||
        ::inet_pton(AF_INET6, text.c_str(), &addr6) == 1;
    }

    // Howard Hinnant's civil-date algorithms: exact, no timezone database,
    // no timegm() portability question.
    std::int64_t daysFromCivil(std::int64_t year, unsigned month, unsigned day)
    {
      year -= month <= 2;
      const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
      const unsigned yearOfEra = static_cast<unsigned>(year - era * 400);
      const unsigned dayOfYear =
        (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
      const unsigned dayOfEra =
        yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;
      return era * 146097 + static_cast<std::int64_t>(dayOfEra) - 719468;
    }

    void civilFromDays(
      std::int64_t days, std::int64_t& year, unsigned& month, unsigned& day)
    {
      days += 719468;
      const std::int64_t era = (days >= 0 ? days : days - 146096) / 146097;
      const unsigned dayOfEra = static_cast<unsigned>(days - era * 146097);
      const unsigned yearOfEra =
        (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) /
        365;
      year = static_cast<std::int64_t>(yearOfEra) + era * 400;
      const unsigned dayOfYear =
        dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
      const unsigned monthPrime = (5 * dayOfYear + 2) / 153;
      day = dayOfYear - (153 * monthPrime + 2) / 5 + 1;
      month = monthPrime + (monthPrime < 10 ? 3 : -9);
      year += month <= 2;
    }

  } // namespace

  Result<std::optional<std::string>> readFileIfExists(
    const std::filesystem::path& path)
  {
    std::error_code error;
    if (!std::filesystem::exists(path, error)) {
      if (error) {
        return fail(
          std::format("cannot stat {}: {}", path.string(), error.message()));
      }
      return std::nullopt;
    }
    if (std::filesystem::is_directory(path, error)) {
      return fail(std::format("{} is a directory", path.string()));
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
      return fail(std::format("cannot read {}", path.string()));
    }
    std::ostringstream content;
    content << in.rdbuf();
    if (in.bad()) {
      return fail(std::format("cannot read {}", path.string()));
    }
    return content.str();
  }

  Result<> writeFileAtomic(
    const std::filesystem::path& path, std::string_view content, int mode)
  {
    auto temp = tempPathFor(path);
    std::string tempName = temp.string();
    UniqueFd fd(::mkstemp(tempName.data()));
    if (!fd) {
      return errnoFail(
        std::format("cannot create temporary file for {}", path.string()));
    }
    const auto discard = [&tempName] { ::unlink(tempName.c_str()); };

    std::size_t written = 0;
    while (written < content.size()) {
      const auto result =
        ::write(fd.get(), content.data() + written, content.size() - written);
      if (result < 0) {
        if (errno == EINTR) {
          continue;
        }
        discard();
        return errnoFail(std::format("cannot write {}", path.string()));
      }
      written += static_cast<std::size_t>(result);
    }
    if (::fchmod(fd.get(), static_cast<mode_t>(mode)) < 0 ||
      ::fsync(fd.get()) < 0) {
      discard();
      return errnoFail(std::format("cannot finish writing {}", path.string()));
    }
    fd.reset();
    if (::rename(tempName.c_str(), path.c_str()) < 0) {
      discard();
      return errnoFail(std::format("cannot replace {}", path.string()));
    }
    return fsyncDirectory(path);
  }

  Result<> removeFileIfExists(const std::filesystem::path& path)
  {
    if (::unlink(path.c_str()) < 0) {
      if (errno == ENOENT) {
        return {};
      }
      return errnoFail(std::format("cannot remove {}", path.string()));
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
    if (name.empty() || name.size() > 255 ||
      name.find_first_of(" \t\r\n") != std::string_view::npos) {
      return fail(std::format("invalid hostname '{}'", name));
    }
    auto current = hostname();
    if (current && *current == name) {
      return {};
    }
    if (::sethostname(name.data(), static_cast<int>(name.size())) < 0) {
      return errnoFail(std::format("sethostname '{}'", name));
    }
    return {};
  }

  namespace {

    // ---------------------------------------------------------------------
    // chronyd command socket (candm protocol version 6, pinned chrony
    // 4.9 candm.h/pktlength.c). Unix datagram socket; configuration
    // commands are only accepted over it, which is exactly the local
    // trust boundary stellerid already runs inside. All integers are
    // network byte order. Request header is 20 bytes, reply header 28.
    // Packet lengths are the EOR offsets from pktlength.c, plus the
    // anti-amplification padding that makes a request at least as long
    // as its reply.
    // ---------------------------------------------------------------------

    constexpr std::uint16_t kChronyReqNSources = 14;
    constexpr std::uint16_t kChronyReqSourceData = 15;
    constexpr std::uint16_t kChronyReqDelSource = 29;
    constexpr std::uint16_t kChronyReqNtpSourceName = 65;
    constexpr std::uint16_t kChronyReqSelectData = 69;
    constexpr std::uint16_t kChronyReqAddSource2 = 75;

    constexpr std::uint16_t kChronyStatusSuccess = 0;
    constexpr std::uint16_t kChronyStatusNoSuchSource = 4;
    constexpr std::uint16_t kChronyStatusSourceAlreadyKnown = 11;

    void putU16(
      std::vector<std::uint8_t>& out, std::size_t offset, std::uint16_t value)
    {
      const std::uint16_t net = htons(value);
      std::memcpy(out.data() + offset, &net, sizeof(net));
    }

    void putU32(
      std::vector<std::uint8_t>& out, std::size_t offset, std::uint32_t value)
    {
      const std::uint32_t net = htonl(value);
      std::memcpy(out.data() + offset, &net, sizeof(net));
    }

    std::uint16_t getU16(
      const std::vector<std::uint8_t>& in, std::size_t offset)
    {
      std::uint16_t net = 0;
      std::memcpy(&net, in.data() + offset, sizeof(net));
      return ntohs(net);
    }

    std::uint32_t getU32(
      const std::vector<std::uint8_t>& in, std::size_t offset)
    {
      std::uint32_t net = 0;
      std::memcpy(&net, in.data() + offset, sizeof(net));
      return ntohl(net);
    }

    // chrony's Float: 7-bit signed exponent, 25-bit signed coefficient,
    // value = 2^(exp-25) * coef (util.c UTI_FloatHostToNetwork).
    std::uint32_t chronyFloat(double x)
    {
      if (!(x > 0.0)) {
        return 0; // zero, negative and NaN: only non-negative defaults are sent
      }
      int exponent = 0;
      const double fraction = std::frexp(
        x, &exponent); // x = fraction * 2^exponent, fraction in [0.5,1)
      auto coef =
        static_cast<std::int64_t>(std::llround(fraction * 2.0 * (1 << 24)));
      std::int64_t exp = exponent - 1;
      while (coef > (1 << 24)) {
        coef >>= 1;
        ++exp;
      }
      return (static_cast<std::uint32_t>(exp) << 25) |
        static_cast<std::uint32_t>(coef);
    }

    // IPAddr wire form: 16-byte address union, family (1=v4, 2=v6,
    // 0=unspec), pad. IPv4 address is stored as a network-order u32 in
    // the first four bytes.
    bool putChronyIp(std::vector<std::uint8_t>& out,
      std::size_t offset,
      std::string_view address)
    {
      in_addr addr4{};
      in6_addr addr6{};
      const std::string text(address);
      if (::inet_pton(AF_INET, text.c_str(), &addr4) == 1) {
        std::memcpy(out.data() + offset, &addr4.s_addr, 4);
        putU16(out, offset + 16, 1);
        return true;
      }
      if (::inet_pton(AF_INET6, text.c_str(), &addr6) == 1) {
        std::memcpy(out.data() + offset, addr6.s6_addr, 16);
        putU16(out, offset + 16, 2);
        return true;
      }
      return false;
    }

    std::string chronyIpToString(
      const std::vector<std::uint8_t>& in, std::size_t offset)
    {
      const std::uint16_t family = getU16(in, offset + 16);
      std::array<char, INET6_ADDRSTRLEN> buffer{};
      if (family == 1) {
        in_addr addr{};
        std::memcpy(&addr.s_addr, in.data() + offset, 4);
        if (::inet_ntop(AF_INET, &addr, buffer.data(), buffer.size())) {
          return buffer.data();
        }
      } else if (family == 2) {
        in6_addr addr{};
        std::memcpy(addr.s6_addr, in.data() + offset, 16);
        if (::inet_ntop(AF_INET6, &addr, buffer.data(), buffer.size())) {
          return buffer.data();
        }
      }
      return {};
    }

    std::size_t chronyRequestLength(std::uint16_t command)
    {
      switch (command) {
        case kChronyReqNSources:
          return 36; // 24 + 12 padding (reply is longer)
        case kChronyReqSourceData:
        case kChronyReqSelectData: return 76; // 28 + 48 padding
        case kChronyReqNtpSourceName: return 284; // 44 + 240 padding
        case kChronyReqDelSource: return 40;
        case kChronyReqAddSource2:
          return 408; // 20 header + 388 REQ_NTP_Source (EOR offset)
        default: return 0;
      }
    }

    const char* chronyStatusText(std::uint16_t status)
    {
      switch (status) {
        case 0: return "success";
        case 1: return "failed";
        case 2: return "unauthorised";
        case 3: return "invalid";
        case 4: return "no such source";
        case 6: return "not enabled";
        case 11: return "source already known";
        case 12: return "too many sources";
        case 17: return "invalid address family";
        case 18: return "bad packet version";
        case 19: return "bad packet length";
        case 21: return "invalid name";
        default: return "unknown status";
      }
    }

    /// One chrony request/reply exchange. The client socket is bound
    /// to a unique path next to chronyd's socket so chronyd can reply
    /// to it; it is unlinked on the way out.
    Result<ChronyReply> chronyExchange(
      const SystemPaths& paths, const std::vector<std::uint8_t>& request)
    {
      if (!chronyAvailable(paths)) {
        return fail(std::format(
          "chronyd command socket {} does not exist (chronyd is not running; the service manager owns it)",
          paths.chronySocket.string()));
      }
      sockaddr_un server{};
      server.sun_family = AF_UNIX;
      if (paths.chronySocket.string().size() >= sizeof(server.sun_path)) {
        return fail(std::format("chronyd command socket path is too long: {}",
          paths.chronySocket.string()));
      }
      std::strncpy(server.sun_path, paths.chronySocket.c_str(),
        sizeof(server.sun_path) - 1);

      UniqueFd fd(::socket(AF_UNIX, SOCK_DGRAM, 0));
      if (!fd) {
        return errnoFail("socket for chronyd command connection");
      }
      const auto clientPath = paths.chronySocket.parent_path() /
        std::format("stellerid-chrony-{}-{}.sock", ::getpid(),
          (reinterpret_cast<std::uintptr_t>(&fd) & 0xffff));
      sockaddr_un client{};
      client.sun_family = AF_UNIX;
      if (clientPath.string().size() >= sizeof(client.sun_path)) {
        return fail(std::format(
          "chronyd client socket path is too long: {}", clientPath.string()));
      }
      std::strncpy(
        client.sun_path, clientPath.c_str(), sizeof(client.sun_path) - 1);
      ::unlink(clientPath.c_str());
      if (::bind(fd.get(), reinterpret_cast<sockaddr*>(&client),
            sizeof(client)) < 0) {
        return errnoFail(
          std::format("bind chronyd client socket {}", clientPath.string()));
      }
      const auto cleanup = [&clientPath] { ::unlink(clientPath.c_str()); };

      timeval timeout{};
      timeout.tv_sec = 2;
      if (::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
            sizeof(timeout)) < 0) {
        cleanup();
        return errnoFail("setsockopt chronyd command socket");
      }
      if (::sendto(fd.get(), request.data(), request.size(), 0,
            reinterpret_cast<sockaddr*>(&server), sizeof(server)) !=
        static_cast<ssize_t>(request.size())) {
        cleanup();
        return errnoFail(std::format(
          "send to chronyd command socket {}", paths.chronySocket.string()));
      }
      std::vector<std::uint8_t> packet(1024);
      const auto received = ::recv(fd.get(), packet.data(), packet.size(), 0);
      cleanup();
      if (received < 0) {
        return errnoFail("recv from chronyd command socket");
      }
      packet.resize(static_cast<std::size_t>(received));
      return parseChronyReply(packet);
    }

    Result<ChronyReply> chronyCommand(const SystemPaths& paths,
      std::uint16_t command,
      const NtpServer* addSource = nullptr,
      std::uint32_t index = 0,
      std::string_view deleteAddress = {})
    {
      static std::atomic<std::uint32_t> sequence{1};
      const std::uint32_t seq = sequence.fetch_add(1);
      auto request =
        encodeChronyRequest(command, seq, addSource, index, deleteAddress);
      if (!request) {
        return std::unexpected(request.error());
      }
      auto reply = chronyExchange(paths, *request);
      if (!reply) {
        return reply;
      }
      if (reply->command != command || reply->sequence != seq) {
        return fail(
          "malformed reply from chronyd command socket (command/sequence mismatch)");
      }
      return reply;
    }

    Result<> chronyExpectOk(const ChronyReply& reply,
      const std::string& what,
      std::uint16_t alsoOk = kChronyStatusSuccess)
    {
      if (reply.status == kChronyStatusSuccess || reply.status == alsoOk) {
        return {};
      }
      return fail(std::format(
        "{}: chronyd refused ({})", what, chronyStatusText(reply.status)));
    }

    // ---------------------------------------------------------------------
    // Shared stream-socket helpers (unbound control, gpsd).
    // ---------------------------------------------------------------------

    Result<UniqueFd> connectUnixStream(const std::filesystem::path& path,
      const std::string& what,
      int timeoutMs)
    {
      struct stat st{};
      if (::stat(path.c_str(), &st) < 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
          return fail(std::format(
            "{} socket {} does not exist (the daemon is not running; the service manager owns it)",
            what, path.string()));
        }
        return errnoFail(
          std::format("stat {} socket {}", what, path.string()));
      }
      if (!S_ISSOCK(st.st_mode)) {
        return fail(std::format(
          "{} socket {} is not a UNIX socket", what, path.string()));
      }
      sockaddr_un address{};
      address.sun_family = AF_UNIX;
      if (path.string().size() >= sizeof(address.sun_path)) {
        return fail(
          std::format("{} socket path is too long: {}", what, path.string()));
      }
      std::strncpy(
        address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
      UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM, 0));
      if (!fd) {
        return errnoFail(std::format("socket for {} connection", what));
      }
      timeval timeout{};
      timeout.tv_sec = timeoutMs / 1000;
      timeout.tv_usec = (timeoutMs % 1000) * 1000;
      if (::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
            sizeof(timeout)) < 0 ||
        ::setsockopt(
          fd.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
        return errnoFail(std::format("setsockopt {} socket", what));
      }
      if (::connect(fd.get(), reinterpret_cast<sockaddr*>(&address),
            sizeof(address)) < 0) {
        return errnoFail(
          std::format("connect to {} socket {}", what, path.string()));
      }
      return fd;
    }

    Result<> sendAll(int fd, std::string_view data, const std::string& what)
    {
      std::size_t sent = 0;
      while (sent < data.size()) {
#ifdef MSG_NOSIGNAL
        const auto written =
          ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
#else
        const auto written =
          ::send(fd, data.data() + sent, data.size() - sent, 0);
#endif
        if (written < 0 && errno == EINTR) {
          continue;
        }
        if (written <= 0) {
          return errnoFail(std::format("send to {}", what));
        }
        sent += static_cast<std::size_t>(written);
      }
      return {};
    }

    /// Read until EOF (unbound-control replies end by closing).
    Result<std::string> recvToEof(int fd, const std::string& what)
    {
      std::string reply;
      std::array<char, 4096> buffer{};
      for (;;) {
        const auto received = ::recv(fd, buffer.data(), buffer.size(), 0);
        if (received < 0 && errno == EINTR) {
          continue;
        }
        if (received < 0) {
          return errnoFail(std::format("recv from {}", what));
        }
        if (received == 0) {
          return reply;
        }
        reply.append(buffer.data(), static_cast<std::size_t>(received));
        if (reply.size() > 1024 * 1024) {
          return fail(std::format("malformed reply from {} (too long)", what));
        }
      }
    }

    Result<std::string> unboundCommand(
      const SystemPaths& paths, const std::string& command)
    {
      auto fd =
        connectUnixStream(paths.unboundSocket, "unbound control", 5000);
      if (!fd) {
        return std::unexpected(fd.error());
      }
      if (auto sent = sendAll(fd->get(), encodeUnboundCommand(command),
            "unbound control socket");
        !sent) {
        return std::unexpected(sent.error());
      }
      ::shutdown(fd->get(), SHUT_WR);
      auto reply = recvToEof(fd->get(), "unbound control socket");
      if (!reply) {
        return reply;
      }
      const auto text = trim(*reply);
      if (text.starts_with("error")) {
        return fail(std::format("unbound refused '{}': {}", command, text));
      }
      return reply;
    }

    bool socketExists(const std::filesystem::path& path)
    {
      struct stat st{};
      return ::stat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode);
    }

  } // namespace

  namespace {

    // What stelleri last applied per chrony source name. iburst and
    // the pool/server distinction are add-time only in chrony (no
    // candm readback for either), so this is the only record; it is
    // per-process and keyed by socket path so tests with fake
    // daemons do not share state with the real one.
    struct AppliedChronySource {
      std::string associationType;
      bool iburst = false;
    };
    std::map<std::string, AppliedChronySource>& appliedChronySources()
    {
      static std::map<std::string, AppliedChronySource> applied;
      return applied;
    }
    std::mutex& appliedChronyLock()
    {
      static std::mutex lock;
      return lock;
    }
    std::string appliedChronyKey(
      const SystemPaths& paths, const std::string& name)
    {
      return std::format("{}|{}", paths.chronySocket.string(), name);
    }

  } // namespace

  Result<std::vector<std::uint8_t>> encodeChronyRequest(std::uint16_t command,
    std::uint32_t sequence,
    const NtpServer* addSource,
    std::uint32_t index,
    std::string_view deleteAddress)
  {
    const std::size_t length = chronyRequestLength(command);
    if (length == 0) {
      return fail(std::format("unsupported chrony command {}", command));
    }
    std::vector<std::uint8_t> packet(length, 0);
    packet[0] = 6; // PROTO_VERSION_NUMBER
    packet[1] = 1; // PKT_TYPE_CMD_REQUEST
    putU16(packet, 4, command);
    putU16(packet, 6, 0); // attempt
    putU32(packet, 8, sequence);
    constexpr std::size_t data = 20;
    switch (command) {
      case kChronyReqNSources: break;
      case kChronyReqSourceData:
      case kChronyReqSelectData: putU32(packet, data, index); break;
      case kChronyReqNtpSourceName:
      case kChronyReqDelSource:
        if (!putChronyIp(packet, data, deleteAddress)) {
          return fail(std::format(
            "chrony source address '{}' is not an IP address", deleteAddress));
        }
        break;
      case kChronyReqAddSource2:
        {
          if (!addSource) {
            return fail("chrony add-source request without a source");
          }
          const auto& server = *addSource;
          std::uint32_t type = 0;
          if (server.associationType == "server") {
            type = 1; // REQ_ADDSRC_SERVER
          } else if (server.associationType == "peer") {
            type = 2; // REQ_ADDSRC_PEER
          } else if (server.associationType == "pool") {
            type = 3; // REQ_ADDSRC_POOL
          } else {
            return fail(std::format(
              "invalid NTP association type '{}'", server.associationType));
          }
          if (server.address.empty() || server.address.size() >= 256 ||
            server.address.find_first_of(" \t\r\n") != std::string::npos) {
            return fail(
              std::format("invalid NTP server address '{}'", server.address));
          }
          // REQ_NTP_Source with chrony's own defaults (srcparams.h),
          // exactly what chronyc sends for `add <type> <name>` plus
          // the iburst/prefer options ietf-system models.
          putU32(packet, data, type);
          std::memcpy(packet.data() + data + 4, server.address.data(),
            server.address.size());
          std::size_t at = data + 4 + 256;
          const auto field = [&](std::uint32_t value) {
            putU32(packet, at, value);
            at += 4;
          };
          field(123); // port
          field(6); // minpoll
          field(10); // maxpoll
          field(100); // presend_minpoll
          field(0); // min_stratum
          field(8); // poll_target
          field(0); // version (chronyd default)
          field(4); // max_sources
          field(static_cast<std::uint32_t>(-1)); // min_samples
          field(static_cast<std::uint32_t>(-1)); // max_samples
          field(100000); // max_unreach
          field(0); // filter_length
          field(0); // authkey (INACTIVE_AUTHKEY)
          field(4460); // nts_port
          field(0); // cert_set
          field(19); // max_nts_retry
          field(chronyFloat(3.0)); // max_delay
          field(chronyFloat(0.0)); // max_delay_ratio
          field(chronyFloat(10.0)); // max_delay_dev_ratio
          field(chronyFloat(0.0)); // max_delay_quant
          field(chronyFloat(0.0)); // min_delay
          field(chronyFloat(1.0)); // asymmetry
          field(chronyFloat(0.0)); // offset
          std::uint32_t flags = 0x1; // REQ_ADDSRC_ONLINE
          if (server.iburst) {
            flags |= 0x4; // REQ_ADDSRC_IBURST
          }
          if (server.prefer) {
            flags |= 0x8; // REQ_ADDSRC_PREFER
          }
          field(flags);
          break;
        }
      default:
        return fail(std::format("unsupported chrony command {}", command));
    }
    return packet;
  }

  Result<ChronyReply> parseChronyReply(const std::vector<std::uint8_t>& packet)
  {
    if (packet.size() < 28) {
      return fail("malformed reply from chronyd command socket (too short)");
    }
    if (packet[0] != 6 || packet[1] != 2) { // version, PKT_TYPE_CMD_REPLY
      return fail(
        "malformed reply from chronyd command socket (bad version/type)");
    }
    ChronyReply reply;
    reply.command = getU16(packet, 4);
    reply.reply = getU16(packet, 6);
    reply.status = getU16(packet, 8);
    reply.sequence = getU32(packet, 16);
    reply.payload.assign(packet.begin() + 28, packet.end());
    return reply;
  }

  bool chronyAvailable(const SystemPaths& paths)
  {
    return socketExists(paths.chronySocket);
  }

  Result<std::vector<ChronySource>> chronyListSources(const SystemPaths& paths)
  {
    auto count = chronyCommand(paths, kChronyReqNSources);
    if (!count) {
      return std::unexpected(count.error());
    }
    if (auto ok = chronyExpectOk(*count, "chrony source count"); !ok) {
      return std::unexpected(ok.error());
    }
    if (count->payload.size() < 4) {
      return fail("malformed chrony source-count reply");
    }
    const std::uint32_t total = getU32(count->payload, 0);
    std::vector<ChronySource> sources;
    for (std::uint32_t i = 0; i < total; ++i) {
      auto data = chronyCommand(paths, kChronyReqSourceData, nullptr, i);
      if (!data) {
        return std::unexpected(data.error());
      }
      if (auto ok = chronyExpectOk(*data, "chrony source data"); !ok) {
        return std::unexpected(ok.error());
      }
      // RPY_Source_Data: ip_addr(20) poll stratum state mode
      // flags reachability (u16 each) since_sample(u32) floats.
      if (data->payload.size() < 36) {
        return fail("malformed chrony source-data reply");
      }
      ChronySource source;
      source.address = chronyIpToString(data->payload, 0);
      const std::uint16_t mode = getU16(data->payload, 26);
      source.associationType = mode == 1 ? "peer"
        : mode == 2                      ? "refclock"
                                         : "server";
      source.name = source.address;
      if (!source.address.empty()) {
        if (auto name = chronyCommand(
              paths, kChronyReqNtpSourceName, nullptr, 0, source.address);
          name && name->status == kChronyStatusSuccess &&
          name->payload.size() >= 256) {
          const auto* bytes =
            reinterpret_cast<const char*>(name->payload.data());
          const std::size_t length = ::strnlen(bytes, 256);
          if (length > 0) {
            source.name.assign(bytes, length);
          }
        }
      }
      if (auto select = chronyCommand(paths, kChronyReqSelectData, nullptr, i);
        select && select->status == kChronyStatusSuccess &&
        select->payload.size() >= 32) {
        // RPY_SelectData conf_options at payload offset 28;
        // RPY_SD_OPTION_PREFER is 0x2.
        source.prefer = (getU16(select->payload, 28) & 0x2) != 0;
      }
      if (source.associationType == "server") {
        std::lock_guard lock(appliedChronyLock());
        const auto& applied = appliedChronySources();
        if (auto it = applied.find(appliedChronyKey(paths, source.name));
          it != applied.end()) {
          if (it->second.associationType == "pool") {
            source.associationType = "pool";
          }
          source.iburst = it->second.iburst;
        }
      }
      sources.push_back(std::move(source));
    }
    return sources;
  }

  Result<> chronyReconcileSources(
    const SystemPaths& paths, const std::vector<NtpServer>& servers)
  {
    auto current = chronyListSources(paths);
    if (!current) {
      return std::unexpected(current.error());
    }
    const auto desiredFor =
      [&servers](const ChronySource& source) -> const NtpServer* {
      for (const auto& server : servers) {
        const bool peer = server.associationType == "peer";
        if (server.address == source.name &&
          peer == (source.associationType == "peer")) {
          return &server;
        }
      }
      return nullptr;
    };
    // iburst and pool/server are add-time only and chronyd does
    // not report them back (no candm field), so track what
    // stelleri last applied per source name. Unknown (first
    // reconcile after a restart with the source already present)
    // or changed iburst/association means delete+re-add below,
    // once; that churn is the only way to make a toggle take
    // effect instead of silently doing nothing. Pool members
    // share the pool name and its entry.
    std::lock_guard lock(appliedChronyLock());
    auto& applied = appliedChronySources();
    const auto appliedKey = [&paths](const std::string& name) {
      return appliedChronyKey(paths, name);
    };

    // Delete first: undesired sources, and sources whose prefer
    // or iburst flag changed (both add-time options; there is
    // also REQ_MODIFY_SELECTOPTS for prefer, but delete+add
    // keeps one code path and re-reads state the same way for
    // every change).
    std::vector<std::string> keptNames;
    for (const auto& source : *current) {
      if (source.associationType == "refclock") {
        continue; // e.g. gpsd PPS: not stelleri's to delete
      }
      const NtpServer* desired = desiredFor(source);
      const auto tracked =
        desired ? applied.find(appliedKey(desired->address)) : applied.end();
      if (desired && desired->prefer == source.prefer &&
        tracked != applied.end() &&
        tracked->second.iburst == desired->iburst &&
        tracked->second.associationType == desired->associationType) {
        keptNames.push_back(
          std::format("{}|{}", desired->address, desired->associationType));
        continue;
      }
      if (source.address.empty()) {
        return fail(std::format(
          "chronyd source '{}' has no resolved address to delete it by",
          source.name));
      }
      auto reply =
        chronyCommand(paths, kChronyReqDelSource, nullptr, 0, source.address);
      if (!reply) {
        return std::unexpected(reply.error());
      }
      if (auto ok = chronyExpectOk(*reply,
            std::format("delete chrony source {}", source.name),
            kChronyStatusNoSuchSource);
        !ok) {
        return ok;
      }
    }
    for (const auto& server : servers) {
      if (contains(keptNames,
            std::format("{}|{}", server.address, server.associationType))) {
        continue;
      }
      auto reply = chronyCommand(paths, kChronyReqAddSource2, &server);
      if (!reply) {
        return std::unexpected(reply.error());
      }
      // A pool adds several sources under one name; re-adding a
      // name chronyd already has one member of is already-known,
      // which is the desired end state.
      if (auto ok = chronyExpectOk(*reply,
            std::format(
              "add chrony {} {}", server.associationType, server.address),
            kChronyStatusSourceAlreadyKnown);
        !ok) {
        return ok;
      }
      applied[appliedKey(server.address)] =
        AppliedChronySource{server.associationType, server.iburst};
    }
    // Forget tracked state for sources no longer desired, so a
    // later re-add is not mistaken for already-applied. Entries
    // for other sockets (tests) are left alone.
    const std::string prefix = std::format("{}|", paths.chronySocket.string());
    for (auto it = applied.begin(); it != applied.end();) {
      if (!it->first.starts_with(prefix)) {
        ++it;
        continue;
      }
      bool wanted = false;
      for (const auto& server : servers) {
        wanted = wanted || it->first == appliedKey(server.address);
      }
      it = wanted ? std::next(it) : applied.erase(it);
    }
    return {};
  }

  std::string encodeUnboundCommand(std::string_view command)
  {
    return std::format("UBCT1 {}\n", std::string(command));
  }

  Result<std::vector<std::pair<std::string, std::vector<std::string>>>>
  parseUnboundForwards(std::string_view reply)
  {
    std::vector<std::pair<std::string, std::vector<std::string>>> zones;
    for (const auto& line : splitLines(reply)) {
      const auto tokens = splitWhitespace(trim(line));
      if (tokens.empty()) {
        continue;
      }
      // "<zone> IN forward [+i] <addr>..." (daemon/remote.c
      // ssl_print_name_dp). Anything else is not a forward list.
      if (tokens.size() < 3 || tokens[1] != "IN" || tokens[2] != "forward") {
        return fail(
          std::format("malformed unbound list_forwards reply line: {}", line));
      }
      std::vector<std::string> addresses;
      for (std::size_t i = 3; i < tokens.size(); ++i) {
        if (tokens[i] == "+i" || tokens[i] == "+t") {
          continue;
        }
        addresses.push_back(tokens[i]);
      }
      zones.emplace_back(tokens[0], std::move(addresses));
    }
    return zones;
  }

  bool unboundAvailable(const SystemPaths& paths)
  {
    return socketExists(paths.unboundSocket);
  }

  Result<std::vector<std::string>> unboundRootForwarders(
    const SystemPaths& paths)
  {
    auto reply = unboundCommand(paths, "list_forwards");
    if (!reply) {
      return std::unexpected(reply.error());
    }
    auto zones = parseUnboundForwards(*reply);
    if (!zones) {
      return std::unexpected(zones.error());
    }
    for (const auto& [zone, addresses] : *zones) {
      if (zone == ".") {
        return addresses;
      }
    }
    return std::vector<std::string>{};
  }

  Result<> unboundReconcileForwarders(
    const SystemPaths& paths, const std::vector<std::string>& servers)
  {
    for (const auto& server : servers) {
      if (!isIpAddress(server)) {
        return fail(std::format(
          "dns-resolver server address '{}' is not an IP address", server));
      }
    }
    auto current = unboundRootForwarders(paths);
    if (!current) {
      return std::unexpected(current.error());
    }
    if (*current == servers) {
      return {};
    }
    if (!current->empty()) {
      auto reply = unboundCommand(paths, "forward_remove .");
      if (!reply) {
        return std::unexpected(reply.error());
      }
      if (trim(*reply) != "ok") {
        return fail(std::format(
          "unbound forward_remove did not confirm: {}", trim(*reply)));
      }
    }
    if (!servers.empty()) {
      std::string command = "forward_add .";
      for (const auto& server : servers) {
        command += std::format(" {}", server);
      }
      auto reply = unboundCommand(paths, command);
      if (!reply) {
        return std::unexpected(reply.error());
      }
      if (trim(*reply) != "ok") {
        return fail(std::format(
          "unbound forward_add did not confirm: {}", trim(*reply)));
      }
    }
    return {};
  }

  namespace {

    // Minimal field extraction for one gpsd JSON report line. gpsd
    // reports are flat objects with scalar values; this is not a
    // general JSON parser and refuses nothing it does not need.
    std::optional<std::string_view> gpsdField(
      std::string_view line, std::string_view key)
    {
      const auto q = '"';
      const std::string needle = std::format("{}{}{}:", q, key, q);
      const auto at = line.find(needle);
      if (at == std::string_view::npos) {
        return std::nullopt;
      }
      auto rest = line.substr(at + needle.size());
      while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
        rest.remove_prefix(1);
      }
      return rest;
    }

    std::optional<double> gpsdNumber(
      std::string_view line, std::string_view key)
    {
      auto rest = gpsdField(line, key);
      if (!rest) {
        return std::nullopt;
      }
      const std::string text(*rest);
      char* end = nullptr;
      const double value = std::strtod(text.c_str(), &end);
      if (end == text.c_str()) {
        return std::nullopt;
      }
      return value;
    }

    std::optional<std::string> gpsdString(
      std::string_view line, std::string_view key)
    {
      auto rest = gpsdField(line, key);
      if (!rest || rest->empty() || rest->front() != '"') {
        return std::nullopt;
      }
      std::string value;
      for (std::size_t i = 1; i < rest->size(); ++i) {
        const char c = (*rest)[i];
        if (c == '\\' && i + 1 < rest->size()) {
          value.push_back((*rest)[++i]);
        } else if (c == '"') {
          return value;
        } else {
          value.push_back(c);
        }
      }
      return std::nullopt;
    }

  } // namespace

  Result<std::optional<GpsFix>> parseGpsdTpv(std::string_view line)
  {
    const auto text = trim(line);
    if (text.empty() || text.front() != '{') {
      return std::nullopt;
    }
    if (gpsdString(text, "class") != std::optional<std::string>("TPV")) {
      return std::nullopt;
    }
    GpsFix fix;
    if (auto mode = gpsdNumber(text, "mode")) {
      fix.mode = static_cast<int>(*mode);
    }
    fix.device = gpsdString(text, "device");
    fix.time = gpsdString(text, "time");
    fix.latitude = gpsdNumber(text, "lat");
    fix.longitude = gpsdNumber(text, "lon");
    fix.height = gpsdNumber(text, "altHAE");
    if (!fix.height) {
      fix.height = gpsdNumber(text, "altMSL");
    }
    fix.speed = gpsdNumber(text, "speed");
    fix.track = gpsdNumber(text, "track");
    return fix;
  }

  Result<std::optional<GpsFix>> parseGpsdPoll(std::string_view line)
  {
    const auto text = trim(line);
    if (text.empty() || text.front() != '{' ||
      gpsdString(text, "class") != std::optional<std::string>("POLL")) {
      return std::nullopt;
    }
    // {"class":"POLL",...,"tpv":[{...TPV...}],"sky":[...]}: the
    // first TPV object in the array, parsed by the TPV parser.
    // Field searches in that parser are first-match, and the
    // substring starts at the TPV object, so POLL-level fields
    // (time, active) cannot shadow the fix's.
    const auto tpvAt = text.find("\"tpv\"");
    if (tpvAt == std::string_view::npos) {
      return std::nullopt;
    }
    const auto objectAt = text.find('{', tpvAt);
    if (objectAt == std::string_view::npos) {
      return std::nullopt;
    }
    return parseGpsdTpv(text.substr(objectAt));
  }

  bool gpsdAvailable(const SystemPaths& paths)
  {
    return socketExists(paths.gpsdControlSocket);
  }

  Result<GpsFix> gpsdPollFix(const SystemPaths& paths, int timeoutMs)
  {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* resolved = nullptr;
    const std::string port = std::to_string(paths.gpsdPort);
    if (::getaddrinfo(
          paths.gpsdHost.c_str(), port.c_str(), &hints, &resolved) != 0 ||
      !resolved) {
      return fail(
        std::format("cannot resolve gpsd host '{}'", paths.gpsdHost));
    }
    UniqueFd fd(::socket(
      resolved->ai_family, resolved->ai_socktype, resolved->ai_protocol));
    if (!fd) {
      ::freeaddrinfo(resolved);
      return errnoFail("socket for gpsd client connection");
    }
    timeval timeout{};
    timeout.tv_sec = timeoutMs / 1000;
    timeout.tv_usec = (timeoutMs % 1000) * 1000;
    ::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    ::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    const int connected =
      ::connect(fd.get(), resolved->ai_addr, resolved->ai_addrlen);
    ::freeaddrinfo(resolved);
    if (connected < 0) {
      return errnoFail(std::format(
        "connect to gpsd at {}:{} (gpsd is not running; the service manager owns it)",
        paths.gpsdHost, port));
    }
    // ?POLL answers with the fix gpsd already has, so the common
    // case does not wait out the receiver's report period; the
    // WATCH stream covers a gpsd that has no fix yet.
    if (auto sent =
          sendAll(fd.get(), "?WATCH={\"enable\":true,\"json\":true};?POLL;\n",
            "gpsd client socket");
      !sent) {
      return std::unexpected(sent.error());
    }
    // Total deadline, not a per-recv timeout: non-TPV reports
    // arriving steadily must not stretch the wait.
    const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    std::string pending;
    std::array<char, 4096> buffer{};
    for (;;) {
      const auto newline = pending.find('\n');
      if (newline != std::string::npos) {
        const std::string line = pending.substr(0, newline);
        pending.erase(0, newline + 1);
        auto fix = parseGpsdTpv(line);
        if (!fix) {
          return std::unexpected(fix.error());
        }
        if (!*fix) {
          fix = parseGpsdPoll(line);
          if (!fix) {
            return std::unexpected(fix.error());
          }
        }
        if (*fix) {
          return **fix;
        }
        continue;
      }
      const auto remaining =
        std::chrono::duration_cast<std::chrono::milliseconds>(
          deadline - std::chrono::steady_clock::now());
      if (remaining.count() <= 0) {
        return fail(std::format(
          "no TPV report from gpsd within {} ms", std::to_string(timeoutMs)));
      }
      pollfd pfd{};
      pfd.fd = fd.get();
      pfd.events = POLLIN;
      const int ready = ::poll(&pfd, 1, static_cast<int>(remaining.count()));
      if (ready < 0 && errno == EINTR) {
        continue;
      }
      if (ready < 0) {
        return errnoFail("poll on gpsd client socket");
      }
      if (ready == 0) {
        return fail(std::format(
          "no TPV report from gpsd within {} ms", std::to_string(timeoutMs)));
      }
      const auto received = ::recv(fd.get(), buffer.data(), buffer.size(), 0);
      if (received < 0 && errno == EINTR) {
        continue;
      }
      if (received < 0) {
        return errnoFail("recv from gpsd client socket (no TPV report)");
      }
      if (received == 0) {
        return fail("gpsd closed the client connection without a TPV report");
      }
      pending.append(buffer.data(), static_cast<std::size_t>(received));
      if (pending.size() > 64 * 1024) {
        return fail("malformed gpsd reply (no complete report line)");
      }
    }
  }

  namespace {

    // One gpsd control-socket command, reply to EOF. gpsd handles a
    // single command per connection (gpsd.c handle_control).
    Result<std::string> gpsdControlCommand(
      const SystemPaths& paths, const std::string& command)
    {
      auto fd =
        connectUnixStream(paths.gpsdControlSocket, "gpsd control", 5000);
      if (!fd) {
        return std::unexpected(fd.error());
      }
      if (auto sent = sendAll(fd->get(), command, "gpsd control socket");
        !sent) {
        return std::unexpected(sent.error());
      }
      ::shutdown(fd->get(), SHUT_WR);
      return recvToEof(fd->get(), "gpsd control socket");
    }

    /// True when a pool entry is the path_obf masked form of a
    /// configured credentialed source (ntrip://user:pass@host/...):
    /// same scheme, same suffix after the last '@', different
    /// userinfo. The mask token itself is gpsd's business.
    bool gpsdMaskedCounterpart(
      std::string_view poolEntry, std::string_view configured)
    {
      const auto poolAt = poolEntry.rfind('@');
      const auto configuredAt = configured.rfind('@');
      if (poolAt == std::string_view::npos ||
        configuredAt == std::string_view::npos ||
        poolEntry.substr(poolAt) != configured.substr(configuredAt) ||
        poolEntry.substr(0, poolAt) == configured.substr(0, configuredAt)) {
        return false;
      }
      const auto poolScheme = poolEntry.find("://");
      const auto configuredScheme = configured.find("://");
      return poolScheme != std::string_view::npos &&
        configuredScheme != std::string_view::npos &&
        poolEntry.substr(0, poolScheme) ==
        configured.substr(0, configuredScheme);
    }

    bool gpsdPoolHas(
      const std::vector<std::string>& pool, std::string_view device)
    {
      return std::any_of(
        pool.begin(), pool.end(), [device](const std::string& name) {
          return name == device || gpsdMaskedCounterpart(name, device);
        });
    }

  } // namespace

  Result<std::vector<std::string>> gpsdListDevices(const SystemPaths& paths)
  {
    auto reply = gpsdControlCommand(paths, "?devices\n");
    if (!reply) {
      return std::unexpected(reply.error());
    }
    // One device name per line (empty for free pool slots),
    // terminated by {"class":"OK"}.
    std::vector<std::string> devices;
    std::size_t start = 0;
    while (start < reply->size()) {
      const auto newline = reply->find('\n', start);
      const auto line = trim(std::string_view(*reply).substr(start,
        newline == std::string::npos ? std::string::npos : newline - start));
      if (line == "{\"class\":\"OK\"}") {
        return devices;
      }
      if (!line.empty()) {
        devices.emplace_back(line);
      }
      if (newline == std::string::npos) {
        break;
      }
      start = newline + 1;
    }
    return fail(std::format(
      "gpsd ?devices reply had no OK terminator: {}", trim(*reply)));
  }

  Result<> gpsdSetDevice(
    const SystemPaths& paths, std::string_view device, bool add)
  {
    if (device.empty() ||
      device.find_first_of(" \t\r\n") != std::string_view::npos) {
      return fail(
        std::format("invalid gpsd device '{}'", std::string(device)));
    }
    // Idempotence: gpsd answers {"class":"ERROR"} for adding an
    // already-active device and for removing an absent one, with
    // no way to tell those from a real refusal (full pool), so
    // check the pool first and no-op when already satisfied.
    // This is also what makes re-asserting the configured pool
    // after a gpsd restart safe.
    auto pool = gpsdListDevices(paths);
    if (!pool) {
      return std::unexpected(pool.error());
    }
    // Masked-aware: a credentialed source is in the pool under
    // its path_obf name, and removing it by its configured
    // name must still send the command.
    const bool present = gpsdPoolHas(*pool, device);
    if (present == add) {
      return {};
    }
    const std::string command = std::format("{}{}\n", add ? '+' : '-', device);
    auto reply = gpsdControlCommand(paths, command);
    if (!reply) {
      return std::unexpected(reply.error());
    }
    // Success is {"class":"ACK"}, refusal {"class":"ERROR"}
    // (gpsd.c handle_control); there is no plain "OK" here.
    const auto text = trim(*reply);
    if (text == "{\"class\":\"ACK\"}") {
      return {};
    }
    return fail(std::format("gpsd refused to {} device '{}': {}",
      std::string(add ? "add" : "remove"), std::string(device),
      (text.empty() ? "no reply" : text)));
  }

  GpsdReconcilePlan gpsdReconcilePlan(const std::vector<std::string>& pool,
    const std::vector<std::string>& desired,
    const std::vector<std::string>& previous)
  {
    const auto contains =
      [](const std::vector<std::string>& list, std::string_view value) {
        return std::find(list.begin(), list.end(), value) != list.end();
      };
    GpsdReconcilePlan plan;
    // Previously configured, no longer desired, and actually in
    // the pool (exact or masked): remove by configured name.
    for (const auto& device : previous) {
      if (!contains(desired, device) && gpsdPoolHas(pool, device)) {
        plan.remove.push_back(device);
      }
    }
    // Foreign pool entries: not desired, and not the masked
    // form of a desired/previous entry (those are handled by
    // configured name above / kept below).
    for (const auto& entry : pool) {
      if (contains(desired, entry)) {
        continue;
      }
      const auto maskedOf = [&entry](const std::vector<std::string>& list) {
        return std::any_of(
          list.begin(), list.end(), [&entry](const std::string& device) {
            return gpsdMaskedCounterpart(entry, device);
          });
      };
      // Exact or masked form of an entry already scheduled for
      // removal by its configured name above: don't remove twice.
      if (!maskedOf(desired) && !maskedOf(previous) &&
        !gpsdPoolHas(plan.remove, entry)) {
        plan.remove.push_back(entry);
      }
    }
    for (const auto& device : desired) {
      if (contains(pool, device)) {
        continue;
      }
      // Unchanged credentialed entry already in the pool under
      // its masked name: keep. A changed one (in desired, not
      // in previous) is removed by its old name above and
      // re-added here.
      if (contains(previous, device) && gpsdPoolHas(pool, device)) {
        continue;
      }
      plan.add.push_back(device);
    }
    return plan;
  }

  Result<> gpsdReconcileDevices(const SystemPaths& paths,
    const std::vector<std::string>& desired,
    const std::vector<std::string>& previous)
  {
    auto pool = gpsdListDevices(paths);
    if (!pool) {
      return std::unexpected(pool.error());
    }
    const auto plan = gpsdReconcilePlan(*pool, desired, previous);
    for (const auto& device : plan.remove) {
      if (auto removed = gpsdSetDevice(paths, device, false); !removed) {
        return removed;
      }
    }
    for (const auto& device : plan.add) {
      if (auto added = gpsdSetDevice(paths, device, true); !added) {
        return added;
      }
    }
    return {};
  }

  bool validTimezoneName(std::string_view name)
  {
    if (name.empty() || name.size() > 128 || name.front() == '/' ||
      name.back() == '/') {
      return false;
    }
    std::size_t start = 0;
    while (start < name.size()) {
      const auto slash = name.find('/', start);
      const auto component = name.substr(start,
        slash == std::string_view::npos ? std::string_view::npos
                                        : slash - start);
      if (component.empty() || component == "." || component == "..") {
        return false;
      }
      const char first = component.front();
      if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') ||
            (first >= '0' && first <= '9'))) {
        return false;
      }
      for (const char c : component) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '+' ||
          c == '-';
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
      return fail(
        std::format("invalid timezone name '{}'", std::string(name)));
    }
    const auto zoneFile = paths.zoneinfoDir / std::string(name);
    auto content = readFileIfExists(zoneFile);
    if (!content) {
      return std::unexpected(content.error());
    }
    if (!*content) {
      return fail(std::format("timezone '{}' does not exist below {}",
        std::string(name), paths.zoneinfoDir.string()));
    }
    if ((*content)->size() < 4 || (*content)->compare(0, 4, "TZif") != 0) {
      return fail(std::format("'{}' below {} is not a TZif zone file",
        std::string(name), paths.zoneinfoDir.string()));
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
      return fail(
        std::format("cannot read zone file for '{}'", std::string(name)));
    }
    auto previous = readTimezoneState(paths);
    if (!previous) {
      return std::unexpected(previous.error());
    }
    if (previous->name && *previous->name == name &&
      previous->localtimeContent && *previous->localtimeContent == **zone) {
      return {};
    }
    if (auto written = writeFileAtomic(paths.localtime, **zone, 0444);
      !written) {
      return written;
    }
    if (auto written =
          writeFileAtomic(paths.zoneinfoDb, std::format("{}\n", name), 0644);
      !written) {
      std::string message = written.error().message;
      if (auto restored = restoreTimezoneState(paths, *previous); !restored) {
        message +=
          std::format("; restoring the previous timezone also failed: {}",
            restored.error().message);
      }
      return fail(message);
    }
    return {};
  }

  Result<> restoreTimezoneState(
    const SystemPaths& paths, const TimezoneState& state)
  {
    if (state.localtimeSymlink) {
      auto temp = tempPathFor(paths.localtime);
      std::string tempName = temp.string();
      ::unlink(tempName.c_str());
      if (::symlink(state.localtimeSymlink->c_str(), tempName.c_str()) < 0) {
        return errnoFail(
          std::format("cannot recreate symlink {}", paths.localtime.string()));
      }
      if (::rename(tempName.c_str(), paths.localtime.c_str()) < 0) {
        ::unlink(tempName.c_str());
        return errnoFail(
          std::format("cannot replace {}", paths.localtime.string()));
      }
      if (auto synced = fsyncDirectory(paths.localtime); !synced) {
        return synced;
      }
    } else if (state.localtimeContent) {
      if (auto written =
            writeFileAtomic(paths.localtime, *state.localtimeContent, 0444);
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
    return PlatformInfo{
      info.sysname, info.release, info.version, info.machine};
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
    std::snprintf(buffer.data(), buffer.size(),
      "%04lld-%02u-%02uT%02lld:%02lld:%02lldZ", static_cast<long long>(year),
      month, day, static_cast<long long>(daySeconds / 3600),
      static_cast<long long>((daySeconds % 3600) / 60),
      static_cast<long long>(daySeconds % 60));
    return buffer.data();
  }

  Result<std::timespec> parseDateTime(std::string_view text)
  {
    const auto invalid = [&text] {
      return fail(
        std::format("invalid date-and-time '{}'", std::string(text)));
    };
    // YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)
    if (text.size() < 20 || text[4] != '-' || text[7] != '-' ||
      text[10] != 'T' || text[13] != ':' || text[16] != ':') {
      return invalid();
    }
    const auto number =
      [&text](std::size_t pos, std::size_t length) -> std::optional<int> {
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
    if (!year || !month || !day || !hour || !minute || !second || *month < 1 ||
      *month > 12 || *day < 1 || *day > 31 || *hour > 23 || *minute > 59 ||
      *second > 59) {
      return invalid();
    }
    static constexpr std::array<int, 12> daysInMonth{
      31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int maxDay = daysInMonth[static_cast<std::size_t>(*month - 1)];
    if (*month == 2 &&
      ((*year % 4 == 0 && *year % 100 != 0) || *year % 400 == 0)) {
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
    } else if (pos + 6 == text.size() &&
      (text[pos] == '+' || text[pos] == '-') && text[pos + 3] == ':') {
      const auto offsetHour = number(pos + 1, 2);
      const auto offsetMinute = number(pos + 4, 2);
      if (!offsetHour || !offsetMinute || *offsetHour > 23 ||
        *offsetMinute > 59) {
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

    const std::int64_t epoch =
      daysFromCivil(
        *year, static_cast<unsigned>(*month), static_cast<unsigned>(*day)) *
        86400 +
      *hour * 3600 + *minute * 60 + *second - offsetSeconds;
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
    if (::sysctlbyname("kern.boottime", &boot, &length, nullptr, 0) < 0 ||
      length < sizeof(boot)) {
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
        const bool plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '@' ||
          c == '-';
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
      return action == SystemPowerAction::Restart
        ? "system-restart"
        : "system-shutdown";
    }

  } // namespace

  std::string encodeSparveriusRequest(
    SystemPowerAction action, std::string_view user, std::uint32_t sessionId)
  {
    std::string request = "SPARVERIUS/1 ";
    request += action == SystemPowerAction::Restart ? "RESTART" : "SHUTDOWN";
    request += " source=stellerid";
    if (!user.empty()) {
      request += std::format(" user={}", percentEncode(user));
    }
    request += std::format(" session={}", std::to_string(sessionId));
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
      const bool codeShape = !code.empty() &&
        std::all_of(code.begin(), code.end(),
          [](unsigned char c) { return (c >= 'a' && c <= 'z') || c == '-'; });
      if (!codeShape) {
        return fail("malformed reply from the sparverius control socket");
      }
      const std::string message = split == std::string::npos
        ? std::string{}
        : printableOnly(trim(std::string_view(rest).substr(split + 1)));
      return fail(std::format("sparverius refused the request ({}){}", code,
        (message.empty() ? std::string{} : std::format(": {}", message))));
    }
    return fail("malformed reply from the sparverius control socket");
  }

  Result<> requestSparveriusPowerAction(
    const std::filesystem::path& socketPath,
    SystemPowerAction action,
    std::string_view user,
    std::uint32_t sessionId,
    int timeoutMs)
  {
    const std::string name = powerActionName(action);
    if (socketPath.empty()) {
      return fail(std::format(
        "{} is not available: no sparverius control socket is configured "
        "(PID 1 owns shutdown sequencing)",
        name));
    }
    if (timeoutMs <= 0) {
      return fail(std::format("{}: invalid sparverius IPC timeout", name));
    }
    struct stat st{};
    if (::stat(socketPath.c_str(), &st) < 0) {
      if (errno == ENOENT || errno == ENOTDIR) {
        return fail(std::format(
          "{} is not available: sparverius control socket {} does not exist (PID 1 owns shutdown sequencing and no "
          "sparverius IPC is present)",
          name, socketPath.string()));
      }
      return errnoFail(
        std::format("stat sparverius control socket {}", socketPath.string()));
    }
    if (!S_ISSOCK(st.st_mode)) {
      return fail(std::format("{} is not available: {} is not a UNIX socket",
        name, socketPath.string()));
    }

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (socketPath.string().size() >= sizeof(address.sun_path)) {
      return fail(
        std::format("{}: sparverius control socket path is too long: {}", name,
          socketPath.string()));
    }
    std::strncpy(
      address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);

    UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM, 0));
    if (!fd) {
      return errnoFail("socket for sparverius control connection");
    }
    const int flags = ::fcntl(fd.get(), F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
      return errnoFail("fcntl sparverius control socket");
    }
    if (::connect(fd.get(), reinterpret_cast<sockaddr*>(&address),
          sizeof(address)) < 0 &&
      errno != EINPROGRESS) {
      return errnoFail(std::format(
        "connect to sparverius control socket {}", socketPath.string()));
    }
    pollfd pfd{.fd = fd.get(), .events = POLLOUT, .revents = 0};
    int polled = 0;
    do {
      polled = ::poll(&pfd, 1, timeoutMs);
    } while (polled < 0 && errno == EINTR);
    if (polled == 0) {
      return fail(std::format(
        "{}: timed out connecting to the sparverius control socket {}", name,
        socketPath.string()));
    }
    if (polled < 0) {
      return errnoFail("poll sparverius control socket");
    }
    int socketError = 0;
    socklen_t errorLength = sizeof(socketError);
    if (::getsockopt(
          fd.get(), SOL_SOCKET, SO_ERROR, &socketError, &errorLength) < 0) {
      return errnoFail("getsockopt sparverius control socket");
    }
    if (socketError != 0) {
      errno = socketError;
      return errnoFail(std::format(
        "connect to sparverius control socket {}", socketPath.string()));
    }
    if (::fcntl(fd.get(), F_SETFL, flags) < 0) {
      return errnoFail("fcntl sparverius control socket");
    }
    timeval timeout{};
    timeout.tv_sec = timeoutMs / 1000;
    timeout.tv_usec = (timeoutMs % 1000) * 1000;
    if (::setsockopt(
          fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
      ::setsockopt(
        fd.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
      return errnoFail("setsockopt sparverius control socket");
    }

    const std::string request =
      encodeSparveriusRequest(action, user, sessionId);
    std::size_t sent = 0;
    while (sent < request.size()) {
#ifdef MSG_NOSIGNAL
      const auto written = ::send(
        fd.get(), request.data() + sent, request.size() - sent, MSG_NOSIGNAL);
#else
      const auto written =
        ::send(fd.get(), request.data() + sent, request.size() - sent, 0);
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
          return fail(std::format(
            "{}: timed out waiting for sparverius to reply; the request may already have been accepted",
            name));
        }
        return errnoFail("recv from sparverius control socket");
      }
      if (received == 0) {
        break;
      }
      reply.append(buffer.data(), static_cast<std::size_t>(received));
      if (reply.size() > kSparveriusMaxLine) {
        return fail(
          "malformed reply from the sparverius control socket (too long)");
      }
    }
    if (trim(reply).empty()) {
      return fail(std::format(
        "{}: sparverius closed the control connection without replying; the request may already have been accepted",
        name));
    }
    return parseSparveriusResponse(reply.substr(0, reply.find('\n')));
  }

} // namespace stelleri::kernel
