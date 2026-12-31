#include "kernel/System.hpp"
#include "kernel/UniqueFd.hpp"

#include <gtest/gtest.h>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <chrono>
#include <cstring>
#include <sstream>
#include <thread>

using namespace stelleri::kernel;

namespace {

class SystemTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        dir = std::filesystem::temp_directory_path()
            / ("stelleri-system-test-" + std::to_string(::getpid()));
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir / "zoneinfo" / "America");
        std::filesystem::create_directories(dir / "db");
        paths.chronySocket = dir / "chronyd.sock";
        paths.unboundSocket = dir / "unbound.ctl";
        paths.gpsdControlSocket = dir / "gpsd.sock";
        paths.localtime = dir / "localtime";
        paths.zoneinfoDb = dir / "db" / "zoneinfo";
        paths.zoneinfoDir = dir / "zoneinfo";
        write(paths.zoneinfoDir / "America" / "Los_Angeles", "TZif-fake-zone-data");
        write(paths.zoneinfoDir / "UTC", "TZif-utc-zone-data");
        write(paths.zoneinfoDir / "zone.tab", "not a zone file");
    }

    void TearDown() override { std::filesystem::remove_all(dir); }

    static void write(const std::filesystem::path& path, const std::string& content)
    {
        std::ofstream out(path, std::ios::binary);
        out << content;
    }

    static std::string read(const std::filesystem::path& path)
    {
        std::ifstream in(path, std::ios::binary);
        std::ostringstream content;
        content << in.rdbuf();
        return content.str();
    }

    std::filesystem::path dir;
    SystemPaths paths;
};

} // namespace

TEST_F(SystemTest, ChronyRequestEncoding)
{
    // ADD_SOURCE2: 408 bytes, header + REQ_NTP_Source defaults.
    NtpServer pool{"0.freebsd.pool.ntp.org", "pool", true, false};
    auto add = encodeChronyRequest(75, 42, &pool);
    ASSERT_TRUE(add.has_value()) << add.error().message;
    ASSERT_EQ(add->size(), 408u);
    EXPECT_EQ((*add)[0], 6); // protocol version
    EXPECT_EQ((*add)[1], 1); // command request
    EXPECT_EQ((*add)[4], 0);
    EXPECT_EQ((*add)[5], 75); // REQ_ADD_SOURCE2, network order
    EXPECT_EQ((*add)[11], 42); // sequence
    EXPECT_EQ((*add)[23], 3); // REQ_ADDSRC_POOL
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(add->data() + 24),
                  pool.address.size()),
        pool.address);
    // flags at data+380: ONLINE|IBURST, no PREFER.
    EXPECT_EQ((*add)[403], 0x1 | 0x4);

    NtpServer peer{"192.0.2.11", "peer", false, true};
    auto addPeer = encodeChronyRequest(75, 43, &peer);
    ASSERT_TRUE(addPeer.has_value());
    EXPECT_EQ((*addPeer)[23], 2); // REQ_ADDSRC_PEER
    EXPECT_EQ((*addPeer)[403], 0x1 | 0x8); // ONLINE|PREFER

    // Padded lengths from pktlength.c.
    EXPECT_EQ(encodeChronyRequest(14, 1)->size(), 36u); // N_SOURCES
    EXPECT_EQ(encodeChronyRequest(15, 1, nullptr, 3)->size(), 76u); // SOURCE_DATA
    EXPECT_EQ(encodeChronyRequest(65, 1, nullptr, 0, "192.0.2.10")->size(), 284u);
    auto del = encodeChronyRequest(29, 1, nullptr, 0, "192.0.2.10");
    ASSERT_TRUE(del.has_value());
    EXPECT_EQ(del->size(), 40u);
    EXPECT_FALSE(encodeChronyRequest(29, 1, nullptr, 0, "not-an-ip").has_value());
    EXPECT_FALSE(encodeChronyRequest(999, 1).has_value());
    NtpServer bad{"192.0.2.1", "broadcast", false, false};
    EXPECT_FALSE(encodeChronyRequest(75, 1, &bad).has_value());
}

TEST_F(SystemTest, ChronyReplyParsing)
{
    std::vector<std::uint8_t> packet(32, 0);
    packet[0] = 6;
    packet[1] = 2; // command reply
    packet[5] = 14; // command N_SOURCES
    packet[7] = 2; // reply RPY_N_SOURCES
    packet[19] = 7; // sequence
    packet[31] = 3; // n_sources payload
    auto reply = parseChronyReply(packet);
    ASSERT_TRUE(reply.has_value()) << reply.error().message;
    EXPECT_EQ(reply->command, 14);
    EXPECT_EQ(reply->status, 0);
    EXPECT_EQ(reply->sequence, 7u);
    ASSERT_EQ(reply->payload.size(), 4u);
    EXPECT_EQ(reply->payload[3], 3);

    EXPECT_FALSE(parseChronyReply({1, 2, 3}).has_value());
    packet[0] = 5;
    EXPECT_FALSE(parseChronyReply(packet).has_value());
}

TEST_F(SystemTest, UnboundCommandAndForwardsParsing)
{
    EXPECT_EQ(encodeUnboundCommand("list_forwards"), "UBCT1 list_forwards\n");
    auto zones = parseUnboundForwards(
        ". IN forward 192.0.2.53 2001:db8::53\n"
        "example.com. IN forward +i 192.0.2.1\n");
    ASSERT_TRUE(zones.has_value()) << zones.error().message;
    ASSERT_EQ(zones->size(), 2u);
    EXPECT_EQ((*zones)[0].first, ".");
    EXPECT_EQ((*zones)[0].second,
        (std::vector<std::string>{"192.0.2.53", "2001:db8::53"}));
    EXPECT_EQ((*zones)[1].second, (std::vector<std::string>{"192.0.2.1"}));
    EXPECT_TRUE(parseUnboundForwards("")->empty());
    EXPECT_FALSE(parseUnboundForwards("ok\n").has_value());
}

TEST_F(SystemTest, GpsdTpvParsing)
{
    auto fix = parseGpsdTpv(
        "{\"class\":\"TPV\",\"device\":\"/dev/cuaU0\",\"mode\":3,"
        "\"time\":\"2026-12-27T20:00:00.000Z\",\"lat\":47.6062,"
        "\"lon\":-122.3321,\"altHAE\":56.5,\"speed\":0.12,\"track\":90.0}");
    ASSERT_TRUE(fix.has_value()) << fix.error().message;
    ASSERT_TRUE(fix->has_value());
    EXPECT_EQ((*fix)->mode, 3);
    EXPECT_EQ((*fix)->device, "/dev/cuaU0");
    ASSERT_TRUE((*fix)->latitude.has_value());
    EXPECT_NEAR(*(*fix)->latitude, 47.6062, 1e-9);
    EXPECT_NEAR(*(*fix)->longitude, -122.3321, 1e-9);
    EXPECT_NEAR(*(*fix)->height, 56.5, 1e-9);

    auto other = parseGpsdTpv("{\"class\":\"VERSION\",\"release\":\"3.28\"}");
    ASSERT_TRUE(other.has_value());
    EXPECT_FALSE(other->has_value());
    auto noFix = parseGpsdTpv("{\"class\":\"TPV\",\"mode\":1}");
    ASSERT_TRUE(noFix.has_value() && noFix->has_value());
    EXPECT_EQ((*noFix)->mode, 1);
    EXPECT_FALSE((*noFix)->latitude.has_value());
}

TEST_F(SystemTest, GpsdPollParsing)
{
    auto fix = parseGpsdPoll(
        "{\"class\":\"POLL\",\"time\":\"2026-12-27T20:00:01.000Z\",\"active\":1,"
        "\"tpv\":[{\"class\":\"TPV\",\"device\":\"/dev/cuaU0\",\"mode\":2,"
        "\"time\":\"2026-12-27T20:00:00.000Z\",\"lat\":47.6062,"
        "\"lon\":-122.3321}],\"sky\":[{\"class\":\"SKY\"}]}");
    ASSERT_TRUE(fix.has_value()) << fix.error().message;
    ASSERT_TRUE(fix->has_value());
    EXPECT_EQ((*fix)->mode, 2);
    // The TPV time, not the POLL envelope time.
    EXPECT_EQ((*fix)->time, "2026-12-27T20:00:00.000Z");
    EXPECT_NEAR(*(*fix)->latitude, 47.6062, 1e-9);

    auto empty = parseGpsdPoll(
        "{\"class\":\"POLL\",\"active\":0,\"tpv\":[],\"sky\":[]}");
    ASSERT_TRUE(empty.has_value());
    EXPECT_FALSE(empty->has_value());
    auto other = parseGpsdPoll("{\"class\":\"TPV\",\"mode\":3}");
    ASSERT_TRUE(other.has_value());
    EXPECT_FALSE(other->has_value());
}

TEST_F(SystemTest, DaemonsAbsentRefusePlainly)
{
    EXPECT_FALSE(chronyAvailable(paths));
    EXPECT_FALSE(unboundAvailable(paths));
    EXPECT_FALSE(gpsdAvailable(paths));
    auto sources = chronyListSources(paths);
    ASSERT_FALSE(sources.has_value());
    EXPECT_NE(sources.error().message.find("does not exist"), std::string::npos);
    EXPECT_FALSE(unboundRootForwarders(paths).has_value());
    EXPECT_FALSE(gpsdSetDevice(paths, "/dev/cuaU0", true).has_value());
    EXPECT_FALSE(gpsdSetDevice(paths, "/dev/cua U0", true).has_value());
}

TEST_F(SystemTest, TimezoneInstallAndRestore)
{
    write(paths.localtime, "TZif-old-zone");
    write(paths.zoneinfoDb, "UTC\n");
    auto baseline = readTimezoneState(paths);
    ASSERT_TRUE(baseline.has_value());
    EXPECT_EQ(baseline->name, "UTC");

    ASSERT_TRUE(setTimezone(paths, "America/Los_Angeles").has_value());
    EXPECT_EQ(read(paths.localtime), "TZif-fake-zone-data");
    EXPECT_EQ(read(paths.zoneinfoDb), "America/Los_Angeles\n");
    auto installed = readTimezoneState(paths);
    ASSERT_TRUE(installed.has_value());
    EXPECT_EQ(installed->name, "America/Los_Angeles");
    // Idempotent.
    ASSERT_TRUE(setTimezone(paths, "America/Los_Angeles").has_value());

    ASSERT_TRUE(restoreTimezoneState(paths, *baseline).has_value());
    EXPECT_EQ(read(paths.localtime), "TZif-old-zone");
    EXPECT_EQ(read(paths.zoneinfoDb), "UTC\n");
}

TEST_F(SystemTest, TimezoneValidation)
{
    EXPECT_TRUE(validTimezoneName("America/Los_Angeles"));
    EXPECT_TRUE(validTimezoneName("Etc/GMT+12"));
    EXPECT_TRUE(validTimezoneName("UTC"));
    EXPECT_FALSE(validTimezoneName("../etc/passwd"));
    EXPECT_FALSE(validTimezoneName("/etc/localtime"));
    EXPECT_FALSE(validTimezoneName("America//Los_Angeles"));
    EXPECT_FALSE(validTimezoneName("America/./Los_Angeles"));
    EXPECT_FALSE(validTimezoneName(""));
    EXPECT_FALSE(validTimezoneName("America/Los Angeles"));

    EXPECT_TRUE(validateTimezone(paths, "America/Los_Angeles").has_value());
    EXPECT_FALSE(validateTimezone(paths, "America/Nowhere").has_value());
    // Exists below zoneinfo/ but is not a TZif file.
    EXPECT_FALSE(validateTimezone(paths, "zone.tab").has_value());
    EXPECT_FALSE(setTimezone(paths, "../zoneinfo/UTC").has_value());
}

TEST_F(SystemTest, DateTimeParseAndFormat)
{
    auto parsed = parseDateTime("2026-12-27T18:45:58Z");
    ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
    EXPECT_EQ(formatDateTime(parsed->tv_sec), "2026-12-27T18:45:58Z");
    EXPECT_EQ(parsed->tv_nsec, 0);

    auto offset = parseDateTime("2026-12-27T10:45:58.25-08:00");
    ASSERT_TRUE(offset.has_value());
    EXPECT_EQ(offset->tv_sec, parsed->tv_sec);
    EXPECT_EQ(offset->tv_nsec, 250'000'000);

    EXPECT_EQ(formatDateTime(0), "1970-01-01T00:00:00Z");
    auto leap = parseDateTime("2024-02-29T00:00:00Z");
    ASSERT_TRUE(leap.has_value());
    EXPECT_EQ(formatDateTime(leap->tv_sec), "2024-02-29T00:00:00Z");

    EXPECT_FALSE(parseDateTime("2026-02-29T00:00:00Z").has_value());
    EXPECT_FALSE(parseDateTime("2026-12-27 18:45:58Z").has_value());
    EXPECT_FALSE(parseDateTime("2026-12-27T18:45:58").has_value());
    EXPECT_FALSE(parseDateTime("2026-13-27T18:45:58Z").has_value());
    EXPECT_FALSE(parseDateTime("2026-12-27T24:45:58Z").has_value());
    EXPECT_FALSE(parseDateTime("not a time").has_value());
}

TEST_F(SystemTest, PlatformAndClockState)
{
    auto platform = platformInfo();
    ASSERT_TRUE(platform.has_value()) << platform.error().message;
    EXPECT_FALSE(platform->osName.empty());
    EXPECT_FALSE(platform->machine.empty());

    auto now = currentDateTime();
    ASSERT_TRUE(now.has_value());
    EXPECT_TRUE(parseDateTime(*now).has_value());

    auto boot = bootDateTime();
    ASSERT_TRUE(boot.has_value());
    if (*boot) {
        EXPECT_TRUE(parseDateTime(**boot).has_value());
    }
}

TEST_F(SystemTest, AtomicWriteAndRemove)
{
    const auto path = dir / "file";
    ASSERT_TRUE(writeFileAtomic(path, "one\n", 0644).has_value());
    EXPECT_EQ(read(path), "one\n");
    ASSERT_TRUE(writeFileAtomic(path, "two\n", 0644).has_value());
    EXPECT_EQ(read(path), "two\n");
    ASSERT_TRUE(removeFileIfExists(path).has_value());
    EXPECT_FALSE(std::filesystem::exists(path));
    EXPECT_TRUE(removeFileIfExists(path).has_value());
    auto missing = readFileIfExists(path);
    ASSERT_TRUE(missing.has_value());
    EXPECT_FALSE(missing->has_value());
}

TEST_F(SystemTest, SparveriusRequestEncodingAndReplyParsing)
{
    EXPECT_EQ(encodeSparveriusRequest(SystemPowerAction::Restart, "paige", 7),
        "SPARVERIUS/1 RESTART source=stellerid user=paige session=7\n");
    // A username cannot inject protocol fields.
    EXPECT_EQ(encodeSparveriusRequest(SystemPowerAction::Shutdown, "a b\nRESTART", 1),
        "SPARVERIUS/1 SHUTDOWN source=stellerid user=a%20b%0ARESTART session=1\n");
    EXPECT_EQ(encodeSparveriusRequest(SystemPowerAction::Shutdown, "", 1),
        "SPARVERIUS/1 SHUTDOWN source=stellerid session=1\n");

    EXPECT_TRUE(parseSparveriusResponse("OK\n").has_value());
    EXPECT_TRUE(parseSparveriusResponse("OK restart accepted\n").has_value());
    auto refused = parseSparveriusResponse("ERR busy shutdown already in progress\n");
    ASSERT_FALSE(refused.has_value());
    EXPECT_NE(refused.error().message.find("busy"), std::string::npos);
    EXPECT_NE(refused.error().message.find("already in progress"), std::string::npos);
    EXPECT_FALSE(parseSparveriusResponse("ERR\n").has_value());
    EXPECT_FALSE(parseSparveriusResponse("WAT\n").has_value());
    EXPECT_FALSE(parseSparveriusResponse("").has_value());
    EXPECT_FALSE(parseSparveriusResponse("ERR BAD! nope\n").has_value());
}

TEST_F(SystemTest, SparveriusAbsentSocketRefusesPlainly)
{
    auto missing = requestSparveriusPowerAction(dir / "control.sock",
        SystemPowerAction::Restart, "paige", 1);
    ASSERT_FALSE(missing.has_value());
    EXPECT_NE(missing.error().message.find("does not exist"), std::string::npos)
        << missing.error().message;

    auto unconfigured = requestSparveriusPowerAction("",
        SystemPowerAction::Shutdown, "paige", 1);
    ASSERT_FALSE(unconfigured.has_value());
    EXPECT_NE(unconfigured.error().message.find("no sparverius control socket"),
        std::string::npos)
        << unconfigured.error().message;

    write(dir / "not-a-socket", "x");
    EXPECT_FALSE(requestSparveriusPowerAction(dir / "not-a-socket",
        SystemPowerAction::Restart, "paige", 1).has_value());
}

namespace {

/// One-shot fake sparverius: accept one connection, capture the
/// request line, reply with `reply`.
struct FakeSparverius {
    std::filesystem::path path;
    std::string reply;
    std::string request;
    UniqueFd listener;
    std::thread worker;

    void start(const std::filesystem::path& socketPath, std::string replyLine)
    {
        path = socketPath;
        reply = std::move(replyLine);
        // Bind and listen synchronously so the client cannot race
        // a socket file that is not accepting yet.
        listener = UniqueFd(::socket(AF_UNIX, SOCK_STREAM, 0));
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
        ASSERT_GE(::bind(listener.get(), reinterpret_cast<sockaddr*>(&address),
                      sizeof(address)),
            0);
        ASSERT_GE(::listen(listener.get(), 1), 0);
        worker = std::thread([this] {
            UniqueFd connection(::accept(listener.get(), nullptr, nullptr));
            if (!connection) {
                return;
            }
            char buffer[256];
            ssize_t received = 0;
            while ((received = ::recv(connection.get(), buffer, sizeof(buffer), 0)) > 0) {
                request.append(buffer, static_cast<std::size_t>(received));
                if (request.find('\n') != std::string::npos) {
                    break;
                }
            }
            if (!reply.empty()) {
                [[maybe_unused]] auto sent
                    = ::send(connection.get(), reply.data(), reply.size(), 0);
            }
        });
    }

    void join()
    {
        if (worker.joinable()) {
            worker.join();
        }
    }
};

} // namespace

TEST_F(SystemTest, SparveriusAcceptedAndRefusedReplies)
{
    FakeSparverius accepting;
    accepting.start(dir / "control.sock", "OK restart accepted\n");
    auto accepted = requestSparveriusPowerAction(dir / "control.sock",
        SystemPowerAction::Restart, "paige", 7);
    accepting.join();
    ASSERT_TRUE(accepted.has_value()) << accepted.error().message;
    EXPECT_EQ(accepting.request,
        "SPARVERIUS/1 RESTART source=stellerid user=paige session=7\n");
    std::filesystem::remove(dir / "control.sock");

    FakeSparverius refusing;
    refusing.start(dir / "control.sock", "ERR busy shutdown already in progress\n");
    auto refused = requestSparveriusPowerAction(dir / "control.sock",
        SystemPowerAction::Shutdown, "paige", 7);
    refusing.join();
    ASSERT_FALSE(refused.has_value());
    EXPECT_NE(refused.error().message.find("busy"), std::string::npos);
    std::filesystem::remove(dir / "control.sock");

    // No reply at all: an error, and it says the request may have
    // been accepted (the client must not retry blindly).
    FakeSparverius silent;
    silent.start(dir / "control.sock", "");
    auto unanswered = requestSparveriusPowerAction(dir / "control.sock",
        SystemPowerAction::Restart, "paige", 7);
    silent.join();
    ASSERT_FALSE(unanswered.has_value());
    EXPECT_NE(unanswered.error().message.find("may already have been accepted"),
        std::string::npos)
        << unanswered.error().message;
}

namespace {

/// Fake chronyd: datagram socket answering N_SOURCES (one
/// existing server source 192.0.2.10 named old.example),
/// SOURCE_DATA, NTP_SOURCE_NAME, SELECT_DATA, and recording
/// ADD_SOURCE2 / DEL_SOURCE commands until told to stop.
struct FakeChronyd {
    std::filesystem::path path;
    UniqueFd listener;
    std::thread worker;
    std::vector<std::uint16_t> commands;
    std::atomic<bool> stop{false};

    void start(const std::filesystem::path& socketPath)
    {
        path = socketPath;
        listener = UniqueFd(::socket(AF_UNIX, SOCK_DGRAM, 0));
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
        ASSERT_GE(::bind(listener.get(), reinterpret_cast<sockaddr*>(&address),
                      sizeof(address)),
            0);
        timeval timeout{};
        timeout.tv_usec = 100'000;
        ::setsockopt(listener.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        worker = std::thread([this] {
            std::array<std::uint8_t, 1024> buffer{};
            while (!stop) {
                sockaddr_un from{};
                socklen_t fromLength = sizeof(from);
                const auto received = ::recvfrom(listener.get(), buffer.data(),
                    buffer.size(), 0, reinterpret_cast<sockaddr*>(&from), &fromLength);
                if (received < 28) {
                    continue;
                }
                const std::uint16_t command
                    = static_cast<std::uint16_t>((buffer[4] << 8) | buffer[5]);
                commands.push_back(command);
                std::vector<std::uint8_t> reply(28 + 256, 0);
                reply[0] = 6;
                reply[1] = 2;
                reply[4] = buffer[4];
                reply[5] = buffer[5];
                std::memcpy(reply.data() + 16, buffer.data() + 8, 4); // sequence
                std::size_t length = 32;
                if (command == 14) { // N_SOURCES -> 1
                    reply[7] = 2;
                    reply[31] = 1;
                } else if (command == 15) { // SOURCE_DATA
                    reply[7] = 3;
                    reply[28] = 192;
                    reply[31] = 10; // 192.0.2.10
                    reply[28 + 17] = 1; // family v4
                    length = 28 + 48;
                } else if (command == 65) { // NTP_SOURCE_NAME
                    reply[7] = 19;
                    const char* name = "old.example";
                    std::memcpy(reply.data() + 28, name, std::strlen(name));
                    length = 28 + 256;
                } else if (command == 69) { // SELECT_DATA, no prefer
                    reply[7] = 23;
                    length = 28 + 48;
                }
                [[maybe_unused]] auto sent = ::sendto(listener.get(), reply.data(),
                    length, 0, reinterpret_cast<sockaddr*>(&from), fromLength);
            }
        });
    }

    void join()
    {
        stop = true;
        if (listener) {
            ::shutdown(listener.get(), SHUT_RDWR);
            listener.reset();
        }
        if (worker.joinable()) {
            worker.join();
        }
    }
};

/// Fake unbound control socket: records commands, answers
/// list_forwards with the current root forwarders and ok to
/// forward_add/forward_remove, updating its state.
struct FakeUnbound {
    std::filesystem::path path;
    UniqueFd listener;
    std::thread worker;
    std::vector<std::string> commands;
    std::vector<std::string> forwarders{"192.0.2.1"};
    std::atomic<bool> stop{false};

    void start(const std::filesystem::path& socketPath)
    {
        path = socketPath;
        listener = UniqueFd(::socket(AF_UNIX, SOCK_STREAM, 0));
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
        ASSERT_GE(::bind(listener.get(), reinterpret_cast<sockaddr*>(&address),
                      sizeof(address)),
            0);
        ASSERT_GE(::listen(listener.get(), 4), 0);
        timeval timeout{};
        timeout.tv_usec = 100'000;
        ::setsockopt(listener.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        worker = std::thread([this] {
            while (!stop) {
                UniqueFd connection(::accept(listener.get(), nullptr, nullptr));
                if (!connection) {
                    continue;
                }
                std::string request;
                std::array<char, 1024> buffer{};
                ssize_t received = 0;
                while ((received = ::recv(connection.get(), buffer.data(),
                            buffer.size(), 0))
                    > 0) {
                    request.append(buffer.data(), static_cast<std::size_t>(received));
                    if (request.find('\n') != std::string::npos) {
                        break;
                    }
                }
                // Strip "UBCT1 " prefix and newline.
                std::string command = request.substr(6);
                while (!command.empty()
                    && (command.back() == '\n' || command.back() == '\r')) {
                    command.pop_back();
                }
                commands.push_back(command);
                std::string reply;
                if (command == "list_forwards") {
                    if (!forwarders.empty()) {
                        reply = ". IN forward";
                        for (const auto& forwarder : forwarders) {
                            reply += " " + forwarder;
                        }
                        reply += "\n";
                    }
                } else if (command == "forward_remove .") {
                    forwarders.clear();
                    reply = "ok\n";
                } else if (command.starts_with("forward_add . ")) {
                    forwarders.clear();
                    std::istringstream rest(command.substr(14));
                    for (std::string addr; rest >> addr;) {
                        forwarders.push_back(addr);
                    }
                    reply = "ok\n";
                } else {
                    reply = "error unknown command\n";
                }
                [[maybe_unused]] auto sent
                    = ::send(connection.get(), reply.data(), reply.size(), 0);
            }
        });
    }

    void join()
    {
        stop = true;
        if (listener) {
            ::shutdown(listener.get(), SHUT_RDWR);
            listener.reset();
        }
        if (worker.joinable()) {
            worker.join();
        }
    }
};

} // namespace

TEST_F(SystemTest, ChronyReconcileDeletesUndesiredAddsDesired)
{
    FakeChronyd chronyd;
    chronyd.start(paths.chronySocket);
    auto listed = chronyListSources(paths);
    ASSERT_TRUE(listed.has_value()) << listed.error().message;
    ASSERT_EQ(listed->size(), 1u);
    EXPECT_EQ(listed->front().name, "old.example");
    EXPECT_EQ(listed->front().address, "192.0.2.10");
    EXPECT_EQ(listed->front().associationType, "server");
    EXPECT_FALSE(listed->front().prefer);

    const std::vector<NtpServer> desired{{"pool.example", "pool", true, false}};
    auto reconciled = chronyReconcileSources(paths, desired);
    chronyd.join();
    ASSERT_TRUE(reconciled.has_value()) << reconciled.error().message;
    // DEL_SOURCE (29) for old.example, ADD_SOURCE2 (75) for pool.
    EXPECT_TRUE(std::find(chronyd.commands.begin(), chronyd.commands.end(), 29)
        != chronyd.commands.end());
    EXPECT_TRUE(std::find(chronyd.commands.begin(), chronyd.commands.end(), 75)
        != chronyd.commands.end());
}

TEST_F(SystemTest, UnboundReconcileForwarders)
{
    FakeUnbound unbound;
    unbound.start(paths.unboundSocket);
    auto current = unboundRootForwarders(paths);
    ASSERT_TRUE(current.has_value()) << current.error().message;
    EXPECT_EQ(*current, (std::vector<std::string>{"192.0.2.1"}));

    ASSERT_TRUE(unboundReconcileForwarders(paths, {"192.0.2.53", "2001:db8::53"})
            .has_value());
    EXPECT_EQ(unbound.forwarders,
        (std::vector<std::string>{"192.0.2.53", "2001:db8::53"}));
    // Idempotent, then removal back to plain recursion.
    ASSERT_TRUE(unboundReconcileForwarders(paths, {"192.0.2.53", "2001:db8::53"})
            .has_value());
    ASSERT_TRUE(unboundReconcileForwarders(paths, {}).has_value());
    EXPECT_TRUE(unbound.forwarders.empty());
    unbound.join();
    EXPECT_FALSE(unboundReconcileForwarders(paths, {"not-an-ip"}).has_value());
}

TEST_F(SystemTest, GpsdReconcilePlanDesiredVsPool)
{
    // gpsd restarted: pool empty, desired unchanged -> re-add.
    auto plan = gpsdReconcilePlan({}, {"/dev/cuaU0"}, {"/dev/cuaU0"});
    EXPECT_EQ(plan.add, (std::vector<std::string>{"/dev/cuaU0"}));
    EXPECT_TRUE(plan.remove.empty());

    // Pool matches desired: nothing to do; foreign entries go.
    plan = gpsdReconcilePlan({"/dev/cuaU0", "/dev/foreign"},
        {"/dev/cuaU0"}, {"/dev/cuaU0"});
    EXPECT_TRUE(plan.add.empty());
    EXPECT_EQ(plan.remove, (std::vector<std::string>{"/dev/foreign"}));

    // Removal of the gps container clears the pool.
    plan = gpsdReconcilePlan({"/dev/cuaU0"}, {}, {"/dev/cuaU0"});
    EXPECT_TRUE(plan.add.empty());
    EXPECT_EQ(plan.remove, (std::vector<std::string>{"/dev/cuaU0"}));

    // Credentialed ntrip source sits in the pool masked:
    // unchanged desired keeps it, changed password removes by
    // the old configured name and re-adds, removal removes by
    // the configured name (never the masked pool name).
    const std::string masked = "ntrip://user:***@caster.example/stream";
    const std::string oldName = "ntrip://user:old@caster.example/stream";
    const std::string newName = "ntrip://user:new@caster.example/stream";
    plan = gpsdReconcilePlan({masked}, {oldName}, {oldName});
    EXPECT_TRUE(plan.add.empty());
    EXPECT_TRUE(plan.remove.empty());
    plan = gpsdReconcilePlan({masked}, {newName}, {oldName});
    EXPECT_EQ(plan.remove, (std::vector<std::string>{oldName}));
    EXPECT_EQ(plan.add, (std::vector<std::string>{newName}));
    plan = gpsdReconcilePlan({masked}, {}, {oldName});
    EXPECT_EQ(plan.remove, (std::vector<std::string>{oldName}));
    EXPECT_TRUE(plan.add.empty());
}
