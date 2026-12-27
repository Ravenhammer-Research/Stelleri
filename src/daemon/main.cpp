#include "client/Netconf.hpp"
#include "core/Datastore.hpp"
#include "core/SchemaContext.hpp"
#include "kernel/Route.hpp"
#include "netconf/ConfigChange.hpp"
#include "netconf/Notifications.hpp"
#include "netconf/Server.hpp"
#include "plugins/FirewallPlugin.hpp"
#include "plugins/InterfacesPlugin.hpp"
#include "plugins/LldpPlugin.hpp"
#include "plugins/NetworkInstance.hpp"
#include "plugins/RoutingPlugin.hpp"

#include <array>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

volatile std::sig_atomic_t g_stop = 0;

void handleSignal(int)
{
    g_stop = 1;
}

struct Options {
    std::filesystem::path yangDir;
    std::filesystem::path dataDir = "/var/lib/stelleri";
    std::optional<std::filesystem::path> startupOverride;
    std::filesystem::path startupPath;
    std::filesystem::path operationalPath;
    bool netconf = true;
    bool waitOnline = false;
    // 0 = wait forever; bounding is the service manager's job
    // (TimeoutStartSec on the wait-online unit), not the daemon's.
    std::uint32_t waitTimeoutSeconds = 0;
    stelleri::NetconfOptions netconfOptions;
};

void usage(const char* program)
{
    std::fprintf(stderr,
        "usage: %s [options]\n"
        "  --yang-dir DIR             YANG module directory\n"
        "  --data-dir DIR             directory for startup/operational data (default /var/lib/stelleri)\n"
        "  --startup FILE             override the startup datastore path\n"
        "  --no-netconf               do not start the NETCONF server\n"
        "  --unix-socket PATH         NETCONF UNIX socket (default /var/run/stelleri/netconf.sock)\n"
        "  --no-unix-socket           disable the NETCONF UNIX socket\n"
        "  --sctp ADDR:PORT           listen for NETCONF over DTLS/SCTP on ADDR:PORT (requires --dtls-cert/--dtls-key/--dtls-ca)\n"
        "  --dtls-cert PATH           DTLS server certificate PEM\n"
        "  --dtls-key PATH            DTLS server private key PEM\n"
        "  --dtls-ca PATH             DTLS client CA PEM\n"
        "  --sctp-pam SERVICE         PAM service for DTLS password auth (e.g. stelleri-netconf)\n"
        "  --max-sessions N           maximum concurrent NETCONF sessions (0 = unlimited)\n"
        "  --idle-timeout SECONDS     terminate idle NETCONF sessions (0 = disabled)\n"
        "  --wait-online              exit 0 once stellerid is serving NETCONF (daemon up)\n"
        "  --wait-timeout SECONDS     --wait-online timeout (default: forever)\n"
        "  --help                     show this help\n",
        program);
}

std::optional<Options> parseOptions(int argc, char** argv)
{
    Options options;
    if (std::filesystem::exists(STELLERI_DEFAULT_YANG_DIR)) {
        options.yangDir = STELLERI_DEFAULT_YANG_DIR;
    } else {
        options.yangDir = STELLERI_SOURCE_YANG_DIR;
    }
    // The daemon listens on a local UNIX socket; network transports are
    // configured separately.
    options.netconfOptions.unixSocketPath = "/var/run/stelleri/netconf.sock";

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto next = [&]() -> std::optional<std::string> {
            if (i + 1 >= argc) {
                return std::nullopt;
            }
            return std::string(argv[++i]);
        };

        if (arg == "--help" || arg == "-h") {
            usage(argv[0]);
            return std::nullopt;
        } else if (arg == "--yang-dir") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.yangDir = *value;
        } else if (arg == "--data-dir") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.dataDir = *value;
        } else if (arg == "--startup") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.startupOverride = *value;
        } else if (arg == "--no-netconf") {
            options.netconf = false;
        } else if (arg == "--unix-socket") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.unixSocketPath = *value;
        } else if (arg == "--no-unix-socket") {
            options.netconfOptions.unixSocketPath.reset();
        } else if (arg == "--sctp") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            // ADDR:PORT, with [IPv6]:PORT also accepted.
            std::string address;
            std::string portText;
            if (value->front() == '[') {
                const auto close = value->find(']');
                if (close == std::string::npos || close + 1 >= value->size() || (*value)[close + 1] != ':') {
                    std::fprintf(stderr, "bad --sctp address %s\n", value->c_str());
                    return std::nullopt;
                }
                address = value->substr(1, close - 1);
                portText = value->substr(close + 2);
            } else {
                const auto colon = value->rfind(':');
                if (colon == std::string::npos) {
                    std::fprintf(stderr, "bad --sctp address %s\n", value->c_str());
                    return std::nullopt;
                }
                address = value->substr(0, colon);
                portText = value->substr(colon + 1);
            }
            options.netconfOptions.sctpAddress = address;
            options.netconfOptions.sctpPort = static_cast<std::uint16_t>(std::stoul(portText));
        } else if (arg == "--dtls-cert") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.dtlsCertPath = *value;
        } else if (arg == "--dtls-key") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.dtlsKeyPath = *value;
        } else if (arg == "--dtls-ca") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.dtlsCaPath = *value;
        } else if (arg == "--sctp-pam") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.pamService = *value;
        } else if (arg == "--max-sessions") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.maxSessions = static_cast<std::uint16_t>(std::stoul(*value));
        } else if (arg == "--idle-timeout") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.idleTimeoutSeconds = static_cast<std::uint32_t>(std::stoul(*value));
        } else if (arg == "--wait-online") {
            options.waitOnline = true;
        } else if (arg == "--wait-timeout") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.waitTimeoutSeconds = static_cast<std::uint32_t>(std::stoul(*value));
        } else {
            std::fprintf(stderr, "unknown option %s\n", arg.c_str());
            usage(argv[0]);
            return std::nullopt;
        }
    }

    options.startupPath = options.startupOverride.value_or(options.dataDir / "startup.json");
    options.operationalPath = options.dataDir / "operational";
    return options;
}

int report(const stelleri::Error& error)
{
    std::fprintf(stderr, "stellerid: %s\n", error.message.c_str());
    return 1;
}

// `stellerid --wait-online`: exit 0 once stellerid itself is serving
// NETCONF. Sparverius trusts the daemon from that point on: whatever
// interfaces need to be brought up, stelleri brings up (loopback baseline
// is applied at startup; everything else comes from its datastore).
int runWaitOnline(const Options& options)
{
    if (!options.netconfOptions.unixSocketPath) {
        std::fprintf(stderr, "stellerid: --wait-online requires the UNIX socket endpoint\n");
        return 1;
    }
    const std::string socketPath = *options.netconfOptions.unixSocketPath;
    const bool bounded = options.waitTimeoutSeconds != 0;
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::seconds(options.waitTimeoutSeconds);
    if (bounded) {
        std::fprintf(stdout, "stellerid: waiting for stellerid to come up (timeout %us)\n",
            options.waitTimeoutSeconds);
    } else {
        std::fprintf(stdout, "stellerid: waiting for stellerid to come up\n");
    }
    std::fflush(stdout);

    while (!bounded || std::chrono::steady_clock::now() < deadline) {
        auto session = stelleri::client::NetconfSession::connectUnix(socketPath, options.yangDir.string());
        if (session) {
            std::printf("stellerid: up, network-online\n");
            return 0;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    std::fprintf(stderr, "stellerid: network-online timeout after %us\n", options.waitTimeoutSeconds);
    return 1;
}

} // namespace

int main(int argc, char** argv)
{
    auto parsed = parseOptions(argc, argv);
    if (!parsed) {
        return argc > 1 && (std::strcmp(argv[1], "--help") == 0 || std::strcmp(argv[1], "-h") == 0) ? 0 : 1;
    }
    const auto& options = *parsed;

    if (options.waitOnline) {
        return runWaitOnline(options);
    }

    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    try {
        stelleri::SchemaContext schema(options.yangDir);
        std::printf("stellerid: loaded %zu YANG modules from %s\n",
            schema.loadedModules().size(), options.yangDir.c_str());

        stelleri::InterfacesPlugin interfaces;
        stelleri::RoutingPlugin routing;
        stelleri::FirewallPlugin firewall;
        stelleri::LldpPlugin lldp;
        std::array<stelleri::Plugin*, 4> plugins{&interfaces, &routing, &firewall, &lldp};

        // Loopback is owned by stelleri unconditionally (kernel state only,
        // nothing in the datastore); do it before anything might need it.
        if (auto res = interfaces.ensureLoopback(); !res) {
            std::fprintf(stderr, "stellerid: warning: %s\n", res.error().message.c_str());
        }

        stelleri::Datastore datastore(schema, plugins, options.startupPath, true, options.operationalPath);

        // Start the NETCONF server before loading startup data: it implements
        // additional YANG modules in the shared context, and changing a
        // context after data trees exist invalidates their schema pointers.
        std::optional<stelleri::NetconfServer> server;
        if (options.netconf) {
            if (options.netconfOptions.unixSocketPath) {
                std::error_code error;
                std::filesystem::create_directories(
                    std::filesystem::path(*options.netconfOptions.unixSocketPath).parent_path(), error);
            }
            server.emplace(schema, datastore, options.netconfOptions);
            if (auto res = server->start(); !res) {
                return report(res.error());
            }
            if (options.netconfOptions.unixSocketPath) {
                std::printf("stellerid: NETCONF on unix socket %s\n",
                    options.netconfOptions.unixSocketPath->c_str());
            }
            if (options.netconfOptions.sctpPort != 0) {
                std::printf("stellerid: NETCONF DTLS-over-SCTP listener configured on %s:%u\n",
                    options.netconfOptions.sctpAddress.value_or("::").c_str(),
                    options.netconfOptions.sctpPort);
            }

            // Committed changes become netconf-config-change notifications,
            // like sysrepo generates them for its notification subscribers.
            datastore.setCommitNotification(
                [&datastore, &server](const stelleri::ModInfo& info, stelleri::SessionId sessionId) {
                    const auto xml = stelleri::netconf::configChangeXml(datastore.schema().context(), info,
                        server->usernameForSession(sessionId), sessionId);
                    if (xml) {
                        server->sendNotification(*xml);
                    }
                });
        } else {
            std::printf("stellerid: NETCONF disabled\n");
        }

        // Operational data first: shared schema-mount contexts must exist
        // before configuration below a mount point is parsed.
        if (auto res = datastore.loadOperational(); !res) {
            return report(res.error());
        }
        if (auto res = datastore.loadStartup(); !res) {
            return report(res.error());
        }

        // Network listeners reference addresses stelleri itself provides:
        // bind them now that the startup configuration has been applied.
        if (server) {
            server->startNetworkListeners();
        }

        std::map<int, stelleri::kernel::RouteMonitor> monitors;
        auto refreshMonitors = [&](const std::optional<libyang::DataNode>& running) {
            std::set<int> fibs{0};
            for (const auto& [_, fib] : stelleri::networkInstanceFibs(running)) {
                if (fib <= static_cast<std::uint32_t>(std::numeric_limits<int>::max())) {
                    fibs.insert(static_cast<int>(fib));
                }
            }
            for (auto it = monitors.begin(); it != monitors.end();) {
                if (!fibs.contains(it->first)) {
                    it = monitors.erase(it);
                } else {
                    ++it;
                }
            }
            for (int fib : fibs) {
                if (monitors.contains(fib)) {
                    continue;
                }
                if (auto opened = stelleri::kernel::RouteMonitor::open(fib)) {
                    monitors.emplace(fib, std::move(*opened));
                } else {
                    std::fprintf(stderr, "stellerid: route monitoring unavailable for fib %d: %s\n",
                        fib, opened.error().message.c_str());
                }
            }
        };
        refreshMonitors(datastore.getConfig(stelleri::DatastoreType::Running));

        while (!g_stop) {
            if (auto ticked = datastore.tick(); !ticked) {
                // Datastore state may be inconsistent after a failed
                // migration; do not keep serving.
                std::fprintf(stderr, "stellerid: datastore maintenance failed: %s\n",
                    ticked.error().message.c_str());
                g_stop = 1;
            }
            if (server) {
                if (auto res = server->runOnce(200); !res) {
                    std::fprintf(stderr, "stellerid: %s\n", res.error().message.c_str());
                }
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }

            refreshMonitors(datastore.getConfig(stelleri::DatastoreType::Running));
            for (auto& [fib, monitor] : monitors) {
                [[maybe_unused]] const auto currentFib = fib;
                auto events = monitor.drain();
                if (!events) {
                    std::fprintf(stderr, "stellerid: route monitor: %s\n", events.error().message.c_str());
                } else if (server) {
                    // Always hand events to the server: it records them for
                    // RFC 5277 replay even when nobody is subscribed.
                    for (const auto& event : *events) {
                        if (auto xml = stelleri::netconf::routeChangeXml(schema.context(), event)) {
                            server->sendNotification(*xml);
                        }
                    }
                }
            }
        }

        datastore.setCommitNotification({});
        if (server) {
            server->stop();
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "stellerid: %s\n", e.what());
        return 1;
    }
    return 0;
}
