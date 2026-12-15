#include "core/Datastore.hpp"
#include "core/SchemaContext.hpp"
#include "kernel/Route.hpp"
#include "netconf/ConfigChange.hpp"
#include "netconf/Notifications.hpp"
#include "netconf/Server.hpp"
#include "plugins/FirewallPlugin.hpp"
#include "plugins/InterfacesPlugin.hpp"
#include "plugins/RoutingPlugin.hpp"

#include <array>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <filesystem>
#include <optional>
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
        "  --ssh-address ADDR         NETCONF SSH listen address (default 0.0.0.0)\n"
        "  --ssh-port PORT            NETCONF SSH port (default 830)\n"
        "  --ssh-hostkey FILE         SSH host private key\n"
        "  --ssh-user NAME            NETCONF user name\n"
        "  --ssh-authorized-keys FMT  authorized_keys path format (default /home/%%u/.ssh/authorized_keys)\n"
        "  --max-sessions N           maximum concurrent NETCONF sessions (0 = unlimited)\n"
        "  --idle-timeout SECONDS     terminate idle NETCONF sessions (0 = disabled)\n"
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
        } else if (arg == "--ssh-address") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.address = *value;
        } else if (arg == "--ssh-port") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.port = static_cast<std::uint16_t>(std::stoul(*value));
        } else if (arg == "--ssh-hostkey") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.hostKey = *value;
        } else if (arg == "--ssh-user") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.user = *value;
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
        } else if (arg == "--ssh-authorized-keys") {
            auto value = next();
            if (!value) {
                return std::nullopt;
            }
            options.netconfOptions.authorizedKeys = *value;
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

} // namespace

int main(int argc, char** argv)
{
    auto parsed = parseOptions(argc, argv);
    if (!parsed) {
        return argc > 1 && (std::strcmp(argv[1], "--help") == 0 || std::strcmp(argv[1], "-h") == 0) ? 0 : 1;
    }
    const auto& options = *parsed;

    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    try {
        stelleri::SchemaContext schema(options.yangDir);
        std::printf("stellerid: loaded %zu YANG modules from %s\n",
            schema.loadedModules().size(), options.yangDir.c_str());

        stelleri::InterfacesPlugin interfaces;
        stelleri::RoutingPlugin routing;
        stelleri::FirewallPlugin firewall;
        std::array<stelleri::Plugin*, 3> plugins{&interfaces, &routing, &firewall};

        stelleri::Datastore datastore(schema, plugins, options.startupPath, true, options.operationalPath);

        // Start the NETCONF server before loading startup data: it implements
        // additional YANG modules in the shared context, and changing a
        // context after data trees exist invalidates their schema pointers.
        std::optional<stelleri::NetconfServer> server;
        if (options.netconf) {
            server.emplace(schema, datastore, options.netconfOptions);
            if (auto res = server->start(); !res) {
                return report(res.error());
            }
            std::printf("stellerid: NETCONF over SSH on %s:%u\n",
                options.netconfOptions.address.c_str(), options.netconfOptions.port);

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

        std::optional<stelleri::kernel::RouteMonitor> monitor;
        if (auto opened = stelleri::kernel::RouteMonitor::open(0)) {
            monitor.emplace(std::move(*opened));
        } else {
            std::fprintf(stderr, "stellerid: route monitoring unavailable: %s\n",
                opened.error().message.c_str());
        }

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

            if (monitor) {
                auto events = monitor->drain();
                if (!events) {
                    std::fprintf(stderr, "stellerid: route monitor: %s\n", events.error().message.c_str());
                } else if (server) {
                    // Always hand events to the server: it records them for
                    // RFC 5277 replay even when nobody is subscribed.
                    for (const auto& event : *events) {
                        server->sendNotification(stelleri::netconf::routeChangeXml(event));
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
