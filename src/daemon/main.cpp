#include "client/Netconf.hpp"
#include "daemon/Options.hpp"
#include "core/Datastore.hpp"
#include "core/SchemaContext.hpp"
#include "kernel/Route.hpp"
#include "netconf/ConfigChange.hpp"
#include "netconf/Server.hpp"
#include "plugins/FirewallPlugin.hpp"
#include "plugins/HardwarePlugin.hpp"
#include "plugins/InterfacesPlugin.hpp"
#include "plugins/JailPlugin.hpp"
#include "plugins/LldpPlugin.hpp"
#include "plugins/NetgraphPlugin.hpp"
#include "plugins/NetworkInstance.hpp"
#include "plugins/RoutingPlugin.hpp"
#include "plugins/SystemPlugin.hpp"
#include "plugins/VmPlugin.hpp"
#include "plugins/VnetPlugin.hpp"
#include "plugins/ZfsPlugin.hpp"
#include "plugins/WirelessPlugin.hpp"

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
#include <format>
#include <string>
#include <thread>
#include <vector>

namespace {

volatile std::sig_atomic_t g_stop = 0;

void handleSignal(int)
{
    g_stop = 1;
}

using Options = stelleri::daemon::Options;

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
        "  --sparverius-socket PATH   sparverius (PID 1) control socket for system-restart/shutdown and jail/VM/ZFS lifecycle (default /var/run/sparverius/control.sock)\n"
        "  --no-sparverius-socket     refuse system-restart/shutdown and jail/VM/ZFS lifecycle (no sparverius IPC)\n"
        "  --sctp ADDR:PORT           bootstrap DTLS-over-SCTP endpoint (repeatable; requires --dtls-cert/--dtls-key/--dtls-ca; plain SCTP does not exist)\n"
        "  --dtls-cert PATH           DTLS server certificate PEM (bootstrap; superseded by ietf-keystore material once endpoints are configured in the datastore)\n"
        "  --dtls-key PATH            DTLS server private key PEM (bootstrap)\n"
        "  --dtls-ca PATH             DTLS client CA PEM (bootstrap)\n"
        "  --dtls-material-dir DIR    directory for PEM material resolved from ietf-keystore/ietf-truststore (default <data-dir>/dtls)\n"
        "  --sctp-pam SERVICE         PAM service for DTLS password auth (e.g. stelleri-netconf)\n"
        "  --max-sessions N           maximum concurrent NETCONF sessions (0 = unlimited)\n"
        "  --idle-timeout SECONDS     terminate idle NETCONF sessions (0 = disabled)\n"
        "  --wait-online              exit 0 once stellerid is serving NETCONF (daemon up)\n"
        "  --wait-timeout SECONDS     --wait-online timeout (default: forever)\n"
        "  --help                     show this help\n",
        program);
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
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(options.waitTimeoutSeconds);
    if (bounded) {
        std::fprintf(stdout, "stellerid: waiting for stellerid to come up (timeout %us)\n",
            options.waitTimeoutSeconds);
    } else {
        std::fprintf(stdout, "stellerid: waiting for stellerid to come up\n");
    }
    std::fflush(stdout);

    while (!bounded || std::chrono::steady_clock::now() < deadline) {
        auto session =
            stelleri::client::NetconfSession::connectUnix(socketPath, options.yangDir.string());
        if (session) {
            std::printf("stellerid: up, network-online\n");
            return 0;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    std::fprintf(
        stderr, "stellerid: network-online timeout after %us\n", options.waitTimeoutSeconds);
    return 1;
}

} // namespace

int main(int argc, char** argv)
{
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }
    std::string parseError;
    auto parsed = stelleri::daemon::parseOptions(args,
        std::filesystem::exists(STELLERI_DEFAULT_YANG_DIR)
            ? std::filesystem::path(STELLERI_DEFAULT_YANG_DIR)
            : std::filesystem::path(STELLERI_SOURCE_YANG_DIR),
        parseError);
    if (!parsed) {
        std::fprintf(stderr, "stellerid: %s\n", parseError.c_str());
        usage(argv[0]);
        return 1;
    }
    if (parsed->help) {
        usage(argv[0]);
        return 0;
    }
    const auto& options = *parsed;

    if (options.waitOnline) {
        return runWaitOnline(options);
    }

    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    try {
        stelleri::SchemaContext schema(options.yangDir);
        std::printf("stellerid: loaded %zu YANG modules from %s\n", schema.loadedModules().size(),
            options.yangDir.c_str());

        // System first: hostname, timezone, DNS and NTP are in place
        // before interfaces and routes come up.
        // The sparverius socket path comes from the same daemon
        // option the NETCONF server uses for system-restart/
        // shutdown, so plugin and server can never disagree.
        stelleri::SystemPlugin system({}, {}, options.netconfOptions.sparveriusSocketPath);
        // Hardware inventory only: no ordering dependency, alias/
        // asset-id/uri are stored configuration.
        stelleri::HardwarePlugin hardware;
        // ZFS, then jails, before networking: datasets must exist
        // before jail roots / zvol disks reference them, and
        // sparverius must have created a prison before the vnet
        // plugin loans interfaces into it. All three lifecycle
        // plugins share the daemon's sparverius socket path with
        // the NETCONF server, so they can never disagree about
        // where the supervisor is.
        const std::optional<std::filesystem::path> sparveriusSocket =
            options.netconfOptions.sparveriusSocketPath
            ? std::optional<std::filesystem::path>(*options.netconfOptions.sparveriusSocketPath)
            : std::nullopt;
        stelleri::ZfsPlugin zfs(sparveriusSocket);
        stelleri::JailPlugin jail(sparveriusSocket);
        stelleri::InterfacesPlugin interfaces;
        stelleri::RoutingPlugin routing;
        stelleri::FirewallPlugin firewall;
        stelleri::LldpPlugin lldp;
        // Wireless after interfaces: its operational state augments
        // the interface entries InterfacesPlugin creates, and its
        // config apply needs the wlan VAP to exist already.
        stelleri::WirelessPlugin wireless;
        // Netgraph last: creating iface/eiface nodes and wiring
        // ether nodes assumes the interfaces they pair with are
        // already reconciled, and nothing else depends on the graph.
        stelleri::NetgraphPlugin netgraph;
        // Vnet after every host-side plugin: loaning an interface
        // into a jail removes it from the host stack, so host
        // configuration must reconcile first; the mounted
        // vnet-root tree is then applied inside the jail.
        // Reclaiming is the mirror image: an interface reclaimed
        // in a commit is configured host-side from the next
        // commit on.
        stelleri::VnetPlugin vnet;
        // VMs last: a guest may attach to a tap/epair interface
        // the interfaces/vnet plugins created in the same commit.
        stelleri::VmPlugin vm(sparveriusSocket);
        std::array<stelleri::Plugin*, 12> plugins{&system, &hardware, &zfs, &jail, &interfaces,
            &routing, &firewall, &lldp, &wireless, &netgraph, &vnet, &vm};

        // Loopback is owned by stelleri unconditionally (kernel state only,
        // nothing in the datastore); do it before anything might need it.
        if (auto res = interfaces.ensureLoopback(); !res) {
            std::fprintf(stderr, "stellerid: warning: %s\n", res.error().message.c_str());
        }

        stelleri::Datastore datastore(
            schema, plugins, options.startupPath, true, options.operationalPath);

        // Start the NETCONF server before loading startup data: it implements
        // additional YANG modules in the shared context, and changing a
        // context after data trees exist invalidates their schema pointers.
        std::optional<stelleri::NetconfServer> server;
        // Endpoint refresh on commit only makes sense once the
        // startup configuration (and its addresses) is applied;
        // before that, startNetworkListeners below owns binding.
        bool startupLoaded = false;
        if (options.netconf) {
            if (options.netconfOptions.unixSocketPath) {
                std::error_code error;
                std::filesystem::create_directories(
                    std::filesystem::path(*options.netconfOptions.unixSocketPath).parent_path(),
                    error);
            }
            server.emplace(schema, datastore, options.netconfOptions);
            if (auto res = server->start(); !res) {
                return report(res.error());
            }
            if (options.netconfOptions.unixSocketPath) {
                std::printf("stellerid: NETCONF on unix socket %s\n",
                    options.netconfOptions.unixSocketPath->c_str());
            }
            if (options.netconfOptions.sparveriusSocketPath) {
                std::printf("stellerid: system-restart/shutdown via sparverius socket %s\n",
                    options.netconfOptions.sparveriusSocketPath->c_str());
            } else {
                std::printf("stellerid: system-restart/shutdown refused (no sparverius socket)\n");
            }
            for (const auto& endpoint : options.netconfOptions.sctpEndpoints) {
                std::printf("stellerid: NETCONF DTLS-over-SCTP endpoint '%s' configured on %s:%u\n",
                    endpoint.name.c_str(), endpoint.address.c_str(), endpoint.port);
            }

            // Committed changes become netconf-config-change notifications,
            // like sysrepo generates them for its notification subscribers.
            datastore.setCommitNotification(
                [&datastore, &server, &startupLoaded](
                    const stelleri::ModInfo& info, stelleri::SessionId sessionId) {
                    const auto notification =
                        stelleri::netconf::configChangeNotification(datastore.schema().context(),
                            info, server->usernameForSession(sessionId), sessionId);
                    if (notification) {
                        server->sendNotification(*notification);
                    }
                    // A commit may have added/changed a DTLS
                    // endpoint or rotated its ietf-keystore /
                    // ietf-truststore material; re-resolve and
                    // swap the listener parameters live.
                    if (startupLoaded && server) {
                        server->refreshNetworkListeners();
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
        startupLoaded = true;

        // Startup DTLS validation, same check as commit: a startup
        // tree with unresolvable endpoint material is reported
        // loudly here instead of endpoints silently never binding.
        // The UNIX socket keeps serving (it is the recovery path);
        // unresolvable endpoints stay unbound, fail closed.
        if (server) {
            if (auto res = server->validateStartupEndpoints(); !res) {
                std::fprintf(stderr,
                    "stellerid: error: startup DTLS configuration invalid: %s\n"
                    "stellerid: affected DTLS endpoints will not bind; "
                    "fix the configuration over the UNIX socket\n",
                    res.error().message.c_str());
            }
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
                    std::fprintf(
                        stderr, "stellerid: route monitor: %s\n", events.error().message.c_str());
                } else if (server && !events->empty()) {
                    // No bespoke route-change notification: kernel
                    // routes are operational data under
                    // /ietf-routing:routing/ribs/rib/routes, and
                    // yang-push on-change subscribers observe them
                    // there. The hint just makes the server
                    // re-evaluate those subscriptions promptly.
                    server->notifyOperationalChange();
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
