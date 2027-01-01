#pragma once

#include "core/Error.hpp"
#include "kernel/Interface.hpp"
#include "kernel/Route.hpp"

#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

namespace stelleri::kernel {

  /// One existing jail as reported by jail_get(2). Ownership
  /// split (decided 2026-12-27): sparverius supervises jails --
  /// prison create/update/remove and exec-start/stop go over the
  /// sparverius IPC (kernel/Sparverius.hpp, docs/sparverius-ipc.md),
  /// configured through stelleri-jail -- so there is deliberately
  /// no jail_set / jail_remove wrapper here and stellerid never
  /// creates a prison directly. stelleri owns configuration and
  /// networking: binding/loaning interfaces (below) and applying
  /// the mounted per-jail tree inside the prison (applyInJail).
  struct JailInfo {
    int jid = 0;
    std::string name;
    std::string path;
    std::string hostname; // host.hostname parameter
    bool vnet = false; // own virtual network stack (vnet=new)
    bool vnetKnown = true; // false when the kernel has no vnet parameter
    bool persist = false;
  };

  /// The jail named `name`, or nullopt when no such jail exists.
  /// Other jail_get failures are errors, not "absent".
  Result<std::optional<JailInfo>> findJail(const std::string& name);

  /// Every jail visible to this process (jail_get lastjid walk),
  /// in JID order. Includes jails stelleri does not manage; callers
  /// must not claim or touch those.
  Result<std::vector<JailInfo>> listJails();

  /// Loan a host interface into a vnet jail: SIOCSIFVNET on an
  /// ifreq carrying ifr_name and ifr_jid (net/if.h), the ioctl
  /// behind ifconfig(8) `vnet jail`. The interface disappears from
  /// the host stack and its host configuration is stripped by the
  /// move. There is no name-based form in the kernel; resolve the
  /// name with findJail first.
  Result<> moveInterfaceToJail(const std::string& interface, int jid);

  /// Reclaim an interface loaned to a vnet jail back to the host:
  /// SIOCSIFRVNET, ifconfig(8) `-vnet jail`. The interface returns
  /// unconfigured.
  Result<> reclaimInterfaceFromJail(const std::string& interface, int jid);

  /// Names of the interfaces present inside the jail, including its
  /// own lo0. jail_attach(2) is irreversible for the calling
  /// process, so this forks: the child attaches, lists interfaces
  /// with getifaddrs(3), writes the names to a pipe and _exit()s;
  /// the daemon process itself never attaches. The child runs no
  /// C++ destructors and touches nothing but the pipe after the
  /// fork, apart from getifaddrs' own allocation.
  Result<std::vector<std::string>> listJailInterfaces(int jid);

  /// True for a name stelleri accepts as a top-level jail binding:
  /// non-empty, no dot (hierarchical child name), slash or
  /// whitespace. Mirrors the stelleri-vnet name pattern; the plugin
  /// checks it again so a hand-built tree cannot skip it.
  bool validJailName(const std::string& name);

  /// True for an epair pair name as passed to the clone driver
  /// ("epair0"); the ends are name+"a" and name+"b".
  bool validEpairPairName(const std::string& name);

  /// The two ends of an epair pair ("epair0" -> {"epair0a",
  /// "epair0b"}), or nullopt when `name` is not a pair name.
  std::optional<std::pair<std::string, std::string>> epairEnds(
    const std::string& name);

  /// Desired configuration for one interface inside a vnet jail,
  /// from the mounted vnet-root ietf-interfaces tree.
  struct InJailInterface {
    std::string name;
    std::optional<bool> enabled;
    std::optional<std::uint32_t> mtu;
    std::vector<Address> addresses; // add (already-present is fine)
  };

  /// One reconcile pass inside a jail: interface config and
  /// addresses to add, addresses and static routes to remove,
  /// static routes to add. Removals run before additions so an
  /// address/route can move within one commit.
  struct JailNetworkOps {
    std::vector<InJailInterface> interfaces;
    std::vector<std::pair<std::string, Address>> removeAddresses;
    std::vector<Route> removeRoutes;
    std::vector<Route> addRoutes;

    bool empty() const
    {
      return interfaces.empty() && removeAddresses.empty() &&
        removeRoutes.empty() && addRoutes.empty();
    }
  };

  /// Apply network configuration inside a vnet jail. jail_attach(2)
  /// is irreversible for the calling process, so this forks: the
  /// child attaches, then uses the ordinary kernel Interface /
  /// RouteSocket wrappers, which operate on the jail's stack
  /// because the child's vnet is the jail's. The daemon itself
  /// never attaches. The child reports the first failure over a
  /// pipe as text and _exit()s; it runs no C++ destructors and
  /// returns into nothing. Idempotent: an address or route that
  /// already exists, and a removal that is already gone, are
  /// success, so re-committing the same mounted tree is a no-op.
  Result<> applyInJail(int jid, const JailNetworkOps& ops);

} // namespace stelleri::kernel
