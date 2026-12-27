#pragma once

#include "core/Error.hpp"

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace stelleri::kernel {

/// One existing jail as reported by jail_get(2). stelleri binds to
/// jails; it does not create, update, start, stop or remove them.
/// Jail lifecycle belongs to sparverius (the supervisor), and the
/// split is undecided, so there is deliberately no jail_set /
/// jail_remove wrapper here: a configured jail that does not exist
/// is an error for the caller to report, never a reason to create
/// one half-finished.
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

} // namespace stelleri::kernel
