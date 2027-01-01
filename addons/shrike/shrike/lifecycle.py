"""Jail / VM / ZFS lifecycle commands: recording and show.

Ownership split: sparverius supervises jails, bhyve guests and
ZFS pool import/mounting; stelleri owns the configuration.
These commands only record candidate operations -- commit sends
them as NETCONF edits in the same atomic batch as everything
else, and the server reconciles through sparverius IPC,
failing the commit plainly when sparverius is absent. shrike
never runs jail/bhyve/zpool/zfs commands and never touches the
kernel.
"""

from __future__ import annotations

from . import output
from .session import ConfigOperation

# Leaf allowlists mirroring the client library's; unknown leaves
# are errors here, never recorded.
JAIL_LEAVES = {
    "enabled", "path", "dataset", "hostname", "persist", "vnet",
    "allow-raw-sockets", "allow-sysvipc", "allow-chflags",
    "allow-mount", "allow-quotas", "allow-socket-af", "children-max",
    "enforce-statfs", "devfs-ruleset", "restart-policy",
}
JAIL_LISTS = {"ip4-address", "ip6-address", "depends"}
VM_LEAVES = {
    "enabled", "cpus", "memory-mib", "firmware", "bootrom", "uuid",
    "restart-policy", "console", "framebuffer",
    "framebuffer-resolution",
}
VM_LISTS = {"depends", "passthrough"}
VM_DISK_LEAVES = {"source", "path", "dataset", "format", "readonly", "boot"}
VM_NETWORK_LEAVES = {"model", "host-interface", "mac-address"}
ZFS_POOL_LEAVES = {
    "enabled", "create", "destroy-on-remove", "altroot", "cachefile",
    "scrub",
}
ZFS_VDEV_LEAVES = {"type"}
ZFS_DATASET_LEAVES = {
    "type", "destroy-on-remove", "mountpoint", "quota-mib",
    "reservation-mib", "compression", "atime", "readonly", "exec",
    "setuid", "snapdir", "recordsize-kib", "volsize-mib",
    "refreservation-mib", "rollback-snapshot",
}
ZFS_SNAPSHOT_LEAVES = {"recursive", "hold", "destroy-on-remove"}


class LifecycleMixin:
    def _record_pairs(self, base: tuple[str, ...], tail: list[str],
                      leaves: set[str], lists: set[str],
                      delete: bool, tokens: list[str]) -> bool:
        """leaf value [leaf value ...] recording under base."""
        if not tail:
            self.record(ConfigOperation(base, None if delete else ""))
            return True
        if delete and len(tail) == 1 and tail[0] in leaves:
            # delete jail web enabled -- one leaf, no value token.
            self.record(ConfigOperation((*base, tail[0]), None))
            return True
        if len(tail) % 2:
            output.print_error(f"unknown command: {' '.join(tokens)}")
            return True
        pairs = list(zip(tail[::2], tail[1::2]))
        # Validate every pair before recording any: an unknown
        # leaf late in the line must not leave the earlier pairs
        # in the candidate under an "unknown command" error.
        # Deleting a scalar leaf takes no value (the one-token
        # form above); list entries name their entry.
        if any(leaf not in lists and leaf not in leaves
               for leaf, _ in pairs) \
                or (delete and any(leaf in leaves for leaf, _ in pairs)):
            output.print_error(f"unknown command: {' '.join(tokens)}")
            return True
        for leaf, value in pairs:
            if leaf in lists:
                self.record(ConfigOperation(
                    (*base, leaf, value), None if delete else value))
            else:
                self.record(ConfigOperation((*base, leaf), value))
        return True

    def _record_lifecycle_tokens(self, tokens: list[str],
                                 delete: bool) -> bool:
        """Config forms (hierarchical and set/delete paths):

          jail <name> [leaf value ...]      define/update a jail
          jail <name> mount <dest> source <src> [fstype <type>]
          jail <name> rctl <resource> <limit>
          jail <name> exec-start <argv...>  (rest is argv, no shell)
          jail <name> exec-stop <argv...>
          vm <name> [leaf value ...]
          vm <name> disk <disk> leaf value [...]
          vm <name> network <net> leaf value [...]
          zfs pool <name> [leaf value ...]
          zfs pool <name> vdev <vdev> type <type> device <dev> [...]
          zfs dataset <pool> <dataset> [leaf value ...]
          zfs snapshot <pool> <snapshot> [leaf value ...]
        With delete / `no`, the same forms remove the entry or
        leaf. Removing a pool/dataset/snapshot only forgets it
        unless destroy-on-remove was already committed true.
        """
        if not tokens:
            return False
        if tokens[0] == "jail" and len(tokens) >= 2:
            name, tail = tokens[1], tokens[2:]
            base = ("jail", name)
            if tail[:1] == ["mount"] and len(tail) >= 2:
                return self._record_pairs(
                    (*base, "mount", tail[1]), tail[2:],
                    {"source", "fstype"}, {"option"}, delete, tokens)
            if tail[:1] == ["rctl"] and len(tail) in (2, 3):
                if delete and len(tail) == 3:
                    output.print_error(
                        f"unknown command: {' '.join(tokens)}")
                    return True
                if not delete and len(tail) == 2:
                    output.print_error(
                        f"unknown command: {' '.join(tokens)}")
                    return True
                self.record(ConfigOperation(
                    (*base, "rctl", tail[1], "limit"),
                    None if delete else tail[2]))
                return True
            if tail[:1] in (["exec-start"], ["exec-stop"]):
                if delete:
                    self.record(ConfigOperation((*base, tail[0]), None))
                elif len(tail) < 2:
                    output.print_error(
                        f"{tail[0]} requires an argv (no shell)")
                else:
                    for arg in tail[1:]:
                        self.record(ConfigOperation(
                            (*base, tail[0], arg), arg))
                return True
            return self._record_pairs(base, tail, JAIL_LEAVES,
                                      JAIL_LISTS, delete, tokens)
        if tokens[0] == "vm" and len(tokens) >= 2:
            name, tail = tokens[1], tokens[2:]
            base = ("vm", name)
            if tail[:1] == ["disk"] and len(tail) >= 2:
                return self._record_pairs(
                    (*base, "disk", tail[1]), tail[2:],
                    VM_DISK_LEAVES, set(), delete, tokens)
            if tail[:1] == ["network"] and len(tail) >= 2:
                return self._record_pairs(
                    (*base, "network", tail[1]), tail[2:],
                    VM_NETWORK_LEAVES, set(), delete, tokens)
            return self._record_pairs(base, tail, VM_LEAVES, VM_LISTS,
                                      delete, tokens)
        if tokens[0] == "zfs" and len(tokens) >= 3:
            kind, tail = tokens[1], tokens[2:]
            if kind == "pool":
                name, rest = tail[0], tail[1:]
                base = ("zfs", "pool", name)
                if rest[:1] == ["vdev"] and len(rest) >= 2:
                    return self._record_pairs(
                        (*base, "vdev", rest[1]), rest[2:],
                        ZFS_VDEV_LEAVES, {"device"}, delete, tokens)
                return self._record_pairs(base, rest, ZFS_POOL_LEAVES,
                                          set(), delete, tokens)
            if kind == "dataset" and len(tail) >= 2:
                return self._record_pairs(
                    ("zfs", "pool", tail[0], "dataset", tail[1]),
                    tail[2:], ZFS_DATASET_LEAVES, set(), delete, tokens)
            if kind == "snapshot" and len(tail) >= 2:
                return self._record_pairs(
                    ("zfs", "pool", tail[0], "snapshot", tail[1]),
                    tail[2:], ZFS_SNAPSHOT_LEAVES, set(), delete, tokens)
        return False

    # -- show ---------------------------------------------------------
    def do_show_jails(self, params: dict[str, str]) -> None:
        wanted = params.get("jail")
        rows = []
        for jail in self.client.jails():
            if wanted and jail["name"] != wanted:
                continue
            rows.append([
                jail["name"],
                jail.get("supervisor") or "-",
                "-" if jail.get("jid") is None else str(jail["jid"]),
                jail.get("vnet") or "-",
                "true" if jail.get("enabled") else "false",
                jail.get("path") or jail.get("dataset") or "-",
                jail.get("error") or "-",
            ])
        if rows:
            output.print_table(
                "Jails (sparverius supervises; stelleri configures)",
                ["jail", "supervisor", "jid", "vnet", "enabled",
                 "path/dataset", "error"], rows)
        else:
            output.print_line("(no jails configured)")

    def do_show_vms(self, params: dict[str, str]) -> None:
        wanted = params.get("vm")
        rows = []
        for vm in self.client.virtual_machines():
            if wanted and vm["name"] != wanted:
                continue
            rows.append([
                vm["name"],
                vm.get("supervisor") or "-",
                "-" if vm.get("pid") is None else str(vm["pid"]),
                str(vm.get("cpus") or "-"),
                str(vm.get("memory_mib") or "-"),
                vm.get("console_device") or "-",
                vm.get("error") or "-",
            ])
        if rows:
            output.print_table(
                "Virtual machines (bhyve, supervised by sparverius)",
                ["vm", "supervisor", "pid", "cpus", "memory-mib",
                 "console", "error"], rows)
        else:
            output.print_line("(no virtual machines configured)")

    def do_show_zfs(self, params: dict[str, str]) -> None:
        wanted = params.get("pool")
        pools = [p for p in self.client.zfs_pools()
                 if not wanted or p["name"] == wanted]
        if not pools:
            output.print_line("(no zfs pools configured)")
            return
        rows = [[
            pool["name"],
            pool.get("supervisor") or "-",
            pool.get("health") or "-",
            str(pool.get("size_bytes") or "-"),
            str(pool.get("allocated_bytes") or "-"),
            str(pool.get("free_bytes") or "-"),
            pool.get("scrub_state") or "-",
            pool.get("error") or "-",
        ] for pool in pools]
        output.print_table("ZFS pools",
            ["pool", "supervisor", "health", "size", "alloc", "free",
             "scrub", "error"], rows)
        rows = []
        for pool in pools:
            for dataset in pool.get("datasets") or []:
                rows.append([
                    dataset["name"], dataset.get("type") or "-",
                    dataset.get("mountpoint") or "-",
                    "yes" if dataset.get("present") else "no",
                    str(dataset.get("used_bytes") or "-"),
                    str(dataset.get("available_bytes") or "-"),
                    dataset.get("error") or "-",
                ])
        if rows:
            output.print_table("ZFS datasets",
                ["dataset", "type", "mountpoint", "present", "used",
                 "available", "error"], rows)
        rows = []
        for pool in pools:
            for snapshot in pool.get("snapshots") or []:
                rows.append([
                    snapshot["name"],
                    "yes" if snapshot.get("present") else "no",
                    snapshot.get("creation") or "-",
                    str(snapshot.get("used_bytes") or "-"),
                    snapshot.get("error") or "-",
                ])
        if rows:
            output.print_table("ZFS snapshots",
                ["snapshot", "present", "creation", "used", "error"],
                rows)
