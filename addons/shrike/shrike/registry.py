"""The command registry: value sources for completion and
build_commands(), assembling the per-area registry parts in
order. One unified grammar -- every spelling in every part
parses in the same session."""

from __future__ import annotations

from . import commands as command_module
from . import modes, registry_config, registry_ops, registry_set, registry_show
from .client import ClientError
from .lifecycle import (
    JAIL_LEAVES, JAIL_LISTS, VM_DISK_LEAVES, VM_LEAVES, VM_LISTS,
    VM_NETWORK_LEAVES, ZFS_DATASET_LEAVES, ZFS_POOL_LEAVES,
    ZFS_SNAPSHOT_LEAVES, ZFS_VDEV_LEAVES,
)
from .tables import (
    BRIDGE_MEMBER_LEAVES, CARP_LEAVES, CLONE_TYPES, DATASTORES,
    INTERFACE_TABLE_TYPES, WIRELESS_NETWORK_LEAVES,
    WIRELESS_EAP_METHODS, WIRELESS_LONG_TAIL_BOOL,
    WIRELESS_LONG_TAIL_DECIMAL, WIRELESS_LONG_TAIL_ENUM,
    WIRELESS_LONG_TAIL_INT, WIRELESS_LONG_TAIL_LISTS,
    WIRELESS_LONG_TAIL_STRING, WIRELESS_MODES, WIRELESS_SECURITY,
)


def build_value_sources(shell) -> dict[str, object]:
    def interfaces(prefix: str) -> list[str]:
        try:
            names = [interface["name"] for interface in shell.client.interfaces()]
        except ClientError:
            return []
        return [name for name in names if name.startswith(prefix)]

    def states(prefix: str) -> list[str]:
        vocabulary = shell.schema_vocabulary()
        values = vocabulary.boolean_values() if vocabulary else ["false", "true"]
        return [value for value in values if value.startswith(prefix)]

    def instances(prefix: str) -> list[str]:
        try:
            names = [instance["name"] for instance in shell.client.network_instances()]
        except ClientError:
            return []
        return [name for name in names if name.startswith(prefix)]

    def datastores(prefix: str) -> list[str]:
        vocabulary = shell.schema_vocabulary()
        values = vocabulary.datastore_values() if vocabulary else []
        if not values:
            values = list(DATASTORES)
        return [value for value in values if value.startswith(prefix)]

    def kinds(prefix: str) -> list[str]:
        return [value for value in INTERFACE_TABLE_TYPES if value.startswith(prefix)]

    def radios(prefix: str) -> list[str]:
        try:
            names = [radio["name"]
                     for radio in shell.client.wireless_radios()]
        except (ClientError, AttributeError):
            return []
        return [name for name in names if name.startswith(prefix)]

    def netgraph_nodes(prefix: str) -> list[str]:
        try:
            state = shell.client.netgraph_state()
        except (ClientError, AttributeError):
            return []
        names = [node["name"] for node in state.get("nodes") or []
                 if node.get("name")]
        names += [node["name"] for node in state.get("configured") or []]
        return [name for name in sorted(set(names))
                if name.startswith(prefix)]

    def jails(prefix: str) -> list[str]:
        names = []
        for getter in ("jails", "vnet_jails"):
            try:
                names += [jail["name"]
                          for jail in getattr(shell.client, getter)()]
            except (ClientError, AttributeError):
                pass
        return [name for name in sorted(set(names))
                if name.startswith(prefix)]

    def vms(prefix: str) -> list[str]:
        try:
            names = [vm["name"]
                     for vm in shell.client.virtual_machines()]
        except (ClientError, AttributeError):
            return []
        return [name for name in names if name.startswith(prefix)]

    def pools(prefix: str) -> list[str]:
        try:
            names = [pool["name"] for pool in shell.client.zfs_pools()]
        except (ClientError, AttributeError):
            return []
        return [name for name in names if name.startswith(prefix)]

    def epairs(prefix: str) -> list[str]:
        try:
            names = [pair["name"] for pair in shell.client.epair_pairs()]
        except (ClientError, AttributeError):
            return []
        return [name for name in names if name.startswith(prefix)]

    def config_datastores(prefix: str) -> list[str]:
        # lock/unlock/validate/copy targets: operational is
        # read-only state and is never offered there.
        return [name for name in datastores(prefix)
                if name != "operational"]

    def modules(prefix: str) -> list[str]:
        vocabulary = shell.schema_vocabulary()
        names = vocabulary.modules() if vocabulary else []
        return [name for name in names if name.startswith(prefix)]

    def fixed(values):
        return lambda prefix: [value for value in sorted(values)
                               if value.startswith(prefix)]

    return {"interface": interfaces, "radio": radios, "state": states,
            "node": netgraph_nodes, "jail": jails, "epair": epairs,
            "vm": vms, "pool": pools,
            "instance": instances,
            "datastore": datastores, "source": datastores,
            "target": datastores, "kind": kinds,
            "config-datastore": config_datastores,
            "config-source": config_datastores,
            "config-target": config_datastores,
            "startup-datastore": fixed({"startup"}),
            "module": modules,
            "clone": fixed(CLONE_TYPES),
            "clone-type": fixed(CLONE_TYPES),
            "security": fixed(WIRELESS_SECURITY),
            "method": fixed(WIRELESS_EAP_METHODS),
            "mode": fixed(WIRELESS_MODES),
            "action": fixed({"permit", "deny"}),
            "jail-leaf": fixed(JAIL_LEAVES | JAIL_LISTS),
            "vm-leaf": fixed(VM_LEAVES | VM_LISTS),
            "vm-disk-leaf": fixed(VM_DISK_LEAVES),
            "vm-network-leaf": fixed(VM_NETWORK_LEAVES),
            "zfs-pool-leaf": fixed(ZFS_POOL_LEAVES),
            "zfs-vdev-leaf": fixed(ZFS_VDEV_LEAVES | {"device"}),
            "zfs-dataset-leaf": fixed(ZFS_DATASET_LEAVES),
            "zfs-snapshot-leaf": fixed(ZFS_SNAPSHOT_LEAVES),
            "wireless-network-leaf": fixed(WIRELESS_NETWORK_LEAVES),
            "bridge-member-leaf": fixed(
                set(BRIDGE_MEMBER_LEAVES) | {"tagged"}),
            "carp-leaf": fixed(CARP_LEAVES),
            "wireless-long-tail-leaf": fixed(
                WIRELESS_LONG_TAIL_BOOL | WIRELESS_LONG_TAIL_INT
                | WIRELESS_LONG_TAIL_DECIMAL
                | WIRELESS_LONG_TAIL_STRING
                | set(WIRELESS_LONG_TAIL_ENUM)
                | set(WIRELESS_LONG_TAIL_LISTS))}

def build_commands() -> list[command_module.Command]:
    """The full command registry, assembled in registry order:
    configuration forms, `set`/`delete` paths, `show` forms, then
    datastore/system operations and commit."""
    C = command_module.Command
    L = command_module.literal
    P = command_module.param
    modesets = (frozenset(modes.MODES),
                frozenset({"enable", "config", "config-if", "config-router"}),
                frozenset({"config", "config-if", "config-router"}),
                frozenset({"config-if"}),
                frozenset({"config-router"}))

    def cmd(words, handler, mode_set, help_text, example=""):
        return C(words, handler, mode_set, help_text, example)

    commands = []
    for part in (registry_config, registry_set, registry_show, registry_ops):
        commands += part.build(cmd, L, P, modesets)
    return commands
