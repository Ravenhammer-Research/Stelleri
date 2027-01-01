"""The command registry: value sources for completion and
build_commands(), assembling the per-area registry parts in
order. One unified grammar -- every spelling in every part
parses in the same session."""

from __future__ import annotations

from . import commands as command_module
from . import modes, registry_config, registry_ops, registry_set, registry_show
from .client import ClientError
from .tables import DATASTORES, INTERFACE_TABLE_TYPES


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

    return {"interface": interfaces, "radio": radios, "state": states,
            "node": netgraph_nodes, "jail": jails, "epair": epairs,
            "vm": vms, "pool": pools,
            "instance": instances,
            "datastore": datastores, "source": datastores,
            "target": datastores, "kind": kinds}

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
