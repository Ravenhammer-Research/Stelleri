"""The shrike shell: mode handling, command dispatch and config sessions."""

from __future__ import annotations

import os
import shlex
import sys
from dataclasses import dataclass, field

from . import commands as command_module
from . import modes, output
from .client import ClientError, StelleriClient

# A configuration change in the CLI path form, before YANG mapping.
@dataclass(frozen=True)
class ConfigOperation:
    path: tuple[str, ...]
    value: str | None = None  # None deletes


@dataclass
class ConfigSession:
    operations: list[ConfigOperation] = field(default_factory=list)

    def add(self, operation: ConfigOperation) -> None:
        self.operations.append(operation)

    def clear(self) -> None:
        self.operations.clear()

    def render(self) -> str:
        lines = []
        for operation in self.operations:
            prefix = "" if operation.value is not None else "no "
            value = "" if operation.value is None else f" {operation.value}"
            lines.append(f"{prefix}{' '.join(operation.path)}{value}")
        return "\n".join(lines)


# Friendly display names for the IANA interface type identities.
INTERFACE_TYPES = {
    "softwareLoopback": "loopback",
    "ethernetCsmacd": "ethernet",
    "propVirtual": "virtual",
    "ieee8023adLag": "lag",
    "l2vlan": "vlan",
    "bridge": "bridge",
    "tunnel": "tunnel",
}

def friendly_type(type_name: str) -> str:
    if not type_name:
        return "-"
    return INTERFACE_TYPES.get(type_name, type_name.lower())

def format_mac(mac: str) -> str:
    return "0x" + mac.replace(":", "").upper() if mac else "-"

def network_instance_label(name: str) -> str:
    """An interface without an explicit binding lives in the default instance."""
    return name or "default"

# Keys handled by prompt_toolkit in the interactive prompt.
KEY_BINDINGS = [
    ["Tab", "complete the current word"],
    ["Ctrl-C", "abandon the current line"],
    ["Ctrl-D", "log out"],
    ["Ctrl-L", "clear the screen"],
    ["Ctrl-R", "search the history"],
    ["Ctrl-U", "delete from the cursor to the start of the line"],
    ["Ctrl-W", "delete the word before the cursor"],
    ["Up/Down", "browse the history"],
]


class Shell:
    def __init__(self, client: StelleriClient | None = None):
        self.client = client or StelleriClient()
        self.mode = "enable" if os.geteuid() == 0 else "exec"
        self.context: dict[str, str] = {}
        self.session = ConfigSession()
        self.running = True
        self.commands = build_commands()
        self.value_sources = build_value_sources(self)

    # -- prompt ----------------------------------------------------------
    def prompt_text(self) -> str:
        return modes.prompt(self.mode)

    # -- execution -------------------------------------------------------
    def execute(self, line: str) -> None:
        line = line.strip()
        if not line or line.startswith("#"):
            return
        try:
            tokens = shlex.split(line)
        except ValueError as error:
            output.print_error(f"parse error: {error}")
            return
        if not tokens:
            return
        if tokens[0] == "help":
            self.show_help(tokens[1:])
            return
        match = command_module.parse(tokens, self.commands, self.mode)
        if match is not None:
            try:
                match.command.handler(self, match.params)
            except ClientError as error:
                output.print_error(str(error))
            return
        # A truncated command (`show` without its argument) is not unknown:
        # show the help for the part that was typed.
        if command_module.is_incomplete(tokens, self.commands, self.mode):
            self.show_help(tokens)
            return
        # Comments and no-ops of the config dialects.
        if tokens[0] in ("!",):
            return
        if modes.is_config(self.mode):
            self.configure_line(tokens)
            return
        output.print_error(f"unknown command: {tokens[0]}")

    def configure_line(self, tokens: list[str]) -> None:
        """Configuration dialects: `set ...`/`delete ...` (Junos) or
        hierarchical `description ...` (Cisco IOS / FRR).

        The `set`/`delete` forms are translated into the same candidate
        operations as the hierarchical commands.
        """
        if tokens[0] in ("set", "delete", "no"):
            rest = tokens[1:]
            if not rest:
                output.print_error(f"usage: {tokens[0]} <path> [value]")
                return
            delete = tokens[0] in ("delete", "no")
            if tokens[0] == "set" and len(rest) > 1 and rest[-1] == "delete":
                delete = True
                rest = rest[:-1]
            if not self.translate_set(rest, delete):
                output.print_error(f"unknown command: {' '.join(tokens)}")
            return
        # Hierarchical form: the current context prefixes the path.
        context = []
        if "interface" in self.context:
            if tokens == ["shutdown"]:
                self.record_interface("enabled", "false")
                return
            if tokens == ["no", "shutdown"]:
                self.record_interface("enabled", "true")
                return
            if tokens[0] == "no" and len(tokens) == 2:
                self.record_interface(tokens[1], None)
                return
            context = ["interfaces", "interface", self.context["interface"]]
        key = tokens[0]
        value = " ".join(tokens[1:]) if len(tokens) > 1 else None
        self.session.add(ConfigOperation(tuple(context + [key]), value))
        output.print_line(
            "candidate+ " + " ".join(context + [key]) + (f" = {value}" if value else "")
        )

    def translate_set(self, rest: list[str], delete: bool) -> bool:
        """Maps a Junos `set`/`delete` line onto a candidate operation."""

        def record(path: tuple[str, ...], value: str = "") -> bool:
            self.session.add(ConfigOperation(path, None if delete else value))
            prefix = "candidate- " if delete else "candidate+ "
            suffix = "" if delete else f" = {value}"
            output.print_line(prefix + " ".join(path) + suffix)
            return True

        def located(counts: tuple[int, ...]) -> bool:
            return len(rest) in counts

        if rest[:2] == ["protocols", "lldp"]:
            tail = rest[2:]
            base = ("protocols", "lldp")
            if tail and tail[0] == "enabled" and len(tail) in (1, 2):
                return record(base + ("enabled",), tail[1] if len(tail) == 2 else "")
            if tail and tail[0] == "system-name" and (len(tail) >= 2 or delete):
                return record(base + ("system-name",), " ".join(tail[1:]))
            if tail and tail[0] == "system-description" and (len(tail) >= 2 or delete):
                return record(base + ("system-description",), " ".join(tail[1:]))
            if tail and tail[0] in ("hello-timer", "ttl") and len(tail) in (1, 2):
                return record(base + (tail[0],), tail[1] if len(tail) == 2 else "")
            if (len(tail) == 4 and tail[0] == "interface" and tail[2] == "enabled") or (
                delete and len(tail) == 3 and tail[0] == "interface" and tail[2] == "enabled"
            ):
                value = tail[3] if len(tail) == 4 else ""
                return record(base + ("interface", tail[1], "enabled"), value)
            return False

        if rest[:2] == ["interfaces", "interface"] and len(rest) >= 4:
            name, setting, values = rest[2], rest[3], rest[4:]
            base = ("interfaces", "interface", name)
            if setting == "description" and (values or delete):
                return record(base + ("description",), " ".join(values))
            if setting == "enabled" and (len(values) == 1 or (delete and not values)):
                return record(base + ("enabled",), values[0] if values else "")
            if setting == "mtu" and (len(values) == 1 or (delete and not values)):
                return record(base + ("mtu",), values[0] if values else "")
            return False

        if "interface" in self.context:
            name = self.context["interface"]
            base = ("interfaces", "interface", name)
            if rest[0] == "description" and (len(rest) > 1 or delete):
                return record(base + ("description",), " ".join(rest[1:]))
            if rest[0] == "enabled" and located((1, 2)):
                return record(base + ("enabled",), rest[1] if len(rest) == 2 else "")
            if rest[0] == "mtu" and located((1, 2)):
                return record(base + ("mtu",), rest[1] if len(rest) == 2 else "")
        return False

    # -- handlers --------------------------------------------------------
    def do_enable(self, params: dict[str, str]) -> None:
        if self.mode == "exec":
            self.mode = "enable"

    def do_exit(self, params: dict[str, str]) -> None:
        # At the top level exit logs out, like a shell.
        if self.mode in ("enable", "exec"):
            self.running = False
            return
        self.mode = modes.parent(self.mode)
        self.context.pop("interface", None)

    def do_disconnect(self, params: dict[str, str]) -> None:
        self.client.disconnect()
        output.print_line(f"disconnected from {self.client.name}")

    def do_end(self, params: dict[str, str]) -> None:
        self.mode = "enable"
        self.context.pop("interface", None)

    def do_configure(self, params: dict[str, str]) -> None:
        self.mode = "config"

    def do_interface(self, params: dict[str, str]) -> None:
        self.context["interface"] = params["interface"]
        self.mode = "config-if"

    def do_router(self, params: dict[str, str]) -> None:
        self.mode = "config-router"

    def do_show_version(self, params: dict[str, str]) -> None:
        from . import __version__

        output.print_line(f"Shrike {__version__}")
        output.print_line(f"Mode: {self.mode}")
        output.print_line(f"Instance: {self.client.name}")

    def do_show_licenses(self, params: dict[str, str]) -> None:
        from . import licenses

        for line in licenses.banner_lines():
            output.print_line(line)

    def print_interface(self, interface: dict) -> None:
        """Summary of one interface, with everything the instance reports."""

        def line(label: str, value: str) -> None:
            output.print_line(f"  {label:<20}{value}")

        output.print_line(
            f"{interface['name']}: type {friendly_type(interface['type'].rsplit(':', 1)[-1])}, "
            f"oper-status {interface['oper_status']}"
        )
        line("mac", format_mac(interface["phys_address"]))
        line("index", str(interface["if_index"]))
        line("managed", "yes" if interface["managed"] else "no")
        line("network-instance", network_instance_label(interface["network_instance"]))
        line("rate", f"{interface['speed'] / 1_000_000:.0f}Mb/s" if interface["speed"] else "-")
        line("media", interface["media"] or "-")
        line("media active", interface["media_active"] or "-")
        line("media supported", " ".join(interface["media_supported"]) or "-")
        line("capabilities", " ".join(interface["capabilities_enabled"]) or "-")
        line("cap. supported", " ".join(interface["capabilities_supported"]) or "-")
        addresses = interface["addresses"]
        line("addresses", addresses[0] if addresses else "N/A")
        for address in addresses[1:]:
            line("", address)
        line("in-octets", str(interface["in_octets"]))
        line("out-octets", str(interface["out_octets"]))
        line("in-pkts", str(interface["in_packets"]))
        line("out-pkts", str(interface["out_packets"]))
        line("in-mcast", str(interface["in_multicast"]))
        line("out-mcast", str(interface["out_multicast"]))
        line("in-errors", str(interface["in_errors"]))
        line("out-errors", str(interface["out_errors"]))
        line("in-drops", str(interface["in_drops"]))
        line("out-drops", str(interface["out_drops"]))

    def do_show_interfaces(self, params: dict[str, str]) -> None:
        interfaces = self.client.interfaces()
        name = params.get("interface")
        if name:
            selected = [interface for interface in interfaces if interface["name"] == name]
            if not selected:
                output.print_error(f"interface '{name}' not found")
                return
            for interface in selected:
                self.print_interface(interface)
            return
        if not interfaces:
            output.print_line("(no interfaces in the instance operational data)")
            return
        def name_cell(interface: dict) -> str:
            status = interface["oper_status"]
            if status == "up":
                color = "green"
            elif status == "down":
                # Administratively down (IFF_UP is not set).
                color = "yellow"
            else:
                # lower-layer-down and friends: link down.
                color = "red"
            styles = [color]
            if not interface["managed"]:
                styles.append("blue")
            return f"[{' '.join(styles)}]{interface['name']}[/]"

        rows = [
            [
                name_cell(interface),
                friendly_type(interface["type"].rsplit(":", 1)[-1]),
                "\n".join(interface["addresses"]) or "N/A",
                format_mac(interface["phys_address"]),
                network_instance_label(interface["network_instance"]),
                interface["media"] or "-",
                f"{interface['speed'] / 1_000_000:.0f}Mb/s" if interface["speed"] else "-",
                str(interface["if_index"]),
            ]
            for interface in interfaces
        ]
        output.print_table("Interfaces",
            ["name", "type", "address", "mac", "ni", "media", "rate", "id"], rows)
        output.print_line("[green]green[/green] up   "
                          "[yellow]yellow[/yellow] administratively down   "
                          "[red]red[/red] link down   "
                          "[blue]blue[/blue] unmanaged")

    def do_show_running_config(self, params: dict[str, str]) -> None:
        xml = self.client.running_config_xml()
        output.print_line(xml if xml else "(empty running configuration)")

    def instance_names(self) -> dict[int, str]:
        """FIB number to network instance name (fib 0 is always "default")."""
        names = {
            instance["fib"]: instance["name"]
            for instance in self.client.network_instances()
        }
        names.setdefault(0, "default")
        return names

    def do_show_routes(self, params: dict[str, str]) -> None:
        routes = self.client.routes()
        names = self.instance_names()
        wanted = params.get("instance")
        if wanted:
            matching = [fib for fib, name in names.items() if name == wanted]
            if not matching:
                output.print_error(f"unknown network instance '{wanted}'")
                return
            routes = [route for route in routes if route["fib"] == matching[0]]
        if not routes:
            output.print_line("(no routes in the instance operational data)")
            return
        rows = [
            [
                route["family"] or "-",
                names.get(route["fib"], f"fib-{route['fib']}"),
                f"{route['destination']}/{route['prefix_length']}",
                route["gateway"] or "-",
                route["interface"] or "-",
            ]
            for route in routes
        ]
        output.print_table("Routes",
            ["family", "instance", "destination", "gateway", "interface"], rows)

    def do_show_network_instances(self, params: dict[str, str]) -> None:
        rows = [
            [instance["name"], str(instance["fib"])]
            for instance in self.client.network_instances()
        ]
        if not any(row[1] == "0" for row in rows):
            rows.insert(0, ["default", "0"])
        output.print_table("Routing instances", ["name", "fib"], rows)

    def do_show_ip(self, params: dict[str, str]) -> None:
        output.print_line("show ip route    kernel routes")

    def do_show_candidate(self, params: dict[str, str]) -> None:
        text = self.session.render()
        output.print_line(text if text else "(no candidate changes)")

    def do_show_instances(self, params: dict[str, str]) -> None:
        instances = self.client.discover()
        rows = []
        for instance in instances:
            name = getattr(instance, "name", "")
            if getattr(instance, "local", False):
                name = f"{name} (local)" if name else "(local)"
            rows.append(
                [name, ", ".join(getattr(instance, "management_addresses", []))]
            )
        output.print_table("Discovered instances", ["name", "addresses"], rows)

    def do_show_protocols_lldp(self, params: dict[str, str]) -> None:
        state = self.client.lldp_state()
        if not state.get("available"):
            output.print_line(
                "lldp: no LLDP state reported by the instance (lldpd not running?)"
            )
            return
        output.print_line(f"lldp enabled: {'true' if state['enabled'] else 'false'}")
        output.print_line(f"hello-timer: {state['hello_timer']}s")
        output.print_line(f"ttl: {state['ttl']}s")
        output.print_line(f"system-name: {state['system_name'] or '-'}")
        output.print_line(f"system-description: {state['system_description'] or '-'}")
        interfaces = state.get("interfaces") or []
        if interfaces:
            rows = [
                [entry["name"], "true" if entry["enabled"] else "false"]
                for entry in interfaces
            ]
            output.print_table("LLDP interfaces", ["interface", "enabled"], rows)

    def do_set_line(self, rest: list[str], delete: bool) -> None:
        """Runs a Junos `set`/`delete` line matched by the command tree."""
        if not self.translate_set(rest, delete):
            verb = "delete" if delete else "set"
            output.print_error(f"unknown command: {verb} {' '.join(rest)}")

    def record_interface(self, setting: str, value: str | None) -> None:
        name = self.context.get("interface", "")
        self.session.add(ConfigOperation(("interfaces", "interface", name, setting), value))
        if value is None:
            output.print_line(f"candidate- interfaces interface {name} {setting}")
        else:
            output.print_line(f"candidate+ interfaces interface {name} {setting} = {value}")

    def record_lldp(self, tail: tuple[str, ...], value: str) -> None:
        path = ("protocols", "lldp", *tail)
        self.session.add(ConfigOperation(path, value))
        output.print_line(f"candidate+ {' '.join(path)} = {value}")

    def do_commit(self, params: dict[str, str]) -> None:
        if not self.session.operations:
            output.print_line("nothing to commit")
            return
        committed = 0

        def fail(message: str) -> None:
            output.print_error(message)
            if committed:
                output.print_error(
                    f"{committed} operation(s) already applied; remaining operations kept in candidate")

        while self.session.operations:
            operation = self.session.operations[0]
            path = operation.path
            value = operation.value or ""
            remove = operation.value is None
            if len(path) >= 3 and path[:2] == ("protocols", "lldp"):
                if len(path) == 3:
                    setting = path[2]
                    if setting == "enabled":
                        self.client.apply_lldp_edit(enabled=value == "true", remove=remove)
                    elif setting == "system-name":
                        self.client.apply_lldp_edit(system_name=value, remove=remove)
                    elif setting == "system-description":
                        self.client.apply_lldp_edit(system_description=value, remove=remove)
                    elif setting == "hello-timer":
                        self.client.apply_lldp_edit(
                            hello_timer=int(value) if value else 0, remove=remove)
                    elif setting == "ttl":
                        self.client.apply_lldp_edit(
                            ttl=int(value) if value else 0, remove=remove)
                    else:
                        fail(f"cannot commit {' '.join(path)}")
                        return
                elif len(path) == 5 and path[2] == "interface" and path[4] == "enabled":
                    self.client.apply_lldp_edit(
                        interface_name=path[3],
                        interface_enabled=value == "true",
                        remove=remove,
                    )
                else:
                    fail(f"cannot commit {' '.join(path)}")
                    return
            elif not (len(path) >= 4 and path[0] == "interfaces" and path[1] == "interface"):
                fail(f"cannot commit {' '.join(path)}")
                return
            elif remove:
                fail(f"cannot commit delete of {' '.join(path)}")
                return
            else:
                name, setting = path[2], path[3]
                if setting == "description":
                    self.client.apply_interface_edit(name, description=value)
                elif setting == "enabled":
                    self.client.apply_interface_edit(name, enabled=value == "true")
                elif setting == "mtu":
                    self.client.apply_interface_edit(name, mtu=int(value))
                else:
                    fail(f"cannot commit {' '.join(path)}")
                    return
            self.session.operations.pop(0)
            committed += 1
        output.print_line("commit complete")

    def do_rollback(self, params: dict[str, str]) -> None:
        try:
            self.client.discard()
        except ClientError:
            pass
        self.session.clear()
        output.print_line("rollback complete")

    def do_help(self, params: dict[str, str]) -> None:
        self.show_help([])

    def show_help(self, words: list[str]) -> None:
        available = command_module.commands_for(self.commands, self.mode)
        if words:
            selected = []
            for command in available:
                prefix = command.words[: len(words)]
                if len(prefix) != len(words):
                    continue
                if all(word.literal == token for word, token in zip(prefix, words)):
                    selected.append(command)
            if not selected:
                output.print_line(f"no help for '{' '.join(words)}'")
                return
            with_examples = any(command.example for command in selected)
            rows = [
                [
                    " ".join(word.literal or f"<{word.param}>" for word in command.words),
                    *([command.example] if with_examples else []),
                    command.help,
                ]
                for command in selected
            ]
            output.print_table(f"Help: {' '.join(words)}",
                ["command", *(["example"] if with_examples else []), "description"], rows)
            return
        # Bare help lists one entry per top-level command; subcommands are
        # reached with "help <command>".
        rows = []
        seen: set[str] = set()
        for command in available:
            first = command.words[0].literal or f"<{command.words[0].param}>"
            if first in seen:
                continue
            seen.add(first)
            nested = sum(
                1 for other in available
                if other.words[0].literal == command.words[0].literal
            ) > 1
            description = (
                f"{first} commands ([bold]help {first}[/bold])" if nested else command.help
            )
            rows.append([first, description])
        output.print_table("Commands", ["command", "description"], rows)
        output.print_table("Keyboard", ["key", "action"], KEY_BINDINGS)


def build_value_sources(shell: Shell) -> dict[str, object]:
    def interfaces(prefix: str) -> list[str]:
        try:
            names = [interface["name"] for interface in shell.client.interfaces()]
        except ClientError:
            return []
        return [name for name in names if name.startswith(prefix)]

    def states(prefix: str) -> list[str]:
        return [value for value in ("true", "false") if value.startswith(prefix)]

    return {"interface": interfaces, "state": states}


def build_commands() -> list[command_module.Command]:
    C = command_module.Command
    L = command_module.literal
    P = command_module.param
    everything = frozenset(modes.MODES)
    enable = frozenset({"enable", "config", "config-if", "config-router"})
    config = frozenset({"config", "config-if", "config-router"})
    config_if = frozenset({"config-if"})

    return [
        C((L("enable"),), lambda s, p: s.do_enable(p), frozenset({"exec"}), "enter privileged mode"),
        C((L("exit"),), lambda s, p: s.do_exit(p), everything,
          "leave this mode (logs out at the top level)"),
        C((L("end"),), lambda s, p: s.do_end(p), config, "return to privileged mode"),
        C((L("disconnect"),), lambda s, p: s.do_disconnect(p), everything,
          "disconnect from the instance"),
        C((L("logout"),), lambda s, p: setattr(s, "running", False), everything, "log out"),
        C((L("help"),), lambda s, p: s.do_help(p), everything, "list commands"),
        C((L("configure"), L("terminal")), lambda s, p: s.do_configure(p), enable,
          "enter configuration mode", "configure terminal"),
        C((L("configure"),), lambda s, p: s.do_configure(p), enable, "enter configuration mode"),
        C((L("interface"), P("interface")), lambda s, p: s.do_interface(p), config,
          "configure an interface", "interface igb0"),
        C((L("router"),), lambda s, p: s.do_router(p), config, "configure routing"),
        C((L("protocols"), L("lldp"), L("enabled"), P("state")),
          lambda s, p: s.record_lldp(("enabled",), p["state"]), config,
          "enable or disable LLDP globally", "protocols lldp enabled true"),
        C((L("protocols"), L("lldp"), L("system-name"), P("text")),
          lambda s, p: s.record_lldp(("system-name",), p["text"]), config,
          "set the advertised system name", "protocols lldp system-name lab1"),
        C((L("protocols"), L("lldp"), L("system-description"), P("text")),
          lambda s, p: s.record_lldp(("system-description",), p["text"]), config,
          "set the advertised system description"),
        C((L("protocols"), L("lldp"), L("hello-timer"), P("seconds")),
          lambda s, p: s.record_lldp(("hello-timer",), p["seconds"]), config,
          "set the LLDP transmit interval in seconds"),
        C((L("protocols"), L("lldp"), L("ttl"), P("seconds")),
          lambda s, p: s.record_lldp(("ttl",), p["seconds"]), config,
          "set the LLDP advertisement lifetime in seconds"),
        C((L("protocols"), L("lldp"), L("interface"), P("interface"), L("enabled"), P("state")),
          lambda s, p: s.record_lldp(("interface", p["interface"], "enabled"), p["state"]),
          config, "enable or disable LLDP on one interface",
          "protocols lldp interface swp0 enabled false"),
        # Junos `set`/`delete` dialect, in the command tree so completion
        # and incomplete-line help work for it (not just execution).
        C((L("set"), L("protocols"), L("lldp"), L("enabled"), P("state")),
          lambda s, p: s.do_set_line(["protocols", "lldp", "enabled", p["state"]], False),
          config, "enable or disable LLDP globally (Junos set)",
          "set protocols lldp enabled true"),
        C((L("set"), L("protocols"), L("lldp"), L("system-name"), P("text")),
          lambda s, p: s.do_set_line(["protocols", "lldp", "system-name", p["text"]], False),
          config, "set the advertised system name (Junos set)",
          "set protocols lldp system-name lab1"),
        C((L("set"), L("protocols"), L("lldp"), L("system-description"), P("text")),
          lambda s, p: s.do_set_line(
              ["protocols", "lldp", "system-description", p["text"]], False),
          config, "set the advertised system description (Junos set)"),
        C((L("set"), L("protocols"), L("lldp"), L("hello-timer"), P("seconds")),
          lambda s, p: s.do_set_line(["protocols", "lldp", "hello-timer", p["seconds"]], False),
          config, "set the LLDP transmit interval in seconds (Junos set)"),
        C((L("set"), L("protocols"), L("lldp"), L("ttl"), P("seconds")),
          lambda s, p: s.do_set_line(["protocols", "lldp", "ttl", p["seconds"]], False),
          config, "set the LLDP advertisement lifetime in seconds (Junos set)"),
        C((L("set"), L("protocols"), L("lldp"), L("interface"), P("interface"),
           L("enabled"), P("state")),
          lambda s, p: s.do_set_line(
              ["protocols", "lldp", "interface", p["interface"], "enabled", p["state"]], False),
          config, "enable or disable LLDP on one interface (Junos set)",
          "set protocols lldp interface swp0 enabled false"),
        C((L("set"), L("interfaces"), L("interface"), P("interface"), L("description"), P("text")),
          lambda s, p: s.do_set_line(
              ["interfaces", "interface", p["interface"], "description", p["text"]], False),
          config, "set an interface description (Junos set)"),
        C((L("set"), L("interfaces"), L("interface"), P("interface"), L("enabled"), P("state")),
          lambda s, p: s.do_set_line(
              ["interfaces", "interface", p["interface"], "enabled", p["state"]], False),
          config, "administratively enable/disable an interface (Junos set)"),
        C((L("set"), L("interfaces"), L("interface"), P("interface"), L("mtu"), P("mtu")),
          lambda s, p: s.do_set_line(
              ["interfaces", "interface", p["interface"], "mtu", p["mtu"]], False),
          config, "set an interface MTU (Junos set)"),
        C((L("set"), L("description"), P("text")),
          lambda s, p: s.do_set_line(["description", p["text"]], False),
          config_if, "set the interface description (Junos set)"),
        C((L("set"), L("enabled"), P("state")),
          lambda s, p: s.do_set_line(["enabled", p["state"]], False),
          config_if, "administratively enable/disable the interface (Junos set)"),
        C((L("set"), L("mtu"), P("mtu")),
          lambda s, p: s.do_set_line(["mtu", p["mtu"]], False),
          config_if, "set the interface MTU (Junos set)"),
        C((L("delete"), L("protocols"), L("lldp"), L("enabled")),
          lambda s, p: s.do_set_line(["protocols", "lldp", "enabled"], True),
          config, "delete the LLDP enabled setting (Junos delete)"),
        C((L("delete"), L("protocols"), L("lldp"), L("system-name")),
          lambda s, p: s.do_set_line(["protocols", "lldp", "system-name"], True),
          config, "delete the advertised system name (Junos delete)"),
        C((L("delete"), L("protocols"), L("lldp"), L("system-description")),
          lambda s, p: s.do_set_line(["protocols", "lldp", "system-description"], True),
          config, "delete the advertised system description (Junos delete)"),
        C((L("delete"), L("protocols"), L("lldp"), L("hello-timer")),
          lambda s, p: s.do_set_line(["protocols", "lldp", "hello-timer"], True),
          config, "delete the LLDP hello-timer (Junos delete)"),
        C((L("delete"), L("protocols"), L("lldp"), L("ttl")),
          lambda s, p: s.do_set_line(["protocols", "lldp", "ttl"], True),
          config, "delete the LLDP ttl (Junos delete)"),
        C((L("delete"), L("protocols"), L("lldp"), L("interface"), P("interface"), L("enabled")),
          lambda s, p: s.do_set_line(
              ["protocols", "lldp", "interface", p["interface"], "enabled"], True),
          config, "delete the per-interface LLDP enabled setting (Junos delete)"),
        C((L("delete"), L("interfaces"), L("interface"), P("interface"), L("description")),
          lambda s, p: s.do_set_line(
              ["interfaces", "interface", p["interface"], "description"], True),
          config, "delete an interface description (Junos delete)"),
        C((L("delete"), L("interfaces"), L("interface"), P("interface"), L("enabled")),
          lambda s, p: s.do_set_line(
              ["interfaces", "interface", p["interface"], "enabled"], True),
          config, "delete an interface enabled setting (Junos delete)"),
        C((L("delete"), L("interfaces"), L("interface"), P("interface"), L("mtu")),
          lambda s, p: s.do_set_line(
              ["interfaces", "interface", p["interface"], "mtu"], True),
          config, "delete an interface MTU (Junos delete)"),
        C((L("delete"), L("description")),
          lambda s, p: s.do_set_line(["description"], True),
          config_if, "delete the interface description (Junos delete)"),
        C((L("delete"), L("enabled")),
          lambda s, p: s.do_set_line(["enabled"], True),
          config_if, "delete the interface enabled setting (Junos delete)"),
        C((L("delete"), L("mtu")),
          lambda s, p: s.do_set_line(["mtu"], True),
          config_if, "delete the interface MTU (Junos delete)"),
        C((L("description"), P("text")),
          lambda s, p: s.record_interface("description", p["text"]), config_if,
          "set the interface description"),
        C((L("enabled"), P("state")),
          lambda s, p: s.record_interface("enabled", p["state"]), config_if,
          "administratively enable or disable the interface"),
        C((L("mtu"), P("mtu")),
          lambda s, p: s.record_interface("mtu", p["mtu"]), config_if,
          "set the interface MTU"),
        C((L("show"), L("version")), lambda s, p: s.do_show_version(p), everything,
          "show the shell version"),
        C((L("show"), L("licenses")), lambda s, p: s.do_show_licenses(p), everything,
          "show the copyright and component licenses"),
        C((L("show"), L("interfaces")), lambda s, p: s.do_show_interfaces(p), everything,
          "show interfaces"),
        C((L("show"), L("interfaces"), P("interface")),
          lambda s, p: s.do_show_interfaces(p), everything, "show one interface"),
        C((L("show"), L("ip")), lambda s, p: s.do_show_ip(p), everything,
          "show ip commands"),
        C((L("show"), L("running-config")), lambda s, p: s.do_show_running_config(p), everything,
          "show the instance running configuration"),
        C((L("show"), L("routes")), lambda s, p: s.do_show_routes(p), everything,
          "show kernel routes"),
        C((L("show"), L("route")), lambda s, p: s.do_show_routes(p), everything,
          "show kernel routes (Junos style)"),
        C((L("show"), L("ip"), L("route")), lambda s, p: s.do_show_routes(p), everything,
          "show kernel routes (IOS style)"),
        C((L("show"), L("route"), L("instance")),
          lambda s, p: s.do_show_network_instances(p), everything, "show routing instances"),
        C((L("show"), L("route"), L("instance"), P("instance")),
          lambda s, p: s.do_show_routes(p), everything, "show routes of a routing instance",
          "show route instance default"),
        C((L("show"), L("ip"), L("route"), L("vrf"), P("instance")),
          lambda s, p: s.do_show_routes(p), everything, "show routes of a VRF (IOS style)",
          "show ip route vrf default"),
        C((L("show"), L("vrf")), lambda s, p: s.do_show_network_instances(p), everything,
          "show network instances (IOS style)"),
        C((L("show"), L("routing-instances")),
          lambda s, p: s.do_show_network_instances(p), everything,
          "show network instances (Junos style)"),
        C((L("show"), L("candidate-config")), lambda s, p: s.do_show_candidate(p), everything,
          "show the local candidate changes"),
        C((L("show"), L("instances")), lambda s, p: s.do_show_instances(p), everything,
          "discover Stelleri instances with LLDP"),
        C((L("show"), L("protocols"), L("lldp")), lambda s, p: s.do_show_protocols_lldp(p),
          everything, "show LLDP operational state"),
        C((L("show"), L("lldp")), lambda s, p: s.do_show_protocols_lldp(p),
          everything, "show LLDP operational state"),
        C((L("commit"),), lambda s, p: s.do_commit(p), config, "apply the candidate configuration"),
        C((L("rollback"),), lambda s, p: s.do_rollback(p), config,
          "discard the candidate configuration"),
    ]
