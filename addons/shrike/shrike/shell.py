"""The shrike shell: mode handling, command dispatch and config sessions."""

from __future__ import annotations

import os
import shlex
import subprocess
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
        self.cli_enabled = True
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
        if not self.cli_enabled:
            self.run_unix(line)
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
        # Comments and no-ops of the config dialects.
        if tokens[0] in ("!",):
            return
        if modes.is_config(self.mode):
            self.configure_line(tokens)
            return
        self.run_unix(line)

    def run_unix(self, line: str) -> None:
        """Runs a command line through /bin/sh (it is not a scripting shell,
        but pipes and redirections work like in any shell)."""
        try:
            subprocess.run(["/bin/sh", "-c", line], check=False)
        except OSError as error:
            output.print_error(str(error))

    def configure_line(self, tokens: list[str]) -> None:
        """Configuration dialects: `set ...` (Junos) or hierarchical
        `description ...` (Cisco IOS / FRR).

        The path is kept in CLI form; mapping it to YANG is a later step.
        """
        if tokens[0] in ("set", "delete"):
            path = tuple(tokens[1:])
            if not path:
                output.print_error("usage: set <path> [value]")
                return
            self.session.add(ConfigOperation(path, None))
            prefix = "candidate+ " if tokens[0] == "set" else "candidate- "
            output.print_line(prefix + " ".join(path))
            return
        # Hierarchical form: the current context prefixes the path.
        context = []
        if "interface" in self.context:
            context = ["interfaces", "interface", self.context["interface"]]
        key = tokens[0]
        value = " ".join(tokens[1:]) if len(tokens) > 1 else None
        self.session.add(ConfigOperation(tuple(context + [key]), value))
        output.print_line(
            "candidate+ " + " ".join(context + [key]) + (f" = {value}" if value else "")
        )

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
        line("network-instance", interface["network_instance"] or "default")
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
                styles.append("italic")
            return f"[{' '.join(styles)}]{interface['name']}[/]"

        rows = [
            [
                name_cell(interface),
                friendly_type(interface["type"].rsplit(":", 1)[-1]),
                "\n".join(interface["addresses"]) or "N/A",
                format_mac(interface["phys_address"]),
                interface["network_instance"] or "-",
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
                          "[italic]italic[/italic] unmanaged")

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
        rows = [
            [getattr(instance, "name", ""), ", ".join(getattr(instance, "management_addresses", []))]
            for instance in instances
        ]
        output.print_table("Discovered instances", ["name", "addresses"], rows)

    def record_interface(self, setting: str, value: str) -> None:
        name = self.context.get("interface", "")
        self.session.add(ConfigOperation(("interfaces", "interface", name, setting), value))
        output.print_line(
            f"candidate+ interfaces interface {name} {setting} = {value}"
        )

    def do_commit(self, params: dict[str, str]) -> None:
        if not self.session.operations:
            output.print_line("nothing to commit")
            return
        while self.session.operations:
            operation = self.session.operations[0]
            path = operation.path
            if not (len(path) >= 4 and path[0] == "interfaces" and path[1] == "interface"):
                output.print_error(f"cannot commit {' '.join(path)}")
                return
            name, setting = path[2], path[3]
            value = operation.value or ""
            if setting == "description":
                self.client.apply_interface_edit(name, description=value)
            elif setting == "enabled":
                self.client.apply_interface_edit(name, enabled=value == "true")
            elif setting == "mtu":
                self.client.apply_interface_edit(name, mtu=int(value))
            else:
                output.print_error(f"cannot commit {' '.join(path)}")
                return
            self.session.operations.pop(0)
        output.print_line("commit complete")

    def do_rollback(self, params: dict[str, str]) -> None:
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
        C((L("commit"),), lambda s, p: s.do_commit(p), config, "apply the candidate configuration"),
        C((L("rollback"),), lambda s, p: s.do_rollback(p), config,
          "discard the candidate configuration"),
    ]
