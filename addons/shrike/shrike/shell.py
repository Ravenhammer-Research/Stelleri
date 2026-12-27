"""The shrike shell: mode handling, command dispatch and config sessions.

Configuration dialects (Cisco IOS, Junos, FRR) all record the same
candidate operations; `shrike settings dialect` filters which dialect's
commands parse, complete and appear in help. Common commands are visible
in every dialect and the default dialect is "all" for compatibility.

Candidate operation paths (value None deletes):
  interfaces interface <name> description|enabled|mtu|media|managed|
      network-instance|clone-type|parent-interface|vlan-id
  interfaces interface <name> capabilities|media-options <entry>
  interfaces interface <name> address <family> <ip>   (value: prefix-length)
  interfaces interface <name> neighbor <family> <ip>  (value: MAC)
  interfaces interface <name>                         (delete the entry)
  protocols lldp enabled|system-name|system-description|hello-timer|ttl
  protocols lldp interface <name> enabled
  routing static <protocol> <family> <prefix>
      (value: "gateway <ip>" | "interface <name>" | "special <kind>",
       optionally followed by "network-instance <name>")
  network-instance <name> fib|firewall-set|enabled|root-type
  network-instance <name>                             (delete the entry)
  acl <name> type|ipfw-set
  acl <name> ace <ace> family|protocol|source|destination|forwarding|
      nat-instance|pipe|queue
  acl <name> ace <ace>                                (delete the ACE)
  acl <name>                                          (delete the ACL)

Every operation is validated when recorded (booleans, numerics,
addresses, prefixes); unknown hierarchical lines are errors, never
silently recorded. Commit pre-validates and groups all operations
before applying any of them, then reports honestly which groups were
applied if a later group fails.
"""

from __future__ import annotations

import ipaddress
import os
import shlex
from dataclasses import dataclass, field

from . import commands as command_module
from . import modes, output
from .client import ClientError, StelleriClient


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


INTERFACE_TYPES = {
    "softwareLoopback": "loopback",
    "ethernetCsmacd": "ethernet",
    "propVirtual": "virtual",
    "ieee8023adLag": "lag",
    "l2vlan": "vlan",
    "bridge": "bridge",
    "tunnel": "tunnel",
}

CLONE_TYPES = {"vlan", "bridge", "lagg", "epair", "tap", "tun", "gif"}
ROOT_TYPES = {"fib-root", "vrf-root", "vsi-root", "vv-root"}
SPECIAL_NEXT_HOPS = {"blackhole", "unreachable", "prohibit"}


def friendly_type(type_name: str) -> str:
    if not type_name:
        return "-"
    return INTERFACE_TYPES.get(type_name, type_name.lower())


def format_mac(mac: str) -> str:
    return "0x" + mac.replace(":", "").upper() if mac else "-"


def network_instance_label(name: str) -> str:
    """An interface without an explicit binding lives in the default instance."""
    return name or "default"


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


def _int_in_range(value: str, low: int, high: int) -> bool:
    return value.isdigit() and low <= int(value) <= high


def validate_operation(operation: ConfigOperation) -> str | None:
    """Record-time validation; returns an error message or None."""
    path, value = operation.path, operation.value
    leaf = path[-1] if path else ""

    def need_value() -> str | None:
        return None if value else f"{' '.join(path)} requires a value"

    if value is not None:
        if leaf in ("enabled", "managed"):
            if value not in ("true", "false"):
                return f"{leaf} must be true or false, not '{value}'"
        elif leaf == "mtu":
            if not _int_in_range(value, 1, 65535):
                return f"mtu must be a number in 1..65535, not '{value}'"
        elif leaf in ("hello-timer", "ttl"):
            if not _int_in_range(value, 1, 65535):
                return f"{leaf} must be a number in 1..65535, not '{value}'"
        elif leaf == "vlan-id":
            if not _int_in_range(value, 1, 4094):
                return f"vlan-id must be a number in 1..4094, not '{value}'"
        elif leaf == "fib":
            if not _int_in_range(value, 0, 4294967295):
                return f"fib must be a number, not '{value}'"
        elif leaf in ("firewall-set", "ipfw-set", "nat-instance", "pipe", "queue"):
            if not _int_in_range(value, 0, 65535):
                return f"{leaf} must be a number in 0..65535, not '{value}'"
        elif leaf == "protocol" and len(path) >= 2 and path[-3:-2] == ("ace",):
            if not _int_in_range(value, 0, 255):
                return f"protocol must be a number in 0..255, not '{value}'"
        elif leaf in ("description", "system-name", "system-description"):
            if not value.strip():
                return f"{leaf} requires text (use delete/no to remove it)"
        elif leaf == "clone-type":
            if value not in CLONE_TYPES:
                return f"clone-type must be one of {'/'.join(sorted(CLONE_TYPES))}, not '{value}'"
        elif leaf == "root-type":
            if value not in ROOT_TYPES:
                return f"root-type must be one of {'/'.join(sorted(ROOT_TYPES))}, not '{value}'"
        elif leaf == "family":
            if value not in ("ipv4", "ipv6"):
                return f"family must be ipv4 or ipv6, not '{value}'"
        elif leaf == "forwarding":
            if value not in ("accept", "drop", "reject"):
                return f"forwarding must be accept, drop or reject, not '{value}'"
        elif leaf in ("source", "destination") and "ace" in path:
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError:
                return f"{leaf} must be an IP prefix, not '{value}'"
        elif leaf in ("media", "network-instance", "parent-interface", "type"):
            if not value.strip() or " " in value.strip():
                return f"{leaf} requires a single value"
    # Structural forms whose leaf is a name/address, not a setting.
    if len(path) == 6 and path[:2] == ("interfaces", "interface") and path[3] == "address":
        family, ip = path[4], path[5]
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return f"address '{ip}' is not an IP address"
        if (family == "ipv4") != (address.version == 4):
            return f"address '{ip}' is not {family}"
        if value is not None and not _int_in_range(
                value, 0, 32 if family == "ipv4" else 128):
            return f"prefix-length must be a number in 0..{32 if family == 'ipv4' else 128}"
    if len(path) == 6 and path[:2] == ("interfaces", "interface") and path[3] == "neighbor":
        family, ip = path[4], path[5]
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return f"neighbor '{ip}' is not an IP address"
        if (family == "ipv4") != (address.version == 4):
            return f"neighbor '{ip}' is not {family}"
        if value is not None:
            parts = value.split(":")
            if len(parts) != 6 or any(
                    len(part) != 2 or any(c not in "0123456789abcdefABCDEF" for c in part)
                    for part in parts):
                return f"neighbor link-layer address must be a MAC, not '{value}'"
    if len(path) == 5 and path[:2] == ("routing", "static"):
        family, prefix = path[3], path[4]
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return f"destination '{prefix}' is not an IP prefix"
        if (family == "ipv4") != (network.version == 4):
            return f"destination '{prefix}' is not {family}"
        if value is not None:
            tokens = value.split()
            if len(tokens) not in (2, 4) or tokens[0] not in (
                    "gateway", "interface", "special"):
                return f"invalid static route next-hop '{value}'"
            if tokens[0] == "gateway":
                try:
                    gateway = ipaddress.ip_address(tokens[1])
                except ValueError:
                    return f"gateway '{tokens[1]}' is not an IP address"
                if (family == "ipv4") != (gateway.version == 4):
                    return f"gateway '{tokens[1]}' is not {family}"
            if tokens[0] == "special" and tokens[1] not in SPECIAL_NEXT_HOPS:
                return f"special next-hop must be one of {'/'.join(sorted(SPECIAL_NEXT_HOPS))}"
            if len(tokens) == 4 and tokens[2] != "network-instance":
                return f"invalid static route next-hop '{value}'"
    if value is not None and leaf not in ("description", "system-name",
                                          "system-description"):
        error = need_value()
        if error:
            return error
    return None


class Shell:
    def __init__(self, client: StelleriClient | None = None):
        self.client = client or StelleriClient()
        self.mode = "enable" if os.geteuid() == 0 else "exec"
        self.context: dict[str, str] = {}
        self.session = ConfigSession()
        self.running = True
        dialect = os.environ.get("SHRIKE_DIALECT", "all")
        self.dialect = dialect if dialect in command_module.DIALECTS else "all"
        self.commands = build_commands()
        self.value_sources = build_value_sources(self)

    def prompt_text(self) -> str:
        return modes.prompt(self.mode)

    # -- recording -------------------------------------------------------
    def record(self, operation: ConfigOperation) -> bool:
        """Validate and record one candidate operation."""
        error = validate_operation(operation)
        if error:
            output.print_error(error)
            return False
        self.session.add(operation)
        if operation.value is None:
            output.print_line(f"candidate- {' '.join(operation.path)}")
        else:
            output.print_line(
                f"candidate+ {' '.join(operation.path)} = {operation.value}")
        return True

    def record_interface(self, setting: str, value: str | None) -> None:
        name = self.context.get("interface", "")
        self.record(ConfigOperation(("interfaces", "interface", name, setting), value))

    def record_lldp(self, tail: tuple[str, ...], value: str | None) -> None:
        self.record(ConfigOperation(("protocols", "lldp", *tail), value))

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
        match = command_module.parse(tokens, self.commands, self.mode, self.dialect)
        if match is not None:
            try:
                match.command.handler(self, match.params)
            except ClientError as error:
                output.print_error(str(error))
            return
        if command_module.is_incomplete(tokens, self.commands, self.mode, self.dialect):
            self.show_help(tokens)
            return
        if tokens[0] in ("!",):
            return
        if modes.is_config(self.mode):
            self.configure_line(tokens)
            return
        output.print_error(f"unknown command: {tokens[0]}")

    def _dialect_allows(self, *dialects: str) -> bool:
        return self.dialect == "all" or self.dialect in dialects

    def configure_line(self, tokens: list[str]) -> None:
        """Configuration dialects: `set ...`/`delete ...` (Junos) or
        hierarchical lines (Cisco IOS / FRR). Unknown lines are errors."""
        if tokens[0] in ("set", "delete"):
            if not self._dialect_allows("junos"):
                output.print_error(
                    f"'{tokens[0]}' is Junos syntax; active dialect is {self.dialect} "
                    "(shrike settings dialect junos|all)")
                return
            rest = tokens[1:]
            if not rest:
                output.print_error(f"usage: {tokens[0]} <path> [value]")
                return
            delete = tokens[0] == "delete"
            if tokens[0] == "set" and len(rest) > 1 and rest[-1] == "delete":
                delete = True
                rest = rest[:-1]
            if not self.translate_set(rest, delete):
                output.print_error(f"unknown command: {' '.join(tokens)}")
            return
        if not self._dialect_allows("cisco", "frr"):
            output.print_error(
                f"hierarchical syntax is Cisco/FRR; active dialect is {self.dialect} "
                "(shrike settings dialect cisco|frr|all)")
            return
        if tokens[0] == "no":
            if self._configure_no(tokens[1:]):
                return
            output.print_error(f"unknown command: {' '.join(tokens)}")
            return
        if self._configure_hierarchical(tokens):
            return
        output.print_error(f"unknown command: {' '.join(tokens)}")

    def _configure_no(self, rest: list[str]) -> bool:
        """Cisco/FRR `no ...` delete forms."""
        if not rest:
            return False
        if rest == ["shutdown"] and "interface" in self.context:
            self.record_interface("enabled", "true")
            return True
        if "interface" in self.context and len(rest) == 1 and rest[0] in (
                "description", "enabled", "mtu", "media", "managed",
                "network-instance", "clone-type", "parent-interface", "vlan-id"):
            self.record_interface(rest[0], None)
            return True
        if "interface" in self.context and len(rest) == 2 and rest[0] in (
                "capability", "capabilities"):
            name = self.context["interface"]
            self.record(ConfigOperation(
                ("interfaces", "interface", name, "capabilities", rest[1]), None))
            return True
        if "interface" in self.context and len(rest) == 3 and rest[1] == "address" \
                and rest[0] in ("ip", "ipv6"):
            return self._record_address(self.context["interface"], rest[2], None)
        if len(rest) == 3 and rest[1] == "route" and rest[0] in ("ip", "ipv6"):
            family = "ipv4" if rest[0] == "ip" else "ipv6"
            self.record(ConfigOperation(
                ("routing", "static", self.context.get("protocol", "static1"),
                 family, rest[2]), None))
            return True
        if self.mode == "config-router" and len(rest) == 2 and rest[0] == "route":
            family = "ipv6" if ":" in rest[1] else "ipv4"
            self.record(ConfigOperation(
                ("routing", "static", self.context.get("protocol", "static1"),
                 family, rest[1]), None))
            return True
        if len(rest) == 2 and rest[0] == "access-list":
            self.record(ConfigOperation(("acl", rest[1]), None))
            return True
        if len(rest) == 2 and rest[0] == "network-instance":
            self.record(ConfigOperation(("network-instance", rest[1]), None))
            return True
        if len(rest) == 2 and rest[0] == "interface":
            self.record(ConfigOperation(("interfaces", "interface", rest[1]), None))
            return True
        # `no <set-path>` as a delete, for compatibility.
        return self.translate_set(rest, True)

    def _record_address(self, interface: str, prefix: str,
                        value: str | None) -> bool:
        """Record an address op from an ip/prefix token; value None deletes."""
        if "/" not in prefix:
            output.print_error(f"address '{prefix}' must be in ip/prefix-length form")
            return True
        ip, _, length = prefix.rpartition("/")
        family = "ipv6" if ":" in ip else "ipv4"
        self.record(ConfigOperation(
            ("interfaces", "interface", interface, "address", family, ip),
            length if value is not None else None))
        return True

    def _record_static_route(self, family: str, prefix: str, next_hop: str,
                             protocol: str | None = None) -> None:
        if next_hop in SPECIAL_NEXT_HOPS:
            value = f"special {next_hop}"
        else:
            try:
                ipaddress.ip_address(next_hop)
                value = f"gateway {next_hop}"
            except ValueError:
                value = f"interface {next_hop}"
        if self.context.get("network-instance"):
            value += f" network-instance {self.context['network-instance']}"
        self.record(ConfigOperation(
            ("routing", "static", protocol or self.context.get("protocol", "static1"),
             family, prefix), value))

    def _configure_hierarchical(self, tokens: list[str]) -> bool:
        if "interface" in self.context and self.mode == "config-if":
            name = self.context["interface"]
            if tokens == ["shutdown"]:
                self.record_interface("enabled", "false")
                return True
            if tokens[0] == "description":
                if len(tokens) < 2:
                    output.print_error(
                        "description requires text (use 'no description' to remove it)")
                    return True
                self.record_interface("description", " ".join(tokens[1:]))
                return True
            if len(tokens) == 2 and tokens[0] in (
                    "enabled", "mtu", "media", "managed", "network-instance",
                    "clone-type", "parent-interface", "vlan-id"):
                self.record_interface(tokens[0], tokens[1])
                return True
            if len(tokens) == 2 and tokens[0] in ("capability", "capabilities"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "capabilities", tokens[1]),
                    tokens[1]))
                return True
            if len(tokens) == 2 and tokens[0] in ("media-option", "media-options"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "media-options", tokens[1]),
                    tokens[1]))
                return True
            if len(tokens) == 3 and tokens[1] == "address" and tokens[0] in ("ip", "ipv6"):
                return self._record_address(name, tokens[2], tokens[2])
            if len(tokens) == 3 and tokens[0] in ("neighbor", "arp"):
                family = "ipv6" if ":" in tokens[1] else "ipv4"
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "neighbor", family, tokens[1]),
                    tokens[2]))
                return True
            return False
        if self.mode == "config-router":
            if len(tokens) == 3 and tokens[0] == "route":
                family = "ipv6" if ":" in tokens[1] else "ipv4"
                self._record_static_route(family, tokens[1], tokens[2])
                return True
            if len(tokens) == 2 and tokens[0] == "network-instance":
                self.context["network-instance"] = tokens[1]
                output.print_line(f"routing instance {tokens[1]}")
                return True
            return False
        if self.mode == "config":
            if len(tokens) == 4 and tokens[1] == "route" and tokens[0] in ("ip", "ipv6"):
                family = "ipv4" if tokens[0] == "ip" else "ipv6"
                self._record_static_route(family, tokens[2], tokens[3])
                return True
            if len(tokens) >= 4 and tokens[0] == "interface" and tokens[2] == "clone-type":
                # interface <name> clone-type <type> [parent-interface <p>]
                # [vlan-id <n>] - one line, grouped at commit.
                name = tokens[1]
                rest = tokens[2:]
                while rest:
                    if len(rest) >= 2 and rest[0] in (
                            "clone-type", "parent-interface", "vlan-id"):
                        self.record(ConfigOperation(
                            ("interfaces", "interface", name, rest[0]), rest[1]))
                        rest = rest[2:]
                    else:
                        output.print_error(f"unknown command: {' '.join(tokens)}")
                        return True
                return True
            if len(tokens) == 4 and tokens[0] == "network-instance" and tokens[2] in (
                    "fib", "firewall-set", "enabled", "root-type"):
                self.record(ConfigOperation(
                    ("network-instance", tokens[1], tokens[2]), tokens[3]))
                return True
        return False

    def translate_set(self, rest: list[str], delete: bool) -> bool:
        """Maps a Junos `set`/`delete` line onto a candidate operation.
        True when the line was recognized (validation errors are printed
        by record())."""

        def rec(path: tuple[str, ...], value: str = "") -> bool:
            self.record(ConfigOperation(path, None if delete else value))
            return True

        if rest[:2] == ["protocols", "lldp"]:
            tail = rest[2:]
            base = ("protocols", "lldp")
            if tail and tail[0] == "enabled" and len(tail) in (1, 2):
                return rec(base + ("enabled",), tail[1] if len(tail) == 2 else "")
            if tail and tail[0] in ("system-name", "system-description") \
                    and (len(tail) >= 2 or delete):
                return rec(base + (tail[0],), " ".join(tail[1:]))
            if tail and tail[0] in ("hello-timer", "ttl") and len(tail) in (1, 2):
                return rec(base + (tail[0],), tail[1] if len(tail) == 2 else "")
            if len(tail) in (3, 4) and tail[0] == "interface" and tail[2] == "enabled":
                return rec(base + ("interface", tail[1], "enabled"),
                           tail[3] if len(tail) == 4 else "")
            return False

        if rest[:2] == ["interfaces", "interface"] and len(rest) >= 3:
            name = rest[2]
            base = ("interfaces", "interface", name)
            if len(rest) == 3:
                return rec(base) if delete else False
            setting, values = rest[3], rest[4:]
            if setting == "description" and (values or delete):
                return rec(base + ("description",), " ".join(values))
            if setting in ("enabled", "mtu", "media", "managed", "network-instance",
                           "clone-type", "parent-interface", "vlan-id") \
                    and (len(values) == 1 or (delete and not values)):
                return rec(base + (setting,), values[0] if values else "")
            if setting in ("capabilities", "media-options") and len(values) == 1:
                return rec(base + (setting, values[0]), values[0])
            if setting == "address" and len(values) == 1:
                return self._record_address(name, values[0],
                                            None if delete else values[0])
            if setting == "neighbor" and (len(values) == 2 or (delete and len(values) == 1)):
                family = "ipv6" if ":" in values[0] else "ipv4"
                return rec(base + ("neighbor", family, values[0]),
                           values[1] if len(values) == 2 else "")
            return False

        if rest[:3] == ["routing-options", "static", "route"] and len(rest) >= 4:
            prefix = rest[3]
            family = "ipv6" if ":" in prefix else "ipv4"
            path = ("routing", "static", "static1", family, prefix)
            if delete and len(rest) == 4:
                return rec(path)
            if len(rest) == 6 and rest[4] == "next-hop":
                self._record_static_route(family, prefix, rest[5], protocol="static1")
                return True
            if len(rest) == 5 and rest[4] in ("discard", "reject"):
                special = "blackhole" if rest[4] == "discard" else "unreachable"
                return rec(path, f"special {special}")
            return False

        if rest[:2] == ["network-instances", "network-instance"] and len(rest) >= 3:
            name = rest[2]
            base = ("network-instance", name)
            if len(rest) == 3:
                return rec(base) if delete else rec(base + ("root-type",), "fib-root")
            if len(rest) == 5 and rest[3] in (
                    "fib", "firewall-set", "enabled", "root-type"):
                return rec(base + (rest[3],), rest[4])
            if delete and len(rest) == 4 and rest[3] in (
                    "fib", "firewall-set", "enabled"):
                return rec(base + (rest[3],))
            return False

        if rest[:2] == ["firewall", "acl"] and len(rest) >= 3:
            name = rest[2]
            base = ("acl", name)
            if len(rest) == 3:
                return rec(base) if delete else False
            if len(rest) == 5 and rest[3] in ("type", "ipfw-set"):
                return rec(base + (rest[3],), rest[4])
            if delete and len(rest) == 4 and rest[3] in ("type", "ipfw-set"):
                return rec(base + (rest[3],))
            if len(rest) >= 5 and rest[3] == "ace":
                ace_base = base + ("ace", rest[4])
                if len(rest) == 5:
                    return rec(ace_base) if delete else False
                if len(rest) == 7 and rest[5] in (
                        "family", "protocol", "source", "destination", "forwarding",
                        "nat-instance", "pipe", "queue"):
                    return rec(ace_base + (rest[5],), rest[6])
            return False

        if "interface" in self.context:
            name = self.context["interface"]
            base = ("interfaces", "interface", name)
            if rest[0] == "description" and (len(rest) > 1 or delete):
                return rec(base + ("description",), " ".join(rest[1:]))
            if rest[0] in ("enabled", "mtu", "media", "managed", "network-instance") \
                    and len(rest) in (1, 2):
                return rec(base + (rest[0],), rest[1] if len(rest) == 2 else "")
            if rest[0] == "address" and len(rest) == 2:
                return self._record_address(name, rest[1],
                                            None if delete else rest[1])
        return False

    def _record_access_list(self, params: dict[str, str]) -> None:
        """Cisco/FRR `access-list <name> permit|deny <proto> <src> <dst>`."""
        action = {"permit": "accept", "deny": "drop"}.get(params["action"])
        if action is None:
            output.print_error(
                f"access-list action must be permit or deny, not '{params['action']}'")
            return
        protocols = {"tcp": "6", "udp": "17", "icmp": "1", "ipv6-icmp": "58"}
        protocol = protocols.get(params["protocol"], params["protocol"])
        if params["protocol"] != "ip" and not protocol.isdigit():
            output.print_error(
                f"access-list protocol must be a number, tcp, udp, icmp or ip, "
                f"not '{params['protocol']}'")
            return
        name = params["name"]
        existing = {op.path[3] for op in self.session.operations
                    if op.path[:3] == ("acl", name, "ace") and len(op.path) >= 4}
        ace = f"ace{len(existing) + 1}"
        family = "ipv6" if ":" in params["source"] else "ipv4"
        base = ("acl", name, "ace", ace)
        self.record(ConfigOperation(base + ("family",), family))
        if params["protocol"] != "ip":
            self.record(ConfigOperation(base + ("protocol",), protocol))
        self.record(ConfigOperation(base + ("source",), params["source"]))
        self.record(ConfigOperation(base + ("destination",), params["destination"]))
        self.record(ConfigOperation(base + ("forwarding",), action))

    def do_set_line(self, rest: list[str], delete: bool) -> None:
        if not self._dialect_allows("junos"):
            verb = "delete" if delete else "set"
            output.print_error(
                f"'{verb}' is Junos syntax; active dialect is {self.dialect}")
            return
        if not self.translate_set(rest, delete):
            verb = "delete" if delete else "set"
            output.print_error(f"unknown command: {verb} {' '.join(rest)}")

    # -- mode / settings handlers -----------------------------------------
    def do_enable(self, params: dict[str, str]) -> None:
        if self.mode == "exec":
            self.mode = "enable"

    def do_exit(self, params: dict[str, str]) -> None:
        if self.mode in ("enable", "exec"):
            self.running = False
            return
        self.mode = modes.parent(self.mode)
        self.context.pop("interface", None)
        if self.mode != "config-router":
            self.context.pop("protocol", None)
            self.context.pop("network-instance", None)

    def do_disconnect(self, params: dict[str, str]) -> None:
        self.client.disconnect()
        output.print_line(f"disconnected from {self.client.name}")

    def do_end(self, params: dict[str, str]) -> None:
        self.mode = "enable"
        self.context.clear()

    def do_configure(self, params: dict[str, str]) -> None:
        self.mode = "config"

    def do_interface(self, params: dict[str, str]) -> None:
        self.context["interface"] = params["interface"]
        self.mode = "config-if"

    def do_router(self, params: dict[str, str]) -> None:
        self.context["protocol"] = params.get("protocol") or "static1"
        self.mode = "config-router"
        output.print_line(
            f"configuring static routing (protocol {self.context['protocol']}); "
            "'route <prefix> <next-hop>', 'network-instance <name>', 'no route <prefix>'")

    def do_settings(self, params: dict[str, str]) -> None:
        output.print_line(f"dialect: {self.dialect}")
        output.print_line(f"mode: {self.mode}")
        output.print_line(f"instance: {self.client.name}")

    def do_settings_dialect(self, params: dict[str, str]) -> None:
        dialect = params["dialect"]
        if dialect not in command_module.DIALECTS:
            output.print_error(
                f"dialect must be one of {'/'.join(command_module.DIALECTS)}, not '{dialect}'")
            return
        self.dialect = dialect
        output.print_line(f"dialect: {dialect}")

    def do_settings_advertise(self, params: dict[str, str]) -> None:
        self.client.advertise_instance(params["name"])
        output.print_line(f"advertising this instance as {params['name']} through LLDP")

    def do_show_version(self, params: dict[str, str]) -> None:
        from . import __version__

        output.print_line(f"Shrike {__version__}")
        output.print_line(f"Dialect: {self.dialect}")
        output.print_line(f"Mode: {self.mode}")
        output.print_line(f"Instance: {self.client.name}")

    def do_show_licenses(self, params: dict[str, str]) -> None:
        from . import licenses

        for line in licenses.banner_lines():
            output.print_line(line)

    # -- show handlers -----------------------------------------------------
    def print_interface(self, interface: dict) -> None:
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
            selected = [i for i in interfaces if i["name"] == name]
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
            color = "green" if status == "up" else "yellow" if status == "down" else "red"
            styles = [color] + ([] if interface["managed"] else ["blue"])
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
        entries = self.client.running_config()
        if not entries:
            output.print_line("(empty running configuration)")
            return
        for path, value in entries:
            output.print_line(f"{path} = {value}")

    def instance_names(self) -> dict[int, str]:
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
            routes = [route for route in routes
                      if route.get("network_instance") == wanted
                      or names.get(route["fib"]) == wanted
                      or (wanted == "default" and not route.get("network_instance"))]
            if not routes:
                output.print_error(f"no routes for network instance '{wanted}'")
                return
        if not routes:
            output.print_line("(no routes in the instance operational data)")
            return
        rows = [
            [
                route["family"] or "-",
                route.get("network_instance") or names.get(route["fib"], f"fib-{route['fib']}"),
                route.get("destination_prefix")
                or f"{route['destination']}/{route['prefix_length']}",
                route["gateway"] or route.get("special_next_hop") or "-",
                route["interface"] or "-",
                route.get("source_protocol", "").rsplit(":", 1)[-1] or "-",
            ]
            for route in routes
        ]
        output.print_table("Routes",
            ["family", "instance", "destination", "gateway", "interface", "protocol"],
            rows)

    def do_show_network_instances(self, params: dict[str, str]) -> None:
        rows = [
            [instance["name"], str(instance["fib"]),
             instance.get("root_type") or "-",
             "true" if instance.get("enabled", True) else "false",
             "-" if instance.get("firewall_set") is None
             else str(instance["firewall_set"])]
            for instance in self.client.network_instances()
        ]
        if not any(row[1] == "0" for row in rows):
            rows.insert(0, ["default", "0", "fib-root", "true", "-"])
        output.print_table("Routing instances",
            ["name", "fib", "root-type", "enabled", "firewall-set"], rows)

    def do_show_ip(self, params: dict[str, str]) -> None:
        rows = []
        for interface in self.client.interfaces():
            for address in interface["addresses"]:
                rows.append([interface["name"], address,
                             interface["oper_status"] or "-",
                             network_instance_label(interface["network_instance"])])
        if rows:
            output.print_table("IP addresses",
                ["interface", "address", "oper-status", "instance"], rows)
        else:
            output.print_line("(no interface addresses in the operational data)")
        output.print_line("show ip route    routes    show ip neighbors    neighbors")

    def do_show_neighbors(self, params: dict[str, str]) -> None:
        neighbors = self.client.neighbors()
        if not neighbors:
            output.print_line("(no neighbors in the instance operational data)")
            return
        rows = [[n["interface"], n["family"], n["ip"], n["link_layer_address"] or "-"]
                for n in neighbors]
        output.print_table("Neighbors",
            ["interface", "family", "address", "link-layer"], rows)

    def do_show_acls(self, params: dict[str, str]) -> None:
        acls = self.client.acls()
        if not acls:
            output.print_line("(no ACLs in the running configuration)")
            return
        rows = []
        for acl in acls:
            summaries = acl.get("ace_summaries") or acl.get("aces") or []
            rows.append([
                acl["name"],
                (acl["type"] or "-").rsplit(":", 1)[-1],
                "-" if acl.get("ipfw_set") is None else str(acl["ipfw_set"]),
                "\n".join(summaries) or "-",
            ])
        output.print_table("ACLs", ["name", "type", "ipfw-set", "aces"], rows)

    def do_show_lldp_neighbors(self, params: dict[str, str]) -> None:
        neighbors = self.client.lldp_neighbors()
        if not neighbors:
            output.print_line("(no LLDP neighbors in the operational data)")
            return
        rows = [[n["interface"], n["system_name"] or n["id"] or "-",
                 n["port_id"] or "-", n["chassis_id"] or "-",
                 str(n["ttl"]), str(n["age"])] for n in neighbors]
        output.print_table("LLDP neighbors",
            ["interface", "system", "port", "chassis", "ttl", "age"], rows)

    def do_show_subscriptions(self, params: dict[str, str]) -> None:
        subscriptions = self.client.subscriptions()
        if not subscriptions:
            output.print_line("(no active subscriptions)")
            return
        rows = [[str(s["id"]), s["stream"] or s["datastore"] or "-",
                 s["stream_xpath_filter"] or s["datastore_xpath_filter"] or "-",
                 s["stop_time"] or "-"] for s in subscriptions]
        output.print_table("Subscriptions", ["id", "target", "filter", "stop-time"], rows)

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
            rows.append([name, ", ".join(getattr(instance, "management_addresses", []))])
        output.print_table("Discovered instances", ["name", "addresses"], rows)

    def do_show_protocols_lldp(self, params: dict[str, str]) -> None:
        state = self.client.lldp_state()
        if not state.get("available"):
            output.print_line(
                "lldp: no LLDP state reported by the instance (lldpd not running?)")
            return
        output.print_line(f"lldp enabled: {'true' if state['enabled'] else 'false'}")
        output.print_line(f"hello-timer: {state['hello_timer']}s")
        output.print_line(f"ttl: {state['ttl']}s")
        output.print_line(f"system-name: {state['system_name'] or '-'}")
        output.print_line(f"system-description: {state['system_description'] or '-'}")
        interfaces = state.get("interfaces") or []
        if interfaces:
            rows = [[entry["name"], "true" if entry["enabled"] else "false"]
                    for entry in interfaces]
            output.print_table("LLDP interfaces", ["interface", "enabled"], rows)
        neighbors = []
        try:
            neighbors = self.client.lldp_neighbors()
        except (ClientError, AttributeError):
            pass
        if neighbors:
            rows = [[n["interface"], n["system_name"] or n["id"] or "-",
                     n["port_id"] or "-"] for n in neighbors]
            output.print_table("LLDP neighbors", ["interface", "system", "port"], rows)

    # -- commit / rollback --------------------------------------------------
    def _plan_commit(self, operations: list[ConfigOperation]):
        """Group operations into client calls. Raises ValueError before
        anything is applied when an operation cannot be committed, so a
        bad candidate never partially applies for a local reason."""
        for operation in operations:
            error = validate_operation(operation)
            if error:
                raise ValueError(error)
        groups: list[tuple[str, list[ConfigOperation], object]] = []
        interface_edits: dict[str, dict] = {}
        lldp_global: dict = {}
        lldp_interfaces: dict[str, dict] = {}
        acl_edits: dict[str, dict] = {}
        ni_edits: dict[str, dict] = {}

        def group(label, ops, fn):
            groups.append((label, ops, fn))

        for operation in operations:
            path, value = operation.path, operation.value
            remove = value is None
            if path[:2] == ("protocols", "lldp"):
                if len(path) == 3:
                    key = {"enabled": "enabled", "system-name": "system_name",
                           "system-description": "system_description",
                           "hello-timer": "hello_timer", "ttl": "ttl"}.get(path[2])
                    if key is None:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    if remove:
                        lldp_global[key] = "" if key.startswith("system") else 0
                        lldp_global.setdefault("_remove", []).append(key)
                    else:
                        lldp_global[key] = value == "true" if key == "enabled" else \
                            int(value) if key in ("hello_timer", "ttl") else value
                    lldp_global.setdefault("_ops", []).append(operation)
                elif len(path) == 5 and path[2] == "interface" and path[4] == "enabled":
                    entry = lldp_interfaces.setdefault(path[3], {"_ops": []})
                    entry["interface_enabled"] = value == "true"
                    entry["remove"] = remove
                    entry["_ops"].append(operation)
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path[:2] == ("interfaces", "interface") and len(path) >= 3:
                name = path[2]
                if len(path) == 3:
                    if not remove:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    group(f"delete interface {name}", [operation],
                          lambda n=name: self.client.apply_interface_edit(n, remove=True))
                elif len(path) == 6 and path[3] == "address":
                    group(f"address {path[5]} on {name}", [operation],
                          lambda o=operation: self.client.apply_address_edit(
                              o.path[2], o.path[4], o.path[5],
                              int(o.value) if o.value is not None else 0,
                              remove=o.value is None))
                elif len(path) == 6 and path[3] == "neighbor":
                    group(f"neighbor {path[5]} on {name}", [operation],
                          lambda o=operation: self.client.apply_neighbor_edit(
                              o.path[2], o.path[4], o.path[5],
                              link_layer_address=o.value,
                              remove=o.value is None))
                elif len(path) == 5 and path[3] in ("capabilities", "media-options"):
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    key = "capabilities" if path[3] == "capabilities" else "media_options"
                    remove_key = "remove_" + key
                    if remove:
                        entry.setdefault(remove_key, []).append(path[4])
                    else:
                        entry.setdefault(key, []).append(path[4])
                    entry["_ops"].append(operation)
                elif len(path) == 4:
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    key = {"description": "description", "enabled": "enabled",
                           "mtu": "mtu", "media": "media", "managed": "managed",
                           "network-instance": "network_instance",
                           "clone-type": "clone_type",
                           "parent-interface": "parent_interface",
                           "vlan-id": "vlan_id"}.get(path[3])
                    if key is None:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    if remove:
                        entry.pop(key, None)
                        entry.setdefault("remove_fields", []).append(path[3])
                    else:
                        entry[key] = value == "true" if key in ("enabled", "managed") else \
                            int(value) if key in ("mtu", "vlan_id") else value
                        if path[3] in entry.get("remove_fields", []):
                            entry["remove_fields"].remove(path[3])
                    entry["_ops"].append(operation)
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path[:2] == ("routing", "static") and len(path) == 5:
                def apply_route(o=operation):
                    kwargs = {}
                    if o.value is not None:
                        tokens = o.value.split()
                        if tokens[0] == "gateway":
                            kwargs["gateway"] = tokens[1]
                        elif tokens[0] == "interface":
                            kwargs["outgoing_interface"] = tokens[1]
                        else:
                            kwargs["special_next_hop"] = tokens[1]
                        if len(tokens) == 4:
                            kwargs["network_instance"] = tokens[3]
                    self.client.apply_static_route_edit(
                        o.path[2], o.path[3], o.path[4],
                        remove=o.value is None, **kwargs)
                group(f"static route {path[4]}", [operation], apply_route)
            elif path[0] == "network-instance" and len(path) in (2, 3):
                name = path[1]
                if len(path) == 2:
                    if not remove:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    group(f"delete network-instance {name}", [operation],
                          lambda n=name: self.client.apply_network_instance_edit(
                              n, remove=True))
                else:
                    entry = ni_edits.setdefault(name, {"_ops": []})
                    key = {"fib": "fib", "firewall-set": "firewall_set",
                           "enabled": "enabled", "root-type": "root_type"}.get(path[2])
                    if key is None:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    if remove:
                        if key == "root_type":
                            raise ValueError("cannot delete root-type; delete the "
                                             "network-instance instead")
                        entry.pop(key, None)
                        entry.setdefault("remove_fields", []).append(path[2])
                    else:
                        entry[key] = value == "true" if key == "enabled" else \
                            int(value) if key in ("fib", "firewall_set") else value
                    entry["_ops"].append(operation)
            elif path[0] == "acl" and len(path) >= 2:
                name = path[1]
                if len(path) == 2:
                    if not remove:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    group(f"delete acl {name}", [operation],
                          lambda n=name: self.client.apply_acl_edit(n, remove=True))
                elif len(path) == 3 and path[2] in ("type", "ipfw-set"):
                    if remove:
                        raise ValueError(f"cannot delete acl {path[2]}; delete the "
                                         "ACL or set a new value")
                    entry = acl_edits.setdefault(name, {"_ops": [], "_aces": {}})
                    entry["acl_type" if path[2] == "type" else "ipfw_set"] = \
                        value if path[2] == "type" else int(value)
                    entry["_ops"].append(operation)
                elif len(path) in (4, 5) and path[2] == "ace":
                    entry = acl_edits.setdefault(name, {"_ops": [], "_aces": {}})
                    ace = entry["_aces"].setdefault(path[3], {})
                    if len(path) == 4:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        ace["remove"] = True
                    else:
                        if remove:
                            raise ValueError(f"cannot delete ace {path[4]}; delete "
                                             "the ACE or set a new value")
                        key = {"family": "family", "protocol": "protocol",
                               "source": "source", "destination": "destination",
                               "forwarding": "forwarding",
                               "nat-instance": "nat_instance", "pipe": "pipe",
                               "queue": "queue"}.get(path[4])
                        if key is None:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        ace[key] = int(value) if key in (
                            "protocol", "nat_instance", "pipe", "queue") else value
                    entry["_ops"].append(operation)
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            else:
                raise ValueError(f"cannot commit {' '.join(path)}")

        # Grouped edits run after single-operation groups in first-seen
        # order of their entity; each group is one candidate+commit on
        # the server, so a failure mid-commit is reported by group.
        for name, entry in interface_edits.items():
            ops = entry.pop("_ops")
            group(f"interface {name}", ops,
                  lambda n=name, e=dict(entry): self.client.apply_interface_edit(n, **e))
        if lldp_global:
            ops = lldp_global.pop("_ops")
            removed = lldp_global.pop("_remove", [])
            if removed and len(removed) == len(lldp_global):
                group("lldp", ops,
                      lambda e=dict(lldp_global): self.client.apply_lldp_edit(
                          remove=True, **e))
            elif removed:
                # Mixed set/delete in one edit struct is not expressible;
                # apply deletes first, then sets, as separate groups.
                deletes = {key: lldp_global[key] for key in removed}
                sets = {key: val for key, val in lldp_global.items()
                        if key not in removed}
                group("lldp (deletes)", ops,
                      lambda e=deletes: self.client.apply_lldp_edit(remove=True, **e))
                group("lldp", [], lambda e=sets: self.client.apply_lldp_edit(**e))
            else:
                group("lldp", ops,
                      lambda e=dict(lldp_global): self.client.apply_lldp_edit(**e))
        for name, entry in lldp_interfaces.items():
            ops = entry.pop("_ops")
            group(f"lldp interface {name}", ops,
                  lambda n=name, e=dict(entry): self.client.apply_lldp_edit(
                      interface_name=n, **e))
        for name, entry in ni_edits.items():
            ops = entry.pop("_ops")
            group(f"network-instance {name}", ops,
                  lambda n=name, e=dict(entry): self.client.apply_network_instance_edit(
                      n, **e))
        for name, entry in acl_edits.items():
            ops = entry.pop("_ops")
            aces = entry.pop("_aces")
            ace_tuples = [
                (ace_name, ace.get("family", "ipv4"), ace.get("protocol"),
                 ace.get("source"), ace.get("destination"), ace.get("forwarding"),
                 ace.get("remove", False), ace.get("nat_instance"),
                 ace.get("pipe"), ace.get("queue"))
                for ace_name, ace in aces.items()
            ]
            group(f"acl {name}", ops,
                  lambda n=name, e=dict(entry), a=ace_tuples:
                  self.client.apply_acl_edit(n, aces=a, **e))
        # Apply groups in the order their first operation was recorded.
        order = {id(operation): index for index, operation in enumerate(operations)}
        groups.sort(key=lambda group: min(
            (order[id(operation)] for operation in group[1]),
            default=len(operations)))
        return groups

    def do_commit(self, params: dict[str, str]) -> None:
        if not self.session.operations:
            output.print_line("nothing to commit")
            return
        try:
            groups = self._plan_commit(list(self.session.operations))
        except ValueError as error:
            output.print_error(f"commit rejected: {error}")
            output.print_error("nothing was applied; candidate kept")
            return
        applied: list[str] = []
        remaining = list(self.session.operations)
        for label, ops, apply_group in groups:
            try:
                apply_group()
            except ClientError as error:
                output.print_error(f"commit failed at {label}: {error}")
                if applied:
                    output.print_error(
                        f"already applied: {', '.join(applied)}")
                output.print_error(
                    f"{len(remaining)} operation(s) kept in candidate")
                self.session.operations = remaining
                return
            applied.append(label)
            for operation in ops:
                if operation in remaining:
                    remaining.remove(operation)
        self.session.operations = remaining
        output.print_line("commit complete")

    def do_rollback(self, params: dict[str, str]) -> None:
        try:
            self.client.discard()
        except ClientError as error:
            output.print_error(f"rollback failed: {error}")
            output.print_error("candidate kept")
            return
        self.session.clear()
        output.print_line("rollback complete")

    def do_help(self, params: dict[str, str]) -> None:
        self.show_help([])

    def show_help(self, words: list[str]) -> None:
        available = command_module.commands_for(self.commands, self.mode, self.dialect)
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

    def dialects(prefix: str) -> list[str]:
        return [value for value in command_module.DIALECTS if value.startswith(prefix)]

    def instances(prefix: str) -> list[str]:
        try:
            names = [instance["name"] for instance in shell.client.network_instances()]
        except ClientError:
            return []
        return [name for name in names if name.startswith(prefix)]

    return {"interface": interfaces, "state": states,
            "dialect": dialects, "instance": instances}


def build_commands() -> list[command_module.Command]:
    C = command_module.Command
    L = command_module.literal
    P = command_module.param
    everything = frozenset(modes.MODES)
    enable = frozenset({"enable", "config", "config-if", "config-router"})
    config = frozenset({"config", "config-if", "config-router"})
    config_if = frozenset({"config-if"})
    config_router = frozenset({"config-router"})
    common = frozenset({"common"})
    cisco_frr = frozenset({"cisco", "frr"})
    junos = frozenset({"junos"})

    def cmd(words, handler, mode_set, help_text, example="", dialects=common):
        return C(words, handler, mode_set, help_text, example, dialects)

    commands = [
        cmd((L("enable"),), lambda s, p: s.do_enable(p), frozenset({"exec"}),
            "enter privileged mode", dialects=cisco_frr),
        cmd((L("exit"),), lambda s, p: s.do_exit(p), everything,
            "leave this mode (logs out at the top level)"),
        cmd((L("end"),), lambda s, p: s.do_end(p), config, "return to privileged mode",
            dialects=cisco_frr),
        cmd((L("disconnect"),), lambda s, p: s.do_disconnect(p), everything,
            "disconnect from the instance"),
        cmd((L("logout"),), lambda s, p: setattr(s, "running", False), everything,
            "log out"),
        cmd((L("help"),), lambda s, p: s.do_help(p), everything, "list commands"),
        cmd((L("shrike"), L("settings")), lambda s, p: s.do_settings(p), everything,
            "show shrike settings (dialect, mode, instance)"),
        cmd((L("shrike"), L("settings"), L("dialect"), P("dialect")),
            lambda s, p: s.do_settings_dialect(p), everything,
            "set the CLI dialect: cisco, junos, frr or all",
            "shrike settings dialect junos"),
        cmd((L("shrike"), L("settings"), L("advertise"), P("name")),
            lambda s, p: s.do_settings_advertise(p), everything,
            "advertise this instance through LLDP under a name",
            "shrike settings advertise lab1"),
        cmd((L("configure"), L("terminal")), lambda s, p: s.do_configure(p), enable,
            "enter configuration mode", "configure terminal", cisco_frr),
        cmd((L("configure"),), lambda s, p: s.do_configure(p), enable,
            "enter configuration mode"),
        cmd((L("interface"), P("interface")), lambda s, p: s.do_interface(p), config,
            "configure an interface", "interface igb0", cisco_frr),
        cmd((L("router"),), lambda s, p: s.do_router(p), config,
            "configure static routing", dialects=cisco_frr),
        cmd((L("router"), L("static")), lambda s, p: s.do_router(p), config,
            "configure static routing", "router static", cisco_frr),
        cmd((L("router"), L("static"), P("protocol")), lambda s, p: s.do_router(p),
            config, "configure a named static routing protocol",
            "router static static1", cisco_frr),
        cmd((L("route"), P("prefix"), P("nexthop")),
            lambda s, p: s._record_static_route(
                "ipv6" if ":" in p["prefix"] else "ipv4", p["prefix"], p["nexthop"]),
            config_router, "add a static route", "route 203.0.113.0/24 192.0.2.1",
            cisco_frr),
        cmd((L("ip"), L("route"), P("prefix"), P("nexthop")),
            lambda s, p: s._record_static_route("ipv4", p["prefix"], p["nexthop"]),
            config, "add an IPv4 static route", "ip route 203.0.113.0/24 192.0.2.1",
            cisco_frr),
        cmd((L("ipv6"), L("route"), P("prefix"), P("nexthop")),
            lambda s, p: s._record_static_route("ipv6", p["prefix"], p["nexthop"]),
            config, "add an IPv6 static route", dialects=cisco_frr),
        cmd((L("access-list"), P("name"), L("ipfw-set"), P("set")),
            lambda s, p: s.record(ConfigOperation(("acl", p["name"], "ipfw-set"), p["set"])),
            config, "bind an ACL to an ipfw set", "access-list edge ipfw-set 10",
            cisco_frr),
        cmd((L("access-list"), P("name"), P("action"), P("protocol"),
             P("source"), P("destination")),
            lambda s, p: s._record_access_list(p), config,
            "add an ACL entry: permit|deny <protocol> <source> <destination>",
            "access-list edge permit 6 192.0.2.0/24 203.0.113.0/24", cisco_frr),
        cmd((L("network-instance"), P("name"), L("fib"), P("value")),
            lambda s, p: s.record(ConfigOperation(
                ("network-instance", p["name"], "fib"), p["value"])),
            config, "set a network instance FIB", dialects=cisco_frr),
        cmd((L("network-instance"), P("name"), L("firewall-set"), P("value")),
            lambda s, p: s.record(ConfigOperation(
                ("network-instance", p["name"], "firewall-set"), p["value"])),
            config, "set a network instance firewall set", dialects=cisco_frr),
        cmd((L("network-instance"), P("name"), L("enabled"), P("state")),
            lambda s, p: s.record(ConfigOperation(
                ("network-instance", p["name"], "enabled"), p["state"])),
            config, "enable or disable a network instance", dialects=cisco_frr),
        # LLDP hierarchical form (common to all dialects).
        cmd((L("protocols"), L("lldp"), L("enabled"), P("state")),
            lambda s, p: s.record_lldp(("enabled",), p["state"]), config,
            "enable or disable LLDP globally", "protocols lldp enabled true"),
        cmd((L("protocols"), L("lldp"), L("system-name"), P("text")),
            lambda s, p: s.record_lldp(("system-name",), p["text"]), config,
            "set the advertised system name", "protocols lldp system-name lab1"),
        cmd((L("protocols"), L("lldp"), L("system-description"), P("text")),
            lambda s, p: s.record_lldp(("system-description",), p["text"]), config,
            "set the advertised system description"),
        cmd((L("protocols"), L("lldp"), L("hello-timer"), P("seconds")),
            lambda s, p: s.record_lldp(("hello-timer",), p["seconds"]), config,
            "set the LLDP transmit interval in seconds"),
        cmd((L("protocols"), L("lldp"), L("ttl"), P("seconds")),
            lambda s, p: s.record_lldp(("ttl",), p["seconds"]), config,
            "set the LLDP advertisement lifetime in seconds"),
        cmd((L("protocols"), L("lldp"), L("interface"), P("interface"),
             L("enabled"), P("state")),
            lambda s, p: s.record_lldp(
                ("interface", p["interface"], "enabled"), p["state"]),
            config, "enable or disable LLDP on one interface",
            "protocols lldp interface swp0 enabled false"),
        # config-if hierarchical forms.
        cmd((L("description"), P("text")),
            lambda s, p: s.record_interface("description", p["text"]), config_if,
            "set the interface description", dialects=cisco_frr),
        cmd((L("enabled"), P("state")),
            lambda s, p: s.record_interface("enabled", p["state"]), config_if,
            "administratively enable or disable the interface", dialects=cisco_frr),
        cmd((L("mtu"), P("mtu")),
            lambda s, p: s.record_interface("mtu", p["mtu"]), config_if,
            "set the interface MTU", dialects=cisco_frr),
        cmd((L("shutdown"),),
            lambda s, p: s.record_interface("enabled", "false"), config_if,
            "administratively disable the interface", dialects=cisco_frr),
        cmd((L("media"), P("media")),
            lambda s, p: s.record_interface("media", p["media"]), config_if,
            "set the interface media", "media 1000baseT", cisco_frr),
        cmd((L("capability"), P("capability")),
            lambda s, p: s.record(ConfigOperation(
                ("interfaces", "interface", s.context.get("interface", ""),
                 "capabilities", p["capability"]), p["capability"])),
            config_if, "enable an interface capability", dialects=cisco_frr),
        cmd((L("managed"), P("state")),
            lambda s, p: s.record_interface("managed", p["state"]), config_if,
            "mark the interface managed or unmanaged", dialects=cisco_frr),
        cmd((L("network-instance"), P("instance")),
            lambda s, p: s.record_interface("network-instance", p["instance"]),
            config_if, "bind the interface to a network instance", dialects=cisco_frr),
        cmd((L("ip"), L("address"), P("prefix")),
            lambda s, p: s._record_address(
                s.context.get("interface", ""), p["prefix"], p["prefix"]),
            config_if, "add an IPv4 address", "ip address 192.0.2.1/24", cisco_frr),
        cmd((L("ipv6"), L("address"), P("prefix")),
            lambda s, p: s._record_address(
                s.context.get("interface", ""), p["prefix"], p["prefix"]),
            config_if, "add an IPv6 address", dialects=cisco_frr),
        cmd((L("neighbor"), P("ip"), P("mac")),
            lambda s, p: s.record(ConfigOperation(
                ("interfaces", "interface", s.context.get("interface", ""), "neighbor",
                 "ipv6" if ":" in p["ip"] else "ipv4", p["ip"]), p["mac"])),
            config_if, "add a static neighbor entry", dialects=cisco_frr),
    ]

    # Junos set/delete forms, in the command tree so completion and
    # incomplete-line help work for them (execution goes through
    # translate_set, which also covers forms not listed here).
    set_forms = [
        (("protocols", "lldp", "enabled"), "state"),
        (("protocols", "lldp", "system-name"), "text"),
        (("protocols", "lldp", "system-description"), "text"),
        (("protocols", "lldp", "hello-timer"), "seconds"),
        (("protocols", "lldp", "ttl"), "seconds"),
        (("interfaces", "interface", None, "description"), "text"),
        (("interfaces", "interface", None, "enabled"), "state"),
        (("interfaces", "interface", None, "mtu"), "mtu"),
        (("interfaces", "interface", None, "media"), "media"),
        (("interfaces", "interface", None, "managed"), "state"),
        (("interfaces", "interface", None, "network-instance"), "instance"),
        (("interfaces", "interface", None, "clone-type"), "clone"),
        (("interfaces", "interface", None, "address"), "prefix"),
        (("routing-options", "static", "route", None, "next-hop"), "nexthop"),
        (("network-instances", "network-instance", None, "fib"), "value"),
        (("network-instances", "network-instance", None, "firewall-set"), "value"),
        (("network-instances", "network-instance", None, "enabled"), "state"),
        (("firewall", "acl", None, "ipfw-set"), "set"),
        (("firewall", "acl", None, "type"), "type"),
    ]
    for words, param_name in set_forms:
        tree_words = tuple(
            P("interface") if word is None and words[0] == "interfaces"
            else P("name") if word is None and words[0] in ("network-instances", "firewall")
            else P("prefix") if word is None
            else L(word)
            for word in words)
        commands.append(cmd(
            (L("set"), *tree_words, P(param_name)),
            lambda s, p, w=words, pn=param_name: s.do_set_line(
                [p["interface"] if word is None and w[0] == "interfaces"
                 else p["name"] if word is None and w[0] in ("network-instances", "firewall")
                 else p["prefix"] if word is None
                 else word for word in w] + [p[pn]], False),
            config, f"set {' '.join(word or '<name>' for word in words)} (Junos set)",
            dialects=junos))
    delete_forms = [
        ("protocols", "lldp", "enabled"),
        ("protocols", "lldp", "system-name"),
        ("protocols", "lldp", "system-description"),
        ("protocols", "lldp", "hello-timer"),
        ("protocols", "lldp", "ttl"),
        ("interfaces", "interface", None, "description"),
        ("interfaces", "interface", None, "enabled"),
        ("interfaces", "interface", None, "mtu"),
        ("interfaces", "interface", None, "media"),
        ("interfaces", "interface", None),
        ("routing-options", "static", "route", None),
        ("network-instances", "network-instance", None),
        ("firewall", "acl", None),
    ]
    for words in delete_forms:
        tree_words = tuple(
            P("interface") if word is None and words[0] == "interfaces"
            else P("name") if word is None and words[0] in ("network-instances", "firewall")
            else P("prefix") if word is None
            else L(word)
            for word in words)
        commands.append(cmd(
            (L("delete"), *tree_words),
            lambda s, p, w=words: s.do_set_line(
                [p["interface"] if word is None and w[0] == "interfaces"
                 else p["name"] if word is None and w[0] in ("network-instances", "firewall")
                 else p["prefix"] if word is None
                 else word for word in w], True),
            config, f"delete {' '.join(word or '<name>' for word in words)} (Junos delete)",
            dialects=junos))
    commands += [
        cmd((L("set"), L("protocols"), L("lldp"), L("interface"), P("interface"),
             L("enabled"), P("state")),
            lambda s, p: s.do_set_line(
                ["protocols", "lldp", "interface", p["interface"], "enabled",
                 p["state"]], False),
            config, "enable or disable LLDP on one interface (Junos set)",
            "set protocols lldp interface swp0 enabled false", junos),
        cmd((L("delete"), L("protocols"), L("lldp"), L("interface"), P("interface"),
             L("enabled")),
            lambda s, p: s.do_set_line(
                ["protocols", "lldp", "interface", p["interface"], "enabled"], True),
            config, "delete the per-interface LLDP enabled setting (Junos delete)",
            dialects=junos),
        cmd((L("set"), L("description"), P("text")),
            lambda s, p: s.do_set_line(["description", p["text"]], False),
            config_if, "set the interface description (Junos set)", dialects=junos),
        cmd((L("set"), L("enabled"), P("state")),
            lambda s, p: s.do_set_line(["enabled", p["state"]], False),
            config_if, "administratively enable/disable the interface (Junos set)",
            dialects=junos),
        cmd((L("set"), L("mtu"), P("mtu")),
            lambda s, p: s.do_set_line(["mtu", p["mtu"]], False),
            config_if, "set the interface MTU (Junos set)", dialects=junos),
        cmd((L("delete"), L("description")),
            lambda s, p: s.do_set_line(["description"], True),
            config_if, "delete the interface description (Junos delete)",
            dialects=junos),
        cmd((L("delete"), L("enabled")),
            lambda s, p: s.do_set_line(["enabled"], True),
            config_if, "delete the interface enabled setting (Junos delete)",
            dialects=junos),
        cmd((L("delete"), L("mtu")),
            lambda s, p: s.do_set_line(["mtu"], True),
            config_if, "delete the interface MTU (Junos delete)", dialects=junos),
    ]

    commands += [
        cmd((L("show"), L("version")), lambda s, p: s.do_show_version(p), everything,
            "show the shell version and dialect"),
        cmd((L("show"), L("licenses")), lambda s, p: s.do_show_licenses(p), everything,
            "show the copyright and component licenses"),
        cmd((L("show"), L("interfaces")), lambda s, p: s.do_show_interfaces(p), everything,
            "show interfaces"),
        cmd((L("show"), L("interfaces"), P("interface")),
            lambda s, p: s.do_show_interfaces(p), everything, "show one interface"),
        cmd((L("show"), L("ip")), lambda s, p: s.do_show_ip(p), everything,
            "show interface IP addresses", dialects=cisco_frr),
        cmd((L("show"), L("ip"), L("interface"), L("brief")),
            lambda s, p: s.do_show_ip(p), everything,
            "show interface IP addresses (brief)", dialects=cisco_frr),
        cmd((L("show"), L("running-config")),
            lambda s, p: s.do_show_running_config(p), everything,
            "show the instance running configuration", dialects=cisco_frr),
        cmd((L("show"), L("configuration")),
            lambda s, p: s.do_show_running_config(p), everything,
            "show the instance running configuration (Junos style)", dialects=junos),
        cmd((L("show"), L("routes")), lambda s, p: s.do_show_routes(p), everything,
            "show routes"),
        cmd((L("show"), L("route")), lambda s, p: s.do_show_routes(p), everything,
            "show routes (Junos style)", dialects=junos),
        cmd((L("show"), L("ip"), L("route")), lambda s, p: s.do_show_routes(p),
            everything, "show routes (IOS style)", dialects=cisco_frr),
        cmd((L("show"), L("ipv6"), L("route")), lambda s, p: s.do_show_routes(p),
            everything, "show routes (IOS style)", dialects=cisco_frr),
        cmd((L("show"), L("route"), L("instance")),
            lambda s, p: s.do_show_network_instances(p), everything,
            "show routing instances", dialects=junos),
        cmd((L("show"), L("route"), L("instance"), P("instance")),
            lambda s, p: s.do_show_routes(p), everything,
            "show routes of a routing instance", "show route instance default", junos),
        cmd((L("show"), L("ip"), L("route"), L("vrf"), P("instance")),
            lambda s, p: s.do_show_routes(p), everything,
            "show routes of a VRF (IOS style)", "show ip route vrf default", cisco_frr),
        cmd((L("show"), L("vrf")), lambda s, p: s.do_show_network_instances(p),
            everything, "show network instances (IOS style)", dialects=cisco_frr),
        cmd((L("show"), L("routing-instances")),
            lambda s, p: s.do_show_network_instances(p), everything,
            "show network instances (Junos style)", dialects=junos),
        cmd((L("show"), L("neighbors")), lambda s, p: s.do_show_neighbors(p), everything,
            "show neighbor entries"),
        cmd((L("show"), L("arp")), lambda s, p: s.do_show_neighbors(p), everything,
            "show neighbor entries (ARP)", dialects=cisco_frr),
        cmd((L("show"), L("ip"), L("neighbors")),
            lambda s, p: s.do_show_neighbors(p), everything,
            "show neighbor entries", dialects=cisco_frr),
        cmd((L("show"), L("ipv6"), L("neighbors")),
            lambda s, p: s.do_show_neighbors(p), everything,
            "show neighbor entries", dialects=cisco_frr),
        cmd((L("show"), L("access-lists")), lambda s, p: s.do_show_acls(p), everything,
            "show ACLs/firewall", dialects=cisco_frr),
        cmd((L("show"), L("ip"), L("access-lists")), lambda s, p: s.do_show_acls(p),
            everything, "show ACLs/firewall", dialects=cisco_frr),
        cmd((L("show"), L("firewall")), lambda s, p: s.do_show_acls(p), everything,
            "show ACLs/firewall (Junos style)", dialects=junos),
        cmd((L("show"), L("candidate-config")), lambda s, p: s.do_show_candidate(p),
            everything, "show the local candidate changes"),
        cmd((L("show"), L("instances")), lambda s, p: s.do_show_instances(p), everything,
            "discover Stelleri instances with LLDP"),
        cmd((L("show"), L("subscriptions")), lambda s, p: s.do_show_subscriptions(p),
            everything, "show active subscribed-notifications subscriptions"),
        cmd((L("show"), L("protocols"), L("lldp")),
            lambda s, p: s.do_show_protocols_lldp(p), everything,
            "show LLDP operational state", dialects=junos),
        cmd((L("show"), L("lldp")), lambda s, p: s.do_show_protocols_lldp(p),
            everything, "show LLDP operational state"),
        cmd((L("show"), L("lldp"), L("neighbors")),
            lambda s, p: s.do_show_lldp_neighbors(p), everything,
            "show LLDP neighbors"),
        cmd((L("commit"),), lambda s, p: s.do_commit(p), config,
            "apply the candidate configuration"),
        cmd((L("rollback"),), lambda s, p: s.do_rollback(p), config,
            "discard the candidate configuration"),
    ]
    return commands
