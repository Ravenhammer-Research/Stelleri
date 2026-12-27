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
  interfaces interface <name> wireless country|roaming|power-save|
      background-scan
  interfaces interface <name> wireless network <ssid> security|
      passphrase|enabled|priority|hidden|bssid|eap-method|identity|
      anonymous-identity|password|phase2|ca-certificate|
      client-certificate|private-key|private-key-passphrase|
      domain-suffix-match|management-frame-protection
  interfaces interface <name> wireless network <ssid>  (delete network)
  interfaces interface <name> wireless                 (delete wireless)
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
  system <leaf> / system ntp-server|dns-server <name> <leaf> /
      system dns-search <domain>
  nacm <leaf> / nacm group <name> user <user> /
      nacm rule-list <name> [group <group>] /
      nacm rule-list <name> rule <rule> <leaf>
  ipfw nat44|pipe|queue <number> <leaf>
  acl-attachment <interface> ingress|egress <acl>
  yang <absolute-yang-path>   (any configurable leaf of any module,
      e.g. ietf-netconf-server/SCTP endpoints, keystore/truststore;
      value None deletes)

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
            value = "" if operation.value is None else \
                f" {display_value(operation)}"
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

CLONE_TYPES = {"vlan", "bridge", "lagg", "epair", "tap", "tun", "gif", "gre",
               "vxlan", "wlan"}
INTERFACE_TABLE_TYPES = ("ethernet", "wireless", "loopback", "vlan", "bridge",
                         "lagg", "tunnel")
DATASTORES = ("running", "candidate", "startup", "operational")
ROOT_TYPES = {"fib-root", "vrf-root", "vsi-root", "vv-root"}
SPECIAL_NEXT_HOPS = {"blackhole", "unreachable", "prohibit"}
WIRELESS_SECURITY = {"OPEN", "WPA2_PERSONAL", "WPA3_SAE",
                     "WPA3_2_SAE_TRANSITION", "WPA2_ENTERPRISE",
                     "WPA3_ENTERPRISE", "ENHANCED_OPEN"}
WIRELESS_EAP_METHODS = {"PEAP", "TTLS", "TLS", "PWD"}
WIRELESS_NETWORK_LEAVES = {
    "security", "passphrase", "enabled", "priority", "hidden", "bssid",
    "eap-method", "identity", "anonymous-identity", "password", "phase2",
    "ca-certificate", "client-certificate", "private-key",
    "private-key-passphrase", "domain-suffix-match",
    "management-frame-protection",
}
WIRELESS_INTERFACE_LEAVES = {"country", "roaming", "power-save",
                            "background-scan"}
SECRET_LEAVES = {"passphrase", "password", "private-key-passphrase"}


def display_value(operation: ConfigOperation) -> str:
    """Candidate value for display; secrets are never echoed."""
    if operation.value is None:
        return ""
    if operation.path and operation.path[-1] in SECRET_LEAVES:
        return "********"
    return operation.value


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
        if leaf in ("enabled", "managed", "link-up-down-trap-enable",
                      "ipv4-enabled", "ipv4-forwarding", "ipv6-enabled",
                      "ipv6-forwarding", "autoconf-create-global-addresses",
                      "logging"):
            if value not in ("true", "false"):
                return f"{leaf} must be true or false, not '{value}'"
        elif leaf in ("ipv6-mtu", "dup-addr-detect-transmits", "dscp", "ecn",
                      "length", "ttl", "flow-label", "ihl", "offset",
                      "identification", "icmp-type", "icmp-code"):
            if not value.isdigit():
                return f"{leaf} must be a number, not '{value}'"
        elif leaf == "lagg-protocol":
            if value not in ("failover", "fec", "lacp", "loadbalance",
                             "roundrobin", "broadcast", "none"):
                return f"lagg-protocol is not a known protocol: '{value}'"
        elif leaf in ("tunnel-source", "tunnel-destination"):
            try:
                ipaddress.ip_address(value)
            except ValueError:
                return f"{leaf} must be an IP address, not '{value}'"
        elif leaf in ("source-port", "destination-port"):
            if not ((":" in value and value.rpartition(":")[2].isdigit())
                    or ("-" in value and all(
                        part.isdigit() for part in value.split("-", 1)))):
                return f"{leaf} must be lower-upper or operator:port, not '{value}'"
        elif leaf in ("enabled", "managed"):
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
    if path and path[0] == "yang":
        if len(path) != 2 or not path[1].startswith("/") or ":" not in path[1] \
                or any(c in path[1] for c in "<> \t"):
            return f"yang path must be an absolute module-qualified data path, not '{path[-1]}'"
        return None
    if path and path[0] in ("system", "nacm", "ipfw"):
        if value is not None and leaf in (
                "enabled", "iburst", "prefer", "enable-nacm", "enable-external-groups",
                "noerror") and value not in ("true", "false"):
            return f"{leaf} must be true or false, not '{value}'"
        if value is not None and leaf in (
                "read-default", "write-default", "exec-default", "action") \
                and value not in ("permit", "deny"):
            return f"{leaf} must be permit or deny, not '{value}'"
        if value is not None and leaf in (
                "timeout", "attempts", "bandwidth", "delay", "burst", "queue-slots",
                "queue-bytes", "weight", "buckets", "pipe") and not value.isdigit():
            return f"{leaf} must be a number, not '{value}'"
        if value is not None and leaf == "address":
            try:
                ipaddress.ip_address(value)
            except ValueError:
                return f"address must be an IP address, not '{value}'"
        return None
    if path and path[0] == "acl-attachment":
        if len(path) != 4 or path[2] not in ("ingress", "egress"):
            return "acl-attachment needs <interface> ingress|egress <acl>"
        return None
    if value is not None and "wireless" in path:
        if leaf == "security" and value not in WIRELESS_SECURITY:
            return (f"security must be one of "
                    f"{'/'.join(sorted(WIRELESS_SECURITY))}, not '{value}'")
        if leaf == "eap-method" and value not in WIRELESS_EAP_METHODS:
            return (f"eap-method must be one of "
                    f"{'/'.join(sorted(WIRELESS_EAP_METHODS))}, not '{value}'")
        if leaf in ("enabled", "hidden", "power-save", "background-scan") \
                and value not in ("true", "false"):
            return f"{leaf} must be true or false, not '{value}'"
        if leaf == "priority" and not (
                value.lstrip("-").isdigit() and -2147483648 <= int(value) <= 2147483647):
            return f"priority must be an integer, not '{value}'"
        if leaf == "roaming" and value not in ("auto", "manual", "device"):
            return f"roaming must be auto, manual or device, not '{value}'"
        if leaf == "country" and not (
                len(value) == 2 and value.isalpha() and value.isupper()):
            return f"country must be a 2-letter uppercase code, not '{value}'"
        if leaf == "management-frame-protection" and value not in (
                "disabled", "optional", "required"):
            return (f"management-frame-protection must be disabled, "
                    f"optional or required, not '{value}'")
        if leaf == "passphrase" and not 8 <= len(value) <= 63:
            return "passphrase must be 8..63 characters"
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
        self.confirmed_pending = False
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
                f"candidate+ {' '.join(operation.path)} = "
                f"{display_value(operation)}")
        return True

    def record_interface(self, setting: str, value: str | None) -> None:
        name = self.context.get("interface", "")
        self.record(ConfigOperation(("interfaces", "interface", name, setting), value))

    def record_lldp(self, tail: tuple[str, ...], value: str | None) -> None:
        self.record(ConfigOperation(("protocols", "lldp", *tail), value))

    def record_wireless(self, interface: str, tail: tuple[str, ...],
                        value: str | None) -> None:
        self.record(ConfigOperation(
            ("interfaces", "interface", interface, "wireless", *tail), value))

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
        if rest and rest[0] in ("hostname", "contact", "location"):
            self.record(ConfigOperation(("system", rest[0]), None))
            return True
        if len(rest) == 3 and rest[:2] == ["ntp", "server"]:
            self.record(ConfigOperation(("system", "ntp-server", rest[2]), None))
            return True
        if len(rest) == 3 and rest[:2] in (["ip", "name-server"],
                                           ["ipv6", "name-server"]):
            self.record(ConfigOperation(("system", "dns-server", rest[2]), None))
            return True
        if "interface" in self.context and len(rest) == 3 and rest[0] in (
                "ip", "ipv6") and rest[1] in ("access-group", "traffic-filter"):
            direction = "ingress" if rest[2] == "in" else "egress"
            # ACL name is not in the no-form; delete via set/delete form.
            output.print_error(
                "use 'delete firewall acl <name> attachment ingress|egress "
                "<interface>' to detach an ACL")
            return True
        if "interface" in self.context and len(rest) == 1 and rest[0] in (
                "description", "enabled", "mtu", "media", "managed",
                "network-instance", "clone-type", "parent-interface", "vlan-id",
                "link-up-down-trap-enable", "lagg-protocol", "tunnel-source",
                "tunnel-destination", "ipv4-enabled", "ipv4-forwarding",
                "ipv6-enabled", "ipv6-forwarding", "ipv6-mtu",
                "ipv4-network-instance", "ipv6-network-instance",
                "dup-addr-detect-transmits", "autoconf-create-global-addresses"):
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
                    "clone-type", "parent-interface", "vlan-id", "type",
                    "link-up-down-trap-enable", "lagg-protocol", "tunnel-source",
                    "tunnel-destination", "ipv4-enabled", "ipv4-forwarding",
                    "ipv6-enabled", "ipv6-forwarding", "ipv6-mtu",
                    "ipv4-network-instance", "ipv6-network-instance",
                    "dup-addr-detect-transmits",
                    "autoconf-create-global-addresses"):
                self.record_interface(tokens[0], tokens[1])
                return True
            if len(tokens) == 2 and tokens[0] in ("member", "member-interface",
                                                  "member-interfaces"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "member-interfaces", tokens[1]),
                    tokens[1]))
                return True
            if len(tokens) == 4 and tokens[0] in ("ip", "ipv6") and tokens[1] in (
                    "access-group", "traffic-filter") and tokens[3] in ("in", "out"):
                direction = "ingress" if tokens[3] == "in" else "egress"
                self.record(ConfigOperation(
                    ("acl-attachment", name, direction, tokens[2]), tokens[2]))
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
            if tokens[0] == "wireless":
                # wireless network <ssid> <leaf> <value...>
                # wireless <interface-leaf> <value>
                if len(tokens) >= 5 and tokens[1] == "network" \
                        and tokens[3] in WIRELESS_NETWORK_LEAVES:
                    self.record_wireless(name, ("network", tokens[2], tokens[3]),
                                         " ".join(tokens[4:]))
                    return True
                if len(tokens) == 3 and tokens[1] in WIRELESS_INTERFACE_LEAVES:
                    self.record_wireless(name, (tokens[1],), tokens[2])
                    return True
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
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
            if tokens[0] in ("hostname", "contact", "location") and len(tokens) >= 2:
                self.record(ConfigOperation(
                    ("system", tokens[0]), " ".join(tokens[1:])))
                return True
            if len(tokens) >= 3 and tokens[:2] == ["clock", "timezone-name"]:
                self.record(ConfigOperation(
                    ("system", "timezone-name"), " ".join(tokens[2:])))
                return True
            if len(tokens) >= 3 and tokens[:2] == ["ntp", "server"]:
                name = tokens[2]
                self.record(ConfigOperation(
                    ("system", "ntp-server", name, "address"), name))
                for flag in tokens[3:]:
                    if flag in ("prefer", "iburst"):
                        self.record(ConfigOperation(
                            ("system", "ntp-server", name, flag), "true"))
                    else:
                        output.print_error(f"unknown command: {' '.join(tokens)}")
                        return True
                return True
            if len(tokens) == 3 and tokens[:2] in (["ip", "name-server"],
                                                   ["ipv6", "name-server"]):
                self.record(ConfigOperation(
                    ("system", "dns-server", tokens[2], "address"), tokens[2]))
                return True
            if len(tokens) == 3 and tokens[:2] in (["ip", "domain-list"],
                                                   ["ip", "domain-search"]):
                self.record(ConfigOperation(
                    ("system", "dns-search", tokens[2]), tokens[2]))
                return True
            if tokens[0] == "nacm":
                return self.translate_set(tokens, False)
            if tokens[0] in ("ipfw", "firewall") and len(tokens) >= 3 and tokens[1] in (
                    "nat44", "dummynet"):
                return self.translate_set(tokens, False)
            if tokens[0] == "yang" and len(tokens) >= 3:
                self.record(ConfigOperation(("yang", tokens[1]),
                                            " ".join(tokens[2:])))
                return True
            if len(tokens) == 4 and tokens[0] == "network-instance" and tokens[2] in (
                    "fib", "firewall-set", "enabled", "root-type", "description"):
                self.record(ConfigOperation(
                    ("network-instance", tokens[1], tokens[2]), tokens[3]))
                return True
        return False

    def _translate_netconf_server(self, tail: list[str], delete: bool) -> bool:
        """Junos set/delete for ietf-netconf-server + stelleri-sctp-server
        + libnetconf2 unix endpoint, recorded as generic yang edits.
        Forms:
          set netconf-server idle-timeout <seconds>
          set netconf-server endpoint <name> sctp local-bind <addr> [port <n>]
          set netconf-server endpoint <name> sctp additional-local-address <addr>
          set netconf-server endpoint <name> sctp outbound-streams|inbound-streams <n>
          set netconf-server endpoint <name> sctp pam-service <name>
          set netconf-server endpoint <name> sctp server-identity <ref>
          set netconf-server endpoint <name> sctp client-authentication <ref>
          set netconf-server endpoint <name> unix socket-path|hidden-path <path>
          set netconf-server endpoint <name> unix mode|owner|group <value>
          set netconf-server endpoint <name> unix user-mapping <system-user> <netconf-user>
          delete netconf-server endpoint <name>
        Certificate/key material itself goes through the keystore /
        truststore yang paths (set yang /ietf-keystore:... <value>).
        """
        base = "/ietf-netconf-server:netconf-server/listen"

        def rec_yang(path: str, value: str = "") -> bool:
            self.record(ConfigOperation(("yang", path), None if delete else value))
            return True

        if len(tail) in (1, 2) and tail[0] == "idle-timeout":
            return rec_yang(f"{base}/idle-timeout", tail[1] if len(tail) == 2 else "")
        if len(tail) >= 2 and tail[0] == "endpoint":
            name = tail[1]
            endpoint = f"{base}/endpoints/endpoint[name='{name}']"
            if len(tail) == 2:
                return rec_yang(endpoint) if delete else False
            rest = tail[2:]
            if rest and rest[0] == "sctp":
                sctp = f"{endpoint}/stelleri-sctp-server:sctp"
                params = f"{sctp}/sctp-server-parameters"
                if len(rest) in (3, 5) and rest[1] == "local-bind":
                    bind = f"{params}/local-bind[local-address='{rest[2]}']"
                    if not rec_yang(f"{bind}/local-address", rest[2]):
                        return False
                    if len(rest) == 5 and rest[3] == "port":
                        return rec_yang(f"{bind}/local-port", rest[4])
                    return len(rest) == 3
                if len(rest) == 3 and rest[1] == "additional-local-address":
                    # Needs the primary bind address in the key; the
                    # generic yang form covers multihoming binds.
                    output.print_error(
                        "additional-local-address needs its local-bind key; use "
                        "set yang <path> <address> for that leaf")
                    return True
                if len(rest) in (2, 3) and rest[1] in (
                        "outbound-streams", "inbound-streams"):
                    return rec_yang(f"{params}/{rest[1]}",
                                    rest[2] if len(rest) == 3 else "")
                if len(rest) in (2, 3) and rest[1] == "pam-service":
                    return rec_yang(f"{sctp}/pam-service",
                                    rest[2] if len(rest) == 3 else "")
                if len(rest) == 3 and rest[1] in ("server-identity",
                                                  "client-authentication"):
                    leaf = ("server-identity/certificate/central-keystore-reference"
                            "/asymmetric-key" if rest[1] == "server-identity"
                            else "client-authentication/ca-certs"
                            "/central-truststore-reference")
                    return rec_yang(
                        f"{sctp}/tls-server-parameters/{leaf}", rest[2])
                if len(rest) >= 4 and rest[1] == "cert-to-name":
                    # cert-to-name <id> fingerprint|map-type|name <value>
                    entry = (f"{sctp}/netconf-server-parameters"
                             f"/client-identity-mappings"
                             f"/ietf-x509-cert-to-name:cert-to-name[id='{rest[2]}']")
                    if len(rest) in (4, 5) and rest[3] in (
                            "fingerprint", "map-type", "name"):
                        return rec_yang(f"{entry}/{rest[3]}",
                                        rest[4] if len(rest) == 5 else "")
                return False
            if rest and rest[0] == "unix":
                unix = f"{endpoint}/libnetconf2-netconf-server:unix"
                if len(rest) in (2, 3) and rest[1] in ("socket-path", "hidden-path"):
                    return rec_yang(f"{unix}/{rest[1]}",
                                    rest[2] if len(rest) == 3 else "")
                if len(rest) in (2, 3) and rest[1] in ("mode", "owner", "group"):
                    return rec_yang(f"{unix}/socket-permissions/{rest[1]}",
                                    rest[2] if len(rest) == 3 else "")
                if len(rest) == 4 and rest[1] == "user-mapping":
                    mapping = (f"{unix}/client-authentication"
                               f"/user-mapping[system-user='{rest[2]}']")
                    if not rec_yang(f"{mapping}/system-user", rest[2]):
                        return False
                    return rec_yang(f"{mapping}/netconf-user", rest[3])
                return False
        return False

    def translate_set(self, rest: list[str], delete: bool) -> bool:
        """Maps a Junos `set`/`delete` line onto a candidate operation.
        True when the line was recognized (validation errors are printed
        by record())."""

        def rec(path: tuple[str, ...], value: str = "") -> bool:
            self.record(ConfigOperation(path, None if delete else value))
            return True

        if rest and rest[0] == "yang" and len(rest) >= 2:
            # set yang /module:path <value...> / delete yang /module:path
            if delete:
                return rec(("yang", rest[1])) if len(rest) == 2 else False
            if len(rest) >= 3:
                return rec(("yang", rest[1]), " ".join(rest[2:]))
            return rec(("yang", rest[1]), "")  # create container/empty leaf

        if rest and rest[0] == "system":
            tail = rest[1:]
            base = ("system",)
            scalars = {"host-name": "hostname", "hostname": "hostname",
                       "contact": "contact", "location": "location",
                       "time-zone": "timezone-name", "timezone-name": "timezone-name",
                       "timezone-utc-offset": "timezone-utc-offset"}
            if tail and tail[0] in scalars and (len(tail) >= 2 or delete):
                return rec(base + (scalars[tail[0]],), " ".join(tail[1:]))
            if tail[:1] == ["ntp"] and len(tail) >= 2:
                if tail[1] == "enabled" and len(tail) in (2, 3):
                    return rec(base + ("ntp-enabled",), tail[2] if len(tail) == 3 else "")
                if tail[1] == "server" and len(tail) >= 3:
                    name = tail[2]
                    if len(tail) == 3:
                        return rec(base + ("ntp-server", name)) if delete else \
                            rec(base + ("ntp-server", name, "address"), name)
                    if len(tail) in (4, 5) and tail[3] in (
                            "address", "association-type", "iburst", "prefer"):
                        return rec(base + ("ntp-server", name, tail[3]),
                                   tail[4] if len(tail) == 5 else "")
                return False
            if tail and tail[0] in ("name-server", "dns-server") and len(tail) >= 2:
                name = tail[1]
                if len(tail) == 2:
                    return rec(base + ("dns-server", name)) if delete else \
                        rec(base + ("dns-server", name, "address"), name)
                if len(tail) in (3, 4) and tail[2] == "address":
                    return rec(base + ("dns-server", name, "address"),
                               tail[3] if len(tail) == 4 else "")
                return False
            if tail and tail[0] in ("domain-search", "dns-search") and len(tail) == 2:
                return rec(base + ("dns-search", tail[1]), tail[1])
            if tail[:1] == ["dns"] and len(tail) in (2, 3) and tail[1] in (
                    "timeout", "attempts"):
                return rec(base + (f"dns-{tail[1]}",), tail[2] if len(tail) == 3 else "")
            return False

        if rest and rest[0] == "nacm":
            tail = rest[1:]
            base = ("nacm",)
            if tail and tail[0] in ("enable-nacm", "read-default", "write-default",
                                    "exec-default", "enable-external-groups") \
                    and len(tail) in (1, 2):
                return rec(base + (tail[0],), tail[1] if len(tail) == 2 else "")
            if len(tail) >= 2 and tail[0] == "group":
                if len(tail) == 2:
                    return rec(base + ("group", tail[1])) if delete else False
                if len(tail) == 4 and tail[2] == "user":
                    return rec(base + ("group", tail[1], "user", tail[3]), tail[3])
                return False
            if len(tail) >= 2 and tail[0] == "rule-list":
                name = tail[1]
                if len(tail) == 2:
                    return rec(base + ("rule-list", name)) if delete else False
                if len(tail) == 4 and tail[2] == "group":
                    return rec(base + ("rule-list", name, "group", tail[3]), tail[3])
                if len(tail) >= 4 and tail[2] == "rule":
                    rule = tail[3]
                    if len(tail) == 4:
                        return rec(base + ("rule-list", name, "rule", rule)) \
                            if delete else False
                    if len(tail) >= 5 and tail[4] in (
                            "module-name", "rpc-name", "notification-name", "path",
                            "access-operations", "action", "comment"):
                        return rec(base + ("rule-list", name, "rule", rule, tail[4]),
                                   " ".join(tail[5:]))
                return False
            return False

        if rest[:2] in (["firewall", "nat44"], ["firewall", "dummynet"],
                        ["ipfw", "nat44"], ["ipfw", "dummynet"]):
            kind = rest[1]
            tail = rest[2:]
            if kind == "nat44" and len(tail) >= 2 and tail[0] == "instance":
                number = tail[1]
                if len(tail) == 2:
                    return rec(("ipfw", "nat44", number)) if delete else False
                if len(tail) in (3, 4) and tail[2] in ("address", "interface"):
                    return rec(("ipfw", "nat44", number, tail[2]),
                               tail[3] if len(tail) == 4 else "")
                return False
            if kind == "dummynet" and len(tail) >= 2 and tail[0] in ("pipe", "queue"):
                number = tail[1]
                leaves = ("bandwidth", "delay", "burst", "queue-slots", "queue-bytes",
                          "packet-loss-rate", "noerror") if tail[0] == "pipe" else \
                    ("pipe", "weight", "queue-slots", "queue-bytes", "buckets")
                if len(tail) == 2:
                    return rec(("ipfw", tail[0], number)) if delete else False
                if len(tail) in (3, 4) and tail[2] in leaves:
                    return rec(("ipfw", tail[0], number, tail[2]),
                               tail[3] if len(tail) == 4 else "")
                return False
            return False

        if rest and rest[0] == "netconf-server":
            return self._translate_netconf_server(rest[1:], delete)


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
            if tail and tail[0] in ("chassis-id", "chassis-id-type",
                                    "management-interface") and (len(tail) >= 2 or delete):
                return rec(base + (tail[0],), " ".join(tail[1:]))
            if len(tail) == 2 and tail[0] == "suppress-tlv-advertisement":
                return rec(base + ("suppress-tlv-advertisement", tail[1]), tail[1])
            if len(tail) >= 3 and tail[0] == "custom-tlv":
                # custom-tlv <name> type|oui|oui-subtype|value <value>
                if len(tail) == 3:
                    return rec(base + ("custom-tlv", tail[1])) if delete else False
                if len(tail) >= 4 and tail[2] in ("type", "oui", "oui-subtype", "value"):
                    return rec(base + ("custom-tlv", tail[1], tail[2]),
                               " ".join(tail[3:]))
                return False
            if len(tail) in (3, 4) and tail[0] == "interface" and tail[2] == "enabled":
                return rec(base + ("interface", tail[1], "enabled"),
                           tail[3] if len(tail) == 4 else "")
            if len(tail) >= 4 and tail[0] == "interface" and tail[2] in (
                    "port-description", "custom-tlv-names"):
                if tail[2] == "custom-tlv-names" and len(tail) == 4:
                    return rec(base + ("interface", tail[1], "custom-tlv-names", tail[3]),
                               tail[3])
                return rec(base + ("interface", tail[1], tail[2]), " ".join(tail[3:]))
            return False

        if rest[:2] == ["interfaces", "interface"] and len(rest) >= 3:
            name = rest[2]
            base = ("interfaces", "interface", name)
            if len(rest) == 3:
                return rec(base) if delete else False
            setting, values = rest[3], rest[4:]
            if setting == "wireless":
                # set interfaces interface <name> wireless network
                #     <ssid> <leaf> <value...>
                # set interfaces interface <name> wireless <leaf> <value>
                # delete ... wireless [network <ssid>]
                if not values:
                    return rec(base + ("wireless",)) if delete else False
                if values[0] == "network":
                    if len(values) == 2:
                        return rec(base + ("wireless", "network", values[1])) \
                            if delete else False
                    if len(values) >= 4 and values[2] in WIRELESS_NETWORK_LEAVES:
                        return rec(base + ("wireless", "network", values[1],
                                           values[2]),
                                   " ".join(values[3:]))
                    if delete and len(values) == 3 \
                            and values[2] in WIRELESS_NETWORK_LEAVES:
                        return rec(base + ("wireless", "network", values[1],
                                           values[2]))
                    return False
                if values[0] in WIRELESS_INTERFACE_LEAVES and (
                        len(values) == 2 or (delete and len(values) == 1)):
                    return rec(base + ("wireless", values[0]),
                               values[1] if len(values) == 2 else "")
                return False
            if setting == "description" and (values or delete):
                return rec(base + ("description",), " ".join(values))
            if setting in ("enabled", "mtu", "media", "managed", "network-instance",
                           "clone-type", "parent-interface", "vlan-id", "type",
                           "link-up-down-trap-enable", "lagg-protocol",
                           "tunnel-source", "tunnel-destination", "ipv4-enabled",
                           "ipv4-forwarding", "ipv6-enabled", "ipv6-forwarding",
                           "ipv6-mtu", "ipv4-network-instance",
                           "ipv6-network-instance", "dup-addr-detect-transmits",
                           "autoconf-create-global-addresses") \
                    and (len(values) == 1 or (delete and not values)):
                return rec(base + (setting,), values[0] if values else "")
            if setting in ("capabilities", "media-options", "member-interfaces") \
                    and len(values) == 1:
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
            if len(rest) >= 5 and rest[3] == "description":
                return rec(base + ("description",), " ".join(rest[4:]))
            if len(rest) == 5 and rest[3] in (
                    "fib", "firewall-set", "enabled", "root-type"):
                return rec(base + (rest[3],), rest[4])
            if delete and len(rest) == 4 and rest[3] in (
                    "fib", "firewall-set", "enabled", "description"):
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
            if len(rest) == 6 and rest[3] == "attachment" and rest[4] in (
                    "ingress", "egress"):
                return rec(("acl-attachment", rest[5], rest[4], name), name)
            if len(rest) >= 5 and rest[3] == "ace":
                ace_base = base + ("ace", rest[4])
                if len(rest) == 5:
                    return rec(ace_base) if delete else False
                if len(rest) == 7 and rest[5] in (
                        "family", "protocol", "source", "destination", "forwarding",
                        "nat-instance", "pipe", "queue", "logging",
                        "ingress-interface", "egress-interface", "dscp", "ecn",
                        "length", "ttl", "flow-label", "ihl", "ipv4-flags",
                        "offset", "identification", "l4", "source-port",
                        "destination-port", "icmp-type", "icmp-code",
                        "icmp-rest-of-header", "tcp-sequence-number",
                        "tcp-acknowledgement-number", "tcp-data-offset",
                        "tcp-reserved", "tcp-flags", "tcp-window-size",
                        "tcp-urgent-pointer", "tcp-options", "udp-length"):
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
                output.print_error(
                    f"interface '{name}' not found (and '{name}' is not an "
                    f"interface type; supported types: "
                    f"{'/'.join(INTERFACE_TABLE_TYPES)})")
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

    def do_show_wireless(self, params: dict[str, str]) -> None:
        states = self.client.wireless_states()
        if not states:
            output.print_line(
                "(no wireless interfaces in the operational data)")
            return
        rows = []
        for state in states:
            rows.append([
                state["interface"],
                state["parent_device"] or "-",
                state["client_state"] or state["wpa_state"] or "-",
                state["ssid"] or "-",
                state["bssid"] or "-",
                str(state["channel"]) if state["channel"] else "-",
                f"{state['frequency']} MHz" if state["frequency"] else "-",
                "-" if state["signal_db"] is None
                else f"{state['signal_db']} dBm",
                state["key_management"] or "-",
                "yes" if state["wpa_supplicant_available"] else "no",
            ])
        output.print_table("Wireless interfaces",
            ["interface", "parent", "state", "ssid", "bssid", "channel",
             "frequency", "signal", "key-mgmt", "wpa_supplicant"], rows)
        networks = []
        try:
            networks = self.client.wireless_networks()
        except ClientError:
            pass
        if networks:
            rows = [[n["interface"], n["ssid"], n["security"],
                     "true" if n["enabled"] else "false",
                     str(n["priority"]),
                     n["eap_method"] or "-",
                     n["identity"] or "-"] for n in networks]
            output.print_table("Configured wireless networks",
                ["interface", "ssid", "security", "enabled", "priority",
                 "eap", "identity"], rows)

    def do_show_wireless_scan(self, params: dict[str, str]) -> None:
        states = self.client.wireless_states()
        rows = []
        for state in states:
            for scan in state.get("scan_results") or []:
                rows.append([
                    state["interface"],
                    scan["ssid"] or "(hidden)",
                    scan["bssid"],
                    str(scan["channel"]) if scan["channel"] else "-",
                    f"{scan['frequency']} MHz" if scan["frequency"] else "-",
                    "-" if scan["signal_db"] is None
                    else f"{scan['signal_db']} dBm",
                    scan["security"] or "-",
                    ",".join(scan["key_management"]) or "-",
                ])
        if not rows:
            output.print_line(
                "(no scan results in the operational data; results are "
                "the kernel/wpa_supplicant scan cache, refreshed when "
                "wpa_supplicant scans or wireless config is applied)")
            return
        output.print_table("Wireless scan results",
            ["interface", "ssid", "bssid", "channel", "frequency",
             "signal", "security", "akm"], rows)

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

    # -- datastore / NETCONF operation handlers ---------------------------
    def _print_entries(self, entries, empty="(no data)") -> None:
        if not entries:
            output.print_line(empty)
            return
        for path, value in entries:
            output.print_line(f"{path} = {value}")

    def do_show_datastore(self, params: dict[str, str]) -> None:
        datastore = params["datastore"]
        if datastore not in DATASTORES:
            output.print_error(
                f"datastore must be one of {'/'.join(DATASTORES)}, not '{datastore}'")
            return
        xpath = params.get("xpath")
        if xpath:
            entries = self.client.get_data(datastore, xpath_filter=xpath)
        elif datastore == "operational":
            entries = self.client.get_data(datastore)
        else:
            entries = self.client.get_config(datastore)
        self._print_entries(entries, f"(empty {datastore} datastore)")

    def do_show_get(self, params: dict[str, str]) -> None:
        self._print_entries(self.client.get(), "(empty operational view)")

    def do_show_area(self, params: dict[str, str]) -> None:
        """show system|nacm|ipfw|netconf-server: running leaves of
        that subtree, straight from the standard operational/config
        trees (path = value)."""
        prefixes = {
            "system": "/ietf-system:system",
            "nacm": "/ietf-netconf-acm:nacm",
            "ipfw": "/stelleri-ipfw:ipfw",
            "netconf-server": "/ietf-netconf-server:netconf-server",
            "keystore": "/ietf-keystore:keystore",
            "truststore": "/ietf-truststore:truststore",
        }
        prefix = prefixes[params["area"]]
        entries = [(path, value) for path, value in self.client.running_config()
                   if path.startswith(prefix)]
        self._print_entries(entries, f"(no {params['area']} configuration)")

    def do_show_schema(self, params: dict[str, str]) -> None:
        output.print_line(self.client.get_schema(params["module"]))

    def do_lock(self, params: dict[str, str]) -> None:
        self.client.lock(params["datastore"])
        output.print_line(f"locked {params['datastore']}")

    def do_unlock(self, params: dict[str, str]) -> None:
        self.client.unlock(params["datastore"])
        output.print_line(f"unlocked {params['datastore']}")

    def do_validate(self, params: dict[str, str]) -> None:
        self.client.validate(params.get("datastore", "candidate"))
        output.print_line(f"{params.get('datastore', 'candidate')} validates")

    def do_copy_config(self, params: dict[str, str]) -> None:
        self.client.copy_config(params["source"], params["target"])
        output.print_line(f"copied {params['source']} to {params['target']}")

    def do_delete_config(self, params: dict[str, str]) -> None:
        self.client.delete_config(params.get("datastore", "startup"))
        output.print_line(f"deleted {params.get('datastore', 'startup')} configuration")

    def do_kill_session(self, params: dict[str, str]) -> None:
        if not params["session"].isdigit():
            output.print_error(f"session-id must be a number, not '{params['session']}'")
            return
        self.client.kill_session(int(params["session"]))
        output.print_line(f"killed session {params['session']}")

    def do_close_session(self, params: dict[str, str]) -> None:
        self.client.close_session()
        output.print_line("session closed (next command reconnects)")

    def do_cancel_commit(self, params: dict[str, str]) -> None:
        self.client.cancel_commit(params.get("persist_id"))
        self.confirmed_pending = False
        output.print_line("confirmed commit cancelled")

    def do_set_datetime(self, params: dict[str, str]) -> None:
        self.client.set_current_datetime(params["datetime"])
        output.print_line(f"system time set to {params['datetime']}")

    def do_system_power(self, params: dict[str, str]) -> None:
        if params["action"] == "restart":
            self.client.system_restart()
        else:
            self.client.system_shutdown()
        output.print_line(f"system {params['action']} requested")

    def do_subscription(self, params: dict[str, str]) -> None:
        action = params["action"]
        if action == "establish-stream":
            established = self.client.establish_subscription(
                stream=params.get("target", "NETCONF"),
                stream_xpath_filter=params.get("xpath"))
            output.print_line(f"subscription {established['id']} established")
        elif action in ("establish-periodic", "establish-on-change"):
            kwargs = {"datastore": params.get("target", "operational"),
                      "trigger": "periodic" if action.endswith("periodic")
                      else "on-change"}
            if params.get("xpath"):
                kwargs["datastore_xpath_filter"] = params["xpath"]
            if params.get("period"):
                kwargs["period_centiseconds"] = int(params["period"])
            established = self.client.establish_subscription(**kwargs)
            output.print_line(f"subscription {established['id']} established")
        elif action in ("delete", "kill", "resync"):
            if not params["id"].isdigit():
                output.print_error(f"subscription id must be a number, not '{params['id']}'")
                return
            method = {"delete": self.client.delete_subscription,
                      "kill": self.client.kill_subscription,
                      "resync": self.client.resync_subscription}[action]
            method(int(params["id"]))
            output.print_line(f"subscription {params['id']} {action} done")
        elif action == "modify-periodic":
            self.client.modify_subscription(
                int(params["id"]), datastore=params.get("target", "operational"),
                trigger="periodic",
                period_centiseconds=int(params["period"]) if params.get("period") else None)
            output.print_line(f"subscription {params['id']} modified")
        else:
            output.print_error(f"unknown subscription action: {action}")

    def do_show_notifications(self, params: dict[str, str]) -> None:
        timeout = int(params["timeout"]) if params.get("timeout", "").isdigit() else 0
        notification = self.client.poll_notification(timeout)
        if notification is None:
            output.print_line("(no notification)")
            return
        output.print_line(
            f"{notification['module']}:{notification['name']} "
            f"{notification['event_time']}".rstrip())
        if notification.get("subscription_id") is not None:
            output.print_line(f"  subscription-id: {notification['subscription_id']}")
        for path, value in notification.get("entries", []):
            output.print_line(f"  {path} = {value}")
        for change in notification.get("changes", []):
            output.print_line(
                f"  {change['operation']} {change['target']} (edit {change['edit_id']})")
            for path, value in change.get("entries", []):
                output.print_line(f"    {path} = {value}")

    def do_edit_data(self, params: dict[str, str]) -> None:
        """Immediate NMDA edit-data: yang edit-data <datastore> <path> <value>."""
        datastore = params["datastore"]
        if datastore not in ("candidate", "operational"):
            output.print_error(
                f"edit-data datastore must be candidate or operational, not '{datastore}'")
            return
        self.client.edit_data(datastore, [(params["path"], params["value"])])
        output.print_line(f"edit-data {datastore} {params['path']} done")

    # -- type-specific interface tables ------------------------------------
    @staticmethod
    def interface_kind(interface: dict) -> str:
        """Classify an interface for the type tables from its
        ietf-interfaces type identity, clone-type and operational
        leaves (wireless leaves may arrive under any module)."""
        type_name = interface.get("type", "").rsplit(":", 1)[-1]
        clone = interface.get("clone_type", "")
        leaf_names = {path.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
                      for path, _ in interface.get("entries", [])}
        if clone == "wlan" or "80211" in type_name or "wireless" in type_name.lower() \
                or "wlan" in type_name.lower() \
                or leaf_names & {"ssid", "bssid", "channel", "signal-strength",
                                 "radio-mode", "security-mode"}:
            return "wireless"
        if type_name == "softwareLoopback" or interface["name"].startswith("lo"):
            return "loopback"
        if type_name == "l2vlan" or clone == "vlan":
            return "vlan"
        if type_name == "bridge" or clone == "bridge":
            return "bridge"
        if type_name == "ieee8023adLag" or clone == "lagg":
            return "lagg"
        if type_name == "tunnel" or clone in ("gif", "gre", "vxlan", "tun"):
            return "tunnel"
        if type_name in ("ethernetCsmacd", "propVirtual", "epair", "tap") \
                or clone in ("epair", "tap"):
            return "ethernet"
        return friendly_type(type_name)

    @staticmethod
    def _leaf(interface: dict, *names: str) -> str:
        for path, value in interface.get("entries", []):
            leaf = path.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
            if leaf in names and value:
                return value
        return "-"

    def do_show_interfaces_type(self, params: dict[str, str]) -> None:
        kind = params["kind"]
        if kind not in INTERFACE_TABLE_TYPES:
            output.print_error(
                f"unknown interface type '{kind}' (supported: "
                f"{'/'.join(INTERFACE_TABLE_TYPES)}; "
                "'show interfaces' lists all, 'show interfaces <name>' one)")
            return
        all_interfaces = self.client.interfaces()
        wireless_states = {}
        if kind == "wireless":
            try:
                wireless_states = {state["interface"]: state
                                   for state in self.client.wireless_states()}
            except (ClientError, AttributeError):
                wireless_states = {}
        interfaces = [interface for interface in all_interfaces
                      if self.interface_kind(interface) == kind
                      or interface["name"] in wireless_states]
        if not interfaces and not wireless_states:
            output.print_line(f"(no {kind} interfaces in the operational data)")
            return

        def rate(interface):
            return f"{interface['speed'] / 1_000_000:.0f}Mb/s" \
                if interface.get("speed") else "-"

        def addresses(interface):
            return "\n".join(interface.get("addresses", [])) or "N/A"

        leaf = self._leaf
        if kind == "ethernet":
            columns = ["name", "oper", "speed", "duplex/media", "mac", "mtu",
                       "addresses", "in/out octets"]
            rows = [[i["name"], i["oper_status"] or "-", rate(i),
                     i.get("media_active") or i.get("media") or "-",
                     format_mac(i["phys_address"]),
                     leaf(i, "mtu"), addresses(i),
                     f"{i['in_octets']}/{i['out_octets']}"] for i in interfaces]
        elif kind == "wireless":
            columns = ["name", "oper", "ssid", "channel", "signal", "mode",
                       "security", "mac", "addresses"]
            rows = []
            for i in interfaces:
                state = wireless_states.get(i["name"], {})
                rows.append([
                    i["name"], i["oper_status"] or "-",
                    state.get("ssid") or leaf(i, "ssid"),
                    str(state["channel"]) if state.get("channel")
                    else leaf(i, "channel", "frequency"),
                    f"{state['signal_db']} dBm"
                    if state.get("signal_db") is not None
                    else leaf(i, "signal-db", "signal-strength", "signal", "rssi"),
                    state.get("operating_frequency")
                    or state.get("client_state")
                    or leaf(i, "operating-frequency", "radio-mode", "mode"),
                    state.get("key_management")
                    or leaf(i, "key-management", "security-mode", "security"),
                    format_mac(i["phys_address"]), addresses(i)])
            # Wireless state for an interface the general table did
            # not report still gets a row.
            known = {i["name"] for i in interfaces}
            for name, state in wireless_states.items():
                if name not in known:
                    rows.append([
                        name, "-", state.get("ssid") or "-",
                        str(state["channel"]) if state.get("channel") else "-",
                        f"{state['signal_db']} dBm"
                        if state.get("signal_db") is not None else "-",
                        state.get("operating_frequency")
                        or state.get("client_state") or "-",
                        state.get("key_management") or "-", "-", "N/A"])
        elif kind == "loopback":
            columns = ["name", "oper", "addresses", "in/out octets", "in/out pkts"]
            rows = [[i["name"], i["oper_status"] or "-", addresses(i),
                     f"{i['in_octets']}/{i['out_octets']}",
                     f"{i['in_packets']}/{i['out_packets']}"] for i in interfaces]
        elif kind == "vlan":
            columns = ["name", "oper", "parent", "tag", "mac", "addresses"]
            rows = [[i["name"], i["oper_status"] or "-",
                     i.get("parent_interface") or leaf(i, "parent-interface"),
                     str(i["vlan_id"]) if i.get("vlan_id") is not None
                     else leaf(i, "vlan-id"),
                     format_mac(i["phys_address"]), addresses(i)]
                    for i in interfaces]
        elif kind == "bridge":
            columns = ["name", "oper", "members", "mac", "addresses"]
            rows = [[i["name"], i["oper_status"] or "-",
                     ", ".join(i.get("member_interfaces", [])) or "-",
                     format_mac(i["phys_address"]), addresses(i)]
                    for i in interfaces]
        elif kind == "lagg":
            columns = ["name", "oper", "protocol", "members", "speed", "mac"]
            rows = [[i["name"], i["oper_status"] or "-",
                     i.get("lagg_protocol") or leaf(i, "lagg-protocol"),
                     ", ".join(i.get("member_interfaces", [])) or "-",
                     rate(i), format_mac(i["phys_address"])] for i in interfaces]
        else:  # tunnel
            columns = ["name", "oper", "clone-type", "source", "destination",
                       "addresses"]
            rows = [[i["name"], i["oper_status"] or "-",
                     i.get("clone_type") or "-", 
                     i.get("tunnel_source") or leaf(i, "tunnel-source"),
                     i.get("tunnel_destination") or leaf(i, "tunnel-destination"),
                     addresses(i)] for i in interfaces]
        output.print_table(f"{kind.capitalize()} interfaces", columns, rows)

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
        system_edit: dict = {"_ops": []}
        nacm_edit: dict = {"_ops": []}
        ipfw_edit: dict = {"_ops": [], "nat44": {}, "pipes": {}, "queues": {}}
        yang_edits: list = []
        yang_ops: list = []
        wireless_edits: dict[tuple[str, str], dict] = {}

        def group(label, ops, fn):
            groups.append((label, ops, fn))

        for operation in operations:
            path, value = operation.path, operation.value
            remove = value is None
            if path[:2] == ("protocols", "lldp"):
                if len(path) == 4 and path[2] == "suppress-tlv-advertisement":
                    key = "remove_suppress_tlv_advertisement" if remove else \
                        "suppress_tlv_advertisement"
                    lldp_global.setdefault(key, []).append(path[3])
                    lldp_global.setdefault("_ops", []).append(operation)
                elif len(path) in (4, 5) and path[2] == "custom-tlv":
                    tlvs = lldp_global.setdefault("_custom_tlvs", {})
                    tlv = tlvs.setdefault(path[3], {"name": path[3]})
                    if len(path) == 4:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        tlv["remove"] = True
                    else:
                        tlv[path[4].replace("-", "_")] = \
                            int(value) if path[4] in ("type", "oui-subtype") else value
                    lldp_global.setdefault("_ops", []).append(operation)
                elif len(path) == 3:
                    key = {"enabled": "enabled", "system-name": "system_name",
                           "system-description": "system_description",
                           "hello-timer": "hello_timer", "ttl": "ttl",
                           "chassis-id": "chassis_id",
                           "chassis-id-type": "chassis_id_type",
                           "management-interface": "management_interface"}.get(path[2])
                    if key is None:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    if remove:
                        lldp_global[key] = "" if key.startswith(("system", "chassis", "management")) else 0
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
                elif len(path) == 5 and path[2] == "interface" and \
                        path[4] == "port-description":
                    entry = lldp_interfaces.setdefault(path[3], {"_ops": []})
                    entry["interface_port_description"] = value or ""
                    entry["remove"] = remove
                    entry["_ops"].append(operation)
                elif len(path) == 6 and path[2] == "interface" and \
                        path[4] == "custom-tlv-names":
                    entry = lldp_interfaces.setdefault(path[3], {"_ops": []})
                    key = "remove_interface_custom_tlv_names" if remove else \
                        "interface_custom_tlv_names"
                    entry.setdefault(key, []).append(path[5])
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
                elif len(path) >= 4 and path[3] == "wireless":
                    if len(path) == 4:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        group(f"delete wireless on {name}", [operation],
                              lambda n=name: self.client.apply_wireless_edit(
                                  interface=n, remove=True))
                    elif len(path) == 5 and path[4] in WIRELESS_INTERFACE_LEAVES:
                        entry = wireless_edits.setdefault((name, ""), {"_ops": []})
                        key = {"country": "country", "roaming": "roaming",
                               "power-save": "power_save",
                               "background-scan": "background_scan"}[path[4]]
                        if remove:
                            raise ValueError(
                                f"cannot delete wireless {path[4]}; set a "
                                f"new value or delete the wireless container")
                        entry[key] = value == "true" if key in (
                            "power_save", "background_scan") else value
                        entry["_ops"].append(operation)
                    elif len(path) == 6 and path[4] == "network":
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        group(f"delete wireless network {path[5]} on {name}",
                              [operation],
                              lambda n=name, ssid=path[5]:
                                  self.client.apply_wireless_edit(
                                      interface=n, ssid=ssid, remove=True))
                    elif len(path) == 7 and path[4] == "network" \
                            and path[6] in WIRELESS_NETWORK_LEAVES:
                        if remove:
                            raise ValueError(
                                f"cannot delete wireless network leaf "
                                f"{path[6]}; set a new value or delete "
                                f"the network")
                        entry = wireless_edits.setdefault(
                            (name, path[5]), {"_ops": []})
                        key = path[6].replace("-", "_")
                        entry[key] = value == "true" if key in (
                            "enabled", "hidden") else \
                            int(value) if key == "priority" else value
                        entry["_ops"].append(operation)
                    else:
                        raise ValueError(f"cannot commit {' '.join(path)}")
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
                elif len(path) == 5 and path[3] in (
                        "capabilities", "media-options", "member-interfaces"):
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    key = {"capabilities": "capabilities",
                           "media-options": "media_options",
                           "member-interfaces": "member_interfaces"}[path[3]]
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
                           "vlan-id": "vlan_id", "type": "type",
                           "link-up-down-trap-enable": "link_up_down_trap_enable",
                           "lagg-protocol": "lagg_protocol",
                           "tunnel-source": "tunnel_source",
                           "tunnel-destination": "tunnel_destination",
                           "ipv4-enabled": "ipv4_enabled",
                           "ipv4-forwarding": "ipv4_forwarding",
                           "ipv6-enabled": "ipv6_enabled",
                           "ipv6-forwarding": "ipv6_forwarding",
                           "ipv6-mtu": "ipv6_mtu",
                           "ipv4-network-instance": "ipv4_network_instance",
                           "ipv6-network-instance": "ipv6_network_instance",
                           "dup-addr-detect-transmits": "dup_addr_detect_transmits",
                           "autoconf-create-global-addresses":
                               "autoconf_create_global_addresses"}.get(path[3])
                    if key is None:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    if remove:
                        entry.pop(key, None)
                        entry.setdefault("remove_fields", []).append(path[3])
                    else:
                        entry[key] = value == "true" if key in (
                            "enabled", "managed", "link_up_down_trap_enable",
                            "ipv4_enabled", "ipv4_forwarding", "ipv6_enabled",
                            "ipv6_forwarding",
                            "autoconf_create_global_addresses") else \
                            int(value) if key in (
                                "mtu", "vlan_id", "ipv6_mtu",
                                "dup_addr_detect_transmits") else value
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
                           "enabled": "enabled", "root-type": "root_type",
                           "description": "description"}.get(path[2])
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
                            # Extended match/action leaves ride in
                            # ace_details (see bindings).
                            detail_key = path[4].replace("-", "_")
                            ace.setdefault("_details", {})[detail_key] = \
                                value == "true" if detail_key == "logging" else \
                                int(value) if detail_key in (
                                    "dscp", "ecn", "length", "ttl", "flow_label",
                                    "ihl", "offset", "identification", "icmp_type",
                                    "icmp_code", "icmp_rest_of_header",
                                    "tcp_sequence_number",
                                    "tcp_acknowledgement_number", "tcp_data_offset",
                                    "tcp_reserved", "tcp_window_size",
                                    "tcp_urgent_pointer", "udp_length") else value
                        else:
                            ace[key] = int(value) if key in (
                                "protocol", "nat_instance", "pipe", "queue") else value
                    entry["_ops"].append(operation)
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path[0] == "yang" and len(path) == 2:
                yang_edits.append((path[1], value, "delete" if remove else "merge"))
                yang_ops.append(operation)
            elif path[0] == "acl-attachment" and len(path) == 4:
                group(f"acl attachment {path[3]} {path[2]} {path[1]}", [operation],
                      lambda o=operation: self.client.apply_acl_attachment_edit(
                          o.path[1], o.path[2], o.path[3], remove=o.value is None))
            elif path[0] == "system":
                system_edit["_ops"].append(operation)
                if len(path) == 2:
                    key = {"hostname": "hostname", "contact": "contact",
                           "location": "location", "timezone-name": "timezone_name",
                           "timezone-utc-offset": "timezone_utc_offset",
                           "ntp-enabled": "ntp_enabled",
                           "dns-timeout": "dns_timeout",
                           "dns-attempts": "dns_attempts"}.get(path[1])
                    if key is None:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    if remove:
                        system_edit.setdefault("remove_fields", []).append(path[1])
                        system_edit.pop(key, None)
                    else:
                        system_edit[key] = value == "true" if key == "ntp_enabled" else \
                            int(value) if key in ("timezone_utc_offset", "dns_timeout",
                                                  "dns_attempts") else value
                elif len(path) == 3 and path[1] == "dns-search":
                    key = "remove_dns_search" if remove else "dns_search"
                    system_edit.setdefault(key, []).append(path[2])
                elif len(path) in (3, 4) and path[1] in ("ntp-server", "dns-server"):
                    servers = system_edit.setdefault(
                        "ntp_servers" if path[1] == "ntp-server" else "dns_servers", {})
                    server = servers.setdefault(path[2], {"name": path[2]})
                    if len(path) == 3:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        server["remove"] = True
                    elif remove:
                        raise ValueError(
                            f"cannot delete {path[3]}; delete the server or set a value")
                    else:
                        server[path[3].replace("-", "_")] = \
                            value == "true" if path[3] in ("iburst", "prefer") else value
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path[0] == "nacm":
                nacm_edit["_ops"].append(operation)
                if len(path) == 2:
                    key = {"enable-nacm": "enable_nacm", "read-default": "read_default",
                           "write-default": "write_default",
                           "exec-default": "exec_default",
                           "enable-external-groups": "enable_external_groups"}.get(path[1])
                    if key is None:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    if remove:
                        nacm_edit.setdefault("remove_fields", []).append(path[1])
                        nacm_edit.pop(key, None)
                    else:
                        nacm_edit[key] = value == "true" if key in (
                            "enable_nacm", "enable_external_groups") else value
                elif len(path) in (3, 5) and path[1] == "group":
                    groups = nacm_edit.setdefault("groups", {})
                    entry = groups.setdefault(path[2], {"name": path[2]})
                    if len(path) == 3:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        entry["remove"] = True
                    else:
                        key = "remove_user_names" if remove else "user_names"
                        entry.setdefault(key, []).append(path[4])
                elif len(path) >= 3 and path[1] == "rule-list":
                    lists = nacm_edit.setdefault("rule_lists", {})
                    entry = lists.setdefault(path[2], {"name": path[2]})
                    if len(path) == 3:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        entry["remove"] = True
                    elif len(path) == 5 and path[3] == "group":
                        key = "remove_groups" if remove else "groups"
                        entry.setdefault(key, []).append(path[4])
                    elif len(path) in (5, 6) and path[3] == "rule":
                        rules = entry.setdefault("rules", {})
                        rule = rules.setdefault(path[4], {"name": path[4]})
                        if len(path) == 5:
                            if not remove:
                                raise ValueError(f"cannot commit {' '.join(path)}")
                            rule["remove"] = True
                        elif remove:
                            raise ValueError(
                                f"cannot delete rule {path[5]}; delete the rule "
                                "or set a value")
                        else:
                            rule[path[5].replace("-", "_")] = value
                    else:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path[0] == "ipfw" and len(path) in (3, 4):
                ipfw_edit["_ops"].append(operation)
                kind, number = path[1], path[2]
                if not number.isdigit():
                    raise ValueError(f"ipfw {kind} number must be numeric: {number}")
                bucket = {"nat44": "nat44", "pipe": "pipes", "queue": "queues"}.get(kind)
                if bucket is None:
                    raise ValueError(f"cannot commit {' '.join(path)}")
                key_name = "instance" if kind == "nat44" else kind
                entry = ipfw_edit[bucket].setdefault(
                    number, {key_name: int(number)})
                if len(path) == 3:
                    if not remove:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    entry["remove"] = True
                elif remove:
                    entry.setdefault("remove_fields", []).append(path[3])
                else:
                    entry[path[3].replace("-", "_")] = \
                        value == "true" if path[3] == "noerror" else \
                        int(value) if path[3] in (
                            "bandwidth", "delay", "burst", "queue-slots",
                            "queue-bytes", "weight", "buckets", "pipe") else value
            else:
                raise ValueError(f"cannot commit {' '.join(path)}")

        # Grouped edits run after single-operation groups in first-seen
        # order of their entity; each group is one candidate+commit on
        # the server, so a failure mid-commit is reported by group.
        for name, entry in interface_edits.items():
            ops = entry.pop("_ops")
            group(f"interface {name}", ops,
                  lambda n=name, e=dict(entry): self.client.apply_interface_edit(n, **e))
        for (name, ssid), entry in wireless_edits.items():
            ops = entry.pop("_ops")
            if ssid and "security" not in entry:
                # Editing one leaf of an existing network: the client
                # edit sets ssid+security together, so carry the
                # configured security over (read before applying).
                existing = []
                if hasattr(self.client, "wireless_networks"):
                    try:
                        existing = self.client.wireless_networks()
                    except ClientError:
                        existing = []
                match = [n for n in existing
                         if n.get("interface") == name
                         and n.get("ssid") == ssid]
                if not match:
                    raise ValueError(
                        f"wireless network {ssid} on {name} is not "
                        f"configured; set its security first")
                entry["security"] = match[0]["security"]
            kwargs = {"interface": name, **entry}
            if ssid:
                kwargs["ssid"] = ssid
            group(f"wireless {name}" + (f" network {ssid}" if ssid else ""),
                  ops,
                  lambda k=dict(kwargs): self.client.apply_wireless_edit(**k))
        if lldp_global:
            if "_custom_tlvs" in lldp_global:
                lldp_global["custom_tlvs"] = list(
                    lldp_global.pop("_custom_tlvs").values())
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
            details = [{"name": ace_name, **ace["_details"]}
                       for ace_name, ace in aces.items() if ace.get("_details")]
            if details:
                entry["ace_details"] = details
            group(f"acl {name}", ops,
                  lambda n=name, e=dict(entry), a=ace_tuples:
                  self.client.apply_acl_edit(n, aces=a, **e))
        if system_edit["_ops"]:
            ops = system_edit.pop("_ops")
            for key in ("ntp_servers", "dns_servers"):
                if key in system_edit:
                    system_edit[key] = list(system_edit[key].values())
            group("system", ops,
                  lambda e=dict(system_edit): self.client.apply_system_edit(**e))
        if nacm_edit["_ops"]:
            ops = nacm_edit.pop("_ops")
            if "groups" in nacm_edit:
                nacm_edit["groups"] = list(nacm_edit["groups"].values())
            if "rule_lists" in nacm_edit:
                for entry in nacm_edit["rule_lists"].values():
                    if "rules" in entry:
                        entry["rules"] = list(entry["rules"].values())
                nacm_edit["rule_lists"] = list(nacm_edit["rule_lists"].values())
            group("nacm", ops,
                  lambda e=dict(nacm_edit): self.client.apply_nacm_edit(**e))
        if ipfw_edit["_ops"]:
            ops = ipfw_edit.pop("_ops")
            for key in ("nat44", "pipes", "queues"):
                ipfw_edit[key] = list(ipfw_edit[key].values())
            group("ipfw", ops,
                  lambda e=dict(ipfw_edit): self.client.apply_ipfw_edit(**e))
        if yang_edits:
            group("yang", yang_ops,
                  lambda e=list(yang_edits): self.client.apply_leaf_edits(e))
        # Apply groups in the order their first operation was recorded.
        order = {id(operation): index for index, operation in enumerate(operations)}
        groups.sort(key=lambda group: min(
            (order[id(operation)] for operation in group[1]),
            default=len(operations)))
        return groups

    def _apply_groups_edit_only(self, groups) -> str | None:
        """Apply planned groups to the server candidate without
        committing (confirmed-commit / commit check). Returns the
        failing group label, or None. The caller discards the
        candidate on failure."""
        real_client = self.client

        class EditOnly:
            def __getattr__(self, name):
                target = getattr(real_client, name)
                if name.startswith("apply_"):
                    return lambda *args, **kwargs: target(
                        *args, **{**kwargs, "commit": False})
                return target

        self.client = EditOnly()
        try:
            for label, _ops, apply_group in groups:
                try:
                    apply_group()
                except ClientError as error:
                    output.print_error(f"commit failed at {label}: {error}")
                    return label
            return None
        finally:
            self.client = real_client

    def do_commit(self, params: dict[str, str]) -> None:
        if params.get("persist_id"):
            # Confirm a pending confirmed commit (Junos: commit
            # persist-id <id>); no candidate operations involved.
            self.client.commit(persist_id=params["persist_id"])
            output.print_line("confirmed commit complete")
            return
        if not self.session.operations:
            if self.confirmed_pending and not params.get("check") \
                    and not params.get("confirmed"):
                self.client.commit()
                self.confirmed_pending = False
                output.print_line("confirmed commit complete")
                return
            output.print_line("nothing to commit")
            return
        if params.get("check") or params.get("confirmed"):
            try:
                groups = self._plan_commit(list(self.session.operations))
            except ValueError as error:
                output.print_error(f"commit rejected: {error}")
                output.print_error("nothing was applied; candidate kept")
                return
            failed = self._apply_groups_edit_only(groups)
            if failed is not None:
                try:
                    self.client.discard()
                except ClientError:
                    pass
                output.print_error("candidate kept")
                return
            if params.get("check"):
                try:
                    self.client.validate("candidate")
                    output.print_line("commit check ok (candidate validates; "
                                      "nothing committed)")
                finally:
                    try:
                        self.client.discard()
                    except ClientError:
                        pass
                return
            timeout = params.get("timeout")
            self.client.commit(
                confirmed=True,
                confirm_timeout=int(timeout) if timeout else None,
                persist=params.get("persist"))
            self.session.clear()
            self.confirmed_pending = True
            output.print_line(
                "confirmed commit started"
                + (f" (timeout {timeout}s" if timeout else " (default timeout")
                + (f", persist {params['persist']}" if params.get("persist") else "")
                + "); 'commit' confirms, 'cancel-commit' rolls back")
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

    def datastores(prefix: str) -> list[str]:
        return [value for value in DATASTORES if value.startswith(prefix)]

    def kinds(prefix: str) -> list[str]:
        return [value for value in INTERFACE_TABLE_TYPES if value.startswith(prefix)]

    return {"interface": interfaces, "state": states,
            "dialect": dialects, "instance": instances,
            "datastore": datastores, "source": datastores,
            "target": datastores, "kind": kinds}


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
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("security"), P("security")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "security"),
                p["security"]), config,
            "set a wireless network security mode",
            "wireless interface wlan0 network Home security WPA2_PERSONAL"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("passphrase"), P("text")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "passphrase"),
                p["text"]), config,
            "set a wireless network passphrase",
            "wireless interface wlan0 network Home passphrase secret123"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("enabled"), P("state")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "enabled"),
                p["state"]), config,
            "enable or disable a wireless network",
            "wireless interface wlan0 network Home enabled true"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("priority"), P("number")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "priority"),
                p["number"]), config,
            "set a wireless network priority (higher wins)",
            "wireless interface wlan0 network Home priority 10"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("eap-method"), P("method")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "eap-method"),
                p["method"]), config,
            "set the EAP method of an enterprise network",
            "wireless interface wlan0 network Corp eap-method PEAP"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("identity"), P("text")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "identity"),
                p["text"]), config,
            "set the EAP identity of an enterprise network",
            "wireless interface wlan0 network Corp identity user@example.com"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("password"), P("text")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "password"),
                p["text"]), config,
            "set the EAP password of an enterprise network",
            "wireless interface wlan0 network Corp password secret"),
        cmd((L("wireless"), L("interface"), P("interface"), L("country"),
             P("code")),
            lambda s, p: s.record_wireless(
                p["interface"], ("country",), p["code"]), config,
            "set the wireless regulatory country code",
            "wireless interface wlan0 country US"),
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
        (("system", "host-name"), "text"),
        (("system", "contact"), "text"),
        (("system", "location"), "text"),
        (("system", "time-zone"), "text"),
        (("nacm", "enable-nacm"), "state"),
        (("nacm", "read-default"), "action"),
        (("nacm", "write-default"), "action"),
        (("nacm", "exec-default"), "action"),
        (("netconf-server", "idle-timeout"), "seconds"),
        (("yang",), "path"),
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
        cmd((L("show"), L("wireless")), lambda s, p: s.do_show_wireless(p),
            everything, "show wireless association state and networks"),
        cmd((L("show"), L("wireless"), L("scan")),
            lambda s, p: s.do_show_wireless_scan(p), everything,
            "show wireless scan results (cached)"),
    ]
    # Type-specific interface tables sit in the same family as the
    # general and single-interface forms; the literals precede the
    # <interface> parameter form so `show interfaces ethernet` is
    # the table, not an interface named "ethernet".
    for kind in INTERFACE_TABLE_TYPES:
        commands.insert(
            next(index for index, command in enumerate(commands)
                 if len(command.words) == 3
                 and command.words[0].literal == "show"
                 and command.words[1].literal == "interfaces"),
            cmd((L("show"), L("interfaces"), L(kind)),
                lambda s, p, k=kind: s.do_show_interfaces_type({"kind": k}),
                everything, f"show {kind} interfaces (type table)"))
    commands += [
        cmd((L("show"), L("datastore"), P("datastore")),
            lambda s, p: s.do_show_datastore(p), everything,
            "show a datastore (running/candidate/startup/operational)",
            "show datastore candidate"),
        cmd((L("show"), L("datastore"), P("datastore"), P("xpath")),
            lambda s, p: s.do_show_datastore(p), everything,
            "show a datastore subtree by XPath (get-data filter)"),
        cmd((L("show"), L("configuration"), P("datastore")),
            lambda s, p: s.do_show_datastore(p), everything,
            "show a datastore (Junos style)", dialects=junos),
        cmd((L("show"), L("running-config"), P("datastore")),
            lambda s, p: s.do_show_datastore(p), everything,
            "show a datastore (IOS style)", dialects=cisco_frr),
        cmd((L("show"), L("get")), lambda s, p: s.do_show_get(p), everything,
            "show the merged operational view (<get>)"),
        cmd((L("show"), L("system")),
            lambda s, p: s.do_show_area({"area": "system"}), everything,
            "show ietf-system configuration"),
        cmd((L("show"), L("nacm")),
            lambda s, p: s.do_show_area({"area": "nacm"}), everything,
            "show NACM configuration"),
        cmd((L("show"), L("ipfw")),
            lambda s, p: s.do_show_area({"area": "ipfw"}), everything,
            "show ipfw NAT44/dummynet configuration"),
        cmd((L("show"), L("firewall"), L("nat44")),
            lambda s, p: s.do_show_area({"area": "ipfw"}), everything,
            "show NAT44/dummynet configuration (Junos style)", dialects=junos),
        cmd((L("show"), L("ip"), L("nat")),
            lambda s, p: s.do_show_area({"area": "ipfw"}), everything,
            "show NAT44/dummynet configuration (IOS style)", dialects=cisco_frr),
        cmd((L("show"), L("netconf-server")),
            lambda s, p: s.do_show_area({"area": "netconf-server"}), everything,
            "show NETCONF server endpoints (incl. DTLS/SCTP, unix)"),
        cmd((L("show"), L("keystore")),
            lambda s, p: s.do_show_area({"area": "keystore"}), everything,
            "show keystore configuration"),
        cmd((L("show"), L("truststore")),
            lambda s, p: s.do_show_area({"area": "truststore"}), everything,
            "show truststore configuration"),
        cmd((L("show"), L("schema"), P("module")),
            lambda s, p: s.do_show_schema(p), everything,
            "show a YANG module schema (get-schema)", "show schema ietf-system"),
        cmd((L("show"), L("notifications")),
            lambda s, p: s.do_show_notifications(p), everything,
            "poll one notification (yang-push / subscription state)"),
        cmd((L("show"), L("notifications"), P("timeout")),
            lambda s, p: s.do_show_notifications(p), everything,
            "wait up to <timeout> ms for one notification"),
        cmd((L("lock"), P("datastore")), lambda s, p: s.do_lock(p), enable,
            "lock a datastore", "lock candidate"),
        cmd((L("unlock"), P("datastore")), lambda s, p: s.do_unlock(p), enable,
            "unlock a datastore"),
        cmd((L("validate"), P("datastore")), lambda s, p: s.do_validate(p), enable,
            "validate a datastore", "validate candidate"),
        cmd((L("copy-config"), P("source"), P("target")),
            lambda s, p: s.do_copy_config(p), enable,
            "copy one datastore to another", "copy-config running startup"),
        cmd((L("delete-config"),),
            lambda s, p: s.do_delete_config(p), enable,
            "delete the startup configuration"),
        cmd((L("delete-config"), P("datastore")),
            lambda s, p: s.do_delete_config(p), enable,
            "delete a datastore configuration (startup)"),
        cmd((L("kill-session"), P("session")), lambda s, p: s.do_kill_session(p),
            enable, "kill another NETCONF session"),
        cmd((L("close-session"),), lambda s, p: s.do_close_session(p), everything,
            "close the NETCONF session"),
        cmd((L("cancel-commit"),), lambda s, p: s.do_cancel_commit(p), config,
            "cancel a pending confirmed commit"),
        cmd((L("cancel-commit"), P("persist_id")),
            lambda s, p: s.do_cancel_commit(p), config,
            "cancel a pending confirmed commit by persist-id"),
        cmd((L("commit"), L("check")),
            lambda s, p: s.do_commit({"check": "check"}), config,
            "validate the candidate without committing (Junos commit check)",
            dialects=junos),
        cmd((L("commit"), L("confirmed"), P("timeout")),
            lambda s, p: s.do_commit({"confirmed": "confirmed",
                                      "timeout": p["timeout"]}), config,
            "confirmed commit with a timeout in seconds",
            "commit confirmed 120"),
        cmd((L("commit"), L("confirmed"), P("timeout"), L("persist"), P("persist")),
            lambda s, p: s.do_commit({"confirmed": "confirmed",
                                      "timeout": p["timeout"],
                                      "persist": p["persist"]}), config,
            "confirmed commit that survives disconnect (persist-id)"),
        cmd((L("commit"), L("persist-id"), P("persist_id")),
            lambda s, p: s.do_commit(p), config,
            "confirm a pending confirmed commit by persist-id"),
        cmd((L("set-current-datetime"), P("datetime")),
            lambda s, p: s.do_set_datetime(p), enable,
            "set the system clock (ietf-system; refused while NTP runs)"),
        cmd((L("system"), L("restart")),
            lambda s, p: s.do_system_power({"action": "restart"}), enable,
            "restart the system (server refuses: PID 1 owns shutdown)"),
        cmd((L("system"), L("shutdown")),
            lambda s, p: s.do_system_power({"action": "shutdown"}), enable,
            "shut down the system (server refuses: PID 1 owns shutdown)"),
        cmd((L("subscription"), L("establish"), L("stream")),
            lambda s, p: s.do_subscription(
                {"action": "establish-stream", "target": "NETCONF"}), everything,
            "establish a NETCONF stream subscription"),
        cmd((L("subscription"), L("establish"), L("stream"), P("xpath")),
            lambda s, p: s.do_subscription(
                {"action": "establish-stream", "target": "NETCONF",
                 "xpath": p["xpath"]}), everything,
            "establish a stream subscription with an XPath filter"),
        cmd((L("subscription"), L("establish"), L("datastore"), P("target"),
             L("periodic"), P("period")),
            lambda s, p: s.do_subscription(
                {"action": "establish-periodic", "target": p["target"],
                 "period": p["period"]}), everything,
            "establish a periodic yang-push subscription (centiseconds)",
            "subscription establish datastore operational periodic 1000"),
        cmd((L("subscription"), L("establish"), L("datastore"), P("target"),
             L("on-change")),
            lambda s, p: s.do_subscription(
                {"action": "establish-on-change", "target": p["target"]}),
            everything, "establish an on-change yang-push subscription"),
        cmd((L("subscription"), L("modify"), P("id"), L("periodic"), P("period")),
            lambda s, p: s.do_subscription(
                {"action": "modify-periodic", "id": p["id"],
                 "period": p["period"]}), everything,
            "modify a subscription to periodic yang-push"),
        cmd((L("subscription"), L("delete"), P("id")),
            lambda s, p: s.do_subscription({"action": "delete", "id": p["id"]}),
            everything, "delete a subscription"),
        cmd((L("subscription"), L("kill"), P("id")),
            lambda s, p: s.do_subscription({"action": "kill", "id": p["id"]}),
            everything, "kill another session's subscription"),
        cmd((L("subscription"), L("resync"), P("id")),
            lambda s, p: s.do_subscription({"action": "resync", "id": p["id"]}),
            everything, "resync an on-change subscription"),
        cmd((L("yang"), L("edit-data"), P("datastore"), P("path"), P("value")),
            lambda s, p: s.do_edit_data(p), enable,
            "immediate NMDA edit-data of one leaf"),
        # Hierarchical system forms (Cisco/FRR) in the command tree
        # for completion/help; execution also goes through
        # _configure_hierarchical for multi-word values.
        cmd((L("hostname"), P("name")),
            lambda s, p: s.record(ConfigOperation(("system", "hostname"), p["name"])),
            config, "set the hostname", "hostname lab1", cisco_frr),
        cmd((L("ntp"), L("server"), P("address")),
            lambda s, p: s.record(ConfigOperation(
                ("system", "ntp-server", p["address"], "address"), p["address"])),
            config, "add an NTP server", dialects=cisco_frr),
        cmd((L("ip"), L("name-server"), P("address")),
            lambda s, p: s.record(ConfigOperation(
                ("system", "dns-server", p["address"], "address"), p["address"])),
            config, "add a DNS server", dialects=cisco_frr),
    ]
    commands += [
        cmd((L("commit"),), lambda s, p: s.do_commit(p), config,
            "apply the candidate configuration"),
        cmd((L("rollback"),), lambda s, p: s.do_rollback(p), config,
            "discard the candidate configuration"),
    ]
    return commands
