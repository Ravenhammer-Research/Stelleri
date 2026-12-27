"""The shrike shell: mode handling, command dispatch and config sessions.

Configuration dialects (Cisco IOS, Junos, FRR) all record the same
candidate operations; `shrike settings dialect` filters which dialect's
commands parse, complete and appear in help. Common commands are visible
in every dialect and the default dialect is "all" for compatibility.

Candidate operation paths (value None deletes):
  interfaces interface <name> description|enabled|mtu|media|managed|
      network-instance|clone-type|parent-interface|vlan-id|
      tunnel-network-instance (tunnel outer FIB by instance name)
  interfaces interface <name> capabilities|media-options|groups <entry>
  interfaces interface <name> <flag|metric|ether-address|pcp|...>
      (every stelleri-interfaces leaf: arp/staticarp/promisc/monitor/
       link0-2/pointopoint/broadcast/multicast/simplex/allmulti/
       debug/stickyarp, metric, ether-address[-random], pcp,
       vlan-protocol, vlan-pcp, media-instance, ipv6-* ND6 flags)
  interfaces interface <name> bridge|lagg|gif|gre|vxlan|geneve|pfsync
      <leaf> <value>   (per-type container leaves, e.g. geneve vni)
  interfaces interface <name> bridge member <member> <leaf> <value>
  interfaces interface <name> bridge static-address <mac> <member> <vlan>
  interfaces interface <name> vxlan ftable-entry <mac> <remote>
  interfaces interface <name> carp <vhid> <leaf> <value>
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
  wireless radio <name> country|regdomain|tx-power-max
  wireless radio <name>                                (ensure/delete entry)
  routing static <protocol> <family> <prefix>
      (value: "gateway <ip>" | "interface <name>" | "special <kind>",
       optionally followed by "network-instance <name>")
  network-instance <name> fib|firewall-set|enabled|root-type
  network-instance <name>                             (delete the entry)
  acl <name> type|ipfw-set   (type: ipv4/ipv6/eth/mixed-eth-*-acl-type)
  acl <name> ace <ace> family|protocol|source|destination|forwarding|
      nat-instance|pipe|queue|eth-source-mac[-mask]|
      eth-destination-mac[-mask]|ethertype
      (family eth = eth-only ACE; family ipv4/ipv6 + eth-* = mixed)
  acl <name> ace <ace>                                (delete the ACE)
  acl <name>                                          (delete the ACL)
  keystore symmetric-key <name> key-format|cleartext-key|hidden|
      encrypted-value|encrypted-value-format|
      encrypted-by-symmetric-key-ref|encrypted-by-asymmetric-key-ref
  keystore symmetric-key <name>                       (delete the key)
  keystore asymmetric-key <name> public-key-format|public-key|
      private-key-format|cleartext-private-key|hidden-private-key|
      encrypted-private-key|encrypted-value-format|
      encrypted-by-symmetric-key-ref|encrypted-by-asymmetric-key-ref
  keystore asymmetric-key <name> certificate <cert> cert-data
  keystore asymmetric-key <name> certificate <cert>   (delete the cert)
  keystore asymmetric-key <name>                      (delete the key)
  truststore certificate-bag <bag> description
  truststore certificate-bag <bag> certificate <cert> cert-data
  truststore certificate-bag <bag> certificate <cert> (delete the cert)
  truststore certificate-bag <bag>                    (delete the bag)
  truststore public-key-bag <bag> description
  truststore public-key-bag <bag> public-key <key>
      public-key-format|public-key
  truststore public-key-bag <bag> public-key <key>    (delete the key)
  truststore public-key-bag <bag>                     (delete the bag)
      (key/cert values are base64 binary; secret values are masked
      in candidate/show output, never echoed)
  system <leaf> / system ntp-server|dns-server <name> <leaf> /
      system dns-search <domain>
  nacm <leaf> / nacm group <name> user <user> /
      nacm rule-list <name> [group <group>] /
      nacm rule-list <name> rule <rule> <leaf>
  ipfw nat44|pipe|queue <number> <leaf>
  acl-attachment <interface> ingress|egress <acl>
  netgraph node <name> type|managed|manage-hooks|description|interface
  netgraph node <name> <container> <leaf>   (typed parameters:
      ether promiscuous|auto-source|ethernet-address, iface
      point-to-point, bridge debug-level|loop-timeout|max-staleness|
      min-stable-age|persistent, vlan encap-from-filter|
      encap-from-nomatch, pppoe mode|ethernet-address, socket
      linger, ksocket family|socket-type|protocol|bind-address|
      bind-port|connect-address|connect-port|listen-backlog,
      one2many transmit-algorithm|failure-algorithm)
  netgraph node <name> ether multicast-address <mac>
  netgraph node <name> one2many enabled-link <link>
  netgraph node <name> vlan filter <vid> <hook>
      (value: "<pcp> <cfi>", either may be "-")
  netgraph node <name> pppoe session <hook>
      (value: "client|listen|offer [service-name...]")
  netgraph node <name> bpf program <hook>
      (value: "<match-hook|-> <not-match-hook|-> <code,jt,jf,k;...>")
  netgraph node <name>                      (delete; shutdown if managed)
  netgraph connection <node> <hook> <peer-node> <peer-hook>
      (value "connect"; delete disconnects)
  vnet jail <name> enabled
  vnet jail <name> interface <interface>   (loan into the jail's vnet)
  vnet jail <name>                         (delete the binding;
      interfaces are reclaimed, the jail itself is not touched)
  vnet epair <epairN>                      (ensure/delete the pair)
  vnet epair <epairN> a-jail|b-jail <name> (loan that end; delete
      reclaims it to the host)
  yang <absolute-yang-path>   (any configurable leaf of any module,
      e.g. ietf-netconf-server/SCTP endpoints, keystore/truststore;
      value None deletes)

Every operation is validated when recorded (booleans, numerics,
addresses, prefixes); unknown hierarchical lines are errors, never
silently recorded. Commit pre-validates all operations and plans
them into one multi-domain edit batch before applying anything; the
batch is sent as a single edit-config plus a single commit, so a
failed commit applies nothing (the candidate is discarded) and the
recorded operations are kept for fixing and retrying.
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

# Every FreeBSD clone driver stelleri can create (mirrors the client
# library's interface_clone_types() and the kernel/plugin mapping;
# the server checks SIOCGIFCLONERS at commit). wlan is a net80211
# VAP: creation also needs wireless parent-device (and mode).
CLONE_TYPES = {"vlan", "bridge", "lagg", "lo", "epair", "tap", "tun", "gif",
               "gre", "vxlan", "geneve", "wg", "stf", "ovpn", "me", "carp", "disc",
               "enc", "pflog", "pfsync", "faith", "ppp", "sppp", "wlan"}
# Single-value interface leaves settable in config-if mode, in the
# create one-liner and through set/delete forms.
INTERFACE_LEAVES = {
    "enabled", "mtu", "media", "managed", "network-instance",
    "clone-type", "parent-interface", "vlan-id", "type",
    "link-up-down-trap-enable", "lagg-protocol", "tunnel-source",
    "tunnel-destination", "tunnel-network-instance", "ipv4-enabled", "ipv4-forwarding",
    "ipv6-enabled", "ipv6-forwarding", "ipv6-mtu",
    "ipv4-network-instance", "ipv6-network-instance",
    "dup-addr-detect-transmits", "autoconf-create-global-addresses",
    "autoconf-create-temporary-addresses", "temporary-valid-lifetime",
    "temporary-preferred-lifetime",
}
# stelleri-interfaces top-level leaves beyond the typed client fields,
# carried as local_leaves: leaf -> (kind, delete placeholder).
# Kinds: bool, int, ip, mac, or an enum tuple.
INTERFACE_LOCAL_LEAVES = {
    **{flag: ("bool", "false") for flag in (
        "arp", "staticarp", "stickyarp", "allmulti", "promisc", "debug",
        "monitor", "link0", "link1", "link2", "pointopoint", "broadcast",
        "multicast", "simplex", "ether-address-random",
        "ipv6-auto-link-local", "ipv6-no-radr", "ipv6-default-interface",
        "ipv6-nud", "ipv6-no-prefer-iface", "ipv6-stable-address")},
    "metric": ("int", "0"),
    "ether-address": ("mac", "00:00:00:00:00:01"),
    "pcp": ("pcp", "0"),
    "vlan-pcp": ("pcp", "0"),
    "vlan-protocol": (("802.1q", "802.1ad"), "802.1q"),
    "media-instance": ("instance", "0"),
}
INTERFACE_LEAVES |= set(INTERFACE_LOCAL_LEAVES)
# Per-type container leaves: container -> leaf -> (kind, placeholder).
INTERFACE_CONTAINER_LEAVES = {
    "bridge": {
        "maxaddr": ("int", "2000"), "timeout": ("int", "1200"),
        "priority": ("int", "32768"),
        "protocol": (("stp", "rstp"), "rstp"),
        "hellotime": ("int", "2"), "fwddelay": ("int", "15"),
        "maxage": ("int", "20"), "holdcnt": ("int", "6"),
        "vlanfilter": ("bool", "false"), "defqinq": ("bool", "false"),
        "defuntagged": ("int", "0"),
    },
    "lagg": {
        "lagg-type": (("ethernet", "infiniband"), "ethernet"),
        "use-flowid": ("bool", "false"), "use-numa": ("bool", "false"),
        "lacp-strict": ("bool", "false"),
        "lacp-fast-timeout": ("bool", "false"),
        "lacp-txtest": ("bool", "false"),
        "lacp-rxtest": ("bool", "false"),
        "flowid-shift": ("int", "0"), "rr-limit": ("int", "1"),
    },
    "gif": {
        "noclamp": ("bool", "false"), "ignore-source": ("bool", "false"),
        "ecn-friendly": ("bool", "false"),
        "ingress-filter-off": ("bool", "false"),
    },
    "gre": {
        "grekey": ("int", "0"),
        "protocol": (("gre", "mobile"), "gre"),
        "checksum": ("bool", "false"), "sequence": ("bool", "false"),
    },
    "vxlan": {
        "vni": ("int", "0"), "local": ("ip", "192.0.2.1"),
        "remote": ("ip", "192.0.2.2"), "group": ("ip", "239.0.0.1"),
        "local-port": ("port", "4789"), "remote-port": ("port", "4789"),
        "port-range-low": ("port", "0"), "port-range-high": ("port", "0"),
        "timeout": ("int", "1200"), "maxaddr": ("int", "2000"),
        "dev": ("name", "lo0"), "ttl": ("ttl", "64"),
        "learn": ("bool", "true"),
    },
    "geneve": {
        "mode": (("l2", "l3"), "l2"), "vni": ("int", "0"),
        "local": ("ip", "192.0.2.1"), "remote": ("ip", "192.0.2.2"),
        "group": ("ip", "239.0.0.1"),
        "local-port": ("port", "6081"), "remote-port": ("port", "6081"),
        "port-range-low": ("port", "0"), "port-range-high": ("port", "0"),
        "timeout": ("int", "1200"), "maxaddr": ("int", "2000"),
        "dev": ("name", "lo0"),
        "df": (("set", "unset", "inherit"), "inherit"),
        "ttl": ("ttl", "64"), "ttl-inherit": ("bool", "true"),
        "dscp-inherit": ("bool", "false"), "learn": ("bool", "true"),
        "external": ("bool", "false"),
    },
    "pfsync": {
        "sync-device": ("name", "lo0"),
        "sync-peer": ("ipv4", "224.0.0.240"),
        "max-updates": ("ttl", "128"), "defer": ("bool", "false"),
    },
}
# bridge/member leaves (tagged is a leaf-list, handled separately).
BRIDGE_MEMBER_LEAVES = {
    **{flag: ("bool", "false") for flag in (
        "discover", "learn", "sticky", "private", "stp", "edge",
        "autoedge", "ptp", "autoptp", "qinq", "span")},
    "ifpriority": ("ttl", "128"), "ifpathcost": ("int", "0"),
    "ifmaxaddr": ("int", "0"), "untagged": ("int", "0"),
    "vlan-protocol": (("802.1q", "802.1ad"), "802.1q"),
}
CARP_LEAVES = {
    "advbase": ("ttl", "1"), "advskew": ("ttl", "0"),
    "password": ("text", "x"),
    "state": (("init", "backup", "master"), "backup"),
}
# Per-address stelleri-interfaces augment leaves.
ADDRESS_OPTION_LEAVES = {
    "vhid": ("ttl", "1"), "broadcast-address": ("ipv4", "192.0.2.255"),
    "destination-address": ("ip", "192.0.2.2"),
    "deprecated": ("bool", "false"), "autoconf": ("bool", "false"),
    "anycast": ("bool", "false"), "prefer-source": ("bool", "false"),
    "eui64": ("bool", "false"),
    "preferred-lifetime": ("int", "0"), "valid-lifetime": ("int", "0"),
}
WIRELESS_MODES = {"station", "adhoc", "ibss", "mesh", "monitor",
                  "hostap", "wds"}
WIRELESS_RADIO_LEAVES = {"country", "regdomain", "tx-power-max"}
# Netgraph (stelleri-netgraph): node/hook/type names are 1..31 chars
# with no '.', ':' or whitespace (a ksocket hook contains '/').
NETGRAPH_NODE_LEAVES = {"type", "managed", "manage-hooks", "description",
                        "interface"}
# (container, leaf) -> (edit-dict key, kind) for typed scalar leaves.
NETGRAPH_TYPED_LEAVES = {
    ("ether", "promiscuous"): ("ether_promiscuous", "bool"),
    ("ether", "auto-source"): ("ether_auto_source", "bool"),
    ("ether", "ethernet-address"): ("ether_address", "mac"),
    ("iface", "point-to-point"): ("iface_point_to_point", "bool"),
    ("bridge", "debug-level"): ("bridge_debug_level", "int"),
    ("bridge", "loop-timeout"): ("bridge_loop_timeout", "int"),
    ("bridge", "max-staleness"): ("bridge_max_staleness", "int"),
    ("bridge", "min-stable-age"): ("bridge_min_stable_age", "int"),
    ("bridge", "persistent"): ("bridge_persistent", "bool"),
    ("vlan", "encap-from-filter"): ("vlan_encap_from_filter", "bool"),
    ("vlan", "encap-from-nomatch"): ("vlan_encap_from_nomatch", "bool"),
    ("pppoe", "mode"): ("pppoe_mode", "pppoe-mode"),
    ("pppoe", "ethernet-address"): ("pppoe_address", "mac"),
    ("socket", "linger"): ("socket_linger", "bool"),
    ("ksocket", "family"): ("ksocket_family", "int"),
    ("ksocket", "socket-type"): ("ksocket_type", "int"),
    ("ksocket", "protocol"): ("ksocket_protocol", "int"),
    ("ksocket", "bind-address"): ("ksocket_bind_address", "ip"),
    ("ksocket", "bind-port"): ("ksocket_bind_port", "port"),
    ("ksocket", "connect-address"): ("ksocket_connect_address", "ip"),
    ("ksocket", "connect-port"): ("ksocket_connect_port", "port"),
    ("ksocket", "listen-backlog"): ("ksocket_listen_backlog", "int"),
    ("one2many", "transmit-algorithm"):
        ("one2many_transmit_algorithm", "xmit"),
    ("one2many", "failure-algorithm"):
        ("one2many_failure_algorithm", "fail"),
}


def _jail_name(value: str) -> bool:
    """Jail binding name: no dot (child jails), slash or whitespace."""
    return bool(value) and len(value) <= 64 and not any(
        c in value for c in "./ \t'\"")


def _epair_pair_name(value: str) -> bool:
    """epair<N> with room for the a/b end inside IFNAMSIZ."""
    return (value.startswith("epair") and value[5:].isdigit()
            and len(value) <= 14)


def _validate_vnet(path: tuple[str, ...], value: str | None) -> str | None:
    """Record-time validation for vnet candidate operations."""
    if len(path) >= 3 and path[1] == "jail":
        if not _jail_name(path[2]):
            return (f"invalid jail name '{path[2]}' "
                    "(no dot, slash or whitespace, 1..64 chars)")
        if len(path) == 3:
            return None if value is None else \
                "vnet jail binding takes no value; set enabled instead"
        if len(path) == 4 and path[3] == "enabled":
            if value is None:
                return ("cannot delete enabled; set it true/false or "
                        "delete the binding")
            if value not in ("true", "false"):
                return f"enabled must be true or false, not '{value}'"
            return None
        if len(path) == 5 and path[3] == "interface":
            interface = path[4]
            if interface == "lo0":
                return ("lo0 cannot be loaned to a jail; a vnet jail "
                        "has its own lo0")
            if not interface or len(interface) >= 16 or any(
                    c in interface for c in " \t/"):
                return f"invalid interface name '{interface}'"
            if value is not None and value != interface:
                return "vnet interface assignment value must be the name"
            return None
        return f"invalid vnet path {' '.join(path)}"
    if len(path) >= 3 and path[1] == "epair":
        if not _epair_pair_name(path[2]):
            return (f"invalid epair pair name '{path[2]}' "
                    "(want epair<N>, e.g. epair0; the ends are "
                    "epair<N>a and epair<N>b)")
        if len(path) == 3:
            return None
        if len(path) == 4 and path[3] in ("a-jail", "b-jail"):
            if value is not None and not _jail_name(value):
                return f"invalid jail name '{value}'"
            return None
        return f"invalid vnet path {' '.join(path)}"
    return f"invalid vnet path {' '.join(path)}"


def _netgraph_token(value: str) -> bool:
    return bool(value) and len(value) <= 31 and not any(
        c in value for c in ".: \t")
INTERFACE_TABLE_TYPES = ("ethernet", "wireless", "loopback", "vlan", "bridge",
                         "lagg", "tunnel")
DATASTORES = ("running", "candidate", "startup", "operational")
ROOT_TYPES = {"fib-root", "vrf-root", "vsi-root", "vv-root"}
SPECIAL_NEXT_HOPS = {"blackhole", "unreachable", "prohibit"}
WIRELESS_SECURITY = {"OPEN", "WPA2_PERSONAL", "WPA3_SAE",
                     "WPA3_2_SAE_TRANSITION", "WPA2_ENTERPRISE",
                     "WPA3_ENTERPRISE", "ENHANCED_OPEN"}
WIRELESS_EAP_METHODS = {"PEAP", "TTLS", "TLS", "PWD", "FAST", "SIM",
                        "AKA", "AKA_PRIME"}
WIRELESS_NETWORK_LEAVES = {
    "security", "passphrase", "passphrase-keystore-ref", "enabled",
    "priority", "hidden", "bssid", "frequency",
    "fast-transition", "proactive-key-caching", "fils", "wps-disabled",
    "dpp-connector", "dpp-csign", "dpp-netaccesskey",
    "eap-method", "identity", "anonymous-identity", "password",
    "password-keystore-ref", "pin", "phase1", "phase2", "pac-file",
    "key-id", "ca-certificate", "client-certificate", "private-key",
    "private-key-passphrase", "domain-suffix-match",
    "management-frame-protection",
}
WIRELESS_INTERFACE_LEAVES = {
    "mode", "parent-device", "mac-address", "unique-bssid", "vap-bssid",
    "beacons", "country", "roaming", "power-save", "background-scan",
    "scan-interval", "signal-threshold-db", "short-interval",
    "long-interval", "relative-rssi",
}
SECRET_LEAVES = {"passphrase", "password", "private-key-passphrase",
                 "pin", "dpp-netaccesskey", "cleartext-key",
                 "cleartext-private-key", "encrypted-value",
                 "encrypted-private-key", "cleartext-symmetric-key",
                 "cleartext-password", "encrypted-password"}
# Binary blobs that are not secret but must not flood show output.
BLOB_LEAVES = {"cert-data", "public-key"}


def _is_secret_leaf(leaf: str) -> bool:
    return leaf in SECRET_LEAVES or leaf in BLOB_LEAVES


def display_value(operation: ConfigOperation) -> str:
    """Candidate value for display; secrets are never echoed."""
    if operation.value is None:
        return ""
    if operation.path and _is_secret_leaf(operation.path[-1]):
        return "********"
    if operation.path and operation.path[0] == "yang" \
            and len(operation.path) == 2:
        # Generic yang edit: mask by the leaf name in the path.
        leaf = operation.path[1].rsplit("/", 1)[-1].split("[", 1)[0]
        leaf = leaf.rsplit(":", 1)[-1]
        if _is_secret_leaf(leaf):
            return "********"
    return operation.value


def masked_entry_value(path: str, value: str) -> str:
    """Show-output value for a flattened (path, value) entry:
    secret/blob leaves are masked, never printed."""
    leaf = path.rsplit("/", 1)[-1].split("[", 1)[0].rsplit(":", 1)[-1]
    return "********" if _is_secret_leaf(leaf) else value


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


def interface_driver(name: str) -> str:
    """Driver prefix of an interface name (epair0a -> epair)."""
    driver = name.rstrip("0123456789")
    if driver.endswith(("a", "b")) and driver[:-1].endswith("epair"):
        driver = driver[:-1]
    return driver


def _int_in_range(value: str, low: int, high: int) -> bool:
    return value.isdigit() and low <= int(value) <= high


def _validate_leaf_kind(leaf: str, kind, value: str) -> str | None:
    """Record-time validation for one stelleri-interfaces leaf value."""
    if isinstance(kind, tuple):
        if value not in kind:
            return f"{leaf} must be one of {'/'.join(kind)}, not '{value}'"
    elif kind == "bool":
        if value not in ("true", "false"):
            return f"{leaf} must be true or false, not '{value}'"
    elif kind == "int":
        if not (value.lstrip("-").isdigit()):
            return f"{leaf} must be a number, not '{value}'"
    elif kind == "port":
        if not _int_in_range(value, 0, 65535):
            return f"{leaf} must be a port in 0..65535, not '{value}'"
    elif kind == "ttl":
        if not _int_in_range(value, 0, 255):
            return f"{leaf} must be a number in 0..255, not '{value}'"
    elif kind == "pcp":
        if not _int_in_range(value, 0, 7):
            return f"{leaf} must be a number in 0..7, not '{value}'"
    elif kind == "instance":
        if not _int_in_range(value, 0, 15):
            return f"{leaf} must be a number in 0..15, not '{value}'"
    elif kind in ("ip", "ipv4"):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return f"{leaf} must be an IP address, not '{value}'"
        if kind == "ipv4" and address.version != 4:
            return f"{leaf} must be an IPv4 address, not '{value}'"
    elif kind == "mac":
        parts = value.replace("-", ":").split(":")
        if len(parts) != 6 or any(
                len(part) != 2 or any(c not in "0123456789abcdefABCDEF"
                                      for c in part) for part in parts):
            return f"{leaf} must be a MAC address, not '{value}'"
    elif kind == "name":
        if not value or " " in value or len(value) >= 16:
            return f"{leaf} must be an interface name, not '{value}'"
    return None


def _validate_interface_operation(path, value) -> str | None:
    """Kind validation for stelleri-interfaces config paths."""
    if value is None or len(path) < 4:
        return None
    leaf = path[-1]
    if len(path) == 4 and leaf in INTERFACE_LOCAL_LEAVES:
        return _validate_leaf_kind(leaf, INTERFACE_LOCAL_LEAVES[leaf][0], value)
    if len(path) == 5 and path[3] in INTERFACE_CONTAINER_LEAVES:
        leaves = INTERFACE_CONTAINER_LEAVES[path[3]]
        if leaf not in leaves:
            return f"unknown {path[3]} leaf '{leaf}'"
        return _validate_leaf_kind(leaf, leaves[leaf][0], value)
    if len(path) == 7 and path[3:5] == ("bridge", "member"):
        if leaf == "tagged":
            if not _int_in_range(value, 1, 4094):
                return f"tagged must be a VLAN in 1..4094, not '{value}'"
            return None
        if leaf not in BRIDGE_MEMBER_LEAVES:
            return f"unknown bridge member leaf '{leaf}'"
        return _validate_leaf_kind(leaf, BRIDGE_MEMBER_LEAVES[leaf][0], value)
    if len(path) == 6 and path[3] == "carp":
        if not _int_in_range(path[4], 1, 255):
            return f"carp vhid must be in 1..255, not '{path[4]}'"
        if leaf not in CARP_LEAVES:
            return f"unknown carp leaf '{leaf}'"
        return _validate_leaf_kind(leaf, CARP_LEAVES[leaf][0], value)
    if len(path) == 6 and path[3] == "address" and " " in value:
        for token in value.split()[1:]:
            opt, _, opt_value = token.partition("=")
            if opt not in ADDRESS_OPTION_LEAVES or not opt_value:
                return (f"unknown address option '{token}' (want "
                        f"{'/'.join(sorted(ADDRESS_OPTION_LEAVES))}=<value>)")
            error = _validate_leaf_kind(
                opt, ADDRESS_OPTION_LEAVES[opt][0], opt_value)
            if error:
                return error
    return None


def validate_operation(operation: ConfigOperation) -> str | None:
    """Record-time validation; returns an error message or None."""
    path, value = operation.path, operation.value
    leaf = path[-1] if path else ""
    if path and path[0] == "vnet":
        return _validate_vnet(path, value)
    if path[:2] == ("interfaces", "interface"):
        error = _validate_interface_operation(path, value)
        if error:
            return error

    def need_value() -> str | None:
        return None if value else f"{' '.join(path)} requires a value"

    if value is not None:
        if leaf in ("enabled", "managed", "link-up-down-trap-enable",
                      "ipv4-enabled", "ipv4-forwarding", "ipv6-enabled",
                      "ipv6-forwarding", "autoconf-create-global-addresses",
                      "autoconf-create-temporary-addresses", "logging"):
            if value not in ("true", "false"):
                return f"{leaf} must be true or false, not '{value}'"
        elif leaf in ("ipv6-mtu", "dup-addr-detect-transmits",
                      "temporary-valid-lifetime",
                      "temporary-preferred-lifetime", "dscp", "ecn",
                      "length", "ttl", "flow-label", "ihl", "offset",
                      "identification", "icmp-type", "icmp-code"):
            if not value.isdigit():
                return f"{leaf} must be a number, not '{value}'"
        elif leaf == "lagg-protocol":
            if value not in ("failover", "lacp", "loadbalance",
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
            if len(path) >= 3 and value != "lo" and \
                    interface_driver(path[2]) != value:
                return (f"interface {path[2]} does not match clone-type "
                        f"{value}; FreeBSD clone names start with the "
                        f"driver (e.g. {value}0)")
        elif leaf == "root-type":
            if value not in ROOT_TYPES:
                return f"root-type must be one of {'/'.join(sorted(ROOT_TYPES))}, not '{value}'"
        elif leaf == "family" and "ace" in path:
            if value not in ("ipv4", "ipv6", "eth"):
                return f"family must be ipv4, ipv6 or eth, not '{value}'"
        elif leaf == "family":
            if value not in ("ipv4", "ipv6"):
                return f"family must be ipv4 or ipv6, not '{value}'"
        elif leaf in ("eth-source-mac", "eth-source-mac-mask",
                      "eth-destination-mac", "eth-destination-mac-mask"):
            parts = value.split(":")
            if len(parts) != 6 or any(
                    len(part) != 2 or any(
                        c not in "0123456789abcdefABCDEF" for c in part)
                    for part in parts):
                return f"{leaf} must be a MAC address, not '{value}'"
        elif leaf == "ethertype":
            if not (value.isdigit() and int(value) <= 65535) and not (
                    value and all(c.islower() or c.isdigit() or c == "-"
                                  for c in value)):
                return (f"ethertype must be an ietf-ethertypes name "
                        f"(arp/ipv4/ipv6/lldp/...) or 0..65535, not '{value}'")
        elif leaf == "forwarding":
            if value not in ("accept", "drop", "reject"):
                return f"forwarding must be accept, drop or reject, not '{value}'"
        elif leaf in ("source", "destination") and "ace" in path:
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError:
                return f"{leaf} must be an IP prefix, not '{value}'"
        elif leaf in ("media", "network-instance", "parent-interface", "type",
                      "tunnel-network-instance"):
            if not value.strip() or " " in value.strip():
                return f"{leaf} requires a single value"
    if path and path[0] in ("keystore", "truststore"):
        return _validate_keystore(path, value)
    if path and path[0] == "netgraph":
        return _validate_netgraph(path, value)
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
        if leaf in ("enabled", "hidden", "power-save", "background-scan",
                    "unique-bssid", "beacons", "fast-transition",
                    "proactive-key-caching", "fils", "wps-disabled") \
                and value not in ("true", "false"):
            return f"{leaf} must be true or false, not '{value}'"
        if leaf == "mode" and value not in WIRELESS_MODES:
            return (f"mode must be one of "
                    f"{'/'.join(sorted(WIRELESS_MODES))}, not '{value}'")
        if leaf in ("scan-interval", "short-interval", "long-interval",
                    "frequency") and not value.isdigit():
            return f"{leaf} must be a number, not '{value}'"
        if leaf in ("signal-threshold-db", "relative-rssi") and not (
                value.lstrip("-").isdigit()):
            return f"{leaf} must be an integer, not '{value}'"
        if leaf == "priority" and not (
                value.lstrip("-").isdigit() and -2147483648 <= int(value) <= 2147483647):
            return f"priority must be an integer, not '{value}'"
        if leaf == "roaming" and value not in ("auto", "manual", "device"):
            return f"roaming must be auto, manual or device, not '{value}'"
        if leaf == "country" and not (
                len(value) == 2 and value.isalpha() and value.isupper()):
            return f"country must be a 2-letter uppercase code, not '{value}'"
        if leaf == "tx-power-max":
            try:
                tx_power = float(value)
            except ValueError:
                return f"tx-power-max must be a number, not '{value}'"
            if not -10 <= tx_power <= 30 or (tx_power * 2) % 1 != 0:
                return ("tx-power-max must be -10..30 dBm in .5 dB "
                        f"steps, not '{value}'")
        if leaf == "regdomain" and not (
                value and value[0].isupper() and all(
                    c.isupper() or c.isdigit() or c in "_-"
                    for c in value)):
            return f"regdomain must be an uppercase name, not '{value}'"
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
                value.split()[0] if value.split() else "",
                0, 32 if family == "ipv4" else 128):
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


KEYSTORE_SYMMETRIC_LEAVES = {
    "key-format", "cleartext-key", "hidden", "encrypted-value",
    "encrypted-value-format", "encrypted-by-symmetric-key-ref",
    "encrypted-by-asymmetric-key-ref",
}
KEYSTORE_ASYMMETRIC_LEAVES = {
    "public-key-format", "public-key", "private-key-format",
    "cleartext-private-key", "hidden-private-key",
    "encrypted-private-key", "encrypted-value-format",
    "encrypted-by-symmetric-key-ref", "encrypted-by-asymmetric-key-ref",
}


def _validate_keystore(path: tuple[str, ...], value: str | None) -> str | None:
    """Record-time validation for keystore/truststore operations."""
    leaf = path[-1] if path else ""
    if value is not None and leaf in ("hidden", "hidden-private-key") \
            and value not in ("true", "false"):
        return f"{leaf} must be true or false, not '{value}'"
    if value is not None and not value.strip():
        return f"{' '.join(path)} requires a value"
    return None


def _validate_netgraph(path: tuple[str, ...], value: str | None) -> str | None:
    """Record-time validation for netgraph candidate operations."""
    if len(path) == 6 and path[1] == "connection":
        for token in path[2:]:
            if not _netgraph_token(token):
                return f"invalid netgraph node or hook name '{token}'"
        if value is not None and value != "connect":
            return "netgraph connection value must be 'connect'"
        return None
    if len(path) < 3 or path[1] != "node" or not _netgraph_token(path[2]):
        return f"invalid netgraph path {' '.join(path)}"
    if len(path) == 3:
        return None if value is None else \
            "netgraph node entry takes no value; set its type instead"
    if len(path) == 4:
        leaf = path[3]
        if leaf not in NETGRAPH_NODE_LEAVES:
            return f"unknown netgraph node leaf '{leaf}'"
        if value is None:
            return None
        if leaf in ("managed", "manage-hooks") and value not in ("true", "false"):
            return f"{leaf} must be true or false, not '{value}'"
        if leaf == "type" and not _netgraph_token(value):
            return f"invalid netgraph node type '{value}'"
        if leaf == "interface" and (not value.strip() or " " in value.strip()):
            return "interface requires a single interface name"
        return None
    if len(path) == 5:
        container, leaf = path[3], path[4]
        kind = NETGRAPH_TYPED_LEAVES.get((container, leaf), (None, None))[1]
        if kind is None:
            return f"unknown netgraph typed leaf '{container} {leaf}'"
        if value is None:
            return None
        if kind == "bool" and value not in ("true", "false"):
            return f"{leaf} must be true or false, not '{value}'"
        if kind == "int" and not value.isdigit():
            return f"{leaf} must be a number, not '{value}'"
        if kind == "port" and not _int_in_range(value, 0, 65535):
            return f"{leaf} must be a port in 0..65535, not '{value}'"
        if kind == "mac":
            parts = value.split(":")
            if len(parts) != 6 or any(
                    len(part) != 2 or any(
                        c not in "0123456789abcdefABCDEF" for c in part)
                    for part in parts):
                return f"{leaf} must be a MAC address, not '{value}'"
        if kind == "ip":
            try:
                ipaddress.ip_address(value)
            except ValueError:
                return f"{leaf} must be an IP address, not '{value}'"
        if kind == "pppoe-mode" and value not in ("standard", "three-com"):
            return f"pppoe mode must be standard or three-com, not '{value}'"
        if kind == "xmit" and value not in ("round-robin", "all", "failover"):
            return ("one2many transmit-algorithm must be round-robin, "
                    f"all or failover, not '{value}'")
        if kind == "fail" and value not in ("manual", "notify"):
            return ("one2many failure-algorithm must be manual or "
                    f"notify, not '{value}'")
        return None
    if len(path) == 6 and path[3:] and path[3] == "ether" \
            and path[4] == "multicast-address":
        mac = path[5]
        parts = mac.split(":")
        if len(parts) != 6 or any(
                len(part) != 2 or any(
                    c not in "0123456789abcdefABCDEF" for c in part)
                for part in parts):
            return f"multicast-address must be a MAC address, not '{mac}'"
        return None
    if len(path) == 6 and path[3] == "one2many" and path[4] == "enabled-link":
        if not _int_in_range(path[5], 0, 255):
            return f"enabled-link must be a link in 0..255, not '{path[5]}'"
        return None
    if len(path) == 7 and path[3] == "vlan" and path[4] == "filter":
        if not _int_in_range(path[5], 0, 4095):
            return f"vlan filter vid must be in 0..4095, not '{path[5]}'"
        if not _netgraph_token(path[6]):
            return f"invalid netgraph hook name '{path[6]}'"
        if value is not None:
            fields = value.split()
            if len(fields) != 2 or not all(
                    field == "-" or field.isdigit() for field in fields):
                return "vlan filter value must be '<pcp> <cfi>' ('-' keeps)"
            if fields[0] != "-" and not _int_in_range(fields[0], 0, 7):
                return f"vlan filter pcp must be in 0..7, not '{fields[0]}'"
            if fields[1] != "-" and fields[1] not in ("0", "1"):
                return f"vlan filter cfi must be 0 or 1, not '{fields[1]}'"
        return None
    if len(path) == 6 and path[3] == "pppoe" and path[4] == "session":
        if not _netgraph_token(path[5]):
            return f"invalid netgraph hook name '{path[5]}'"
        if value is not None and value.split()[:1] not in (
                ["client"], ["listen"], ["offer"]):
            return "pppoe session value must start with client, listen or offer"
        return None
    if len(path) == 6 and path[3] == "bpf" and path[4] == "program":
        if not _netgraph_token(path[5]):
            return f"invalid netgraph hook name '{path[5]}'"
        if value is not None:
            fields = value.split()
            if len(fields) != 3:
                return ("bpf program value must be '<match-hook|-> "
                        "<not-match-hook|-> <code,jt,jf,k;...>'")
            for hook in fields[:2]:
                if hook != "-" and not _netgraph_token(hook):
                    return f"invalid netgraph hook name '{hook}'"
            for instruction in fields[2].split(";"):
                parts = instruction.split(",")
                if len(parts) != 4 or not all(part.isdigit() for part in parts):
                    return ("bpf instruction must be code,jt,jf,k "
                            f"numbers, not '{instruction}'")
                if not _int_in_range(parts[0], 0, 65535) or not _int_in_range(
                        parts[1], 0, 255) or not _int_in_range(parts[2], 0, 255):
                    return f"bpf instruction field out of range: '{instruction}'"
        return None
    return f"invalid netgraph path {' '.join(path)}"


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

    def record_wireless_radio(self, name: str, leaf: str | None,
                              value: str | None) -> None:
        path = ("wireless", "radio", name) + ((leaf,) if leaf else ())
        self.record(ConfigOperation(path, value))

    def record_netgraph(self, tail: tuple[str, ...],
                        value: str | None) -> None:
        self.record(ConfigOperation(("netgraph", *tail), value))

    def record_vnet(self, tail: tuple[str, ...],
                    value: str | None) -> None:
        self.record(ConfigOperation(("vnet", *tail), value))

    def _record_vnet_tokens(self, tokens: list[str],
                            delete: bool) -> bool:
        """vnet config forms (hierarchical and Junos set/delete):

          vnet jail <name>                      create/enable binding
          vnet jail <name> enabled true|false
          vnet jail <name> interface <ifname>   loan interface in
          vnet epair <epairN>                   create the pair
          vnet epair <epairN> a-jail|b-jail <name>
          create epair <epairN> [a-jail <name>] [b-jail <name>]
        With delete / `no`, the same forms reclaim and unbind.
        Creating a binding does not create a jail: sparverius
        supervises jails, and assigning an interface to a jail
        that does not exist fails the commit naming that.
        """
        if tokens[:2] == ["create", "epair"] and len(tokens) >= 3:
            tokens = ["vnet", "epair", *tokens[2:]]
        if not tokens or tokens[0] != "vnet" or len(tokens) < 3:
            return False
        kind, name, tail = tokens[1], tokens[2], tokens[3:]
        if kind == "jail":
            if not tail:
                if delete:
                    self.record_vnet(("jail", name), None)
                else:
                    self.record_vnet(("jail", name, "enabled"), "true")
                return True
            if len(tail) % 2:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            for leaf, value in zip(tail[::2], tail[1::2]):
                if leaf == "enabled":
                    if delete:
                        output.print_error(
                            "set enabled true/false, or delete the "
                            "whole binding")
                        return True
                    self.record_vnet(("jail", name, "enabled"), value)
                elif leaf == "interface":
                    self.record_vnet(("jail", name, "interface", value),
                                     None if delete else value)
                else:
                    output.print_error(
                        f"unknown command: {' '.join(tokens)}")
                    return True
            return True
        if kind == "epair":
            if not tail:
                self.record_vnet(("epair", name),
                                 None if delete else "")
                return True
            if len(tail) % 2:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            # Ensure the pair itself rides in the same candidate.
            self.record_vnet(("epair", name), "")
            for leaf, value in zip(tail[::2], tail[1::2]):
                if leaf not in ("a-jail", "b-jail"):
                    output.print_error(
                        f"unknown command: {' '.join(tokens)}")
                    return True
                self.record_vnet(("epair", name, leaf),
                                 None if delete else value)
            return True
        return False

    def _record_netgraph_tokens(self, tokens: list[str],
                                delete: bool) -> bool:
        """netgraph config forms (hierarchical and Junos set/delete):

          netgraph node <name> type <type> [managed|manage-hooks <bool>]
          netgraph node <name> <leaf> <value...>
          netgraph node <name> <container> <leaf> <value>
          netgraph node <name> ether multicast-address <mac>
          netgraph node <name> one2many enabled-link <link>
          netgraph node <name> vlan filter <vid> <hook> [pcp cfi]
          netgraph node <name> pppoe session <hook> <role> [service...]
          netgraph node <name> bpf program <hook> <match|-> <not|-> <insns>
          netgraph node <name> shutdown
          netgraph connect|disconnect <node> <hook> <peer> <peer-hook>
          netgraph connection <node> <hook> <peer> <peer-hook>
        With delete, the same forms record deletions.
        """
        if not tokens or tokens[0] != "netgraph":
            return False
        rest = tokens[1:]
        if len(rest) == 5 and rest[0] in ("connect", "disconnect",
                                          "connection"):
            removing = delete or rest[0] == "disconnect"
            self.record_netgraph(("connection", *rest[1:]),
                                 None if removing else "connect")
            return True
        if len(rest) < 2 or rest[0] != "node":
            return False
        name, tail = rest[1], rest[2:]
        if not tail:
            if delete:
                self.record_netgraph(("node", name), None)
                return True
            return False
        if tail == ["shutdown"]:
            self.record_netgraph(("node", name), None)
            return True
        if tail[0] == "type" and len(tail) >= 2:
            # Create form; trailing managed/manage-hooks pairs.
            pairs = tail[2:]
            if len(pairs) % 2:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            self.record_netgraph(("node", name, "type"),
                                 None if delete else tail[1])
            for leaf, value in zip(pairs[::2], pairs[1::2]):
                if leaf not in ("managed", "manage-hooks", "interface",
                                "description"):
                    output.print_error(f"unknown command: {' '.join(tokens)}")
                    return True
                self.record_netgraph(("node", name, leaf),
                                     None if delete else value)
            return True
        if len(tail) >= 2 and tail[0] in NETGRAPH_NODE_LEAVES:
            self.record_netgraph(("node", name, tail[0]),
                                 None if delete else " ".join(tail[1:]))
            return True
        if len(tail) == 3 and (tail[0], tail[1]) in NETGRAPH_TYPED_LEAVES:
            self.record_netgraph(("node", name, tail[0], tail[1]),
                                 None if delete else tail[2])
            return True
        if len(tail) == 3 and tail[:2] == ["ether", "multicast-address"]:
            self.record_netgraph(
                ("node", name, "ether", "multicast-address", tail[2]),
                None if delete else tail[2])
            return True
        if len(tail) == 3 and tail[:2] == ["one2many", "enabled-link"]:
            self.record_netgraph(
                ("node", name, "one2many", "enabled-link", tail[2]),
                None if delete else tail[2])
            return True
        if len(tail) in (4, 6) and tail[:2] == ["vlan", "filter"]:
            value = f"{tail[4]} {tail[5]}" if len(tail) == 6 else "- -"
            self.record_netgraph(
                ("node", name, "vlan", "filter", tail[2], tail[3]),
                None if delete else value)
            return True
        if len(tail) >= 4 and tail[:2] == ["pppoe", "session"]:
            self.record_netgraph(
                ("node", name, "pppoe", "session", tail[2]),
                None if delete else " ".join(tail[3:]))
            return True
        if len(tail) == 6 and tail[:2] == ["bpf", "program"]:
            self.record_netgraph(
                ("node", name, "bpf", "program", tail[2]),
                None if delete else " ".join(tail[3:]))
            return True
        if delete and len(tail) == 1 and tail[0] in NETGRAPH_NODE_LEAVES:
            self.record_netgraph(("node", name, tail[0]), None)
            return True
        if delete and len(tail) == 2 and (tail[0], tail[1]) in \
                NETGRAPH_TYPED_LEAVES:
            self.record_netgraph(("node", name, tail[0], tail[1]), None)
            return True
        return False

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
        if "interface" in self.context and len(rest) == 1 and (
                rest[0] == "description" or rest[0] in INTERFACE_LEAVES):
            self.record_interface(rest[0], None)
            return True
        if "interface" in self.context and len(rest) == 2 and rest[0] in (
                "group", "groups", "media-option", "media-options",
                "member", "member-interface", "member-interfaces"):
            leaf = {"group": "groups", "media-option": "media-options",
                    "member": "member-interfaces",
                    "member-interface": "member-interfaces"}.get(
                        rest[0], rest[0])
            self.record(ConfigOperation(
                ("interfaces", "interface", self.context["interface"],
                 leaf, rest[1]), None))
            return True
        if "interface" in self.context and len(rest) == 2 and rest[0] in (
                "capability", "capabilities"):
            name = self.context["interface"]
            self.record(ConfigOperation(
                ("interfaces", "interface", name, "capabilities", rest[1]), None))
            return True
        if "interface" in self.context and len(rest) == 2 \
                and rest[0] in INTERFACE_CONTAINER_LEAVES \
                and rest[1] in INTERFACE_CONTAINER_LEAVES[rest[0]]:
            self.record(ConfigOperation(
                ("interfaces", "interface", self.context["interface"],
                 rest[0], rest[1]), None))
            return True
        if "interface" in self.context and len(rest) in (4, 5) \
                and rest[:2] == ["bridge", "member"]:
            self.record(ConfigOperation(
                ("interfaces", "interface", self.context["interface"],
                 "bridge", "member", rest[2], rest[3])
                + ((rest[4],) if len(rest) == 5 else ()), None))
            return True
        if "interface" in self.context and len(rest) in (2, 3) \
                and rest[0] == "carp":
            path = ("interfaces", "interface", self.context["interface"],
                    "carp", rest[1]) + ((rest[2],) if len(rest) == 3 else ())
            self.record(ConfigOperation(path, None))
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
        if rest and rest[0] == "netgraph":
            return self._record_netgraph_tokens(rest, True)
        if rest and (rest[0] == "vnet" or rest[:2] == ["create", "epair"]):
            return self._record_vnet_tokens(rest, True)
        # `no <set-path>` as a delete, for compatibility.
        return self.translate_set(rest, True)

    def _record_address(self, interface: str, prefix: str,
                        value: str | None,
                        options: list[str] | None = None) -> bool:
        """Record an address op from an ip/prefix token; value None
        deletes. Options are [leaf, value, ...] per-address augment
        leaves (vhid, anycast, eui64, ...)."""
        if "/" not in prefix:
            output.print_error(f"address '{prefix}' must be in ip/prefix-length form")
            return True
        ip, _, length = prefix.rpartition("/")
        family = "ipv6" if ":" in ip else "ipv4"
        if value is not None and options:
            if len(options) % 2 or any(
                    options[i] not in ADDRESS_OPTION_LEAVES
                    for i in range(0, len(options), 2)):
                output.print_error(
                    "address options are <leaf> <value> pairs with leaf "
                    f"one of {'/'.join(sorted(ADDRESS_OPTION_LEAVES))}")
                return True
            length += "".join(
                f" {options[i]}={options[i + 1]}"
                for i in range(0, len(options), 2))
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

    def _record_interface_create(self, name: str, clone_type: str,
                                 rest: list[str], tokens: list[str]) -> bool:
        """Record a clone-interface creation plus its parameters.

        Grammar (all parameters optional except the per-type ones
        the server requires: vlan parent-interface+vlan-id, tunnel
        source+destination together, wlan parent-device):
            create interface <name> <clone-type> [param value]...
            interface <name> clone-type <clone-type> [param value]...
        Params are any INTERFACE_LEAVES leaf, repeatable
        member-interfaces/capabilities/media-options/address,
        neighbor <ip> <mac>, any wireless interface leaf (mode,
        parent-device, mac-address, ... for wlan VAPs), and
        description <text...> last. Nothing is recorded unless the
        whole line parses; the ops commit atomically with the rest
        of the candidate.
        """
        if clone_type not in CLONE_TYPES:
            output.print_error(
                f"clone-type must be one of "
                f"{'/'.join(sorted(CLONE_TYPES))}, not '{clone_type}'")
            return True
        if clone_type != "lo" and interface_driver(name) != clone_type:
            output.print_error(
                f"interface {name} does not match clone-type "
                f"{clone_type}; FreeBSD clone names start with the "
                f"driver (e.g. {clone_type}0)")
            return True
        ops = [ConfigOperation(
            ("interfaces", "interface", name, "clone-type"), clone_type)]
        params = {}
        while rest:
            key = rest[0]
            if key == "description" and len(rest) >= 2:
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, "description"),
                    " ".join(rest[1:])))
                rest = []
            elif key in INTERFACE_LEAVES and len(rest) >= 2:
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, key), rest[1]))
                params[key] = rest[1]
                rest = rest[2:]
            elif key in ("member", "member-interface", "member-interfaces",
                         "capability", "capabilities", "media-option",
                         "media-options", "group", "groups") and len(rest) >= 2:
                leaf = {"member": "member-interfaces",
                        "member-interface": "member-interfaces",
                        "capability": "capabilities",
                        "group": "groups",
                        "media-option": "media-options"}.get(key, key)
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, leaf, rest[1]),
                    rest[1]))
                rest = rest[2:]
            elif key == "address" and len(rest) >= 2:
                if "/" not in rest[1]:
                    output.print_error(
                        f"address '{rest[1]}' must be in "
                        f"ip/prefix-length form")
                    return True
                ip, _, length = rest[1].rpartition("/")
                family = "ipv6" if ":" in ip else "ipv4"
                value = length
                rest = rest[2:]
                while len(rest) >= 2 and rest[0] in ADDRESS_OPTION_LEAVES:
                    value += f" {rest[0]}={rest[1]}"
                    rest = rest[2:]
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, "address", family, ip),
                    value))
            elif key in ("neighbor", "arp") and len(rest) >= 3:
                family = "ipv6" if ":" in rest[1] else "ipv4"
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, "neighbor", family,
                     rest[1]), rest[2]))
                rest = rest[3:]
            elif key in INTERFACE_CONTAINER_LEAVES and len(rest) >= 3 \
                    and rest[1] in INTERFACE_CONTAINER_LEAVES[key]:
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, key, rest[1]),
                    rest[2]))
                params[f"{key} {rest[1]}"] = rest[2]
                rest = rest[3:]
            elif key == "bridge" and len(rest) >= 5 \
                    and rest[1] == "member" and (
                        rest[3] in BRIDGE_MEMBER_LEAVES
                        or rest[3] == "tagged"):
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, "bridge", "member",
                     rest[2], rest[3]), rest[4]))
                rest = rest[5:]
            elif key == "carp" and len(rest) >= 4 \
                    and rest[2] in CARP_LEAVES:
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, "carp", rest[1],
                     rest[2]), rest[3]))
                rest = rest[4:]
            elif key in WIRELESS_INTERFACE_LEAVES and len(rest) >= 2:
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, "wireless", key),
                    rest[1]))
                params[key] = rest[1]
                rest = rest[2:]
            else:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
        if clone_type == "wlan" and "parent-device" not in params:
            output.print_error(
                "creating a wlan VAP needs parent-device <radio> "
                "(e.g. create interface wlan0 wlan parent-device "
                "iwlwifi0 mode station); nothing recorded")
            return True
        if clone_type == "vlan" and not (
                "parent-interface" in params and "vlan-id" in params):
            output.print_error(
                "creating a vlan needs parent-interface <iface> and "
                "vlan-id <1..4094>; nothing recorded")
            return True
        if clone_type in ("gif", "gre", "vxlan") and (
                ("tunnel-source" in params)
                != ("tunnel-destination" in params)):
            output.print_error(
                "tunnel-source and tunnel-destination must be set "
                "together; nothing recorded")
            return True
        if clone_type == "wlan":
            # The VAP parent-device leafref targets the radio list;
            # record the radio entry in the same candidate.
            ops.insert(0, ConfigOperation(
                ("wireless", "radio", params["parent-device"]),
                params["parent-device"]))
        for op in ops:
            self.record(op)
        return True

    def _record_wireless_vap_create(self, tokens: list[str]) -> bool:
        """create wireless vap <name> parent <radio> mode <mode>
        [param value]... -- the parent/mode spelling of
        create interface <name> wlan parent-device <radio> ...;
        remaining params are the wireless interface leaves
        (mac-address, vap-bssid, unique-bssid, beacons, country,
        ...) plus description/address as in the clone form."""
        if len(tokens) < 4:
            output.print_error(
                "usage: create wireless vap <wlanN> parent <radio> "
                "mode <station|adhoc|ibss|mesh|monitor|hostap|wds> "
                "[param value]...")
            return True
        name, rest = tokens[3], list(tokens[4:])
        translated: list[str] = []
        while rest:
            key = rest[0]
            if key == "description":
                translated.extend(rest)
                break
            if len(rest) < 2:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            translated.append(
                "parent-device" if key == "parent" else key)
            translated.append(rest[1])
            rest = rest[2:]
        return self._record_interface_create(name, "wlan", translated,
                                             tokens)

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
            if len(tokens) == 2 and tokens[0] in INTERFACE_LEAVES:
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
            if len(tokens) == 2 and tokens[0] in ("group", "groups"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "groups", tokens[1]),
                    tokens[1]))
                return True
            if len(tokens) == 3 and tokens[0] in INTERFACE_CONTAINER_LEAVES \
                    and tokens[1] in INTERFACE_CONTAINER_LEAVES[tokens[0]]:
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, tokens[0], tokens[1]),
                    tokens[2]))
                return True
            if tokens[0] == "lagg" and len(tokens) == 3 \
                    and tokens[1] == "hash":
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "lagg", "hash",
                     tokens[2]), tokens[2]))
                return True
            if len(tokens) == 5 and tokens[:2] == ["bridge", "member"] and (
                    tokens[3] in BRIDGE_MEMBER_LEAVES
                    or tokens[3] == "tagged"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "bridge", "member",
                     tokens[2], tokens[3]), tokens[4]))
                return True
            if len(tokens) == 5 and tokens[:2] == ["bridge", "static-address"]:
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "bridge",
                     "static-address", tokens[2], tokens[3], tokens[4]),
                    "1"))
                return True
            if len(tokens) == 4 and tokens[:2] == ["vxlan", "ftable-entry"]:
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "vxlan",
                     "ftable-entry", tokens[2], tokens[3]), "1"))
                return True
            if len(tokens) == 4 and tokens[0] == "carp" \
                    and tokens[2] in CARP_LEAVES:
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "carp", tokens[1],
                     tokens[2]), tokens[3]))
                return True
            if len(tokens) >= 3 and tokens[1] == "address" and tokens[0] in ("ip", "ipv6"):
                return self._record_address(name, tokens[2], tokens[2],
                                            tokens[3:])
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
                return self._record_interface_create(
                    tokens[1], tokens[3], tokens[4:], tokens)
            if tokens[:3] == ["create", "wireless", "vap"]:
                return self._record_wireless_vap_create(tokens)
            if len(tokens) == 5 and tokens[:2] == ["wireless", "radio"] \
                    and tokens[3] in WIRELESS_RADIO_LEAVES:
                self.record_wireless_radio(tokens[2], tokens[3],
                                           tokens[4])
                return True
            if len(tokens) >= 4 and tokens[:2] == ["create", "interface"]:
                return self._record_interface_create(
                    tokens[2], tokens[3], tokens[4:], tokens)
            if len(tokens) == 3 and tokens[:2] == ["delete", "interface"]:
                self.record(ConfigOperation(
                    ("interfaces", "interface", tokens[2]), None))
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
            if tokens[0] == "netgraph":
                if self._record_netgraph_tokens(tokens, False):
                    return True
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            if tokens[0] == "vnet" or tokens[:2] == ["create", "epair"]:
                if self._record_vnet_tokens(tokens, False):
                    return True
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            if tokens[0] in ("nacm", "keystore", "truststore"):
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
        truststore config forms (set keystore ... / set truststore ...).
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

    def _translate_keystore(self, rest: list[str], delete: bool) -> bool:
        """keystore/truststore config forms (Junos set/delete and,
        via _configure_hierarchical, Cisco/FRR hierarchical):

          keystore symmetric-key <name> <leaf> <value>
          keystore asymmetric-key <name> <leaf> <value>
          keystore asymmetric-key <name> certificate <cert> cert-data <b64>
          truststore certificate-bag <bag> description <text...>
          truststore certificate-bag <bag> certificate <cert> cert-data <b64>
          truststore public-key-bag <bag> description <text...>
          truststore public-key-bag <bag> public-key <key> <leaf> <value>
        Delete forms drop the leaf/value (whole entry/bag/cert/key).
        Secret values ride in the candidate operation only; display
        masks them (display_value)."""
        def rec(path: tuple[str, ...], value: str = "") -> bool:
            self.record(ConfigOperation(path, None if delete else value))
            return True

        if rest[0] == "keystore" and len(rest) >= 3:
            kind, name, tail = rest[1], rest[2], rest[3:]
            base = ("keystore", kind, name)
            if kind == "symmetric-key":
                if not tail:
                    return rec(base) if delete else False
                if len(tail) in (1, 2) and tail[0] in KEYSTORE_SYMMETRIC_LEAVES:
                    if tail[0] == "hidden" and len(tail) == 1 and not delete:
                        return rec(base + ("hidden",), "true")
                    return rec(base + (tail[0],),
                               tail[1] if len(tail) == 2 else "")
                return False
            if kind == "asymmetric-key":
                if not tail:
                    return rec(base) if delete else False
                if tail[0] == "certificate" and len(tail) >= 2:
                    cert = tail[1]
                    if len(tail) == 2:
                        return rec(base + ("certificate", cert)) if delete else False
                    if len(tail) in (3, 4) and tail[2] == "cert-data":
                        return rec(base + ("certificate", cert, "cert-data"),
                                   tail[3] if len(tail) == 4 else "")
                    return False
                if len(tail) in (1, 2) and tail[0] in KEYSTORE_ASYMMETRIC_LEAVES:
                    if tail[0] == "hidden-private-key" and len(tail) == 1 \
                            and not delete:
                        return rec(base + ("hidden-private-key",), "true")
                    return rec(base + (tail[0],),
                               tail[1] if len(tail) == 2 else "")
                return False
            return False
        if rest[0] == "truststore" and len(rest) >= 3:
            kind, bag, tail = rest[1], rest[2], rest[3:]
            base = ("truststore", kind, bag)
            if kind not in ("certificate-bag", "public-key-bag"):
                return False
            if not tail:
                return rec(base) if delete else False
            if tail[0] == "description" and (len(tail) >= 2 or delete):
                return rec(base + ("description",), " ".join(tail[1:]))
            if kind == "certificate-bag" and tail[0] == "certificate" \
                    and len(tail) >= 2:
                cert = tail[1]
                if len(tail) == 2:
                    return rec(base + ("certificate", cert)) if delete else False
                if len(tail) in (3, 4) and tail[2] == "cert-data":
                    return rec(base + ("certificate", cert, "cert-data"),
                               tail[3] if len(tail) == 4 else "")
                return False
            if kind == "public-key-bag" and tail[0] == "public-key" \
                    and len(tail) >= 2:
                key = tail[1]
                if len(tail) == 2:
                    return rec(base + ("public-key", key)) if delete else False
                if len(tail) in (3, 4) and tail[2] in (
                        "public-key-format", "public-key"):
                    return rec(base + ("public-key", key, tail[2]),
                               tail[3] if len(tail) == 4 else "")
                return False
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

        if rest and rest[0] == "netgraph":
            return self._record_netgraph_tokens(rest, delete)

        if rest and (rest[0] == "vnet"
                     or rest[:2] == ["create", "epair"]):
            return self._record_vnet_tokens(rest, delete)

        if rest and rest[0] in ("keystore", "truststore"):
            return self._translate_keystore(rest, delete)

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

        if rest[:2] == ["wireless", "radio"] and len(rest) >= 3:
            name = rest[2]
            if len(rest) == 3:
                return rec(("wireless", "radio", name),
                           None if delete else name)
            if len(rest) in (4, 5) and rest[3] in WIRELESS_RADIO_LEAVES:
                return rec(("wireless", "radio", name, rest[3]),
                           rest[4] if len(rest) == 5 else "")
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
            if setting in INTERFACE_LEAVES \
                    and (len(values) == 1 or (delete and not values)):
                return rec(base + (setting,), values[0] if values else "")
            if setting in ("capabilities", "media-options", "member-interfaces",
                           "groups") and len(values) == 1:
                return rec(base + (setting, values[0]), values[0])
            if setting in INTERFACE_CONTAINER_LEAVES and (
                    len(values) == 2 and values[0]
                    in INTERFACE_CONTAINER_LEAVES[setting]
                    or delete and len(values) == 1 and values[0]
                    in INTERFACE_CONTAINER_LEAVES[setting]):
                return rec(base + (setting, values[0]),
                           values[1] if len(values) == 2 else "")
            if setting == "lagg" and len(values) == 2 \
                    and values[0] == "hash":
                return rec(base + ("lagg", "hash", values[1]), values[1])
            if setting == "bridge" and values[:1] == ["member"] and (
                    len(values) == 4 and (values[2] in BRIDGE_MEMBER_LEAVES
                                          or values[2] == "tagged")
                    or delete and len(values) == 3):
                if delete and len(values) == 4 and values[2] == "tagged":
                    return rec(base + ("bridge", "member", values[1],
                                       "tagged", values[3]))
                return rec(base + ("bridge", "member", values[1], values[2]),
                           values[3] if len(values) == 4 else "")
            if setting == "bridge" and values[:1] == ["static-address"] \
                    and len(values) == 4:
                return rec(base + ("bridge", "static-address", values[1],
                                   values[2], values[3]),
                           None if delete else "1")
            if setting == "vxlan" and values[:1] == ["ftable-entry"] \
                    and len(values) == 3:
                return rec(base + ("vxlan", "ftable-entry", values[1],
                                   values[2]),
                           None if delete else "1")
            if setting == "carp" and (
                    len(values) == 3 and values[1] in CARP_LEAVES
                    or delete and len(values) in (1, 2)):
                if len(values) == 1:
                    return rec(base + ("carp", values[0]))
                return rec(base + ("carp", values[0], values[1]),
                           values[2] if len(values) == 3 else "")
            if setting == "address" and len(values) >= 1:
                return self._record_address(name, values[0],
                                            None if delete else values[0],
                                            values[1:])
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
                        "tcp-urgent-pointer", "tcp-options", "udp-length",
                        "eth-source-mac", "eth-source-mac-mask",
                        "eth-destination-mac", "eth-destination-mac-mask",
                        "ethertype"):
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
        if interface.get("tunnel_network_instance") or \
                interface.get("tunnel_fib") is not None:
            tunnel_ni = interface.get("tunnel_network_instance") or "-"
            if interface.get("tunnel_fib") is not None:
                tunnel_ni += f" (tunnelfib {interface['tunnel_fib']})"
            line("tunnel-ni", tunnel_ni)
        line("rate", f"{interface['speed'] / 1_000_000:.0f}Mb/s" if interface["speed"] else "-")
        line("media", interface["media"] or "-")
        line("media active", interface["media_active"] or "-")
        line("media supported", " ".join(interface["media_supported"]) or "-")
        line("capabilities", " ".join(interface["capabilities_enabled"]) or "-")
        line("cap. supported", " ".join(interface["capabilities_supported"]) or "-")
        # Kernel/per-type state from the operational entries
        # (kernel-state, geneve-state, bridge-state, ...): show the
        # stelleri-interfaces state containers, grouped by container.
        state_entries = {}
        for path, value in interface.get("entries", []):
            for container in ("kernel-state", "vlan-state", "bridge-state",
                              "lagg-state", "tunnel-state", "vxlan-state",
                              "geneve-state", "carp-state", "pfsync-state"):
                marker = f":{container}/"
                if marker in path:
                    leaf = path.split(marker, 1)[1]
                    state_entries.setdefault(container, []).append(
                        f"{leaf}={value}")
        for container in sorted(state_entries):
            line(container, " ".join(state_entries[container]))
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
            output.print_line(f"{path} = {masked_entry_value(path, value)}")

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
            eth_lines = []
            for ace in acl.get("ace_details") or []:
                def with_mask(mac, mask):
                    if not mac:
                        return "-"
                    return f"{mac}/{mask}" if mask else mac
                if ace.get("eth_source_mac") or ace.get("eth_destination_mac") \
                        or ace.get("ethertype"):
                    eth_lines.append(
                        f"{ace['name']} "
                        f"{with_mask(ace.get('eth_source_mac'), ace.get('eth_source_mac_mask'))}"
                        f" -> "
                        f"{with_mask(ace.get('eth_destination_mac'), ace.get('eth_destination_mac_mask'))}"
                        f" {ace.get('ethertype') or '-'}")
            rows.append([
                acl["name"],
                (acl["type"] or "-").rsplit(":", 1)[-1],
                "-" if acl.get("ipfw_set") is None else str(acl["ipfw_set"]),
                "\n".join(summaries) or "-",
                "\n".join(eth_lines) or "-",
            ])
        output.print_table("ACLs",
            ["name", "type", "ipfw-set", "aces", "eth (src -> dst type)"],
            rows)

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

    def do_show_wireless_radios(self, params: dict[str, str]) -> None:
        radios = self.client.wireless_radios()
        wanted = params.get("radio")
        if wanted:
            radios = [r for r in radios if r["name"] == wanted]
        if not radios:
            output.print_line(
                "(no wireless parent radios in the operational data; "
                "parents are the net.wlan.devices devices, e.g. "
                "ath0/iwlwifi0, not interfaces)")
            return
        rows = []
        for radio in radios:
            bands = ",".join(
                band.replace("FREQ_", "").replace("GHZ", " GHz")
                for band in radio.get("bands") or []) or "-"
            rows.append([
                radio["name"],
                radio.get("driver") or "-",
                "yes" if radio.get("present") else "no",
                ",".join(radio.get("vaps") or []) or "-",
                ",".join(radio.get("supported_modes") or []) or "-",
                bands,
                str(len(radio.get("channels") or [])),
                radio.get("country") or "-",
                "-" if radio.get("tx_power_db") is None
                else f"{radio['tx_power_db']:.1f} dBm",
                "-" if radio.get("tx_power_max_db") is None
                else f"{radio['tx_power_max_db']:.1f} dBm",
                ",".join(radio.get("capabilities") or []) or "-",
            ])
        output.print_table("Wireless parent radios",
            ["radio", "driver", "present", "vaps", "modes", "bands",
             "channels", "country", "tx-power", "tx-power-max",
             "capabilities"], rows)
        if wanted:
            for radio in radios:
                channels = radio.get("channels") or []
                if channels:
                    rows = [[
                        str(c["channel"]) if c["channel"] else "-",
                        f"{c['frequency']} MHz",
                        (c["operating_frequency"] or "-").replace(
                            "FREQ_", "").replace("GHZ", " GHz"),
                        f"{c['width_mhz']} MHz" if c["width_mhz"] else "-",
                        "-" if c["max_tx_power_db"] is None
                        else f"{c['max_tx_power_db']:.1f} dBm",
                    ] for c in channels]
                    output.print_table(
                        f"Channels of {radio['name']}",
                        ["channel", "frequency", "band", "width",
                         "max-tx-power"], rows)

    def do_show_netgraph(self, params: dict[str, str]) -> None:
        state = self.client.netgraph_state()
        if not state.get("available"):
            output.print_line(
                "netgraph unavailable: "
                + (state.get("error") or "no state reported"))
            return
        wanted = params.get("node")
        configured = {node["name"]: node
                      for node in state.get("configured") or []}
        rows = []
        for node in state.get("nodes") or []:
            if wanted and node["name"] != wanted:
                continue
            entry = configured.get(node["name"]) or {}
            rows.append([
                node["name"] or "(unnamed)",
                node["type"],
                str(node["id"]),
                str(node["hook_count"]),
                "yes" if entry else "no",
                ("true" if entry.get("managed") else "false")
                if entry else "-",
                entry.get("interface") or "-",
            ])
        for name, entry in configured.items():
            if wanted and name != wanted:
                continue
            if not entry.get("present"):
                rows.append([name, entry["type"], "-", "-",
                             "yes", "true" if entry.get("managed")
                             else "false",
                             entry.get("interface") or "-"])
        if not rows:
            output.print_line("(no netgraph nodes)")
            return
        output.print_table("Netgraph nodes",
            ["node", "type", "id", "hooks", "configured", "managed",
             "interface"], rows)

    def do_show_netgraph_hooks(self, params: dict[str, str]) -> None:
        state = self.client.netgraph_state()
        if not state.get("available"):
            output.print_line(
                "netgraph unavailable: "
                + (state.get("error") or "no state reported"))
            return
        rows = []
        seen = set()
        for node in state.get("nodes") or []:
            for hook in node.get("hooks") or []:
                edge = tuple(sorted([
                    (node["name"] or f"[{node['id']}]", hook["name"]),
                    (hook["peer_node"] or f"[{hook['peer_id']}]",
                     hook["peer_hook"])]))
                if edge in seen:
                    continue
                seen.add(edge)
                rows.append([edge[0][0], edge[0][1], edge[1][0],
                             edge[1][1]])
        if not rows:
            output.print_line("(no netgraph hooks connected)")
            return
        output.print_table("Netgraph topology",
            ["node", "hook", "peer-node", "peer-hook"], rows)
        connections = state.get("connections") or []
        if connections:
            rows = [[c["node"], c["hook"], c["peer_node"], c["peer_hook"]]
                    for c in connections]
            output.print_table("Configured netgraph connections",
                ["node", "hook", "peer-node", "peer-hook"], rows)

    def do_show_netgraph_types(self, params: dict[str, str]) -> None:
        state = self.client.netgraph_state()
        if not state.get("available"):
            output.print_line(
                "netgraph unavailable: "
                + (state.get("error") or "no state reported"))
            return
        rows = [[entry["name"], str(entry["hook_count"])]
                for entry in state.get("types") or []]
        if not rows:
            output.print_line("(no netgraph node types installed)")
            return
        output.print_table("Netgraph node types", ["type", "hooks"], rows)


    def do_show_vnet(self, params: dict[str, str]) -> None:
        """show vnet / show jails: jail bindings with kernel state
        and epair pairs with peer ends, all from NETCONF."""
        wanted = params.get("jail")
        jails = self.client.vnet_jails()
        rows = []
        for jail in jails:
            if wanted and jail["name"] != wanted:
                continue
            assigned = ", ".join(
                f"{entry['name']}:{entry['location']}"
                for entry in jail.get("assigned") or []) or "-"
            if jail.get("present_error"):
                inside = jail["present_error"]
            else:
                inside = ", ".join(
                    jail.get("interfaces_present") or []) or "-"
            rows.append([
                jail["name"],
                "yes" if jail.get("present") else "absent",
                "-" if jail.get("jid") is None else str(jail["jid"]),
                "true" if jail.get("vnet") else "false",
                "true" if jail.get("enabled") else "false",
                assigned,
                inside,
            ])
        if rows:
            output.print_table("Vnet jails",
                ["jail", "present", "jid", "vnet", "enabled",
                 "assigned", "interfaces in jail"], rows)
        elif wanted:
            output.print_line(f"(no vnet jail binding {wanted})")
        else:
            output.print_line("(no vnet jail bindings)")
        pairs = self.client.epair_pairs()
        rows = []
        for pair in pairs:
            rows.append([
                pair["name"],
                f"{pair['a_interface']} peer {pair['b_interface']}",
                pair.get("a_jail") or "host",
                pair.get("a_location") or "-",
                f"{pair['b_interface']} peer {pair['a_interface']}",
                pair.get("b_jail") or "host",
                pair.get("b_location") or "-",
            ])
        if rows:
            output.print_table("Epair pairs",
                ["pair", "a-end", "a-jail", "a-location",
                 "b-end", "b-jail", "b-location"], rows)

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
        def filter_text(subscription):
            subtree = (subscription.get("stream_subtree_filter")
                       or subscription.get("datastore_subtree_filter") or [])
            if subtree:
                return "subtree:" + ",".join(
                    path + (f"={value}" if value else "")
                    for path, value in subtree)
            return (subscription["stream_xpath_filter"]
                    or subscription["datastore_xpath_filter"] or "-")

        rows = [[str(s["id"]), s["stream"] or s["datastore"] or "-",
                 filter_text(s), s["stop_time"] or "-"]
                for s in subscriptions]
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
            output.print_line(f"{path} = {masked_entry_value(path, value)}")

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
        }
        prefix = prefixes[params["area"]]
        entries = [(path, value) for path, value in self.client.running_config()
                   if path.startswith(prefix)]
        self._print_entries(entries, f"(no {params['area']} configuration)")

    def do_show_keystore(self, params: dict[str, str]) -> None:
        """show keystore: masked structured tables. Secret material
        is never printed (client structs carry none)."""
        store = self.client.keystore()
        symmetric = store.get("symmetric_keys") or []
        asymmetric = store.get("asymmetric_keys") or []
        if not symmetric and not asymmetric:
            output.print_line("(no keystore keys in the running configuration)")
            return
        if symmetric:
            def encrypted_by(key):
                ref = key.get("encrypted_by_symmetric_key_ref") or \
                    key.get("encrypted_by_asymmetric_key_ref")
                return ref or "-"
            rows = [[
                key["name"],
                (key.get("key_format") or "-").rsplit(":", 1)[-1],
                key.get("key_type") or "-",
                "********" if key.get("key_type") in ("cleartext", "encrypted")
                else "-",
                (key.get("encrypted_value_format") or "-").rsplit(":", 1)[-1],
                encrypted_by(key),
            ] for key in symmetric]
            output.print_table("Keystore symmetric keys",
                ["name", "key-format", "type", "value",
                 "encrypted-format", "encrypted-by"], rows)
        if asymmetric:
            rows = [[
                key["name"],
                (key.get("public_key_format") or "-").rsplit(":", 1)[-1],
                "present" if key.get("has_public_key") else "-",
                (key.get("private_key_format") or "-").rsplit(":", 1)[-1],
                key.get("private_key_type") or "-",
                "********" if key.get("private_key_type") in (
                    "cleartext", "encrypted") else "-",
                ",".join(key.get("certificates") or []) or "-",
            ] for key in asymmetric]
            output.print_table("Keystore asymmetric keys",
                ["name", "public-format", "public-key", "private-format",
                 "private-type", "private-value", "certificates"], rows)

    def do_show_truststore(self, params: dict[str, str]) -> None:
        """show truststore: masked structured tables (cert/key
        presence and formats only, never the blobs)."""
        store = self.client.truststore()
        certificates = store.get("certificates") or []
        public_keys = store.get("public_keys") or []
        if not certificates and not public_keys:
            output.print_line(
                "(no truststore bags in the running configuration)")
            return
        if certificates:
            rows = [[
                cert["bag"],
                cert.get("bag_description") or "-",
                cert.get("name") or "-",
                "present" if cert.get("has_cert_data") else "-",
            ] for cert in certificates]
            output.print_table("Truststore certificates",
                ["bag", "description", "certificate", "cert-data"], rows)
        if public_keys:
            rows = [[
                key["bag"],
                key.get("bag_description") or "-",
                key.get("name") or "-",
                (key.get("public_key_format") or "-").rsplit(":", 1)[-1],
                "present" if key.get("has_public_key") else "-",
            ] for key in public_keys]
            output.print_table("Truststore public keys",
                ["bag", "description", "public-key", "format", "value"],
                rows)

    # -- stelleri-wireless RPC handlers ---------------------------------
    def do_wireless_scan(self, params: dict[str, str]) -> None:
        """wireless scan <interface>: wireless-scan RPC (triggers a
        scan; `show wireless scan` only reads the cache)."""
        results = self.client.wireless_scan(params["interface"])
        if not results:
            output.print_line(
                f"(no scan results returned for {params['interface']})")
            return
        rows = [[
            scan["interface"],
            scan["ssid"] or "(hidden)",
            scan["bssid"],
            f"{scan['frequency']} MHz" if scan["frequency"] else "-",
            "-" if scan["signal_db"] is None else f"{scan['signal_db']} dBm",
            scan["security"] or "-",
        ] for scan in results]
        output.print_table("Wireless scan results",
            ["interface", "ssid", "bssid", "frequency", "signal",
             "security"], rows)

    def do_wps_push_button(self, params: dict[str, str]) -> None:
        self.client.wps_push_button(params["interface"],
                                    params.get("bssid"))
        output.print_line(
            f"WPS push-button enrolment started on {params['interface']}"
            + (f" (bssid {params['bssid']})" if params.get("bssid") else ""))

    def do_wps_pin(self, params: dict[str, str]) -> None:
        # Optional token is a bssid (contains ':') or a PIN (digits).
        token = params.get("token")
        bssid = token if token and ":" in token else None
        pin = token if token and ":" not in token else None
        used = self.client.wps_pin(params["interface"], bssid, pin)
        output.print_line(
            f"WPS PIN enrolment started on {params['interface']}"
            + (f"; PIN in use: {used}" if used else ""))

    def do_dpp_bootstrap(self, params: dict[str, str]) -> None:
        self.client.dpp_bootstrap_qr_code(params["interface"], params["uri"])
        output.print_line(
            f"DPP bootstrap started on {params['interface']}")

    def do_show_system(self, params: dict[str, str]) -> None:
        """show system: structured ietf-system configuration
        (hostname/timezone/DNS/NTP) plus system-state."""
        config = self.client.system_config()
        for label, key in (("hostname", "hostname"), ("contact", "contact"),
                           ("location", "location"),
                           ("timezone-name", "timezone_name")):
            output.print_line(f"{label}: {config.get(key) or '-'}")
        if config.get("timezone_utc_offset") is not None:
            output.print_line(
                f"timezone-utc-offset: {config['timezone_utc_offset']} minutes")
        ntp_enabled = config.get("ntp_enabled")
        output.print_line(
            "ntp enabled: "
            + ("-" if ntp_enabled is None else str(ntp_enabled).lower()))
        if config.get("ntp_servers"):
            rows = [[server["name"], server["address"] or "-",
                     server["association_type"] or "-",
                     "-" if server.get("iburst") is None
                     else str(server["iburst"]).lower(),
                     "-" if server.get("prefer") is None
                     else str(server["prefer"]).lower()]
                    for server in config["ntp_servers"]]
            output.print_table("NTP servers",
                               ["name", "address", "association", "iburst",
                                "prefer"], rows)
        if config.get("dns_search"):
            output.print_line(
                "dns search: " + ", ".join(config["dns_search"]))
        if config.get("dns_servers"):
            rows = [[server["name"], server["address"] or "-"]
                    for server in config["dns_servers"]]
            output.print_table("DNS servers", ["name", "address"], rows)
        for label, key in (("dns timeout", "dns_timeout"),
                           ("dns attempts", "dns_attempts")):
            if config.get(key) is not None:
                output.print_line(f"{label}: {config[key]}")
        self.do_show_system_state(params)

    def do_show_system_state(self, params: dict[str, str]) -> None:
        """show system-state: ietf-system platform/clock state."""
        state = self.client.system_state()
        if not state.get("available"):
            output.print_line("(no system-state reported by the instance)")
            return
        for label, key in (("os-name", "os_name"),
                           ("os-release", "os_release"),
                           ("os-version", "os_version"),
                           ("machine", "machine"),
                           ("current-datetime", "current_datetime"),
                           ("boot-datetime", "boot_datetime")):
            output.print_line(f"{label}: {state.get(key) or '-'}")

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
            kwargs = {"stream": params.get("target", "NETCONF")}
            if params.get("subtree"):
                kwargs["stream_subtree_filter"] = [
                    (params["subtree"], params.get("value"))]
            elif params.get("xpath"):
                kwargs["stream_xpath_filter"] = params["xpath"]
            established = self.client.establish_subscription(**kwargs)
            output.print_line(f"subscription {established['id']} established")
        elif action in ("establish-periodic", "establish-on-change"):
            kwargs = {"datastore": params.get("target", "operational"),
                      "trigger": "periodic" if action.endswith("periodic")
                      else "on-change"}
            if params.get("subtree"):
                kwargs["datastore_subtree_filter"] = [
                    (params["subtree"], params.get("value"))]
            elif params.get("xpath"):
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
        elif action == "modify-stream-subtree":
            if not params["id"].isdigit():
                output.print_error(f"subscription id must be a number, not '{params['id']}'")
                return
            self.client.modify_subscription(
                int(params["id"]), stream="NETCONF",
                stream_subtree_filter=[(params["subtree"], params.get("value"))])
            output.print_line(f"subscription {params['id']} modified")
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
            output.print_line(
                f"  {path} = {masked_entry_value(path, value)}")
        for change in notification.get("changes", []):
            output.print_line(
                f"  {change['operation']} {change['target']} (edit {change['edit_id']})")
            for path, value in change.get("entries", []):
                output.print_line(
                    f"    {path} = {masked_entry_value(path, value)}")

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
        clone = interface.get("clone_type", "") or interface_driver(
            interface.get("name", ""))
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
        if type_name == "tunnel" or clone in ("gif", "gre", "vxlan",
                                              "geneve", "tun"):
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
            def tunnel_ni(i):
                # bind-tunnel-ni-name plus the numeric kernel
                # tunnel-fib (SIOCGTUNFIB) when reported.
                name = i.get("tunnel_network_instance") or \
                    leaf(i, "bind-tunnel-ni-name")
                fib = i.get("tunnel_fib")
                if fib is None:
                    state = leaf(i, "tunnel-fib")
                    fib = state if state != "-" else None
                if name != "-" and fib is not None:
                    return f"{name} (fib {fib})"
                return name if name != "-" else \
                    (f"fib {fib}" if fib is not None else "-")
            columns = ["name", "oper", "clone-type", "source", "destination",
                       "tunnel-ni", "addresses"]
            rows = [[i["name"], i["oper_status"] or "-",
                     i.get("clone_type") or interface_driver(i["name"]),
                     i.get("tunnel_source") or leaf(i, "tunnel-source", "local"),
                     i.get("tunnel_destination")
                     or leaf(i, "tunnel-destination", "remote", "group"),
                     tunnel_ni(i),
                     addresses(i)] for i in interfaces]
        output.print_table(f"{kind.capitalize()} interfaces", columns, rows)

    # -- commit / rollback --------------------------------------------------
    def _plan_commit(self, operations: list[ConfigOperation]) -> dict:
        """Plan operations into one multi-domain edit batch (the
        client library's apply_edit_batch dict). Raises ValueError
        before anything is applied when an operation cannot be
        committed, so a bad candidate never partially applies for a
        local reason; the batch itself is one edit-config + one
        commit on the server, so it never partially applies there
        either."""
        for operation in operations:
            error = validate_operation(operation)
            if error:
                raise ValueError(error)
        batch: dict[str, list] = {}
        interface_edits: dict[str, dict] = {}
        lldp_global: dict = {}
        lldp_interfaces: dict[str, dict] = {}
        acl_edits: dict[str, dict] = {}
        ni_edits: dict[str, dict] = {}
        system_edit: dict = {"_ops": []}
        nacm_edit: dict = {"_ops": []}
        ipfw_edit: dict = {"_ops": [], "nat44": {}, "pipes": {}, "queues": {}}
        yang_edits: list = []
        wireless_edits: dict[tuple[str, str], dict] = {}
        wireless_radio_edits: dict[str, dict] = {}
        netgraph_edits: dict[str, dict] = {}
        vnet_jail_edits: dict[str, dict] = {}
        epair_edits: dict[str, dict] = {}
        symmetric_key_edits: dict[str, dict] = {}
        asymmetric_key_edits: dict[str, dict] = {}
        truststore_cert_edits: dict[tuple[str, str], dict] = {}
        truststore_pubkey_edits: dict[tuple[str, str], dict] = {}

        def add(domain, edit):
            batch.setdefault(domain, []).append(edit)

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
                    add("interfaces", {"name": name, "remove": True})
                elif len(path) >= 4 and path[3] == "wireless":
                    if len(path) == 4:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        add("wireless", {"interface": name, "remove": True})
                    elif len(path) == 5 and path[4] in WIRELESS_INTERFACE_LEAVES:
                        entry = wireless_edits.setdefault((name, ""), {"_ops": []})
                        key = path[4].replace("-", "_")
                        if remove:
                            raise ValueError(
                                f"cannot delete wireless {path[4]}; set a "
                                f"new value or delete the wireless container")
                        entry[key] = value == "true" if key in (
                            "power_save", "background_scan", "unique_bssid",
                            "beacons") else \
                            int(value) if key in (
                                "scan_interval", "signal_threshold_db",
                                "short_interval", "long_interval",
                                "relative_rssi") else value
                        entry["_ops"].append(operation)
                    elif len(path) == 6 and path[4] == "network":
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        add("wireless", {"interface": name, "ssid": path[5],
                                         "remove": True})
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
                        if key == "frequency":
                            entry.setdefault("frequencies", []).append(
                                int(value))
                        else:
                            entry[key] = value == "true" if key in (
                                "enabled", "hidden", "fast_transition",
                                "proactive_key_caching", "fils",
                                "wps_disabled") else \
                                int(value) if key == "priority" else value
                        entry["_ops"].append(operation)
                    else:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                elif len(path) == 6 and path[3] == "address":
                    tokens = value.split() if value is not None else []
                    local_leaves = {}
                    for token in tokens[1:]:
                        opt, _, opt_value = token.partition("=")
                        local_leaves[opt] = opt_value
                    add("addresses", {
                        "interface": name, "family": path[4], "ip": path[5],
                        "prefix_length": int(tokens[0]) if tokens else 0,
                        "local_leaves": local_leaves,
                        "remove": remove})
                elif len(path) == 6 and path[3] == "neighbor":
                    add("neighbors", {
                        "interface": name, "family": path[4], "ip": path[5],
                        "link_layer_address": value, "remove": remove})
                elif len(path) == 5 and path[3] in (
                        "capabilities", "media-options", "member-interfaces",
                        "groups"):
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    if path[3] == "groups":
                        key = "remove_local_leaf_lists" if remove \
                            else "local_leaf_lists"
                        entry.setdefault(key, {}).setdefault(
                            "groups", []).append(path[4])
                    else:
                        key = {"capabilities": "capabilities",
                               "media-options": "media_options",
                               "member-interfaces": "member_interfaces"}[path[3]]
                        remove_key = "remove_" + key
                        if remove:
                            entry.setdefault(remove_key, []).append(path[4])
                        else:
                            entry.setdefault(key, []).append(path[4])
                    entry["_ops"].append(operation)
                elif len(path) == 5 and path[3] in INTERFACE_CONTAINER_LEAVES:
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    leaf_path = f"{path[3]}/{path[4]}"
                    if remove:
                        entry.setdefault("remove_local_leaves", {})[
                            leaf_path] = \
                            INTERFACE_CONTAINER_LEAVES[path[3]][path[4]][1]
                        entry.get("local_leaves", {}).pop(leaf_path, None)
                    else:
                        entry.setdefault("local_leaves", {})[leaf_path] = value
                    entry["_ops"].append(operation)
                elif len(path) == 6 and path[3:5] == ("lagg", "hash"):
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    key = "remove_local_leaf_lists" if remove \
                        else "local_leaf_lists"
                    entry.setdefault(key, {}).setdefault(
                        "lagg/hash", []).append(path[5])
                    entry["_ops"].append(operation)
                elif len(path) == 7 and path[3:5] == ("bridge", "member"):
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    leaf_path = f"bridge/member[name='{path[5]}']/{path[6]}"
                    if path[6] == "tagged":
                        entry.setdefault("local_leaf_lists", {}).setdefault(
                            leaf_path, []).append(value)
                    elif remove:
                        entry.setdefault("remove_local_leaves", {})[
                            leaf_path] = BRIDGE_MEMBER_LEAVES[path[6]][1]
                    else:
                        entry.setdefault("local_leaves", {})[leaf_path] = value
                    entry["_ops"].append(operation)
                elif len(path) == 8 and path[3:5] == ("bridge", "member") \
                        and path[6] == "tagged":
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    entry.setdefault("remove_local_leaf_lists", {}).setdefault(
                        f"bridge/member[name='{path[5]}']/tagged",
                        []).append(path[7])
                    entry["_ops"].append(operation)
                elif len(path) == 8 and path[3:5] == ("bridge",
                                                      "static-address"):
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    base = (f"bridge/static-address[mac='{path[5]}']"
                            f"[interface='{path[6]}'][vlan='{path[7]}']")
                    if remove:
                        entry.setdefault("remove_local_leaves", {})[
                            base + "/mac"] = path[5]
                    else:
                        leaves = entry.setdefault("local_leaves", {})
                        leaves[base + "/mac"] = path[5]
                        leaves[base + "/interface"] = path[6]
                        leaves[base + "/vlan"] = path[7]
                    entry["_ops"].append(operation)
                elif len(path) == 7 and path[3:5] == ("vxlan", "ftable-entry"):
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    base = (f"vxlan/ftable-entry[mac='{path[5]}']"
                            f"[remote='{path[6]}']")
                    if remove:
                        entry.setdefault("remove_local_leaves", {})[
                            base + "/mac"] = path[5]
                    else:
                        leaves = entry.setdefault("local_leaves", {})
                        leaves[base + "/mac"] = path[5]
                        leaves[base + "/remote"] = path[6]
                    entry["_ops"].append(operation)
                elif len(path) in (5, 6) and path[3] == "carp":
                    entry = interface_edits.setdefault(name, {"_ops": []})
                    if len(path) == 5:
                        if not remove:
                            raise ValueError(
                                f"cannot commit {' '.join(path)}")
                        entry.setdefault("remove_local_leaves", {})[
                            f"carp[vhid='{path[4]}']/vhid"] = path[4]
                    elif remove:
                        entry.setdefault("remove_local_leaves", {})[
                            f"carp[vhid='{path[4]}']/{path[5]}"] = \
                            CARP_LEAVES[path[5]][1]
                    else:
                        leaves = entry.setdefault("local_leaves", {})
                        leaves[f"carp[vhid='{path[4]}']/vhid"] = path[4]
                        leaves[f"carp[vhid='{path[4]}']/{path[5]}"] = value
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
                           "tunnel-network-instance": "tunnel_network_instance",
                           "ipv4-enabled": "ipv4_enabled",
                           "ipv4-forwarding": "ipv4_forwarding",
                           "ipv6-enabled": "ipv6_enabled",
                           "ipv6-forwarding": "ipv6_forwarding",
                           "ipv6-mtu": "ipv6_mtu",
                           "ipv4-network-instance": "ipv4_network_instance",
                           "ipv6-network-instance": "ipv6_network_instance",
                           "dup-addr-detect-transmits": "dup_addr_detect_transmits",
                           "autoconf-create-global-addresses":
                               "autoconf_create_global_addresses",
                           "autoconf-create-temporary-addresses":
                               "autoconf_create_temporary_addresses",
                           "temporary-valid-lifetime":
                               "temporary_valid_lifetime",
                           "temporary-preferred-lifetime":
                               "temporary_preferred_lifetime"}.get(path[3])
                    if key is None and path[3] in INTERFACE_LOCAL_LEAVES:
                        if remove:
                            entry.setdefault("remove_local_leaves", {})[
                                path[3]] = INTERFACE_LOCAL_LEAVES[path[3]][1]
                            entry.get("local_leaves", {}).pop(path[3], None)
                        else:
                            entry.setdefault("local_leaves", {})[
                                path[3]] = value
                        entry["_ops"].append(operation)
                        continue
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
                            "autoconf_create_global_addresses",
                            "autoconf_create_temporary_addresses") else \
                            int(value) if key in (
                                "mtu", "vlan_id", "ipv6_mtu",
                                "dup_addr_detect_transmits",
                                "temporary_valid_lifetime",
                                "temporary_preferred_lifetime") else value
                        if path[3] in entry.get("remove_fields", []):
                            entry["remove_fields"].remove(path[3])
                    entry["_ops"].append(operation)
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path[:2] == ("routing", "static") and len(path) == 5:
                route = {"protocol_name": path[2], "family": path[3],
                         "destination_prefix": path[4], "remove": remove}
                if value is not None:
                    tokens = value.split()
                    if tokens[0] == "gateway":
                        route["gateway"] = tokens[1]
                    elif tokens[0] == "interface":
                        route["outgoing_interface"] = tokens[1]
                    else:
                        route["special_next_hop"] = tokens[1]
                    if len(tokens) == 4:
                        route["network_instance"] = tokens[3]
                add("static_routes", route)
            elif path[0] == "network-instance" and len(path) in (2, 3):
                name = path[1]
                if len(path) == 2:
                    if not remove:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    add("network_instances", {"name": name, "remove": True})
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
                    add("acls", {"name": name, "remove": True})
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
            elif path[:2] == ("wireless", "radio") and len(path) in (3, 4):
                name = path[2]
                if len(path) == 3:
                    if remove:
                        wireless_radio_edits.pop(name, None)
                        add("wireless_radios",
                            {"name": name, "remove": True})
                    else:
                        wireless_radio_edits.setdefault(
                            name, {"_ops": []})["_ops"].append(operation)
                elif path[3] in WIRELESS_RADIO_LEAVES:
                    entry = wireless_radio_edits.setdefault(
                        name, {"_ops": []})
                    key = path[3].replace("-", "_")
                    if remove:
                        entry.pop(key, None)
                        entry.setdefault("remove_fields", []).append(
                            path[3])
                    else:
                        entry[key] = float(value) \
                            if key == "tx_power_max" else value
                        if path[3] in entry.get("remove_fields", []):
                            entry["remove_fields"].remove(path[3])
                    entry["_ops"].append(operation)
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path and path[0] == "netgraph":
                if len(path) == 6 and path[1] == "connection":
                    add("netgraph", {
                        "name": path[2], "hook": path[3],
                        "peer_node": path[4], "peer_hook": path[5],
                        "remove": remove})
                elif len(path) == 3 and path[1] == "node":
                    if not remove:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    netgraph_edits.pop(path[2], None)
                    add("netgraph", {"name": path[2], "remove": True})
                elif len(path) >= 4 and path[1] == "node":
                    entry = netgraph_edits.setdefault(path[2], {"_ops": []})
                    if len(path) == 4:
                        leaf = path[3]
                        key = {"type": "type", "managed": "managed",
                               "manage-hooks": "manage_hooks",
                               "description": "description",
                               "interface": "interface"}[leaf]
                        if remove:
                            entry.pop(key, None)
                            entry.setdefault("remove_fields", []).append(leaf)
                            entry.setdefault("remove_values", []).append("")
                        else:
                            entry[key] = value == "true" if key in (
                                "managed", "manage_hooks") else value
                    elif len(path) == 5:
                        key, kind = NETGRAPH_TYPED_LEAVES[(path[3], path[4])]
                        if remove:
                            entry.pop(key, None)
                            entry.setdefault("remove_fields", []).append(
                                f"{path[3]}/{path[4]}")
                            entry.setdefault("remove_values", []).append("")
                        else:
                            entry[key] = value == "true" if kind == "bool" \
                                else int(value) if kind in ("int", "port") \
                                else value
                    elif len(path) == 6 and path[3] == "ether":
                        if remove:
                            entry.setdefault("remove_fields", []).append(
                                "ether/multicast-address")
                            entry.setdefault("remove_values", []).append(
                                path[5])
                        else:
                            entry.setdefault("ether_multicast", []).append(
                                path[5])
                    elif len(path) == 6 and path[3] == "one2many":
                        if remove:
                            entry.setdefault("remove_fields", []).append(
                                "one2many/enabled-link")
                            entry.setdefault("remove_values", []).append(
                                path[5])
                        else:
                            entry.setdefault(
                                "one2many_enabled_links", []).append(
                                int(path[5]))
                    elif len(path) == 7 and path[3] == "vlan":
                        fields = (value or "- -").split()
                        entry.setdefault("vlan_filters", []).append({
                            "vid": int(path[5]), "hook": path[6],
                            "pcp": None if fields[0] == "-" else int(fields[0]),
                            "cfi": None if fields[1] == "-" else int(fields[1]),
                            "remove": remove})
                    elif len(path) == 6 and path[3] == "pppoe":
                        fields = (value or "").split(None, 1)
                        entry.setdefault("pppoe_sessions", []).append({
                            "hook": path[5],
                            "role": fields[0] if fields else "",
                            "service_name": fields[1] if len(fields) > 1
                            else None,
                            "remove": remove})
                    elif len(path) == 6 and path[3] == "bpf":
                        fields = (value or "- - ").split()
                        instructions = []
                        if len(fields) == 3:
                            for index, text in enumerate(
                                    fields[2].split(";")):
                                code, jt, jf, k = (
                                    int(part) for part in text.split(","))
                                instructions.append({
                                    "index": index, "code": code,
                                    "jt": jt, "jf": jf, "k": k})
                        entry.setdefault("bpf_programs", []).append({
                            "hook": path[5],
                            "match_hook": None if not fields
                            or fields[0] == "-" else fields[0],
                            "not_match_hook": None if len(fields) < 2
                            or fields[1] == "-" else fields[1],
                            "instructions": instructions,
                            "remove": remove})
                    else:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                    entry["_ops"].append(operation)
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path and path[0] == "vnet":
                if len(path) >= 3 and path[1] == "jail":
                    name = path[2]
                    if len(path) == 3:
                        if not remove:
                            raise ValueError(
                                f"cannot commit {' '.join(path)}")
                        vnet_jail_edits.pop(name, None)
                        add("vnet_jails", {"name": name, "remove": True})
                    elif len(path) == 4 and path[3] == "enabled":
                        entry = vnet_jail_edits.setdefault(
                            name, {"_ops": []})
                        entry["enabled"] = value == "true"
                        entry["_ops"].append(operation)
                    elif len(path) == 5 and path[3] == "interface":
                        entry = vnet_jail_edits.setdefault(
                            name, {"_ops": []})
                        key = "remove_interfaces" if remove \
                            else "interfaces"
                        other = "interfaces" if remove \
                            else "remove_interfaces"
                        if path[4] in entry.get(other, []):
                            entry[other].remove(path[4])
                        if path[4] not in entry.setdefault(key, []):
                            entry[key].append(path[4])
                        entry["_ops"].append(operation)
                    else:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                elif len(path) >= 3 and path[1] == "epair":
                    name = path[2]
                    if len(path) == 3:
                        if remove:
                            epair_edits.pop(name, None)
                            add("epair_pairs",
                                {"name": name, "remove": True})
                        else:
                            epair_edits.setdefault(
                                name, {"_ops": []})["_ops"].append(
                                    operation)
                    elif len(path) == 4 and path[3] in (
                            "a-jail", "b-jail"):
                        entry = epair_edits.setdefault(
                            name, {"_ops": []})
                        key = path[3].replace("-", "_")
                        if remove:
                            entry.pop(key, None)
                            if path[3] not in entry.setdefault(
                                    "remove_fields", []):
                                entry["remove_fields"].append(path[3])
                        else:
                            entry[key] = value
                            if path[3] in entry.get("remove_fields", []):
                                entry["remove_fields"].remove(path[3])
                        entry["_ops"].append(operation)
                    else:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path and path[0] in ("keystore", "truststore"):
                if path[0] == "keystore" and len(path) >= 3 and path[1] in (
                        "symmetric-key", "asymmetric-key"):
                    edits = symmetric_key_edits if path[1] == "symmetric-key" \
                        else asymmetric_key_edits
                    name = path[2]
                    if len(path) == 3:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        edits.pop(name, None)
                        add("symmetric_keys" if path[1] == "symmetric-key"
                            else "asymmetric_keys",
                            {"name": name, "remove": True})
                    elif path[1] == "asymmetric-key" and len(path) in (5, 6) \
                            and path[3] == "certificate":
                        entry = edits.setdefault(name, {"_ops": [], "_certs": {}})
                        cert = entry["_certs"].setdefault(
                            path[4], {"name": path[4]})
                        if len(path) == 5:
                            if not remove:
                                raise ValueError(
                                    f"cannot commit {' '.join(path)}")
                            cert["remove"] = True
                            cert.pop("cert_data", None)
                        elif remove:
                            raise ValueError(
                                "cannot delete cert-data; delete the "
                                "certificate or set a new value")
                        else:
                            cert["cert_data"] = value
                        entry["_ops"].append(operation)
                    elif len(path) == 4:
                        if remove:
                            raise ValueError(
                                f"cannot delete {path[3]}; delete the key "
                                "or set a new value")
                        entry = edits.setdefault(name, {"_ops": [], "_certs": {}})
                        key = path[3].replace("-", "_")
                        entry[key] = value == "true" if key in (
                            "hidden", "hidden_private_key") else value
                        entry["_ops"].append(operation)
                    else:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                elif path[0] == "truststore" and len(path) >= 3 and path[1] in (
                        "certificate-bag", "public-key-bag"):
                    bag = path[2]
                    is_cert = path[1] == "certificate-bag"
                    edits = truststore_cert_edits if is_cert \
                        else truststore_pubkey_edits
                    domain = "truststore_certificates" if is_cert \
                        else "truststore_public_keys"
                    if len(path) == 3:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        for key in [k for k in edits if k[0] == bag]:
                            edits.pop(key)
                        add(domain, {"bag": bag, "remove_bag": True})
                    elif len(path) == 4 and path[3] == "description":
                        if remove:
                            raise ValueError(
                                "cannot delete bag description; delete "
                                "the bag or set a new description")
                        entry = edits.setdefault((bag, ""), {"_ops": []})
                        entry["bag_description"] = value
                        entry["_ops"].append(operation)
                    elif len(path) in (5, 6) and path[3] in (
                            "certificate", "public-key"):
                        entry = edits.setdefault((bag, path[4]), {"_ops": []})
                        if len(path) == 5:
                            if not remove:
                                raise ValueError(
                                    f"cannot commit {' '.join(path)}")
                            entry["remove"] = True
                            for key in ("cert_data", "public_key",
                                        "public_key_format"):
                                entry.pop(key, None)
                        elif remove:
                            raise ValueError(
                                f"cannot delete {path[5]}; delete the "
                                "entry or set a new value")
                        else:
                            entry[path[5].replace("-", "_")] = value
                        entry["_ops"].append(operation)
                    else:
                        raise ValueError(f"cannot commit {' '.join(path)}")
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path[0] == "yang" and len(path) == 2:
                yang_edits.append((path[1], value, "delete" if remove else "merge"))
            elif path[0] == "acl-attachment" and len(path) == 4:
                add("acl_attachments", {
                    "interface": path[1], "direction": path[2],
                    "acl_name": path[3], "remove": remove})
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

        # Grouped entity edits join the same batch; the client
        # library builds every domain into one edit forest, so the
        # order domains are added here does not create separate
        # commits.
        for name, entry in interface_edits.items():
            entry.pop("_ops")
            add("interfaces", {"name": name, **entry})
        for (name, ssid), entry in wireless_edits.items():
            entry.pop("_ops")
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
            add("wireless", kwargs)
        for name, entry in wireless_radio_edits.items():
            entry.pop("_ops")
            add("wireless_radios", {"name": name, **entry})
        for name, entry in netgraph_edits.items():
            entry.pop("_ops")
            add("netgraph", {"name": name, **entry})
        for name, entry in vnet_jail_edits.items():
            entry.pop("_ops")
            add("vnet_jails", {"name": name, **entry})
        for name, entry in epair_edits.items():
            entry.pop("_ops")
            add("epair_pairs", {"name": name, **entry})
        if lldp_global:
            if "_custom_tlvs" in lldp_global:
                lldp_global["custom_tlvs"] = list(
                    lldp_global.pop("_custom_tlvs").values())
            lldp_global.pop("_ops")
            removed = lldp_global.pop("_remove", [])
            if removed and len(removed) == len(lldp_global):
                add("lldp", {"remove": True, **lldp_global})
            elif removed:
                # Mixed set/delete in one edit struct is not
                # expressible; two LLDP edits in the same batch
                # (deletes first, then sets) still land in the one
                # edit-config.
                deletes = {key: lldp_global[key] for key in removed}
                sets = {key: val for key, val in lldp_global.items()
                        if key not in removed}
                add("lldp", {"remove": True, **deletes})
                add("lldp", sets)
            else:
                add("lldp", dict(lldp_global))
        for name, entry in lldp_interfaces.items():
            entry.pop("_ops")
            add("lldp", {"interface_name": name, **entry})
        for name, entry in ni_edits.items():
            entry.pop("_ops")
            add("network_instances", {"name": name, **entry})
        for name, entry in acl_edits.items():
            entry.pop("_ops")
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
            add("acls", {"name": name, "aces": ace_tuples, **entry})
        if system_edit["_ops"]:
            system_edit.pop("_ops")
            for key in ("ntp_servers", "dns_servers"):
                if key in system_edit:
                    system_edit[key] = list(system_edit[key].values())
            add("system", dict(system_edit))
        if nacm_edit["_ops"]:
            nacm_edit.pop("_ops")
            if "groups" in nacm_edit:
                nacm_edit["groups"] = list(nacm_edit["groups"].values())
            if "rule_lists" in nacm_edit:
                for entry in nacm_edit["rule_lists"].values():
                    if "rules" in entry:
                        entry["rules"] = list(entry["rules"].values())
                nacm_edit["rule_lists"] = list(nacm_edit["rule_lists"].values())
            add("nacm", dict(nacm_edit))
        if ipfw_edit["_ops"]:
            ipfw_edit.pop("_ops")
            for key in ("nat44", "pipes", "queues"):
                ipfw_edit[key] = list(ipfw_edit[key].values())
            add("ipfw", dict(ipfw_edit))
        for name, entry in symmetric_key_edits.items():
            entry.pop("_ops")
            entry.pop("_certs", None)
            add("symmetric_keys", {"name": name, **entry})
        for name, entry in asymmetric_key_edits.items():
            entry.pop("_ops")
            certs = entry.pop("_certs", {})
            if certs:
                entry["certificates"] = list(certs.values())
            add("asymmetric_keys", {"name": name, **entry})
        for (bag, name), entry in truststore_cert_edits.items():
            entry.pop("_ops")
            add("truststore_certificates",
                {"bag": bag, "name": name, **entry})
        for (bag, name), entry in truststore_pubkey_edits.items():
            entry.pop("_ops")
            add("truststore_public_keys",
                {"bag": bag, "name": name, **entry})
        if yang_edits:
            batch["leaf_edits"] = list(yang_edits)
        return batch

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
        # One batch for every domain: a single edit-config to the
        # candidate plus a single commit (apply_edit_batch). A
        # failure applies nothing; the recorded operations stay in
        # the local candidate for fixing and retrying.
        try:
            batch = self._plan_commit(list(self.session.operations))
        except ValueError as error:
            output.print_error(f"commit rejected: {error}")
            output.print_error("nothing was applied; candidate kept")
            return
        if params.get("check") or params.get("confirmed"):
            try:
                self.client.apply_edit_batch(batch, commit=False)
            except ClientError as error:
                output.print_error(f"commit failed: {error}")
                try:
                    self.client.discard()
                except ClientError:
                    pass
                output.print_error("nothing was applied; candidate kept")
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
            self.client.apply_edit_batch(batch, commit=True)
        except ClientError as error:
            output.print_error(f"commit failed: {error}")
            output.print_error(
                "nothing was applied; "
                f"{len(self.session.operations)} operation(s) kept in candidate")
            return
        self.session.clear()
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
        try:
            names = [jail["name"] for jail in shell.client.vnet_jails()]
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
        cmd((L("create"), L("interface"), P("interface"), P("clone-type")),
            lambda s, p: s._record_interface_create(
                p["interface"], p["clone-type"], [],
                ["create", "interface", p["interface"], p["clone-type"]]),
            config,
            "create a clone interface (vlan bridge lagg lo epair tap "
            "tun gif gre vxlan wg stf ovpn me carp disc enc pflog "
            "pfsync faith ppp sppp wlan); append [param value] pairs "
            "for its parameters, e.g. parent-interface/vlan-id, "
            "member-interfaces, lagg-protocol, "
            "tunnel-source/tunnel-destination, "
            "tunnel-network-instance, parent-device/mode "
            "for wlan, mtu/media/capabilities/address/description",
            "create interface vlan10 vlan parent-interface igb0 vlan-id 10",
            cisco_frr),
        cmd((L("delete"), L("interface"), P("interface")),
            lambda s, p: s.record(ConfigOperation(
                ("interfaces", "interface", p["interface"]), None)),
            config, "delete an interface on commit",
            "delete interface vlan10", cisco_frr),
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
        cmd((L("wireless"), L("radio"), P("radio"), L("country"),
             P("code")),
            lambda s, p: s.record_wireless_radio(
                p["radio"], "country", p["code"]), config,
            "set/check the parent radio regulatory country "
            "(kernel regdomain setting needs lib80211; a mismatch "
            "fails the commit naming that)",
            "wireless radio iwlwifi0 country US"),
        cmd((L("wireless"), L("radio"), P("radio"), L("regdomain"),
             P("name")),
            lambda s, p: s.record_wireless_radio(
                p["radio"], "regdomain", p["name"]), config,
            "set the parent radio regulatory domain name "
            "(checked, not set, until lib80211 is linked)",
            "wireless radio ath0 regdomain FCC"),
        cmd((L("wireless"), L("radio"), P("radio"), L("tx-power-max"),
             P("dbm")),
            lambda s, p: s.record_wireless_radio(
                p["radio"], "tx-power-max", p["dbm"]), config,
            "cap the parent radio transmit power in dBm "
            "(IEEE80211_IOC_TXPOWMAX on its VAPs)",
            "wireless radio iwlwifi0 tx-power-max 15"),
        cmd((L("vnet"), L("jail"), P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "jail", p["jail"]], False), config,
            "create/enable a vnet jail binding (binds to an existing "
            "jail by name; sparverius creates jails, stelleri does "
            "not -- assigning interfaces to an absent jail fails "
            "the commit)",
            "vnet jail web"),
        cmd((L("vnet"), L("jail"), P("jail"), L("enabled"), P("state")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "jail", p["jail"], "enabled", p["state"]],
                False), config,
            "enable a binding, or disable it to reclaim its "
            "interfaces to the host (the jail itself is untouched)",
            "vnet jail web enabled false"),
        cmd((L("vnet"), L("jail"), P("jail"), L("interface"),
             P("interface")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "jail", p["jail"], "interface",
                 p["interface"]], False), config,
            "assign/move an interface into the jail's vnet on "
            "commit (it disappears from the host; host config is "
            "stripped; no vnet jail <name> interface <if> reclaims)",
            "vnet jail web interface igb1"),
        cmd((L("vnet"), L("epair"), P("epair")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "epair", p["epair"]], False), config,
            "create an epair pair epair<N>a/epair<N>b (peers), both "
            "ends on the host until assigned to a jail",
            "vnet epair epair0"),
        cmd((L("vnet"), L("epair"), P("epair"), L("a-jail"), P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "epair", p["epair"], "a-jail", p["jail"]],
                False), config,
            "loan the epair a-end into a jail's vnet on commit",
            "vnet epair epair0 a-jail web"),
        cmd((L("vnet"), L("epair"), P("epair"), L("b-jail"), P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "epair", p["epair"], "b-jail", p["jail"]],
                False), config,
            "loan the epair b-end into a jail's vnet on commit "
            "(a-end stays on the host as its peer)",
            "vnet epair epair0 b-jail web"),
        cmd((L("create"), L("epair"), P("epair"), L("b-jail"),
             P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["create", "epair", p["epair"], "b-jail", p["jail"]],
                False), config,
            "create an epair pair and loan its b-end into a jail "
            "(a-end peer stays on the host)",
            "create epair epair0 b-jail web", cisco_frr),
        cmd((L("create"), L("epair"), P("epair"), L("a-jail"),
             P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["create", "epair", p["epair"], "a-jail", p["jail"]],
                False), config,
            "create an epair pair and loan its a-end into a jail "
            "(b-end peer stays on the host)",
            "create epair epair0 a-jail web", cisco_frr),
        cmd((L("create"), L("wireless"), L("vap"), P("interface"),
             L("parent"), P("radio"), L("mode"), P("mode")),
            lambda s, p: s._record_wireless_vap_create(
                ["create", "wireless", "vap", p["interface"],
                 "parent", p["radio"], "mode", p["mode"]]), config,
            "clone a wlan VAP from a parent radio in a mode "
            "(station/adhoc/ibss/mesh/monitor/hostap/wds); append "
            "[param value] pairs (mac-address, vap-bssid, "
            "unique-bssid, beacons, country, address, description)",
            "create wireless vap wlan0 parent iwlwifi0 mode station",
            cisco_frr),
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
        cmd((L("tunnel-network-instance"), P("instance")),
            lambda s, p: s.record_interface(
                "tunnel-network-instance", p["instance"]),
            config_if,
            "bind tunnel outer traffic (tunnelfib, gif/gre/vxlan/wg) "
            "to a network instance's FIB", dialects=cisco_frr),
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
        (("interfaces", "interface", None, "tunnel-network-instance"), "instance"),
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
        # Keystore/truststore + ACL eth set/delete forms in the tree
        # for completion/help; execution goes through translate_set
        # (which also covers the remaining leaves).
        cmd((L("set"), L("keystore"), L("symmetric-key"), P("name"),
             L("cleartext-key"), P("value")),
            lambda s, p: s.do_set_line(
                ["keystore", "symmetric-key", p["name"], "cleartext-key",
                 p["value"]], False),
            config, "set a keystore symmetric key (base64; also "
            "key-format/hidden/encrypted-value/... leaves; masked "
            "in candidate/show output)",
            "set keystore symmetric-key wifi-psk cleartext-key c2VjcmV0",
            junos),
        cmd((L("set"), L("keystore"), L("asymmetric-key"), P("name"),
             L("cleartext-private-key"), P("value")),
            lambda s, p: s.do_set_line(
                ["keystore", "asymmetric-key", p["name"],
                 "cleartext-private-key", p["value"]], False),
            config, "set a keystore asymmetric private key (base64; "
            "also public-key-format/public-key/private-key-format/"
            "certificate leaves)",
            "set keystore asymmetric-key host cleartext-private-key <b64>",
            junos),
        cmd((L("delete"), L("keystore"), L("symmetric-key"), P("name")),
            lambda s, p: s.do_set_line(
                ["keystore", "symmetric-key", p["name"]], True),
            config, "delete a keystore symmetric key", dialects=junos),
        cmd((L("delete"), L("keystore"), L("asymmetric-key"), P("name")),
            lambda s, p: s.do_set_line(
                ["keystore", "asymmetric-key", p["name"]], True),
            config, "delete a keystore asymmetric key", dialects=junos),
        cmd((L("set"), L("truststore"), L("certificate-bag"), P("bag"),
             L("certificate"), P("name"), L("cert-data"), P("value")),
            lambda s, p: s.do_set_line(
                ["truststore", "certificate-bag", p["bag"], "certificate",
                 p["name"], "cert-data", p["value"]], False),
            config, "add a truststore certificate (base64 cert-data)",
            "set truststore certificate-bag ca certificate root "
            "cert-data <b64>", junos),
        cmd((L("set"), L("truststore"), L("public-key-bag"), P("bag"),
             L("public-key"), P("name"), L("public-key"), P("value")),
            lambda s, p: s.do_set_line(
                ["truststore", "public-key-bag", p["bag"], "public-key",
                 p["name"], "public-key", p["value"]], False),
            config, "add a truststore public key (base64; set "
            "public-key-format too)", dialects=junos),
        cmd((L("delete"), L("truststore"), L("certificate-bag"), P("bag")),
            lambda s, p: s.do_set_line(
                ["truststore", "certificate-bag", p["bag"]], True),
            config, "delete a truststore certificate bag", dialects=junos),
        cmd((L("delete"), L("truststore"), L("public-key-bag"), P("bag")),
            lambda s, p: s.do_set_line(
                ["truststore", "public-key-bag", p["bag"]], True),
            config, "delete a truststore public-key bag", dialects=junos),
        cmd((L("set"), L("firewall"), L("acl"), P("name"), L("ace"),
             P("ace"), L("eth-source-mac"), P("mac")),
            lambda s, p: s.do_set_line(
                ["firewall", "acl", p["name"], "ace", p["ace"],
                 "eth-source-mac", p["mac"]], False),
            config, "match source MAC in an eth/mixed ACL ACE (also "
            "eth-source-mac-mask/eth-destination-mac[-mask]/ethertype; "
            "set the ACL type eth-acl-type/mixed-eth-*-acl-type)",
            "set firewall acl l2 ace a1 eth-source-mac aa:bb:cc:dd:ee:ff",
            junos),
        cmd((L("set"), L("firewall"), L("acl"), P("name"), L("ace"),
             P("ace"), L("ethertype"), P("type")),
            lambda s, p: s.do_set_line(
                ["firewall", "acl", p["name"], "ace", p["ace"],
                 "ethertype", p["type"]], False),
            config, "match ethertype in an eth/mixed ACL ACE "
            "(ietf-ethertypes name or decimal)",
            "set firewall acl l2 ace a1 ethertype arp", junos),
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
        cmd((L("show"), L("wireless"), L("radios")),
            lambda s, p: s.do_show_wireless_radios(p),
            everything,
            "show wireless parent radios (driver, VAPs, modes, "
            "bands, channels, country, tx-power, capabilities)"),
        cmd((L("show"), L("wireless"), L("parents")),
            lambda s, p: s.do_show_wireless_radios(p),
            everything, "show wireless parent radios"),
        cmd((L("show"), L("wireless"), L("radio"), P("radio")),
            lambda s, p: s.do_show_wireless_radios(p),
            everything,
            "show one wireless parent radio and its channel list",
            "show wireless radio iwlwifi0"),
        cmd((L("show"), L("netgraph")), lambda s, p: s.do_show_netgraph(p),
            everything, "show netgraph nodes (kernel + configured)"),
        cmd((L("show"), L("netgraph"), L("nodes")),
            lambda s, p: s.do_show_netgraph(p), everything,
            "show netgraph nodes (kernel + configured)"),
        cmd((L("show"), L("netgraph"), L("node"), P("node")),
            lambda s, p: s.do_show_netgraph(p), everything,
            "show one netgraph node", "show netgraph node br0"),
        cmd((L("show"), L("netgraph"), L("hooks")),
            lambda s, p: s.do_show_netgraph_hooks(p), everything,
            "show netgraph hook topology and configured connections"),
        cmd((L("show"), L("netgraph"), L("topology")),
            lambda s, p: s.do_show_netgraph_hooks(p), everything,
            "show netgraph hook topology and configured connections"),
        cmd((L("show"), L("netgraph"), L("types")),
            lambda s, p: s.do_show_netgraph_types(p), everything,
            "show installed netgraph node types"),
        cmd((L("show"), L("vnet")), lambda s, p: s.do_show_vnet(p),
            everything,
            "show vnet jail bindings, kernel jail state, assigned "
            "interfaces and epair pairs"),
        cmd((L("show"), L("jails")), lambda s, p: s.do_show_vnet(p),
            everything, "show vnet jail bindings and epair pairs"),
        cmd((L("show"), L("vnet"), L("jail"), P("jail")),
            lambda s, p: s.do_show_vnet(p), everything,
            "show one vnet jail binding", "show vnet jail web"),
        cmd((L("show"), L("epair")), lambda s, p: s.do_show_vnet(p),
            everything, "show epair pairs and their peer ends"),
        cmd((L("show"), L("wireless"), L("scan")),
            lambda s, p: s.do_show_wireless_scan(p), everything,
            "show wireless scan results (cached)"),
        cmd((L("wireless"), L("scan"), P("interface")),
            lambda s, p: s.do_wireless_scan(p), enable,
            "trigger a wireless scan (wireless-scan RPC) and show "
            "the returned snapshot",
            "wireless scan wlan0"),
        cmd((L("wireless"), L("wps-push-button"), P("interface")),
            lambda s, p: s.do_wps_push_button(p), enable,
            "WPS push-button enrolment (wps-push-button RPC)",
            "wireless wps-push-button wlan0"),
        cmd((L("wireless"), L("wps-push-button"), P("interface"),
             P("bssid")),
            lambda s, p: s.do_wps_push_button(p), enable,
            "WPS push-button enrolment pinned to a BSSID",
            "wireless wps-push-button wlan0 aa:bb:cc:dd:ee:ff"),
        cmd((L("wireless"), L("wps-pin"), P("interface")),
            lambda s, p: s.do_wps_pin(p), enable,
            "WPS PIN enrolment with a generated PIN (wps-pin RPC)",
            "wireless wps-pin wlan0"),
        cmd((L("wireless"), L("wps-pin"), P("interface"), P("token")),
            lambda s, p: s.do_wps_pin(p), enable,
            "WPS PIN enrolment with a PIN, or pinned to a BSSID "
            "(generated PIN)",
            "wireless wps-pin wlan0 12345670"),
        cmd((L("wireless"), L("dpp-bootstrap"), P("interface"), P("uri")),
            lambda s, p: s.do_dpp_bootstrap(p), enable,
            "DPP enrollee bootstrap from a QR-code URI "
            "(dpp-bootstrap-qr-code RPC)",
            "wireless dpp-bootstrap wlan0 DPP:C:81/1;K:...;;"),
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
            lambda s, p: s.do_show_system(p), everything,
            "show ietf-system configuration and system-state"),
        cmd((L("show"), L("system-state")),
            lambda s, p: s.do_show_system_state(p), everything,
            "show ietf-system system-state (platform/clock)"),
        cmd((L("show"), L("system"), L("state")),
            lambda s, p: s.do_show_system_state(p), everything,
            "show ietf-system system-state (platform/clock)"),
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
            lambda s, p: s.do_show_keystore(p), everything,
            "show keystore keys (masked; secret material never printed)"),
        cmd((L("show"), L("truststore")),
            lambda s, p: s.do_show_truststore(p), everything,
            "show truststore bags (masked; cert/key blobs never printed)"),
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
        cmd((L("subscription"), L("establish"), L("stream"), L("subtree"),
             P("subtree")),
            lambda s, p: s.do_subscription(
                {"action": "establish-stream", "target": "NETCONF",
                 "subtree": p["subtree"]}), everything,
            "establish a stream subscription with a subtree filter "
            "(containment/selection node)",
            "subscription establish stream subtree "
            "/ietf-netconf-notifications:netconf-config-change"),
        cmd((L("subscription"), L("establish"), L("stream"), L("subtree"),
             P("subtree"), P("value")),
            lambda s, p: s.do_subscription(
                {"action": "establish-stream", "target": "NETCONF",
                 "subtree": p["subtree"], "value": p["value"]}), everything,
            "establish a stream subscription with a subtree "
            "content-match filter"),
        cmd((L("subscription"), L("establish"), L("datastore"), P("target"),
             L("periodic"), P("period"), L("subtree"), P("subtree")),
            lambda s, p: s.do_subscription(
                {"action": "establish-periodic", "target": p["target"],
                 "period": p["period"], "subtree": p["subtree"]}),
            everything,
            "establish a periodic yang-push subscription with a "
            "datastore subtree filter"),
        cmd((L("subscription"), L("establish"), L("datastore"), P("target"),
             L("periodic"), P("period"), L("subtree"), P("subtree"),
             P("value")),
            lambda s, p: s.do_subscription(
                {"action": "establish-periodic", "target": p["target"],
                 "period": p["period"], "subtree": p["subtree"],
                 "value": p["value"]}),
            everything,
            "establish a periodic yang-push subscription with a "
            "datastore subtree content-match filter"),
        cmd((L("subscription"), L("establish"), L("datastore"), P("target"),
             L("on-change"), L("subtree"), P("subtree")),
            lambda s, p: s.do_subscription(
                {"action": "establish-on-change", "target": p["target"],
                 "subtree": p["subtree"]}),
            everything,
            "establish an on-change yang-push subscription with a "
            "datastore subtree filter"),
        cmd((L("subscription"), L("establish"), L("datastore"), P("target"),
             L("on-change"), L("subtree"), P("subtree"), P("value")),
            lambda s, p: s.do_subscription(
                {"action": "establish-on-change", "target": p["target"],
                 "subtree": p["subtree"], "value": p["value"]}),
            everything,
            "establish an on-change yang-push subscription with a "
            "datastore subtree content-match filter"),
        cmd((L("subscription"), L("modify"), P("id"), L("stream"),
             L("subtree"), P("subtree")),
            lambda s, p: s.do_subscription(
                {"action": "modify-stream-subtree", "id": p["id"],
                 "subtree": p["subtree"]}), everything,
            "modify a stream subscription to a subtree filter"),
        cmd((L("subscription"), L("modify"), P("id"), L("stream"),
             L("subtree"), P("subtree"), P("value")),
            lambda s, p: s.do_subscription(
                {"action": "modify-stream-subtree", "id": p["id"],
                 "subtree": p["subtree"], "value": p["value"]}), everything,
            "modify a stream subscription to a subtree "
            "content-match filter"),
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
