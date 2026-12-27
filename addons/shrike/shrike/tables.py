"""Static tables: interface/wireless/netgraph leaf names, clone
types, value sets and small formatting helpers shared by the shell
modules."""

from __future__ import annotations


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


INTERFACE_LEAVES |= set(INTERFACE_LOCAL_LEAVES)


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
