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
                  "hostap", "wds", "ahdemo", "tdma"}

# Wlan long tail (stelleri-wireless long-tail container): scalar
# leaves by value kind, plus nested list/container forms. The
# operation path tail after "long-tail" is one of:
#   <leaf>                          scalar / leaf-list entry
#   desired-channel <leaf>
#   tx-params|roam-params <mode> <leaf>
#   wme-ac <ac> <leaf>
#   wep-key <index> key             (base64 key bytes)
#   app-ie <frame-type> data        (base64 IE bytes)
WIRELESS_LONG_TAIL_BOOL = {
"ampdu-tx", "ampdu-rx", "amsdu-tx", "amsdu-rx", "vht", "vht40", "vht80", "vht160", "vht80p80", "vht-stbc-tx", "vht-stbc-rx", "ht-compat", "short-gi", "rifs", "greenfield", "stbc", "ldpc", "uapsd", "pure-g", "pure-n", "ap-bridge", "hide-ssid", "inactivity", "tsn", "dwds", "burst", "fast-frames", "dynamic-turbo", "dfs", "dotd", "doth", "wps", "quiet", "mesh-peering", "mesh-forward", "mesh-gate", "wme"}
WIRELESS_LONG_TAIL_INT = {
"ampdu-limit", "amsdu-limit", "beacon-interval", "dtim-period", "bmiss-threshold", "bgscan-idle", "bgscan-interval", "scan-valid", "frag-threshold", "rts-threshold", "powersave-sleep", "quiet-period", "quiet-count", "quiet-offset", "quiet-duration", "mesh-ttl", "hwmp-max-hops", "hwmp-ttl", "tdma-slot", "tdma-slot-count", "tdma-slot-length", "tdma-beacon-interval", "wep-tx-key"}
WIRELESS_LONG_TAIL_DECIMAL = {"ampdu-density", "tx-power"}
WIRELESS_LONG_TAIL_STRING = {
    "station-name", "mesh-id", "mesh-metric", "mesh-path"}
WIRELESS_LONG_TAIL_ENUM = {
    "ht-conf": {"off", "ht20", "ht40"},
    "smps": {"off", "static", "dynamic"},
    "ht-prot-mode": {"off", "rts"},
    "prot-mode": {"off", "cts", "rtscts"},
    "auth-mode": {"none", "open", "shared", "ieee8021x", "wpa"},
    "wep-mode": {"off", "on", "mixed"},
    "hwmp-root-mode": {"disabled", "normal", "proactive", "rann"},
    "mac-acl-policy": {"open", "allow", "deny", "radius", "detach"},
}
WIRELESS_LONG_TAIL_LISTS = {"chan-list": "int", "mac-acl-entry": "mac"}
WIRELESS_PHY_MODES = {
    "ieee11a", "ieee11b", "ieee11g", "ieee11na", "ieee11ng",
    "turboA", "turboG", "sturbo", "half", "quarter",
    "ieee11acg", "ieee11ac"}
WIRELESS_LONG_TAIL_NESTED = {
    "desired-channel": {
        "frequency": "int", "channel": "int", "width": "int",
        "mode": ("a", "b", "g", "n", "vht", "turbo", "sturbo",
                 "half", "quarter")},
    "tx-params": {
        "unicast-rate": "decimal", "unicast-mcs": "int",
        "multicast-rate": "decimal", "management-rate": "decimal",
        "max-retry": "int"},
    "roam-params": {
        "rssi": "decimal", "rate": "decimal", "rate-mcs": "int"},
    "wme-ac": {
        "ack-policy": "bool", "acm": "bool", "aifs": "int",
        "cwmin": "int", "cwmax": "int", "txop-limit": "int",
        "bss-aifs": "int", "bss-cwmin": "int", "bss-cwmax": "int",
        "bss-txop-limit": "int"},
}


def wireless_long_tail_kind(tail: tuple[str, ...]):
    """Value kind ("bool"/"int"/"decimal"/"string"/"mac"/
    ("enum", values)) for a long-tail operation tail, or None
    when the tail shape is not a long-tail leaf."""
    if len(tail) == 1:
        leaf = tail[0]
        if leaf in WIRELESS_LONG_TAIL_BOOL:
            return "bool"
        if leaf in WIRELESS_LONG_TAIL_INT:
            return "int"
        if leaf in WIRELESS_LONG_TAIL_DECIMAL:
            return "decimal"
        if leaf in WIRELESS_LONG_TAIL_STRING:
            return "string"
        if leaf in WIRELESS_LONG_TAIL_ENUM:
            return ("enum", WIRELESS_LONG_TAIL_ENUM[leaf])
        if leaf in WIRELESS_LONG_TAIL_LISTS:
            return WIRELESS_LONG_TAIL_LISTS[leaf]
        return None
    if len(tail) == 2 and tail[0] == "desired-channel":
        kind = WIRELESS_LONG_TAIL_NESTED["desired-channel"].get(tail[1])
        return ("enum", set(kind)) if isinstance(kind, tuple) else kind
    if len(tail) == 3 and tail[0] in ("tx-params", "roam-params"):
        if tail[1] not in WIRELESS_PHY_MODES:
            return None
        return WIRELESS_LONG_TAIL_NESTED[tail[0]].get(tail[2])
    if len(tail) == 3 and tail[0] == "wme-ac":
        if tail[1] not in ("BE", "BK", "VI", "VO"):
            return None
        return WIRELESS_LONG_TAIL_NESTED["wme-ac"].get(tail[2])
    if len(tail) == 3 and tail[0] == "wep-key" and tail[2] == "key" \
            and tail[1].isdigit() and 1 <= int(tail[1]) <= 16:
        return "string"
    if len(tail) == 3 and tail[0] == "app-ie" and tail[2] == "data" \
            and tail[1].isdigit() and int(tail[1]) <= 255:
        return "string"
    return None


def wireless_long_tail_relative(tail: tuple[str, ...]) -> str | None:
    """Relative YANG leaf path for a long-tail operation tail
    (the client library's long_tail dict key), or None."""
    if wireless_long_tail_kind(tail) is None:
        return None
    if len(tail) == 1:
        return tail[0]
    if tail[0] == "desired-channel":
        return f"desired-channel/{tail[1]}"
    key_leaf = {"tx-params": "mode", "roam-params": "mode",
                "wme-ac": "ac", "wep-key": "index",
                "app-ie": "frame-type"}[tail[0]]
    return f"{tail[0]}[{key_leaf}='{tail[1]}']/{tail[2]}"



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


# Node-relative leaf paths without a dedicated client field,
# sent as generic leaf_edits. Tuple of path tokens -> value kind.
# Kinds: bool, int, ip, ip4, text, secret (never echoed in an
# error), socket (absolute UNIX socket path), enum:a,b,c,
# leaf-list:<kind> (the value is the last path token).
NETGRAPH_LEAF_PATHS = {
    ("eiface", "ethernet-address"): "mac",
    ("hub", "persistent"): "bool",
    ("cisco", "address"): "ip4",
    ("cisco", "netmask"): "ip4",
    ("ether-echo",): "presence",
    ("split",): "presence",
    ("ppp", "mrru"): "int",
    ("ppp", "multilink"): "bool",
    ("ppp", "recv-short-seq"): "bool",
    ("ppp", "xmit-short-seq"): "bool",
    ("ppp", "round-robin"): "bool",
    ("ppp", "enable-ip"): "bool",
    ("ppp", "enable-ipv6"): "bool",
    ("ppp", "enable-atalk"): "bool",
    ("ppp", "enable-ipx"): "bool",
    ("ppp", "compression"): "enum:none,simple,full",
    ("ppp", "decompression"): "enum:none,simple,full",
    ("ppp", "enable-encryption"): "bool",
    ("ppp", "enable-decryption"): "bool",
    ("ppp", "enable-vj-compression"): "bool",
    ("ppp", "enable-vj-decompression"): "bool",
    # PPP bypass-daemon session (ppp/session): desired bounds
    # pushed to the daemon over its control socket on commit.
    ("ppp", "session", "enabled"): "bool",
    ("ppp", "session", "daemon-socket"): "socket",
    ("ppp", "session", "bypass-node"): "text",
    ("ppp", "session", "role"): "enum:client,server",
    ("ppp", "session", "passive"): "bool",
    ("ppp", "session", "restart-timer"): "int",
    ("ppp", "session", "max-configure"): "int",
    ("ppp", "session", "max-terminate"): "int",
    ("ppp", "session", "max-failure"): "int",
    ("ppp", "session", "lcp", "mru"): "int",
    ("ppp", "session", "lcp", "magic-number"): "bool",
    ("ppp", "session", "lcp", "protocol-field-compression"): "bool",
    ("ppp", "session", "lcp", "address-control-field-compression"):
        "bool",
    ("ppp", "session", "lcp", "async-control-character-map"): "int",
    ("ppp", "session", "auth", "protocol"):
        "enum:none,pap,chap,ms-chap-v2,eap",
    ("ppp", "session", "auth", "require-peer"): "bool",
    ("ppp", "session", "auth", "local-name"): "text",
    ("ppp", "session", "auth", "peer-name"): "text",
    ("ppp", "session", "auth", "password"): "secret",
    ("ppp", "session", "auth", "password-keystore-ref"): "text",
    ("ppp", "session", "ipcp", "enabled"): "bool",
    ("ppp", "session", "ipcp", "local-address"): "ip4",
    ("ppp", "session", "ipcp", "peer-address"): "ip4",
    ("ppp", "session", "ipcp", "accept-local"): "bool",
    ("ppp", "session", "ipcp", "accept-peer"): "bool",
    ("ppp", "session", "ipcp", "primary-dns"): "ip4",
    ("ppp", "session", "ipcp", "secondary-dns"): "ip4",
    ("ppp", "session", "ipcp", "request-dns"): "bool",
    ("ppp", "session", "ipv6cp", "enabled"): "bool",
    ("ppp", "session", "ipv6cp", "local-interface-id"): "text",
    ("ppp", "session", "ipv6cp", "peer-interface-id"): "text",
    ("ppp", "session", "ipv6cp", "accept-peer"): "bool",
    ("ppp", "session", "ccp", "enabled"): "bool",
    ("ppp", "session", "ccp", "protocol"):
        "leaf-list:enum:deflate,bsd-compress,mppc,predictor",
    ("ppp", "session", "ccp", "required"): "bool",
    ("ppp", "session", "multilink", "enabled"): "bool",
    ("ppp", "session", "multilink", "endpoint-discriminator-class"):
        "int",
    ("ppp", "session", "multilink", "endpoint-discriminator"): "text",
    ("ppp", "session", "multilink", "bundle-name"): "text",
    ("ppp", "session", "multilink", "min-links"): "int",
    ("ppp", "session", "multilink", "max-links"): "int",
    ("l2tp", "enabled"): "bool",
    ("l2tp", "match-id"): "bool",
    ("l2tp", "tunnel-id"): "int",
    ("l2tp", "peer-id"): "int",
    ("l2tp", "peer-window"): "int",
    ("l2tp", "rexmit-max"): "int",
    ("l2tp", "rexmit-max-timeout"): "int",
    ("l2tp", "initial-sequence", "ns"): "int",
    ("l2tp", "initial-sequence", "nr"): "int",
    ("l2tp", "initial-sequence", "rack"): "int",
    ("l2tp", "initial-sequence", "xack"): "int",
    ("pipe", "bandwidth"): "int",
    ("pipe", "delay"): "int",
    ("pipe", "header-offset"): "int",
    ("pipe", "overhead"): "int",
}
for _direction in ("downstream", "upstream"):
    for _leaf, _kind in {
            "bandwidth": "int", "ber": "int",
            "qin-size-limit": "int", "qout-size-limit": "int",
            "duplicate": "int", "drr": "int", "fifo": "bool",
            "wfq": "bool", "droptail": "bool",
            "drophead": "bool"}.items():
        NETGRAPH_LEAF_PATHS[("pipe", _direction, _leaf)] = _kind
del _direction, _leaf, _kind

# List-entry leaves: (container, list) -> (key leaf, {leaf: kind}).
# Form: netgraph node <name> <container> <list> <key> <leaf> <value>
NETGRAPH_LIST_LEAVES = {
    ("ppp", "link"): ("index", {
        "enabled": "bool", "protocol-compression": "bool",
        "acf-compression": "bool", "mru": "int",
        "latency": "int", "bandwidth": "int"}),
    ("pptpgre", "session"): ("cid", {
        "enabled": "bool", "delayed-ack": "bool",
        "always-ack": "bool", "windowing": "bool",
        "peer-cid": "int", "recv-window": "int",
        "peer-ppd": "int"}),
    ("l2tp", "session"): ("session-id", {
        "peer-id": "int", "control-dseq": "bool",
        "enable-dseq": "bool", "include-length": "bool"}),
    ("etf", "filter"): ("ethertype", {"hook": "text"}),
    ("atm", "cpcs"): ("hook", {
        "vpi": "int", "vci": "int", "receive-mtu": "int",
        "transmit-mtu": "int",
        "aal": "enum:aal0,aal34,aal5,raw",
        "traffic": "enum:ubr,cbr,abr,vbr",
        "flags": "leaf-list:enum:aal5,llc-snap,pvc,no-rx,no-tx",
        "pcr": "int", "scr": "int", "mbs": "int", "mcr": "int",
        "icr": "int", "tbe": "int", "nrm": "int", "trm": "int",
        "cdf": "int"}),
    ("tcpmss", "hook"): ("in-hook", {
        "out-hook": "text", "max-mss": "int"}),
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
    # epair clones are named epair<N>a / epair<N>b; strip the end
    # letter before stripping the unit number.
    if driver.endswith(("a", "b")) and driver[:-1].rstrip("0123456789") == "epair":
        driver = driver[:-1].rstrip("0123456789")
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
