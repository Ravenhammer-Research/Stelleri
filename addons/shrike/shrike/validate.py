"""Record-time validation of candidate operations: leaf kinds and
per-area path/value rules, checked before an operation is recorded."""

from __future__ import annotations

import ipaddress
from .session import ConfigOperation
from .tables import (
    ADDRESS_OPTION_LEAVES, BRIDGE_MEMBER_LEAVES, CARP_LEAVES, CLONE_TYPES,
    INTERFACE_CONTAINER_LEAVES, INTERFACE_LOCAL_LEAVES, NETGRAPH_LEAF_PATHS,
    NETGRAPH_LIST_LEAVES, NETGRAPH_NODE_LEAVES,
    NETGRAPH_TYPED_LEAVES, ROOT_TYPES, SPECIAL_NEXT_HOPS, WIRELESS_EAP_METHODS,
    WIRELESS_LONG_TAIL_LISTS, WIRELESS_MODES, WIRELESS_SECURITY,
    _epair_pair_name, _int_in_range, wireless_long_tail_kind, _jail_name,
    _netgraph_token, interface_driver,
)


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
    if path and path[0] in ("jail", "vm"):
        if len(path) < 2 or not _jail_name(path[1]):
            return (f"invalid {path[0]} name "
                    f"'{path[1] if len(path) > 1 else ''}' "
                    "(no dot, slash or whitespace, 1..64 chars)")
        if value is not None and leaf in (
                "enabled", "persist", "allow-raw-sockets",
                "allow-sysvipc", "allow-chflags", "allow-mount",
                "allow-quotas", "allow-socket-af", "readonly", "boot",
                "framebuffer"):
            if value not in ("true", "false"):
                return f"{leaf} must be true or false, not '{value}'"
        if value is not None and leaf in (
                "children-max", "enforce-statfs", "devfs-ruleset",
                "cpus", "memory-mib") and not value.isdigit():
            return f"{leaf} must be a number, not '{value}'"
        if value is not None and leaf == "vnet" and value not in (
                "new", "inherit"):
            return f"vnet must be new or inherit, not '{value}'"
        return None
    if path and path[0] == "zfs":
        if len(path) < 3 or path[1] != "pool" or not path[2]:
            return f"invalid zfs path {' '.join(path)}"
        if value is not None and leaf in (
                "enabled", "create", "destroy-on-remove", "atime",
                "readonly", "exec", "setuid", "recursive", "hold"):
            if value not in ("true", "false"):
                return f"{leaf} must be true or false, not '{value}'"
        if value is not None and leaf.endswith("-mib") \
                and not value.isdigit():
            return f"{leaf} must be a number, not '{value}'"
        return None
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
        # Spaces are legal inside quoted list-key/leaf-list
        # predicates (a key value with a space, quoted in the
        # shell); strip quoted spans before the shape check.
        unquoted = path[1] if len(path) == 2 else ""
        if "'" in unquoted:
            parts = unquoted.split("'")
            unquoted = "".join(parts[::2]) if len(parts) % 2 else ""
        if len(path) != 2 or not path[1].startswith("/") or ":" not in path[1] \
                or any(c in unquoted for c in "<> \t"):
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
    if "long-tail" in path:
        tail = path[path.index("long-tail") + 1:]
        kind = wireless_long_tail_kind(tail)
        if kind is None:
            return f"invalid wireless long-tail path {' '.join(path)}"
        if value is None:
            return None
        if kind == "bool" and value not in ("true", "false"):
            return f"{tail[-1]} must be true or false, not '{value}'"
        if kind == "int" and not value.isdigit():
            return f"{tail[-1]} must be a number, not '{value}'"
        if kind == "decimal":
            try:
                float(value)
            except ValueError:
                return f"{tail[-1]} must be a number, not '{value}'"
        if kind == "mac" and not (
                len(value.split(":")) == 6 and all(
                    len(part) == 2 and all(
                        c in "0123456789abcdefABCDEF" for c in part)
                    for part in value.split(":"))):
            return f"mac-acl-entry must be a MAC address, not '{value}'"
        if isinstance(kind, tuple) and value not in kind[1]:
            return (f"{tail[-1]} must be one of "
                    f"{'/'.join(sorted(kind[1]))}, not '{value}'")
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
    if len(path) == 5 and (path[3], path[4]) in NETGRAPH_TYPED_LEAVES:
        container, leaf = path[3], path[4]
        kind = NETGRAPH_TYPED_LEAVES[(container, leaf)][1]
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
        # Generic leaf paths (ppp session, pipe, l2tp, ...) and
    # list-entry leaves (atm cpcs, tcpmss hook, ...), sent as
    # leaf_edits. A secret value is never echoed in an error.
    def check_kind(leaf: str, kind: str, text: str) -> str | None:
        if kind == "presence":
            return None if text in ("", "true") else \
                f"{leaf} takes no value"
        if kind.startswith("leaf-list:"):
            kind = kind[len("leaf-list:"):]
        if kind == "bool" and text not in ("true", "false"):
            return f"{leaf} must be true or false, not '{text}'"
        if kind == "int" and not text.isdigit():
            return f"{leaf} must be a number, not '{text}'"
        if kind == "mac":
            parts = text.split(":")
            if len(parts) != 6 or any(
                    len(part) != 2 or any(
                        c not in "0123456789abcdefABCDEF" for c in part)
                    for part in parts):
                return f"{leaf} must be a MAC address, not '{text}'"
        if kind in ("ip", "ip4"):
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                return f"{leaf} must be an IP address, not '{text}'"
            if kind == "ip4" and address.version != 4:
                return f"{leaf} must be an IPv4 address, not '{text}'"
        if kind == "socket" and not text.startswith("/"):
            return f"{leaf} must be an absolute socket path"
        if kind.startswith("enum:") and text not in kind[5:].split(","):
            return f"{leaf} must be one of {kind[5:]}, not '{text}'"
        return None

    tail = path[3:]
    if tail in NETGRAPH_LEAF_PATHS:
        if value is None:
            return None
        return check_kind(tail[-1], NETGRAPH_LEAF_PATHS[tail], value)
    if len(tail) >= 2 and tail[:-1] in NETGRAPH_LEAF_PATHS and \
            NETGRAPH_LEAF_PATHS[tail[:-1]].startswith("leaf-list:"):
        return check_kind(tail[-2], NETGRAPH_LEAF_PATHS[tail[:-1]],
                          tail[-1])
    if len(tail) in (4, 5) and tail[:2] in NETGRAPH_LIST_LEAVES:
        _key_leaf, leaves = NETGRAPH_LIST_LEAVES[tail[:2]]
        if not _netgraph_token(tail[2]):
            return f"invalid netgraph list key '{tail[2]}'"
        if tail[3] not in leaves:
            return f"unknown netgraph leaf '{tail[0]} {tail[1]} {tail[3]}'"
        kind = leaves[tail[3]]
        if len(tail) == 5:
            if not kind.startswith("leaf-list:"):
                return f"invalid netgraph path {' '.join(path)}"
            return check_kind(tail[3], kind, tail[4])
        if value is None:
            return None
        return check_kind(tail[3], kind, value)
    # Deleting a whole list entry / session container.
    if tail in (("ppp", "session"),) or (
            len(tail) == 3 and tail[:2] in NETGRAPH_LIST_LEAVES):
        return None if value is None else \
            f"{' '.join(tail)} entry takes no value"
    return f"invalid netgraph path {' '.join(path)}"
