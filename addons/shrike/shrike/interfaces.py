"""Interface configuration recording and interface show output."""

from __future__ import annotations

import ipaddress
from . import output
from .client import ClientError
from .session import ConfigOperation
from .tables import (
    ADDRESS_OPTION_LEAVES, BRIDGE_MEMBER_LEAVES, CARP_LEAVES, CLONE_TYPES,
    INTERFACE_CONTAINER_LEAVES, INTERFACE_LEAVES, INTERFACE_TABLE_TYPES,
    SPECIAL_NEXT_HOPS, WIRELESS_INTERFACE_LEAVES, format_mac, friendly_type,
    wireless_long_tail_kind,
    interface_driver, network_instance_label,
)


class InterfacesMixin:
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
            elif key == "long-tail" and len(rest) >= 3 \
                    and wireless_long_tail_kind((rest[1],)) is not None:
                ops.append(ConfigOperation(
                    ("interfaces", "interface", name, "wireless",
                     "long-tail", rest[1]), rest[2]))
                params[f"long-tail {rest[1]}"] = rest[2]
                rest = rest[3:]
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
        # Validate the whole line before recording any operation so bad
        # parameters (e.g. an invalid wireless mode) leave nothing in
        # the candidate.
        from .validate import validate_operation
        for op in ops:
            error = validate_operation(op)
            if error:
                output.print_error(error)
                return True
        for op in ops:
            self.record(op)
        return True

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
