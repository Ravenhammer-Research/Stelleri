"""Commit planning: candidate operations become one edit batch,
pre-validated so a failed commit applies nothing."""

from __future__ import annotations

from . import output
from .client import ClientError
from .session import ConfigOperation
from .tables import (
    BRIDGE_MEMBER_LEAVES, CARP_LEAVES, INTERFACE_CONTAINER_LEAVES,
    INTERFACE_LOCAL_LEAVES, NETGRAPH_LEAF_PATHS, NETGRAPH_LIST_LEAVES,
    NETGRAPH_TYPED_LEAVES, WIRELESS_INTERFACE_LEAVES,
    WIRELESS_LONG_TAIL_LISTS, WIRELESS_NETWORK_LEAVES,
    WIRELESS_RADIO_LEAVES, wireless_long_tail_relative,
)
from .validate import validate_operation


class CommitMixin:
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
        lifecycle_edits: dict[str, dict[str, dict]] = {
            "jails": {}, "virtual_machines": {}, "zfs_pools": {}}
        symmetric_key_edits: dict[str, dict] = {}
        asymmetric_key_edits: dict[str, dict] = {}
        truststore_cert_edits: dict[tuple[str, str], dict] = {}
        truststore_pubkey_edits: dict[tuple[str, str], dict] = {}

        def add(domain, edit):
            batch.setdefault(domain, []).append(edit)


        def lifecycle(domain, name, operation):
            entry = lifecycle_edits[domain].setdefault(
                name, {"fields": {}, "lists": {}, "remove_fields": [],
                       "_ops": []})
            entry["_ops"].append(operation)
            return entry

        def keyed(list_name, key_leaf, key):
            quote = '"' if "'" in key else "'"
            return f"{list_name}[{key_leaf}={quote}{key}{quote}]"

        def lifecycle_leaf(domain, name, relative, operation):
            """One recorded lifecycle leaf/list/subentry operation
            into the domain edit's fields/lists/remove_fields."""
            entry = lifecycle(domain, name, operation)
            value = operation.value
            if value is None:
                if relative not in entry["remove_fields"]:
                    entry["remove_fields"].append(relative)
                entry["fields"].pop(relative, None)
            elif relative in (
                    "ip4-address", "ip6-address", "depends",
                    "passthrough") or relative.endswith(
                    ("/option", "/device")) or "/exec-" in relative \
                    or relative.startswith("exec-"):
                values = entry["lists"].setdefault(relative, [])
                # exec argv keeps repeats and order; other
                # leaf-lists are sets.
                if relative.startswith("exec-") or value not in values:
                    values.append(value)
            else:
                entry["fields"][relative] = value
                if relative in entry["remove_fields"]:
                    entry["remove_fields"].remove(relative)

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
                    elif len(path) >= 6 and path[4] == "long-tail":
                        tail = path[5:]
                        relative = wireless_long_tail_relative(tail)
                        if relative is None:
                            raise ValueError(
                                f"cannot commit {' '.join(path)}")
                        entry = wireless_edits.setdefault(
                            (name, ""), {"_ops": []})
                        if remove:
                            if tail[0] in WIRELESS_LONG_TAIL_LISTS:
                                raise ValueError(
                                    f"cannot delete one {tail[0]} "
                                    "entry; delete the long-tail "
                                    "leaf-list via yang or set the "
                                    "complete desired list")
                            entry.setdefault(
                                "remove_long_tail_fields",
                                []).append(relative)
                        elif tail[0] in WIRELESS_LONG_TAIL_LISTS:
                            entry.setdefault(
                                "long_tail_lists", {}).setdefault(
                                tail[0], []).append(value)
                        else:
                            entry.setdefault("long_tail", {})[
                                relative] = value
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
                    elif len(path) == 5 and (
                            path[3], path[4]) in NETGRAPH_TYPED_LEAVES:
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
                    elif tuple(path[3:]) in NETGRAPH_LEAF_PATHS or (
                            len(path) >= 5
                            and tuple(path[3:-1]) in NETGRAPH_LEAF_PATHS
                            and NETGRAPH_LEAF_PATHS[
                                tuple(path[3:-1])].startswith(
                                    "leaf-list:")) or (
                            len(path) in (7, 8)
                            and tuple(path[3:5]) in NETGRAPH_LIST_LEAVES) or (
                            tuple(path[3:]) == ("ppp", "session")) or (
                            len(path) == 6
                            and tuple(path[3:5]) in NETGRAPH_LIST_LEAVES):
                        # Generic leaf edit / list-entry leaf /
                        # whole-entry delete, as a node-relative
                        # YANG path for the client's leaf_edits.
                        tail = tuple(path[3:])
                        leaf_list_value = None
                        if tail == ("ppp", "session"):
                            relative = "ppp/session"
                            kind = "presence"
                        elif tail in NETGRAPH_LEAF_PATHS:
                            relative = "/".join(tail)
                            kind = NETGRAPH_LEAF_PATHS[tail]
                        elif len(tail) >= 2 and tail[:-1] in \
                                NETGRAPH_LEAF_PATHS:
                            relative = "/".join(tail[:-1])
                            leaf_list_value = tail[-1]
                            kind = "leaf-list"
                        elif len(tail) == 3:
                            key_leaf = NETGRAPH_LIST_LEAVES[
                                tail[:2]][0]
                            relative = (f"{tail[0]}/{tail[1]}"
                                        f"[{key_leaf}='{tail[2]}']")
                            kind = "entry"
                        else:
                            key_leaf = NETGRAPH_LIST_LEAVES[
                                tail[:2]][0]
                            relative = (f"{tail[0]}/{tail[1]}"
                                        f"[{key_leaf}='{tail[2]}']"
                                        f"/{tail[3]}")
                            kind = NETGRAPH_LIST_LEAVES[
                                tail[:2]][1][tail[3]]
                            if len(tail) == 5:
                                leaf_list_value = tail[4]
                                kind = "leaf-list"
                        if remove:
                            entry.setdefault("remove_fields", []).append(
                                relative)
                            entry.setdefault("remove_values", []).append(
                                leaf_list_value or "")
                            if "leaf_edits" in entry:
                                entry["leaf_edits"].pop(relative, None)
                        else:
                            edits = entry.setdefault("leaf_edits", {})
                            if kind == "presence" or kind == "entry":
                                edits[relative] = None
                            elif leaf_list_value is not None:
                                edits[relative] = leaf_list_value
                            else:
                                edits[relative] = value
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

            elif path and path[0] in ("jail", "vm"):
                domain = "jails" if path[0] == "jail" \
                    else "virtual_machines"
                if len(path) < 2:
                    raise ValueError(f"cannot commit {' '.join(path)}")
                name = path[1]
                if len(path) == 2:
                    if remove:
                        lifecycle_edits[domain].pop(name, None)
                        add(domain, {"name": name, "remove": True})
                    else:
                        lifecycle(domain, name, operation)
                elif path[2] in ("mount", "rctl", "disk", "network") \
                        and len(path) >= 4:
                    key_leaf = {"mount": "destination",
                                "rctl": "resource"}.get(path[2], "name")
                    relative = keyed(path[2], key_leaf, path[3])
                    if len(path) == 4:
                        lifecycle_leaf(domain, name, relative, operation)
                    elif len(path) == 5:
                        lifecycle_leaf(domain, name,
                                       f"{relative}/{path[4]}", operation)
                    elif len(path) == 6:
                        # leaf-list value under a subentry
                        # (mount option): path carries the value.
                        lifecycle_leaf(domain, name,
                                       f"{relative}/{path[4]}", operation)
                    else:
                        raise ValueError(
                            f"cannot commit {' '.join(path)}")
                elif len(path) == 3:
                    lifecycle_leaf(domain, name, path[2], operation)
                elif len(path) == 4:
                    # leaf-list value (exec argv, addresses,
                    # depends, passthrough): path carries it.
                    lifecycle_leaf(domain, name, path[2], operation)
                else:
                    raise ValueError(f"cannot commit {' '.join(path)}")
            elif path and path[0] == "zfs":
                if len(path) < 3 or path[1] != "pool":
                    raise ValueError(f"cannot commit {' '.join(path)}")
                name = path[2]
                if len(path) == 3:
                    if remove:
                        lifecycle_edits["zfs_pools"].pop(name, None)
                        add("zfs_pools", {"name": name, "remove": True})
                    else:
                        lifecycle("zfs_pools", name, operation)
                elif path[3] in ("vdev", "dataset", "snapshot") \
                        and len(path) >= 5:
                    relative = keyed(path[3], "name", path[4])
                    if len(path) == 5:
                        lifecycle_leaf("zfs_pools", name, relative,
                                       operation)
                    elif len(path) in (6, 7):
                        lifecycle_leaf("zfs_pools", name,
                                       f"{relative}/{path[5]}", operation)
                    else:
                        raise ValueError(
                            f"cannot commit {' '.join(path)}")
                elif len(path) == 4:
                    lifecycle_leaf("zfs_pools", name, path[3], operation)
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
                    raise ValueError(
                        "dns search domains are stub-resolver settings "
                        "and are not supported (unbound root forwarders)")
                elif len(path) in (3, 4) and path[1] == "gps-device":
                    devices = system_edit.setdefault("gps_devices", {})
                    device = devices.setdefault(path[2], {"name": path[2]})
                    if len(path) == 3:
                        if not remove:
                            raise ValueError(f"cannot commit {' '.join(path)}")
                        device["remove"] = True
                    elif remove:
                        raise ValueError(
                            "cannot delete path; delete the gps-device or set a value")
                    else:
                        device["path"] = value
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
        for domain, edits in lifecycle_edits.items():
            for name, entry in edits.items():
                entry.pop("_ops")
                add(domain, {"name": name, **entry})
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
            for key in ("ntp_servers", "dns_servers", "gps_devices"):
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
        timeout = params.get("timeout")
        if timeout is not None and (not timeout.isdigit()
                                    or not 1 <= int(timeout) <= 4294967295):
            # Checked before anything is applied to the candidate:
            # int() on a bogus timeout used to crash after the
            # edit batch had already gone to the server.
            output.print_error(
                f"confirmed commit timeout must be a number of "
                f"seconds, not '{timeout}'")
            return
        if params.get("persist_id"):
            # Confirm a pending confirmed commit (commit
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
