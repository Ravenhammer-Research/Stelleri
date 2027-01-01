"""Show handlers not owned by a more specific area module."""

from __future__ import annotations

import re

from . import output
from .client import ClientError
from .session import masked_entry_value
from .tables import DATASTORES


class ShowMixin:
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

    def do_show_routing(self, params: dict[str, str]) -> None:
        """show routing: multipath state (per-VNET) and the current,
        configured and available FIB lookup algorithm of each system
        RIB (per FIB and address family), from operational data."""
        entries = self.client.get_data(
            "operational", xpath_filter="/ietf-routing:routing")
        multipath = configured_multipath = None
        ribs: dict[str, dict] = {}
        for path, value in entries:
            if path.endswith(":multipath-state"):
                multipath = value
                continue
            if path.endswith(":multipath"):
                configured_multipath = value
                continue
            match = re.search(r"/rib\[name='([^']+)'\]/(?:[^/]*:)?"
                              r"(fib|lookup-algorithm|"
                              r"current-lookup-algorithm|"
                              r"available-lookup-algorithms)$", path)
            if not match:
                continue
            rib = ribs.setdefault(match.group(1),
                                  {"available": []})
            leaf = match.group(2)
            if leaf == "available-lookup-algorithms":
                if value not in rib["available"]:
                    rib["available"].append(value)
            else:
                rib[leaf] = value
        output.print_line(
            "multipath: " + (multipath if multipath is not None else "-")
            + (f" (configured {configured_multipath})"
               if configured_multipath is not None else " (unmanaged)"))
        if not ribs:
            output.print_line(
                "(no RIB lookup-algorithm state reported; kernel "
                "without FIB_ALGO?)")
            return
        rows = [
            [name, rib.get("fib", "-"),
             rib.get("current-lookup-algorithm", "-"),
             rib.get("lookup-algorithm", "-"),
             ", ".join(rib["available"]) or "-"]
            for name, rib in sorted(ribs.items())
        ]
        output.print_table(
            "RIB lookup algorithms",
            ["rib", "fib", "current", "configured", "available"], rows)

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
            rows.insert(0, ["default", "0", "-", "true", "-"])
        output.print_table("Routing instances",
            ["name", "fib", "root-type", "enabled", "firewall-set"], rows)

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

    def do_show_session(self, params: dict[str, str]) -> None:
        # Transport-aware: UNIX peer credentials locally, or the
        # DTLS/SCTP certificate user (see client.session_info).
        info = self.client.session_info()
        uid = f" (uid {info['uid']})" if info["uid"] is not None else ""
        output.print_line(f"user: {info['user']}{uid}")
        groups = info["groups"]
        output.print_line(f"groups: {', '.join(groups) if groups else '-'}")
        output.print_line(f"transport: {info['transport']}")
        output.print_line(f"authentication: {info['authentication']}")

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
            output.print_table("DNS servers (unbound root forwarders)",
                               ["name", "address"], rows)
        for label, key in (("dns timeout", "dns_timeout"),
                           ("dns attempts", "dns_attempts")):
            if config.get(key) is not None:
                output.print_line(f"{label}: {config[key]} (unsupported stub-resolver setting)")
        if config.get("gps_devices"):
            rows = [[device["name"], device["path"] or "-"]
                    for device in config["gps_devices"]]
            output.print_table("GPS devices (gpsd pool)",
                               ["name", "path"], rows)
        self.do_show_system_state(params)

    def do_show_gps(self, params: dict[str, str]) -> None:
        """show gps: gpsd device pool (config) plus current fix."""
        config = self.client.system_config()
        if config.get("gps_devices"):
            rows = [[device["name"], device["path"] or "-"]
                    for device in config["gps_devices"]]
            output.print_table("GPS devices (gpsd pool)",
                               ["name", "path"], rows)
        else:
            output.print_line("gps devices: - (none configured)")
        state = self.client.system_state()
        fix = state.get("gps_fix") if state.get("available") else None
        if not fix:
            output.print_line("gps fix: - (no gpsd report)")
            return
        mode = {0: "no mode yet", 1: "no fix", 2: "2D", 3: "3D"}.get(
            fix.get("fix_mode"), str(fix.get("fix_mode")))
        output.print_line(f"gps fix: {mode}")
        for label, key in (("gps device", "device"),
                           ("gps timestamp", "timestamp"),
                           ("gps latitude", "latitude"),
                           ("gps longitude", "longitude"),
                           ("gps height (m)", "height"),
                           ("gps speed (m/s)", "speed"),
                           ("gps track (deg)", "track")):
            if fix.get(key):
                output.print_line(f"{label}: {fix[key]}")

    def do_show_dns(self, params: dict[str, str]) -> None:
        """show dns: unbound root forwarders; stub options refused."""
        config = self.client.system_config()
        if config.get("dns_servers"):
            rows = [[server["name"], server["address"] or "-"]
                    for server in config["dns_servers"]]
            output.print_table("DNS servers (unbound root forwarders)",
                               ["name", "address"], rows)
        else:
            output.print_line(
                "dns servers: - (unbound recurses from root hints)")
        output.print_line(
            "dns search/timeout/attempts: unsupported stub-resolver "
            "(resolv.conf) settings; stelleri DNS is unbound "
            "forwarding only")

    def do_show_ntp(self, params: dict[str, str]) -> None:
        """show ntp: chronyd associations (server/peer/pool)."""
        config = self.client.system_config()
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
            output.print_table("NTP servers (chronyd)",
                               ["name", "address", "association", "iburst",
                                "prefer"], rows)
        else:
            output.print_line("ntp servers: - (none configured)")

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
        fix = state.get("gps_fix")
        if fix:
            mode = {0: "no mode yet", 1: "no fix", 2: "2D", 3: "3D"}.get(
                fix.get("fix_mode"), str(fix.get("fix_mode")))
            output.print_line(f"gps fix: {mode}")
            for label, key in (("gps device", "device"),
                               ("gps timestamp", "timestamp"),
                               ("gps latitude", "latitude"),
                               ("gps longitude", "longitude"),
                               ("gps height (m)", "height"),
                               ("gps speed (m/s)", "speed"),
                               ("gps track (deg)", "track")):
                if fix.get(key):
                    output.print_line(f"{label}: {fix[key]}")
        else:
            output.print_line("gps fix: - (no gpsd report)")

    def do_show_schema(self, params: dict[str, str]) -> None:
        output.print_line(self.client.get_schema(params["module"]))

    def do_show_schema_path(self, tokens: list[str]) -> None:
        """show <module:node> [child|<key> ...]: any node of the
        server-enumerated schema (config and state), read from the
        operational datastore by XPath filter. Unknown paths are
        errors, never an empty table."""
        vocabulary = self.schema_vocabulary()
        path = vocabulary.translate_show(tokens) \
            if vocabulary is not None else None
        if path is None:
            output.print_error(f"unknown command: show {' '.join(tokens)}")
            return
        entries = self.client.get_data("operational", xpath_filter=path)
        self._print_entries(entries, f"(no data at {path})")

    def do_show_notifications(self, params: dict[str, str]) -> None:
        timeout_text = params.get("timeout")
        if timeout_text is not None and not timeout_text.isdigit():
            output.print_error(
                f"timeout must be a number of milliseconds, "
                f"not '{timeout_text}'")
            return
        timeout = int(timeout_text) if timeout_text else 0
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
