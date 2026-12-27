"""Wireless: VAP creation, radio/scan show output, WPS/DPP."""

from __future__ import annotations

from . import output
from .client import ClientError


class WirelessMixin:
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
                "mode <station|adhoc|ibss|mesh|monitor|hostap|wds|ahdemo|tdma> "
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
        long_tail = [(state["interface"], leaf, value)
                     for state in states
                     for leaf, value in sorted(
                         (state.get("long_tail") or {}).items())]
        if long_tail:
            output.print_table("Wireless long-tail state",
                ["interface", "leaf", "value"],
                [[iface, leaf, value]
                 for iface, leaf, value in long_tail])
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
                    "-" if scan.get("beacon_interval_ms") is None
                    else f"{scan['beacon_interval_ms']} ms",
                ])
        if not rows:
            output.print_line(
                "(no scan results in the operational data; results are "
                "the kernel/wpa_supplicant scan cache, refreshed when "
                "wpa_supplicant scans or wireless config is applied)")
            return
        output.print_table("Wireless scan results (access points)",
            ["interface", "ssid", "bssid", "channel", "frequency",
             "signal", "security", "akm", "beacon"], rows)

    # -- stelleri-wireless RPC handlers ---------------------------------
    def do_show_wifi_ap_scan(self, params: dict[str, str]) -> None:
        """show wifi ap-scan [interface]: enable scanning briefly
        and display the access points heard.

        This is the only scan surface shrike exposes: there is no
        raw RPC-shaped scan command. Internally it uses the client
        library's wireless_scan() (the stelleri-wireless
        wireless-scan RPC) as the brief scan window -- the model
        has no enable-scanning leaf or scan-window duration to
        configure (background-scan/scan-interval are the standing
        config), so the RPC trigger+snapshot is the mechanism.
        Server gap: that RPC does not wait for scan completion
        (wpa_supplicant SCAN is asynchronous and the snapshot is
        the cache as it stands), so until the server implements
        a bounded scan window / waits for scan-results, this
        table can show the pre-scan cache. With no interface,
        every wireless interface in the operational data is
        scanned in turn. `show wlan ap` / `show wireless scan`
        only read the cached scan results and never scan.
        """
        interface = params.get("interface")
        if interface:
            interfaces = [interface]
        else:
            interfaces = []
            for state in self.client.wireless_states():
                name = state.get("interface")
                if name and name not in interfaces:
                    interfaces.append(name)
            if not interfaces:
                output.print_line(
                    "(no wireless interfaces reported; "
                    "nothing to ap-scan)")
                return
        rows = []
        for name in interfaces:
            for scan in self.client.wireless_scan(name):
                rows.append([
                    scan["interface"],
                    scan["ssid"] or "(hidden)",
                    scan["bssid"],
                    str(scan["channel"]) if scan.get("channel") else "-",
                    f"{scan['frequency']} MHz" if scan["frequency"]
                    else "-",
                    "-" if scan["signal_db"] is None
                    else f"{scan['signal_db']} dBm",
                    scan["security"] or "-",
                ])
        if not rows:
            output.print_line(
                "(no access points heard in the ap-scan on "
                + ", ".join(interfaces) + ")")
            return
        output.print_table("Access points (ap-scan)",
            ["interface", "ssid", "bssid", "channel", "frequency",
             "signal", "security"], rows)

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
