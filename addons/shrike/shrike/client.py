"""Adapter for Stelleri instances, local or remote.

Sessions go over NETCONF on the instance's UNIX socket, or DTLS-over-SCTP
when STELLERI_SCTP_DTLS is set (plain SCTP does not exist; SSH never will).
Everything returns structured data from the CPython bindings of the
Stelleri client library; shrike never parses XML and never shells out.
"""

from __future__ import annotations

import grp
import os
import pwd
from dataclasses import dataclass, field

DEFAULT_SOCKET = "/var/run/stelleri/netconf.sock"
DEFAULT_YANG_DIR = "/usr/local/share/stelleri/yang"


class ClientError(RuntimeError):
    pass


@dataclass
class LocalInstance:
    """The instance this shell is attached to.

    LLDP discovery only ever reports neighbors, so the local instance can
    never appear in it. The local instance is always reachable over its
    own UNIX socket, so discovery synthesizes it from structured client
    data (host name, LLDP operational state, interface addresses) —
    never from XML text.
    """

    name: str
    management_addresses: list[str] = field(default_factory=list)
    local: bool = True


class StelleriClient:
    def __init__(self, host: str | None = None, socket: str | None = None,
                 yang_dir: str | None = None):
        self.host = host
        self.socket = socket or os.environ.get("STELLERI_SOCKET") or DEFAULT_SOCKET
        self.yang_dir = yang_dir or os.environ.get("STELLERI_YANG_DIR") or DEFAULT_YANG_DIR
        self._session_cache = None
        self._bindings = None
        try:
            import stelleri as bindings  # the CPython bindings

            self._bindings = bindings
        except ImportError:
            self._bindings = None

    @property
    def name(self) -> str:
        return self.host or self.socket

    def session_info(self) -> dict:
        """Who this session authenticates as, per transport.

        UNIX socket: the local euid, which the server verifies
        from peer credentials. DTLS/SCTP: STELLERI_USERNAME (else
        the local user), which the client certificate must name;
        a PAM password is sent when STELLERI_PASSWORD is set.
        Groups are that user's system groups (the NACM subject's).
        """
        dtls = os.environ.get("STELLERI_SCTP_DTLS")
        if dtls:
            username = os.environ.get("STELLERI_USERNAME") or pwd.getpwuid(
                os.geteuid()).pw_name
            auth = "DTLS client certificate (must name the user)"
            if os.environ.get("STELLERI_PASSWORD"):
                auth += " + PAM password"
            transport = f"DTLS-over-SCTP to {dtls}"
        else:
            username = pwd.getpwuid(os.geteuid()).pw_name
            auth = ("UNIX peer credentials (server verifies peer uid; "
                    "optional PAM account check)")
            transport = f"UNIX socket {self.socket}"
        try:
            entry = pwd.getpwnam(username)
            uid = entry.pw_uid
            groups = [grp.getgrgid(entry.pw_gid).gr_name]
            groups += [g.gr_name for g in grp.getgrall()
                       if username in g.gr_mem and g.gr_name not in groups]
        except KeyError:
            uid = None
            groups = []
        return {"user": username, "uid": uid, "groups": groups,
                "authentication": auth, "transport": transport}

    @property
    def discover_available(self) -> bool:
        return self._bindings is not None

    @staticmethod
    def _parse_host_port(value: str) -> tuple[str, int]:
        text = value.strip()
        if text.startswith("["):
            close = text.find("]")
            if close < 0 or close + 2 > len(text) or text[close + 1] != ":":
                raise ClientError(f"invalid DTLS/SCTP target '{value}' (want [host]:port)")
            host, port_text = text[1:close], text[close + 2:]
        else:
            host, _, port_text = text.rpartition(":")
            if ":" in host:
                raise ClientError(
                    f"invalid DTLS/SCTP target '{value}' (bracket IPv6 as [addr]:port)")
        if not host or not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            raise ClientError(f"invalid DTLS/SCTP target '{value}' (want host:port)")
        return host, int(port_text)

    def _session(self):
        if self._session_cache is not None:
            return self._session_cache
        if self._bindings is None:
            raise ClientError("the stelleri python bindings are not installed")
        try:
            # Transports, in order: DTLS/SCTP (STELLERI_SCTP_DTLS =
            # host:port plus STELLERI_DTLS_CERT/KEY/CA; plain SCTP is
            # not supported and there is no SSH), else the UNIX socket.
            if os.environ.get("STELLERI_SCTP"):
                raise ClientError(
                    "STELLERI_SCTP is not supported (plain SCTP does not exist); "
                    "use STELLERI_SCTP_DTLS with STELLERI_DTLS_CERT/KEY/CA")
            dtls = os.environ.get("STELLERI_SCTP_DTLS")
            if dtls:
                host, port = self._parse_host_port(dtls)
                cert = os.environ.get("STELLERI_DTLS_CERT", "")
                key = os.environ.get("STELLERI_DTLS_KEY", "")
                ca = os.environ.get("STELLERI_DTLS_CA", "")
                if not cert or not key or not ca:
                    raise ClientError(
                        "DTLS/SCTP requires STELLERI_DTLS_CERT, STELLERI_DTLS_KEY "
                        "and STELLERI_DTLS_CA (plain SCTP is not supported)")
                self._session_cache = self._bindings.NetconfSession.connect_sctp_dtls(
                    host, port, cert, key, ca,
                    self.yang_dir,
                    os.environ.get("STELLERI_USERNAME", ""),
                    os.environ.get("STELLERI_PASSWORD", ""),
                )
            else:
                self._session_cache = self._bindings.NetconfSession.connect_unix(
                    self.socket, self.yang_dir
                )
        except ClientError:
            raise
        except RuntimeError as error:
            raise ClientError(str(error)) from error
        return self._session_cache

    def disconnect(self) -> None:
        """Close the session to the instance; the next command reconnects."""
        self._session_cache = None

    def discard(self) -> None:
        """Discard candidate changes on the server.

        A no-op when no session was ever established: candidate edits
        only exist on a session, so there is nothing to discard.
        """
        if self._session_cache is None:
            return
        session = self._session()
        try:
            session.discard()
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def local_instance(self) -> LocalInstance:
        """This instance, built from structured client data.

        Name: the LLDP system-name if the instance reports one, else
        the NETCONF target host (never the local OS host name).
        Addresses: the instance's interface addresses (without
        prefix lengths), from `interfaces()`.
        """
        name = ""
        try:
            state = self.lldp_state()
            if state.get("available"):
                name = state.get("system_name") or ""
        except ClientError:
            pass
        if not name:
            # NETCONF only: never ask the local OS/kernel who we are.
            name = self.host or ""
        addresses: list[str] = []
        try:
            for interface in self.interfaces():
                if interface["name"] == "lo0":
                    continue
                for address in interface["addresses"]:
                    ip = address.split("/", 1)[0]
                    if ip.startswith("127.") or ip == "::1":
                        continue
                    if ip and ip not in addresses:
                        addresses.append(ip)
        except ClientError:
            pass
        return LocalInstance(name=name, management_addresses=addresses)

    def discover(self) -> list[object]:
        # The one exception to the NETCONF-only client rule: finding
        # peer Stelleri instances is done over LLDP, through the
        # client library's direct query of the local lldpd,
        # independently of the NETCONF session.
        if self._bindings is None:
            raise ClientError("the stelleri python bindings are not installed")
        try:
            neighbors = list(self._bindings.discover_instances())
        except RuntimeError as error:
            raise ClientError(str(error)) from error
        # LLDP never reports the local chassis as a neighbor, so add this
        # instance explicitly: it is reachable over the UNIX socket.
        local = self.local_instance()
        return [local, *neighbors]

    def advertise_instance(self, name: str, description: str = "",
                           management_pattern: str = "") -> None:
        """Advertise this instance through LLDP, over NETCONF.

        This writes LLDP system-name/system-description configuration
        to the server, which applies it to lldpd. (Discovery is the
        LLDP exception; advertising is not.) `management_pattern`
        now names a single management interface (glob patterns are rejected by
        the client library).
        """
        try:
            self._session().advertise_instance(
                name, description or f"Stelleri instance {name}", management_pattern)
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error

    def lldp_state(self) -> dict:
        """LLDP operational state as structured data."""
        session = self._session()
        try:
            state = session.lldp_state()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return {
            "available": bool(state.available),
            "enabled": bool(state.enabled),
            "hello_timer": int(state.hello_timer),
            "ttl": int(state.ttl),
            "system_name": state.system_name,
            "system_description": state.system_description,
            "interfaces": [
                {"name": entry.name, "enabled": bool(entry.enabled)}
                for entry in state.interfaces
            ],
        }

    def lldp_neighbors(self) -> list[dict]:
        """LLDP neighbors as structured data."""
        session = self._session()
        try:
            neighbors = session.lldp_neighbors()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "interface": n.interface,
                "id": n.id,
                "port_id": n.port_id,
                "port_description": n.port_description,
                "chassis_id": n.chassis_id,
                "system_name": n.system_name,
                "system_description": n.system_description,
                "ttl": int(n.ttl),
                "age": int(n.age),
                "management_addresses": list(
                    getattr(n, "management_addresses", []) or []),
            }
            for n in neighbors
        ]

    def wireless_states(self) -> list[dict]:
        """Wireless association/scan state as structured data."""
        session = self._session()
        try:
            states = session.wireless_states()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "interface": state.interface,
                "available": bool(state.available),
                "wpa_supplicant_available": bool(
                    state.wpa_supplicant_available),
                "client_state": state.client_state,
                "wpa_state": state.wpa_state,
                "ssid": state.ssid,
                "bssid": state.bssid,
                "frequency": int(state.frequency),
                "channel": int(state.channel),
                "operating_frequency": state.operating_frequency,
                "signal_db": state.signal_db,
                "noise_db": state.noise_db,
                "tx_rate_mbps": state.tx_rate_mbps,
                "key_management": state.key_management,
                "pairwise_cipher": state.pairwise_cipher,
                "group_cipher": state.group_cipher,
                "parent_device": state.parent_device,
                "operating_mode": getattr(state, "operating_mode", ""),
                "country": getattr(state, "country", ""),
                "regdomain_sku": getattr(state, "regdomain_sku", None),
                "long_tail": dict(getattr(state, "long_tail", {}) or {}),
                "scan_results": [
                    {
                        "bssid": scan.bssid,
                        "ssid": scan.ssid,
                        "frequency": int(scan.frequency),
                        "channel": int(scan.channel),
                        "operating_frequency": scan.operating_frequency,
                        "signal_db": scan.signal_db,
                        "noise_db": scan.noise_db,
                        "security": scan.security,
                        "key_management": list(scan.key_management),
                        "privacy": bool(scan.privacy),
                        "beacon_interval_ms": getattr(
                            scan, "beacon_interval_ms", None),
                    }
                    for scan in state.scan_results
                ],
            }
            for state in states
        ]

    def wireless_networks(self) -> list[dict]:
        """Desired wireless networks (never any secret) as structured data."""
        session = self._session()
        try:
            networks = session.wireless_networks()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "interface": network.interface,
                "ssid": network.ssid,
                "security": network.security,
                "enabled": bool(network.enabled),
                "priority": int(network.priority),
                "hidden": bool(network.hidden),
                "bssid": network.bssid,
                "frequencies": [int(f) for f in network.frequencies],
                "eap_method": network.eap_method,
                "identity": network.identity,
            }
            for network in networks
        ]

    def wireless_radios(self) -> list[dict]:
        """Parent wireless radios as structured data."""
        session = self._session()
        try:
            radios = session.wireless_radios()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "name": radio.name,
                "driver": radio.driver,
                "present": bool(radio.present),
                "vaps": list(radio.vaps),
                "supported_modes": list(radio.supported_modes),
                "bands": list(radio.bands),
                "capabilities": list(radio.capabilities),
                "crypto_capabilities": list(radio.crypto_capabilities),
                "driver_caps": radio.driver_caps,
                "crypto_caps": radio.crypto_caps,
                "ht_caps": radio.ht_caps,
                "vht_caps": radio.vht_caps,
                "country": radio.country,
                "regdomain_sku": radio.regdomain_sku,
                "tx_power_db": radio.tx_power_db,
                "tx_power_max_db": radio.tx_power_max_db,
                "channels_truncated": bool(radio.channels_truncated),
                "channels": [
                    {
                        "frequency": int(channel.frequency),
                        "channel": int(channel.channel),
                        "flags": int(channel.flags),
                        "operating_frequency":
                            channel.operating_frequency,
                        "width_mhz": int(channel.width_mhz),
                        "max_tx_power_db": channel.max_tx_power_db,
                    }
                    for channel in radio.channels
                ],
                "configured_country": radio.configured_country,
                "configured_regdomain": radio.configured_regdomain,
                "configured_tx_power_max_db":
                    radio.configured_tx_power_max_db,
            }
            for radio in radios
        ]

    def netgraph_state(self) -> dict:
        """Netgraph configured graph + operational topology.

        Read from stellerid over NETCONF like everything else; there
        is no netgraph socket or ngctl in shrike.
        """
        session = self._session()
        try:
            state = session.netgraph_state()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return {
            "available": bool(state.available),
            "error": state.error,
            "configured": [
                {
                    "name": node.name,
                    "type": node.type,
                    "managed": bool(node.managed),
                    "manage_hooks": node.manage_hooks,
                    "description": node.description,
                    "interface": node.interface,
                    "present": bool(node.present),
                    "id": node.id,
                    "hook_count": node.hook_count,
                    "ppp_daemon_reachable": getattr(
                        node, "ppp_daemon_reachable", None),
                    "ppp_session_phase": getattr(
                        node, "ppp_session_phase", ""),
                    "ppp_session_error": getattr(
                        node, "ppp_session_error", ""),
                    "ppp_bypass_node": getattr(
                        node, "ppp_bypass_node", ""),
                    "ppp_local_address": getattr(
                        node, "ppp_local_address", ""),
                    "ppp_peer_address": getattr(
                        node, "ppp_peer_address", ""),
                    "ppp_primary_dns": getattr(
                        node, "ppp_primary_dns", ""),
                    "ppp_secondary_dns": getattr(
                        node, "ppp_secondary_dns", ""),
                    "ppp_compression": getattr(
                        node, "ppp_compression", ""),
                    "ppp_multilink_bundle": getattr(
                        node, "ppp_multilink_bundle", ""),
                    "ppp_links_up": getattr(node, "ppp_links_up", None),
                }
                for node in state.configured
            ],
            "connections": [
                {
                    "node": connection.node,
                    "hook": connection.hook,
                    "peer_node": connection.peer_node,
                    "peer_hook": connection.peer_hook,
                }
                for connection in state.connections
            ],
            "nodes": [
                {
                    "id": int(node.id),
                    "name": node.name,
                    "type": node.type,
                    "hook_count": int(node.hook_count),
                    "hooks": [
                        {
                            "name": hook.name,
                            "peer_node": hook.peer_node,
                            "peer_hook": hook.peer_hook,
                            "peer_id": int(hook.peer_id),
                            "peer_type": hook.peer_type,
                        }
                        for hook in node.hooks
                    ],
                }
                for node in state.nodes
            ],
            "types": [
                {"name": entry.name, "hook_count": int(entry.hook_count)}
                for entry in state.types
            ],
        }


    def vnet_jails(self) -> list[dict]:
        """Vnet jail bindings + kernel state as structured data.

        Read from stellerid over NETCONF like everything else;
        shrike never talks to the kernel. A binding with
        present=False names a jail that does not exist yet.
        """
        session = self._session()
        try:
            jails = session.vnet_jails()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "name": jail.name,
                "enabled": bool(jail.enabled),
                "interfaces": list(jail.interfaces),
                "present": bool(jail.present),
                "jid": jail.jid,
                "vnet": bool(jail.vnet),
                "persist": bool(jail.persist),
                "path": jail.path,
                "hostname": jail.hostname,
                "interfaces_present": list(jail.interfaces_present),
                "present_error": jail.present_error,
                "assigned": [
                    {"name": entry.name, "location": entry.location}
                    for entry in jail.assigned
                ],
            }
            for jail in jails
        ]

    def epair_pairs(self) -> list[dict]:
        """Epair pairs (peer ends, jail assignment, locations)."""
        session = self._session()
        try:
            pairs = session.epair_pairs()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "name": pair.name,
                "a_interface": pair.a_interface,
                "b_interface": pair.b_interface,
                "a_jail": pair.a_jail,
                "b_jail": pair.b_jail,
                "a_location": pair.a_location,
                "b_location": pair.b_location,
            }
            for pair in pairs
        ]

    def jails(self) -> list[dict]:
        """Jail definitions + supervisor/kernel state (NETCONF)."""
        session = self._session()
        try:
            jails = session.jails()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "name": jail.name,
                "enabled": bool(jail.enabled),
                "path": jail.path,
                "dataset": jail.dataset,
                "hostname": jail.hostname,
                "vnet": jail.vnet,
                "supervisor": jail.supervisor,
                "jid": jail.jid,
                "present": bool(jail.present),
                "error": jail.error,
                "entries": list(jail.entries),
            }
            for jail in jails
        ]

    def virtual_machines(self) -> list[dict]:
        """bhyve guests + supervisor state (NETCONF)."""
        session = self._session()
        try:
            vms = session.virtual_machines()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "name": vm.name,
                "enabled": bool(vm.enabled),
                "cpus": int(vm.cpus),
                "memory_mib": int(vm.memory_mib),
                "supervisor": vm.supervisor,
                "pid": vm.pid,
                "console_device": vm.console_device,
                "error": vm.error,
                "entries": list(vm.entries),
            }
            for vm in vms
        ]

    def zfs_pools(self) -> list[dict]:
        """ZFS pools/datasets/snapshots + supervisor state."""
        session = self._session()
        try:
            pools = session.zfs_pools()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "name": pool.name,
                "enabled": bool(pool.enabled),
                "supervisor": pool.supervisor,
                "health": pool.health,
                "size_bytes": int(pool.size_bytes),
                "allocated_bytes": int(pool.allocated_bytes),
                "free_bytes": int(pool.free_bytes),
                "scrub_state": pool.scrub_state,
                "error": pool.error,
                "datasets": [
                    {
                        "name": dataset.name,
                        "type": dataset.type,
                        "mountpoint": dataset.mountpoint,
                        "present": bool(dataset.present),
                        "used_bytes": int(dataset.used_bytes),
                        "available_bytes": int(dataset.available_bytes),
                        "error": dataset.error,
                    }
                    for dataset in pool.datasets
                ],
                "snapshots": [
                    {
                        "name": snapshot.name,
                        "present": bool(snapshot.present),
                        "creation": snapshot.creation,
                        "used_bytes": int(snapshot.used_bytes),
                        "error": snapshot.error,
                    }
                    for snapshot in pool.snapshots
                ],
                "entries": list(pool.entries),
            }
            for pool in pools
        ]

    def neighbors(self) -> list[dict]:
        """Neighbor entries as structured data."""
        session = self._session()
        try:
            neighbors = session.neighbors()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "interface": n.interface,
                "family": n.family,
                "ip": n.ip,
                "link_layer_address": n.link_layer_address,
            }
            for n in neighbors
        ]

    def acls(self) -> list[dict]:
        """ACL summaries as structured data."""
        session = self._session()
        try:
            acls = session.acls()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "name": acl.name,
                "type": acl.type,
                "ipfw_set": acl.ipfw_set,
                "aces": list(acl.aces),
                "ace_summaries": list(getattr(acl, "ace_summaries", [])),
                "ace_details": [
                    {
                        "name": ace.name,
                        "family": ace.family,
                        "protocol": ace.protocol,
                        "source_network": ace.source_network,
                        "destination_network": ace.destination_network,
                        "forwarding": ace.forwarding,
                        "eth_source_mac": ace.eth_source_mac,
                        "eth_source_mac_mask": ace.eth_source_mac_mask,
                        "eth_destination_mac": ace.eth_destination_mac,
                        "eth_destination_mac_mask":
                            ace.eth_destination_mac_mask,
                        "ethertype": ace.ethertype,
                    }
                    for ace in getattr(acl, "ace_details", [])
                ],
            }
            for acl in acls
        ]

    def keystore(self) -> dict:
        """Keystore keys, masked: names/formats/types only, never
        secret material (the client structs carry none)."""
        session = self._session()
        try:
            store = session.keystore()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return {
            "symmetric_keys": [
                {
                    "name": key.name,
                    "key_format": key.key_format,
                    "key_type": key.key_type,
                    "encrypted_value_format": key.encrypted_value_format,
                    "encrypted_by_symmetric_key_ref":
                        key.encrypted_by_symmetric_key_ref,
                    "encrypted_by_asymmetric_key_ref":
                        key.encrypted_by_asymmetric_key_ref,
                }
                for key in store.symmetric_keys
            ],
            "asymmetric_keys": [
                {
                    "name": key.name,
                    "public_key_format": key.public_key_format,
                    "has_public_key": bool(key.has_public_key),
                    "private_key_format": key.private_key_format,
                    "private_key_type": key.private_key_type,
                    "encrypted_value_format": key.encrypted_value_format,
                    "encrypted_by_symmetric_key_ref":
                        key.encrypted_by_symmetric_key_ref,
                    "encrypted_by_asymmetric_key_ref":
                        key.encrypted_by_asymmetric_key_ref,
                    "certificates": list(key.certificates),
                }
                for key in store.asymmetric_keys
            ],
        }

    def truststore(self) -> dict:
        """Truststore bags, masked (presence/formats only)."""
        session = self._session()
        try:
            store = session.truststore()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return {
            "certificates": [
                {
                    "bag": cert.bag,
                    "bag_description": cert.bag_description,
                    "name": cert.name,
                    "has_cert_data": bool(cert.has_cert_data),
                }
                for cert in store.certificates
            ],
            "public_keys": [
                {
                    "bag": key.bag,
                    "bag_description": key.bag_description,
                    "name": key.name,
                    "public_key_format": key.public_key_format,
                    "has_public_key": bool(key.has_public_key),
                }
                for key in store.public_keys
            ],
        }

    # -- stelleri-wireless RPCs ----------------------------------------
    def wireless_scan(self, interface: str) -> list[dict]:
        """wireless-scan RPC: trigger a scan, return its snapshot."""
        session = self._session()
        try:
            results = session.wireless_scan(interface)
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return [
            {
                "interface": scan.interface,
                "bssid": scan.bssid,
                "ssid": scan.ssid,
                "frequency": int(scan.frequency),
                "channel": int(getattr(scan, "channel", 0)),
                "signal_db": scan.signal_db,
                "security": scan.security,
            }
            for scan in results
        ]

    def wps_push_button(self, interface: str, bssid=None) -> None:
        self._call("wps_push_button", interface, bssid)

    def wps_pin(self, interface: str, bssid=None, pin=None) -> str:
        """wps-pin RPC; returns the PIN in use (generated if unset)."""
        return self._call("wps_pin", interface, bssid, pin) or ""

    def dpp_bootstrap_qr_code(self, interface: str, uri: str) -> None:
        self._call("dpp_bootstrap_qr_code", interface, uri)

    def interface_clone_types(self) -> list[tuple[str, str]]:
        """(clone-type, type identity) for every interface kind
        stelleri can create; empty with older bindings."""
        import stelleri as _stelleri
        fn = getattr(_stelleri, "interface_clone_types", None)
        return [tuple(pair) for pair in fn()] if fn else []

    def interfaces(self) -> list[dict]:
        """Interfaces from the instance's operational data."""
        session = self._session()
        try:
            return [
                {
                    "name": interface.name,
                    "type": interface.type,
                    "oper_status": interface.oper_status,
                    "phys_address": interface.phys_address,
                    "if_index": interface.if_index,
                    "speed": interface.speed,
                    "media": interface.media,
                    "network_instance": interface.network_instance,
                    "managed": interface.managed,
                    "addresses": list(interface.addresses),
                    "media_active": interface.media_active,
                    "media_supported": list(interface.media_supported),
                    "capabilities_enabled": list(interface.capabilities_enabled),
                    "capabilities_supported": list(interface.capabilities_supported),
                    "in_octets": interface.in_octets,
                    "out_octets": interface.out_octets,
                    "in_packets": interface.in_packets,
                    "out_packets": interface.out_packets,
                    "in_multicast": interface.in_multicast,
                    "out_multicast": interface.out_multicast,
                    "in_errors": interface.in_errors,
                    "out_errors": interface.out_errors,
                    "in_drops": interface.in_drops,
                    "out_drops": interface.out_drops,
                    "description": getattr(interface, "description", ""),
                    "admin_status": getattr(interface, "admin_status", ""),
                    "enabled": getattr(interface, "enabled", True),
                    "clone_type": getattr(interface, "clone_type", ""),
                    "parent_interface": getattr(interface, "parent_interface", ""),
                    "vlan_id": getattr(interface, "vlan_id", None),
                    "member_interfaces": list(getattr(interface, "member_interfaces", [])),
                    "lagg_protocol": getattr(interface, "lagg_protocol", ""),
                    "tunnel_source": getattr(interface, "tunnel_source", ""),
                    "tunnel_destination": getattr(interface, "tunnel_destination", ""),
                    "tunnel_network_instance": getattr(interface, "tunnel_network_instance", ""),
                    "tunnel_fib": getattr(interface, "tunnel_fib", None),
                    "media_options": list(getattr(interface, "media_options", [])),
                    "capabilities": list(getattr(interface, "capabilities", [])),
                    "entries": [(path, value) for path, value
                                in getattr(interface, "entries", [])],
                }
                for interface in session.interfaces()
            ]
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def routes(self) -> list[dict]:
        """Routes from the operational ietf-routing RIBs."""
        session = self._session()
        try:
            return [
                {
                    "fib": route.fib,
                    "family": route.family,
                    "destination": route.destination,
                    "prefix_length": route.prefix_length,
                    "destination_prefix": getattr(route, "destination_prefix", ""),
                    "gateway": route.gateway,
                    "interface": route.interface,
                    "flags": route.flags,
                    "network_instance": getattr(route, "network_instance", ""),
                    "rib": getattr(route, "rib", ""),
                    "address_family": getattr(route, "address_family", ""),
                    "source_protocol": getattr(route, "source_protocol", ""),
                    "route_preference": getattr(route, "route_preference", None),
                    "special_next_hop": getattr(route, "special_next_hop", ""),
                    "next_hops": list(getattr(route, "next_hops", [])),
                }
                for route in session.routes()
            ]
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def network_instances(self) -> list[dict]:
        """Network instances from the operational datastore."""
        session = self._session()
        try:
            return [
                {
                    "name": instance.name,
                    "fib": instance.fib,
                    "enabled": getattr(instance, "enabled", True),
                    "description": getattr(instance, "description", ""),
                    "root_type": getattr(instance, "root_type", ""),
                    "firewall_set": getattr(instance, "firewall_set", None),
                }
                for instance in session.network_instances()
            ]
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def running_config(self) -> list[tuple[str, str]]:
        """Flattened running configuration entries (path, value)."""
        session = self._session()
        try:
            return [(entry.path, entry.value) for entry in session.running_config()]
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def apply_interface_edit(self, name: str, description=None, enabled=None, mtu=None,
                             media=None, media_options=None, capabilities=None,
                             network_instance=None, managed=None,
                             type=None, clone_type=None, parent_interface=None, vlan_id=None,
                             remove: bool = False, remove_fields=None,
                             remove_media_options=None, remove_capabilities=None, **extra) -> None:
        """Apply and commit one interface change on the instance."""
        session = self._session()
        try:
            session.apply_interface_edit(
                name, description, enabled, mtu, media,
                list(media_options or []), list(capabilities or []),
                network_instance, managed, type, clone_type, parent_interface, vlan_id, remove,
                list(remove_fields or []), list(remove_media_options or []),
                list(remove_capabilities or []), **extra)
        except RuntimeError as error:
            if extra.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error

    def apply_lldp_edit(self, enabled=None, system_name=None, system_description=None,
                        hello_timer=None, ttl=None, interface_name=None,
                        interface_enabled=None, remove: bool = False, **extra) -> None:
        """Apply and commit one LLDP configuration change on the instance."""
        session = self._session()
        try:
            session.apply_lldp_edit(enabled, system_name, system_description,
                                    hello_timer, ttl, interface_name,
                                    interface_enabled, remove, **extra)
        except RuntimeError as error:
            if extra.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error

    def apply_wireless_edit(self, **kwargs) -> None:
        """Apply and commit one wireless network change on the instance.

        Keyword arguments mirror the stelleri-wireless leaves
        (interface, ssid, security, passphrase, eap_method, identity,
        password, ...); remove=True deletes the network, or the whole
        wireless container when ssid is omitted.
        """
        session = self._session()
        try:
            session.apply_wireless_edit(**kwargs)
        except RuntimeError as error:
            if kwargs.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error

    def apply_wireless_radio_edit(self, **kwargs) -> None:
        """Apply and commit one parent-radio change on the instance.

        Keyword arguments mirror the stelleri-wireless radio leaves
        (name, country, regdomain, tx_power_max, remove_fields,
        remove).
        """
        session = self._session()
        try:
            session.apply_wireless_radio_edit(**kwargs)
        except RuntimeError as error:
            if kwargs.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error

    def apply_netgraph_edit(self, **kwargs) -> None:
        """Apply and commit one netgraph node/connection change.

        Keyword arguments mirror the stelleri-netgraph leaves (name,
        type, managed, manage_hooks, hook/peer_node/peer_hook for a
        connection, typed parameters such as bridge_loop_timeout or
        vlan_filters); remove=True deletes the node entry (shutting
        a managed node down) or the connection.
        """
        session = self._session()
        try:
            session.apply_netgraph_edit(**kwargs)
        except RuntimeError as error:
            if kwargs.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error


    def apply_address_edit(self, interface: str, family: str, ip: str,
                           prefix_length: int, remove: bool = False, **extra) -> None:
        """Apply and commit one interface address change on the instance."""
        session = self._session()
        try:
            session.apply_address_edit(interface, family, ip, prefix_length, remove, **extra)
        except RuntimeError as error:
            if extra.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error

    def apply_static_route_edit(self, protocol_name: str, family: str,
                                destination_prefix: str, gateway=None,
                                outgoing_interface=None, special_next_hop=None,
                                remove: bool = False, network_instance=None, **extra) -> None:
        """Apply and commit one static route change on the instance."""
        session = self._session()
        try:
            session.apply_static_route_edit(
                protocol_name, family, destination_prefix, gateway,
                outgoing_interface, special_next_hop, remove, network_instance, **extra)
        except RuntimeError as error:
            if extra.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error

    def apply_network_instance_edit(self, name: str, fib=None, firewall_set=None,
                                    enabled=None, root_type: str = "vrf-root",
                                    remove: bool = False, remove_fields=None, **extra) -> None:
        """Apply and commit one network-instance change on the instance."""
        session = self._session()
        try:
            session.apply_network_instance_edit(
                name, fib, firewall_set, enabled, root_type, remove,
                list(remove_fields or []), **extra)
        except RuntimeError as error:
            if extra.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error

    def apply_acl_edit(self, name: str, acl_type=None, ipfw_set=None,
                       aces=None, remove: bool = False, **extra) -> None:
        """Apply and commit one ACL change on the instance.

        `aces` is a list of (name, family, protocol, source_network,
        destination_network, forwarding) tuples; use None for absent fields.
        """
        session = self._session()
        try:
            session.apply_acl_edit(
                name, acl_type, ipfw_set, list(aces or []), remove, **extra)
        except RuntimeError as error:
            if extra.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error

    def apply_neighbor_edit(self, interface: str, family: str, ip: str,
                            link_layer_address=None, remove: bool = False, **extra) -> None:
        """Apply and commit one neighbor entry change on the instance."""
        session = self._session()
        try:
            session.apply_neighbor_edit(interface, family, ip, link_layer_address, remove, **extra)
        except RuntimeError as error:
            if extra.get("commit", True):
                try:
                    session.discard()
                except RuntimeError:
                    pass
            raise ClientError(str(error)) from error


    # -- RFC 8639 subscriptions / RFC 8641 yang-push --------------------
    def establish_subscription(self, **kwargs) -> dict:
        """Establish a subscription; returns {"id": ..., ...}."""
        session = self._session()
        try:
            established = session.establish_subscription(**kwargs)
        except (RuntimeError, AttributeError, TypeError) as error:
            raise ClientError(str(error)) from error
        return {
            "id": int(established.id),
            "replay_start_time_revision": getattr(
                established, "replay_start_time_revision", ""),
        }

    def modify_subscription(self, subscription_id: int, **kwargs) -> None:
        session = self._session()
        try:
            session.modify_subscription(subscription_id, **kwargs)
        except (RuntimeError, AttributeError, TypeError) as error:
            raise ClientError(str(error)) from error

    def delete_subscription(self, subscription_id: int) -> None:
        session = self._session()
        try:
            session.delete_subscription(subscription_id)
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error

    def resync_subscription(self, subscription_id: int) -> None:
        session = self._session()
        try:
            session.resync_subscription(subscription_id)
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error

    def subscriptions(self) -> list[dict]:
        """Active subscriptions from the operational datastore."""
        session = self._session()
        try:
            return [
                {
                    "id": int(info.id),
                    "stream": info.stream,
                    "datastore": info.datastore,
                    "stream_xpath_filter": info.stream_xpath_filter,
                    "datastore_xpath_filter": info.datastore_xpath_filter,
                    "stream_subtree_filter": [
                        (entry.path, entry.value)
                        for entry in getattr(info, "stream_subtree_filter", [])],
                    "datastore_subtree_filter": [
                        (entry.path, entry.value)
                        for entry in getattr(info, "datastore_subtree_filter", [])],
                    "stop_time": info.stop_time,
                    "encoding": info.encoding,
                    "entries": [(entry.path, entry.value) for entry in info.entries],
                }
                for info in session.subscriptions()
            ]
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error

    def poll_notification(self, timeout_ms: int = 0) -> dict | None:
        """One notification as structured data, or None on timeout."""
        session = self._session()
        try:
            notification = session.poll_notification(timeout_ms)
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        if notification is None:
            return None
        return {
            "module": notification.module,
            "name": notification.name,
            "event_time": notification.event_time,
            "subscription_id": notification.subscription_id,
            "reason": notification.reason,
            "incomplete_update": bool(notification.incomplete_update),
            "entries": [(entry.path, entry.value) for entry in notification.entries],
            "changes": [
                {
                    "edit_id": change.edit_id,
                    "operation": change.operation,
                    "target": change.target,
                    "entries": [(entry.path, entry.value) for entry in change.entries],
                }
                for change in notification.changes
            ],
        }

    # -- generic structured edits + NETCONF operations -------------------
    def _call(self, method, *args, **kwargs):
        session = self._session()
        try:
            return getattr(session, method)(*args, **kwargs)
        except (RuntimeError, AttributeError, TypeError) as error:
            raise ClientError(str(error)) from error

    def _entries(self, method, *args, **kwargs) -> list[tuple[str, str]]:
        return [(entry.path, entry.value)
                for entry in self._call(method, *args, **kwargs)]

    def get(self, with_defaults=None) -> list[tuple[str, str]]:
        return self._entries("get", with_defaults)

    def get_config(self, datastore: str, with_defaults=None) -> list[tuple[str, str]]:
        return self._entries("get_config", datastore, with_defaults)

    def get_data(self, datastore: str, xpath_filter=None, with_defaults=None,
                 config_filter=None, origin_filter=(), negated_origin_filter=(),
                 max_depth=None, with_origin: bool = False) -> list[tuple[str, str]]:
        return self._entries("get_data", datastore, xpath_filter, with_defaults,
                             config_filter, list(origin_filter),
                             list(negated_origin_filter), max_depth, with_origin)

    def datastore_config(self, datastore: str) -> list[tuple[str, str]]:
        return self._entries("datastore_config", datastore)

    def apply_edit_batch(self, batch: dict, commit: bool = True) -> None:
        """Atomic multi-domain edit: ONE edit-config + ONE commit.

        `batch` maps a domain name to a list of edit dicts (keys are
        the apply_* keyword names): interfaces, addresses, neighbors,
        static_routes, network_instances, lldp, acls,
        acl_attachments, wireless, wireless_radios, netgraph, vnet_jails,
        epair_pairs, system, nacm,
        ipfw, symmetric_keys, asymmetric_keys,
        truststore_certificates, truststore_public_keys, plus
        leaf_edits=[(yang-path, value-or-None[, operation])]. On
        failure with commit=True the server candidate is discarded
        by the client library, so no domain is left half-applied;
        with commit=False the caller owns the candidate (confirmed
        commit / commit check) and discards it on failure.
        """
        try:
            self._call("apply_edit_batch", dict(batch), commit)
        except ClientError:
            if commit:
                try:
                    self.discard()
                except ClientError:
                    pass
            raise

    def system_config(self) -> dict:
        """ietf-system configuration, structured (hostname/timezone/
        DNS/NTP)."""
        session = self._session()
        try:
            config = session.system_config()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return {
            "contact": config.contact,
            "hostname": config.hostname,
            "location": config.location,
            "timezone_name": config.timezone_name,
            "timezone_utc_offset": config.timezone_utc_offset,
            "ntp_enabled": config.ntp_enabled,
            "ntp_servers": [
                {"name": server.name, "address": server.address,
                 "association_type": server.association_type,
                 "iburst": server.iburst, "prefer": server.prefer}
                for server in config.ntp_servers
            ],
            "dns_search": list(config.dns_search),
            "dns_servers": [
                {"name": server.name, "address": server.address}
                for server in config.dns_servers
            ],
            "dns_timeout": config.dns_timeout,
            "dns_attempts": config.dns_attempts,
            "gps_devices": [
                {"name": device.name, "path": device.path}
                for device in getattr(config, "gps_devices", [])
            ],
            "entries": [(path, value) for path, value in config.entries],
        }

    def system_state(self) -> dict:
        """ietf-system system-state (platform/clock), structured."""
        session = self._session()
        try:
            state = session.system_state()
        except (RuntimeError, AttributeError) as error:
            raise ClientError(str(error)) from error
        return {
            "available": bool(state.available),
            "os_name": state.os_name,
            "os_release": state.os_release,
            "os_version": state.os_version,
            "machine": state.machine,
            "current_datetime": state.current_datetime,
            "boot_datetime": state.boot_datetime,
            "gps_fix": None if getattr(state, "gps_fix", None) is None else {
                "fix_mode": state.gps_fix.fix_mode,
                "device": state.gps_fix.device,
                "timestamp": state.gps_fix.timestamp,
                "latitude": state.gps_fix.latitude,
                "longitude": state.gps_fix.longitude,
                "height": state.gps_fix.height,
                "speed": state.gps_fix.speed,
                "track": state.gps_fix.track,
            },
            "entries": [(path, value) for path, value in state.entries],
        }

    def apply_leaf_edits(self, edits, commit: bool = True) -> None:
        """Generic edits: [(yang-path, value-or-None[, operation])]."""
        try:
            self._call("apply_leaf_edits", list(edits), commit)
        except ClientError:
            if commit:
                try:
                    self.discard()
                except ClientError:
                    pass
            raise

    def edit_config(self, edits) -> None:
        self._call("edit_config", list(edits))

    def edit_data(self, datastore: str, edits) -> None:
        self._call("edit_data", datastore, list(edits))

    def apply_system_edit(self, **kwargs) -> None:
        self._apply_typed("apply_system_edit", kwargs)

    def apply_nacm_edit(self, **kwargs) -> None:
        self._apply_typed("apply_nacm_edit", kwargs)

    def apply_ipfw_edit(self, **kwargs) -> None:
        self._apply_typed("apply_ipfw_edit", kwargs)

    def _apply_typed(self, method, kwargs) -> None:
        try:
            self._call(method, **kwargs)
        except ClientError:
            if kwargs.get("commit", True):
                try:
                    self.discard()
                except ClientError:
                    pass
            raise

    def apply_symmetric_key_edit(self, **kwargs) -> None:
        self._apply_typed("apply_symmetric_key_edit", kwargs)

    def apply_asymmetric_key_edit(self, **kwargs) -> None:
        self._apply_typed("apply_asymmetric_key_edit", kwargs)

    def apply_truststore_certificate_edit(self, **kwargs) -> None:
        self._apply_typed("apply_truststore_certificate_edit", kwargs)

    def apply_truststore_public_key_edit(self, **kwargs) -> None:
        self._apply_typed("apply_truststore_public_key_edit", kwargs)

    def apply_acl_attachment_edit(self, interface: str, direction: str,
                                  acl_name: str, remove: bool = False,
                                  commit: bool = True) -> None:
        self._call("apply_acl_attachment_edit", interface, direction, acl_name,
                   remove, commit)

    def copy_config(self, source: str, target: str) -> None:
        self._call("copy_config", source, target)

    def delete_config(self, target: str = "startup") -> None:
        self._call("delete_config", target)

    def lock(self, target: str) -> None:
        self._call("lock", target)

    def unlock(self, target: str) -> None:
        self._call("unlock", target)

    def commit(self, confirmed: bool = False, confirm_timeout=None,
               persist=None, persist_id=None) -> None:
        self._call("commit", confirmed, confirm_timeout, persist, persist_id)

    def cancel_commit(self, persist_id=None) -> None:
        self._call("cancel_commit", persist_id)

    def validate(self, source: str = "candidate") -> None:
        self._call("validate", source)

    def kill_session(self, session_id: int) -> None:
        self._call("kill_session", session_id)

    def close_session(self) -> None:
        try:
            self._call("close_session")
        finally:
            self._session_cache = None

    def get_schema(self, identifier: str, version=None, format=None) -> str:
        return self._call("get_schema", identifier, version, format)

    def schema_modules(self) -> list[dict]:
        """Server modules enumerated from ietf-yang-library over NETCONF."""
        return self._call("schema_modules")

    def schema_tree(self) -> list[dict]:
        """Server schema nodes (yang-library enumeration, each module
        confirmed via get-schema) for schema-driven completion.
        Each dict carries path/parent/name/module/kind/config/
        mandatory/presence/augment/status/description/type/units/
        leafref_path/values/keys/defaults/ranges/lengths/patterns/
        min_elements/max_elements."""
        return self._call("schema_tree")

    def set_current_datetime(self, datetime: str) -> None:
        self._call("set_current_datetime", datetime)

    def system_restart(self) -> None:
        self._call("system_restart")

    def system_shutdown(self) -> None:
        self._call("system_shutdown")

    def kill_subscription(self, subscription_id: int) -> None:
        self._call("kill_subscription", subscription_id)

