"""Adapter for Stelleri instances, local or remote.

Sessions go over NETCONF on the instance's UNIX socket, or DTLS-over-SCTP
when STELLERI_SCTP_DTLS is set (plain SCTP does not exist; SSH never will).
Everything returns structured data from the CPython bindings of the
Stelleri client library; shrike never parses XML and never shells out.
"""

from __future__ import annotations

import os
import socket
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

        Name: the LLDP system-name if the instance reports one, else the
        host name. Addresses: the instance's interface addresses (without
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
            name = socket.gethostname() or "localhost"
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
        """Advertise this host as a Stelleri instance through LLDP."""
        if self._bindings is None:
            raise ClientError("the stelleri python bindings are not installed")
        try:
            self._bindings.advertise_instance(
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
            }
            for acl in acls
        ]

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
                                    enabled=None, root_type: str = "fib-root",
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

    def set_current_datetime(self, datetime: str) -> None:
        self._call("set_current_datetime", datetime)

    def system_restart(self) -> None:
        self._call("system_restart")

    def system_shutdown(self) -> None:
        self._call("system_shutdown")

    def kill_subscription(self, subscription_id: int) -> None:
        self._call("kill_subscription", subscription_id)

