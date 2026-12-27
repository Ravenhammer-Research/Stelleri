"""Adapter for Stelleri instances, local or remote.

Sessions go over NETCONF on the instance's UNIX socket (the CPython bindings
of the Stelleri client library) and return structured data - the XML never
leaves the C++ layer. LLDP discovery is exposed as well. Both are optional so
the shell still works as a plain UNIX shell when they are not installed.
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
            return text[1:close], int(text[close + 2:])
        host, _, port = text.rpartition(":")
        return host, int(port)

    def _session(self):
        if self._session_cache is not None:
            return self._session_cache
        if self._bindings is None:
            raise ClientError("the stelleri python bindings are not installed")
        try:
            # Transports, in order: DTLS/SCTP (STELLERI_SCTP_DTLS or
            # STELLERI_SCTP = host:port plus STELLERI_DTLS_CERT/KEY/CA),
            # else the instance UNIX socket.
            dtls = os.environ.get("STELLERI_SCTP_DTLS") or os.environ.get("STELLERI_SCTP")
            if dtls:
                host, port = self._parse_host_port(dtls)
                self._session_cache = self._bindings.NetconfSession.connect_sctp_dtls(
                    host, port,
                    os.environ.get("STELLERI_DTLS_CERT", ""),
                    os.environ.get("STELLERI_DTLS_KEY", ""),
                    os.environ.get("STELLERI_DTLS_CA", ""),
                    self.yang_dir,
                    os.environ.get("STELLERI_USERNAME", ""),
                    os.environ.get("STELLERI_PASSWORD", ""),
                )
            else:
                self._session_cache = self._bindings.NetconfSession.connect_unix(
                    self.socket, self.yang_dir
                )
        except RuntimeError as error:
            raise ClientError(str(error)) from error
        return self._session_cache

    def disconnect(self) -> None:
        """Close the session to the instance; the next command reconnects."""
        self._session_cache = None

    def discard(self) -> None:
        """Discard candidate changes on the server."""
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
                }
                for interface in session.interfaces()
            ]
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def routes(self) -> list[dict]:
        """Kernel routes from the instance's operational data."""
        session = self._session()
        try:
            return [
                {
                    "fib": route.fib,
                    "family": route.family,
                    "destination": route.destination,
                    "prefix_length": route.prefix_length,
                    "gateway": route.gateway,
                    "interface": route.interface,
                    "flags": route.flags,
                }
                for route in session.routes()
            ]
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def network_instances(self) -> list[dict]:
        """Network instances and their FIBs from the running configuration."""
        session = self._session()
        try:
            return [
                {"name": instance.name, "fib": instance.fib}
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

    def running_config_xml(self) -> str:
        """The running configuration as XML text (rendered by the client)."""
        session = self._session()
        try:
            return session.running_config_xml()
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def apply_interface_edit(self, name: str, description=None, enabled=None, mtu=None,
                             media=None, media_options=None, capabilities=None,
                             network_instance=None, managed=None,
                             type=None, clone_type=None, parent_interface=None, vlan_id=None,
                             remove: bool = False) -> None:
        """Apply and commit one interface change on the instance."""
        session = self._session()
        try:
            session.apply_interface_edit(
                name, description, enabled, mtu, media,
                list(media_options or []), list(capabilities or []),
                network_instance, managed, type, clone_type, parent_interface, vlan_id, remove)
        except RuntimeError as error:
            try:
                session.discard()
            except RuntimeError:
                pass
            raise ClientError(str(error)) from error

    def apply_lldp_edit(self, enabled=None, system_name=None, system_description=None,
                        hello_timer=None, ttl=None, interface_name=None,
                        interface_enabled=None, remove: bool = False) -> None:
        """Apply and commit one LLDP configuration change on the instance."""
        session = self._session()
        try:
            session.apply_lldp_edit(enabled, system_name, system_description,
                                    hello_timer, ttl, interface_name,
                                    interface_enabled, remove)
        except RuntimeError as error:
            try:
                session.discard()
            except RuntimeError:
                pass
            raise ClientError(str(error)) from error

    def apply_address_edit(self, interface: str, family: str, ip: str,
                           prefix_length: int, remove: bool = False) -> None:
        """Apply and commit one interface address change on the instance."""
        session = self._session()
        try:
            session.apply_address_edit(interface, family, ip, prefix_length, remove)
        except RuntimeError as error:
            try:
                session.discard()
            except RuntimeError:
                pass
            raise ClientError(str(error)) from error

    def apply_static_route_edit(self, protocol_name: str, family: str,
                                destination_prefix: str, gateway=None,
                                outgoing_interface=None, special_next_hop=None,
                                remove: bool = False) -> None:
        """Apply and commit one static route change on the instance."""
        session = self._session()
        try:
            session.apply_static_route_edit(
                protocol_name, family, destination_prefix, gateway,
                outgoing_interface, special_next_hop, remove)
        except RuntimeError as error:
            try:
                session.discard()
            except RuntimeError:
                pass
            raise ClientError(str(error)) from error

    def apply_network_instance_edit(self, name: str, fib=None, firewall_set=None,
                                    enabled=None, root_type: str = "fib-root",
                                    remove: bool = False) -> None:
        """Apply and commit one network-instance change on the instance."""
        session = self._session()
        try:
            session.apply_network_instance_edit(
                name, fib, firewall_set, enabled, root_type, remove)
        except RuntimeError as error:
            try:
                session.discard()
            except RuntimeError:
                pass
            raise ClientError(str(error)) from error

    def apply_acl_edit(self, name: str, acl_type=None, ipfw_set=None,
                       aces=None, remove: bool = False) -> None:
        """Apply and commit one ACL change on the instance.

        `aces` is a list of (name, family, protocol, source_network,
        destination_network, forwarding) tuples; use None for absent fields.
        """
        session = self._session()
        try:
            session.apply_acl_edit(
                name, acl_type, ipfw_set, list(aces or []), remove)
        except RuntimeError as error:
            try:
                session.discard()
            except RuntimeError:
                pass
            raise ClientError(str(error)) from error

    def apply_neighbor_edit(self, interface: str, family: str, ip: str,
                            link_layer_address=None, remove: bool = False) -> None:
        """Apply and commit one neighbor entry change on the instance."""
        session = self._session()
        try:
            session.apply_neighbor_edit(interface, family, ip, link_layer_address, remove)
        except RuntimeError as error:
            try:
                session.discard()
            except RuntimeError:
                pass
            raise ClientError(str(error)) from error
