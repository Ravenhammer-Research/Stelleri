"""Adapter for Stelleri instances, local or remote.

Sessions go over NETCONF on the instance's UNIX socket (the CPython bindings
of the Stelleri client library) and return structured data - the XML never
leaves the C++ layer. LLDP discovery is exposed as well. Both are optional so
the shell still works as a plain UNIX shell when they are not installed.
"""

from __future__ import annotations

import os

DEFAULT_SOCKET = "/var/run/stelleri/netconf.sock"
DEFAULT_YANG_DIR = "/usr/local/share/stelleri/yang"


class ClientError(RuntimeError):
    pass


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

    def _session(self):
        if self._session_cache is not None:
            return self._session_cache
        if self._bindings is None:
            raise ClientError("the stelleri python bindings are not installed")
        try:
            self._session_cache = self._bindings.NetconfSession.connect_unix(
                self.socket, self.yang_dir
            )
        except RuntimeError as error:
            raise ClientError(str(error)) from error
        return self._session_cache

    def disconnect(self) -> None:
        """Close the session to the instance; the next command reconnects."""
        self._session_cache = None

    def discover(self) -> list[object]:
        if self._bindings is None:
            raise ClientError("the stelleri python bindings are not installed")
        try:
            return self._bindings.discover_instances()
        except RuntimeError as error:
            raise ClientError(str(error)) from error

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

    def apply_interface_edit(self, name: str, description=None, enabled=None, mtu=None) -> None:
        """Apply and commit one interface change on the instance."""
        session = self._session()
        try:
            session.apply_interface_edit(name, description, enabled, mtu)
        except RuntimeError as error:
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
            raise ClientError(str(error)) from error
