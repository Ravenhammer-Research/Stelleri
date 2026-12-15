"""Adapter for Stelleri instances, local or remote.

Configuration changes go through NETCONF; the CPython bindings of the
Stelleri client library provide LLDP discovery. Both are optional so the
shell still works as a plain UNIX shell when they are not installed.
"""

from __future__ import annotations


class ClientError(RuntimeError):
    pass


class StelleriClient:
    def __init__(self, host: str | None = None, socket: str | None = None):
        self.host = host
        self.socket = socket
        self._bindings = None
        try:
            import stelleri as bindings  # the CPython bindings

            self._bindings = bindings
        except ImportError:
            self._bindings = None

    @property
    def name(self) -> str:
        return self.host or self.socket or "local"

    @property
    def discover_available(self) -> bool:
        return self._bindings is not None

    def discover(self) -> list[object]:
        if self._bindings is None:
            raise ClientError("the stelleri python bindings are not installed")
        try:
            return self._bindings.discover_instances()
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def interfaces(self) -> list[str]:
        """Interface names from the running configuration."""
        raise ClientError("reading interfaces over NETCONF is not implemented yet")

    def running_config(self) -> str:
        raise ClientError("reading the running configuration over NETCONF is not implemented yet")

    def apply(self, operations: list[object]) -> None:
        raise ClientError("committing configuration over NETCONF is not implemented yet")
