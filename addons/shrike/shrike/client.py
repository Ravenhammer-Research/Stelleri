"""Adapter for Stelleri instances, local or remote.

Sessions go over NETCONF on the instance's UNIX socket (the CPython bindings
of the Stelleri client library); LLDP discovery is exposed as well. Both are
optional so the shell still works as a plain UNIX shell when they are not
installed.
"""

from __future__ import annotations

import os
import xml.etree.ElementTree as ElementTree

DEFAULT_SOCKET = "/var/run/stelleri/netconf.sock"
DEFAULT_YANG_DIR = "/usr/local/share/stelleri/yang"


class ClientError(RuntimeError):
    pass


def _local_name(tag: str) -> str:
    """Tag name without the ``{namespace}`` prefix."""
    return tag.rsplit("}", 1)[-1]


def _parse_siblings(xml: str) -> ElementTree.Element:
    """Parses possibly multiple top-level NETCONF data trees under one root."""
    text = xml
    if text.startswith("<?xml"):
        text = text.split("?>", 1)[-1]
    return ElementTree.fromstring("<root>" + text + "</root>")


class StelleriClient:
    def __init__(self, host: str | None = None, socket: str | None = None,
                 yang_dir: str | None = None):
        self.host = host
        self.socket = socket or os.environ.get("STELLERI_SOCKET") or DEFAULT_SOCKET
        self.yang_dir = yang_dir or os.environ.get("STELLERI_YANG_DIR") or DEFAULT_YANG_DIR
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
        if self._bindings is None:
            raise ClientError("the stelleri python bindings are not installed")
        try:
            return self._bindings.NetconfSession.connect_unix(self.socket, self.yang_dir)
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def discover(self) -> list[object]:
        if self._bindings is None:
            raise ClientError("the stelleri python bindings are not installed")
        try:
            return self._bindings.discover_instances()
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def interfaces(self) -> list[str]:
        """Interface names from the instance's operational data."""
        session = self._session()
        try:
            xml = session.get_operational()
        except RuntimeError as error:
            raise ClientError(str(error)) from error
        if not xml:
            return []
        try:
            root = _parse_siblings(xml)
        except ElementTree.ParseError as error:
            raise ClientError(f"invalid operational data: {error}") from error
        names = []
        for interface in root.iter():
            if _local_name(interface.tag) != "interface":
                continue
            for child in interface:
                if _local_name(child.tag) == "name" and child.text:
                    names.append(child.text)
                    break
        return names

    def running_config(self) -> str:
        session = self._session()
        try:
            return session.get_config()
        except RuntimeError as error:
            raise ClientError(str(error)) from error

    def apply(self, operations: list[object]) -> None:
        raise ClientError("mapping CLI operations to YANG edits is not implemented yet")
