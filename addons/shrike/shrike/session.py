"""Candidate configuration: operations, the session holding them,
and secret masking for display."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ConfigOperation:
    path: tuple[str, ...]
    value: str | None = None  # None deletes


@dataclass
class ConfigSession:
    operations: list[ConfigOperation] = field(default_factory=list)

    def add(self, operation: ConfigOperation) -> None:
        self.operations.append(operation)

    def clear(self) -> None:
        self.operations.clear()

    def render(self) -> str:
        lines = []
        for operation in self.operations:
            prefix = "" if operation.value is not None else "no "
            value = "" if operation.value is None else \
                f" {display_value(operation)}"
            lines.append(f"{prefix}{' '.join(operation.path)}{value}")
        return "\n".join(lines)


SECRET_LEAVES = {"passphrase", "password", "private-key-passphrase",
                 "pin", "dpp-netaccesskey", "cleartext-key",
                 "cleartext-private-key", "encrypted-value",
                 "encrypted-private-key", "cleartext-symmetric-key",
                 "cleartext-password", "encrypted-password"}


# Binary blobs that are not secret but must not flood show output.
BLOB_LEAVES = {"cert-data", "public-key"}


def _is_secret_leaf(leaf: str) -> bool:
    return leaf in SECRET_LEAVES or leaf in BLOB_LEAVES


def display_value(operation: ConfigOperation) -> str:
    """Candidate value for display; secrets are never echoed."""
    if operation.value is None:
        return ""
    if operation.path and _is_secret_leaf(operation.path[-1]):
        return "********"
    if operation.path and operation.path[0] == "yang" \
            and len(operation.path) == 2:
        # Generic yang edit: mask by the leaf name in the path.
        leaf = operation.path[1].rsplit("/", 1)[-1].split("[", 1)[0]
        leaf = leaf.rsplit(":", 1)[-1]
        if _is_secret_leaf(leaf):
            return "********"
    return operation.value


def masked_entry_value(path: str, value: str) -> str:
    """Show-output value for a flattened (path, value) entry:
    secret/blob leaves are masked, never printed."""
    leaf = path.rsplit("/", 1)[-1].split("[", 1)[0].rsplit(":", 1)[-1]
    return "********" if _is_secret_leaf(leaf) else value
