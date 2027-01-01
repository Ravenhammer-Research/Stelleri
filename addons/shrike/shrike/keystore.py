"""Keystore/truststore configuration forms and show output
(secret material masked, never printed)."""

from __future__ import annotations

from . import output
from .session import ConfigOperation, masked_entry_value
from .tables import KEYSTORE_ASYMMETRIC_LEAVES, KEYSTORE_SYMMETRIC_LEAVES


class KeystoreMixin:
    def _translate_keystore(self, rest: list[str], delete: bool) -> bool:
        """keystore/truststore config forms (`set`/`delete` paths and,
        via _configure_hierarchical, hierarchical lines):

          keystore symmetric-key <name> <leaf> <value>
          keystore asymmetric-key <name> <leaf> <value>
          keystore asymmetric-key <name> certificate <cert> cert-data <b64>
          truststore certificate-bag <bag> description <text...>
          truststore certificate-bag <bag> certificate <cert> cert-data <b64>
          truststore public-key-bag <bag> description <text...>
          truststore public-key-bag <bag> public-key <key> <leaf> <value>
        Delete forms drop the leaf/value (whole entry/bag/cert/key).
        Secret values ride in the candidate operation only; display
        masks them (display_value)."""
        def rec(path: tuple[str, ...], value: str = "") -> bool:
            # Deleting a leaf takes no value token; a stray value
            # (a secret pasted after delete, say) is unknown, never
            # silently ignored.
            if delete and value:
                return False
            self.record(ConfigOperation(path, None if delete else value))
            return True

        if rest[0] == "keystore" and len(rest) >= 3:
            kind, name, tail = rest[1], rest[2], rest[3:]
            base = ("keystore", kind, name)
            if kind == "symmetric-key":
                if not tail:
                    return rec(base) if delete else False
                if len(tail) in (1, 2) and tail[0] in KEYSTORE_SYMMETRIC_LEAVES:
                    if tail[0] == "hidden" and len(tail) == 1 and not delete:
                        return rec(base + ("hidden",), "true")
                    return rec(base + (tail[0],),
                               tail[1] if len(tail) == 2 else "")
                return False
            if kind == "asymmetric-key":
                if not tail:
                    return rec(base) if delete else False
                if tail[0] == "certificate" and len(tail) >= 2:
                    cert = tail[1]
                    if len(tail) == 2:
                        return rec(base + ("certificate", cert)) if delete else False
                    if len(tail) in (3, 4) and tail[2] == "cert-data":
                        return rec(base + ("certificate", cert, "cert-data"),
                                   tail[3] if len(tail) == 4 else "")
                    return False
                if len(tail) in (1, 2) and tail[0] in KEYSTORE_ASYMMETRIC_LEAVES:
                    if tail[0] == "hidden-private-key" and len(tail) == 1 \
                            and not delete:
                        return rec(base + ("hidden-private-key",), "true")
                    return rec(base + (tail[0],),
                               tail[1] if len(tail) == 2 else "")
                return False
            return False
        if rest[0] == "truststore" and len(rest) >= 3:
            kind, bag, tail = rest[1], rest[2], rest[3:]
            base = ("truststore", kind, bag)
            if kind not in ("certificate-bag", "public-key-bag"):
                return False
            if not tail:
                return rec(base) if delete else False
            if tail[0] == "description" and (len(tail) >= 2 or delete):
                return rec(base + ("description",), " ".join(tail[1:]))
            if kind == "certificate-bag" and tail[0] == "certificate" \
                    and len(tail) >= 2:
                cert = tail[1]
                if len(tail) == 2:
                    return rec(base + ("certificate", cert)) if delete else False
                if len(tail) in (3, 4) and tail[2] == "cert-data":
                    return rec(base + ("certificate", cert, "cert-data"),
                               tail[3] if len(tail) == 4 else "")
                return False
            if kind == "public-key-bag" and tail[0] == "public-key" \
                    and len(tail) >= 2:
                key = tail[1]
                if len(tail) == 2:
                    return rec(base + ("public-key", key)) if delete else False
                if len(tail) in (3, 4) and tail[2] in (
                        "public-key-format", "public-key"):
                    return rec(base + ("public-key", key, tail[2]),
                               tail[3] if len(tail) == 4 else "")
                return False
            return False
        return False

    # -- datastore / NETCONF operation handlers ---------------------------
    def _print_entries(self, entries, empty="(no data)") -> None:
        if not entries:
            output.print_line(empty)
            return
        for path, value in entries:
            output.print_line(f"{path} = {masked_entry_value(path, value)}")

    def do_show_keystore(self, params: dict[str, str]) -> None:
        """show keystore: masked structured tables. Secret material
        is never printed (client structs carry none)."""
        store = self.client.keystore()
        symmetric = store.get("symmetric_keys") or []
        asymmetric = store.get("asymmetric_keys") or []
        if not symmetric and not asymmetric:
            output.print_line("(no keystore keys in the running configuration)")
            return
        if symmetric:
            def encrypted_by(key):
                ref = key.get("encrypted_by_symmetric_key_ref") or \
                    key.get("encrypted_by_asymmetric_key_ref")
                return ref or "-"
            rows = [[
                key["name"],
                (key.get("key_format") or "-").rsplit(":", 1)[-1],
                key.get("key_type") or "-",
                "********" if key.get("key_type") in ("cleartext", "encrypted")
                else "-",
                (key.get("encrypted_value_format") or "-").rsplit(":", 1)[-1],
                encrypted_by(key),
            ] for key in symmetric]
            output.print_table("Keystore symmetric keys",
                ["name", "key-format", "type", "value",
                 "encrypted-format", "encrypted-by"], rows)
        if asymmetric:
            rows = [[
                key["name"],
                (key.get("public_key_format") or "-").rsplit(":", 1)[-1],
                "present" if key.get("has_public_key") else "-",
                (key.get("private_key_format") or "-").rsplit(":", 1)[-1],
                key.get("private_key_type") or "-",
                "********" if key.get("private_key_type") in (
                    "cleartext", "encrypted") else "-",
                ",".join(key.get("certificates") or []) or "-",
            ] for key in asymmetric]
            output.print_table("Keystore asymmetric keys",
                ["name", "public-format", "public-key", "private-format",
                 "private-type", "private-value", "certificates"], rows)

    def do_show_truststore(self, params: dict[str, str]) -> None:
        """show truststore: masked structured tables (cert/key
        presence and formats only, never the blobs)."""
        store = self.client.truststore()
        certificates = store.get("certificates") or []
        public_keys = store.get("public_keys") or []
        if not certificates and not public_keys:
            output.print_line(
                "(no truststore bags in the running configuration)")
            return
        if certificates:
            rows = [[
                cert["bag"],
                cert.get("bag_description") or "-",
                cert.get("name") or "-",
                "present" if cert.get("has_cert_data") else "-",
            ] for cert in certificates]
            output.print_table("Truststore certificates",
                ["bag", "description", "certificate", "cert-data"], rows)
        if public_keys:
            rows = [[
                key["bag"],
                key.get("bag_description") or "-",
                key.get("name") or "-",
                (key.get("public_key_format") or "-").rsplit(":", 1)[-1],
                "present" if key.get("has_public_key") else "-",
            ] for key in public_keys]
            output.print_table("Truststore public keys",
                ["bag", "description", "public-key", "format", "value"],
                rows)
