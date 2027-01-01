"""Schema-driven vocabulary for shrike.

The command/leaf vocabulary for the generic ``set``/``delete`` YANG
path form comes from the server, not from hardcoded lists: the
client enumerates the server's ietf-yang-library over NETCONF,
confirms each implemented module is retrievable via
ietf-netconf-monitoring get-schema, and walks the resulting schema
tree (see NetconfSession::schemaTree in the C++ client). This
module turns that flat node list into a completion tree and a
token-to-YANG-path translator:

    set ietf-interfaces:interfaces interface em9 description foo
      -> /ietf-interfaces:interfaces/interface[name='em9']/description

List entries take their key values as the tokens right after the
list name (one token per key, in schema key order). A leaf takes
the remaining tokens as its value. Child names may be written
unqualified when unambiguous among siblings; completion offers
the qualified ``module:name`` form at the top level and whenever
the module changes, the bare name otherwise.
"""

from __future__ import annotations


class SchemaVocabulary:
    """Completion/typing tree built from enumerated YANG nodes.

    ``nodes`` is the client's schema_tree() list of dicts with
    path/parent/name/module/kind/config/mandatory/presence/
    augment/status/description/type/units/leafref_path/values/
    keys/defaults/ranges/lengths/patterns/min_elements/
    max_elements. Only config
    nodes take part in set/delete; state, RPC and notification
    nodes are excluded from the vocabulary.
    """

    def __init__(self, nodes: list[dict]):
        self.nodes = [node for node in nodes if node.get("config")]
        # Value-set lookups (datastores) live on RPC input nodes,
        # so keep every node addressable by path; only the
        # set/delete completion tree is config-only.
        self._by_path = {node["path"]: node for node in nodes}
        self._children: dict[str, list[dict]] = {}
        for node in self.nodes:
            parent = node["path"].rsplit("/", 1)[0]
            self._children.setdefault(parent, []).append(node)
        for children in self._children.values():
            children.sort(key=lambda node: (node["module"], node["name"]))

    # -- lookup ------------------------------------------------------
    def _child(self, parent_path: str, token: str) -> dict | None:
        children = self._children.get(parent_path, [])
        for node in children:
            if token == f"{node['module']}:{node['name']}":
                return node
        matches = [node for node in children if node["name"] == token]
        if len(matches) == 1:
            return matches[0]
        return None

    @staticmethod
    def _display(node: dict, parent: dict | None) -> str:
        if parent is None or parent["module"] != node["module"]:
            return f"{node['module']}:{node['name']}"
        return node["name"]

    # -- token walking -------------------------------------------------
    def _walk(self, tokens: list[str]):
        """Walk complete tokens.

        Returns (node, path, rest, expecting) where ``expecting`` is
        "child" (more node names may follow), "key" (a list key
        value is next), "value" (a leaf value is next) or None
        (the line is complete / invalid). ``rest`` is the tokens
        not consumed. On an unknown token, node is the last
        matched node (or None at the top) and expecting is None
        with rest starting at the unknown token.
        """
        parent_path = ""
        parent = None
        node = None
        path = ""
        index = 0
        while index < len(tokens):
            token = tokens[index]
            child = self._child(parent_path, token)
            if child is None:
                return node, path, tokens[index:], None
            node = child
            index += 1
            # YANG path form used by the client edits: qualify the
            # first segment and wherever the module changes.
            segment = node["name"] if parent is not None \
                and parent["module"] == node["module"] \
                else f"{node['module']}:{node['name']}"
            if node["kind"] == "list":
                keys = node.get("keys") or []
                predicates = []
                for key in keys:
                    if index >= len(tokens):
                        return node, f"{path}/{segment}", [], "key"
                    value = tokens[index]
                    index += 1
                    if "'" in value:
                        return node, path, tokens[index - 1:], None
                    predicates.append(f"[{key}='{value}']")
                path = f"{path}/{segment}{''.join(predicates)}"
            else:
                path = f"{path}/{segment}"
            if node["kind"] in ("leaf", "leaf-list"):
                return node, path, tokens[index:], "value"
            parent_path = node["path"]
            parent = node
        return node, path, [], "child" if node is not None or not tokens else None

    # -- completion ------------------------------------------------------
    def completion_candidates(self, tokens: list[str]) -> list[tuple[str, str]]:
        """Candidates for the last token of a set/delete line.

        ``tokens`` includes the leading ``set``/``delete`` and may
        end with an empty string to complete a fresh word.
        """
        if not tokens or tokens[0] not in ("set", "delete"):
            return []
        prefix, current = tokens[1:-1], tokens[-1]
        node, _path, rest, expecting = self._walk(prefix)
        if rest:
            return []
        if expecting == "value":
            if tokens[0] == "delete" or node is None:
                return []
            return sorted(
                (value, f"{node['module']}:{node['name']} value")
                for value in node.get("values") or []
                if value.startswith(current)
            )
        if expecting != "child":
            return []
        parent_path = node["path"] if node is not None else ""
        results = []
        for child in self._children.get(parent_path, []):
            display = self._display(child, node)
            qualified = f"{child['module']}:{child['name']}"
            if display.startswith(current) or qualified.startswith(current) \
                    or child["name"].startswith(current):
                help_text = child["kind"]
                if child.get("type"):
                    help_text = f"{child['kind']} {child['type']}"
                if child["kind"] == "list" and child.get("keys"):
                    help_text += f" [{' '.join(child['keys'])}]"
                if child.get("mandatory"):
                    help_text += " mandatory"
                if child.get("defaults"):
                    help_text += f" default {' '.join(child['defaults'])}"
                if child.get("ranges"):
                    help_text += f" range {'; '.join(child['ranges'])}"
                results.append((display, help_text))
        return sorted(results)

    # -- execution ---------------------------------------------------------
    def translate(self, tokens: list[str], delete: bool) -> tuple[str, str | None] | None:
        """Translate set/delete path tokens to (yang-path, value).

        Value is None for delete, "" for creating a container or
        empty leaf. Returns None when the tokens do not name a
        config node of the enumerated schema.
        """
        if not tokens:
            return None
        node, path, rest, expecting = self._walk(tokens)
        if node is None or expecting is None or expecting == "key":
            return None
        if expecting == "value":
            if delete:
                return (path, None) if not rest else None
            if not rest:
                # Only an empty-typed leaf may be set without a value.
                return (path, "") if node.get("type") == "empty" else None
            value = " ".join(rest)
            values = node.get("values") or []
            if values and value not in values:
                return None
            return path, value
        # Container or list entry: create/delete the subtree itself.
        if rest:
            return None
        return path, None if delete else ""

    # -- schema-derived value sets ------------------------------------------
    def values_at(self, path: str) -> list[str]:
        node = self._by_path.get(path)
        return list(node.get("values") or []) if node else []

    def boolean_values(self) -> list[str]:
        for node in self.nodes:
            if node.get("type") == "boolean" and node.get("values"):
                return sorted(node["values"])
        return ["false", "true"]

    def datastore_values(self) -> list[str]:
        """Datastore names from the ietf-datastores identities the
        server enumerates (the lock/unlock datastore leaf), as
        bare names. Abstract identities (conventional/dynamic)
        are not usable datastore names and are dropped."""
        values = self.values_at(
            "/ietf-netconf:lock/ietf-netconf:target/ietf-netconf-nmda:datastore")
        names = [value.split(":", 1)[-1] for value in values]
        return [name for name in names
                if name not in ("conventional", "dynamic")]
