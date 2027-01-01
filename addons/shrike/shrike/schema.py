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
the remaining tokens as its value; a leaf-list takes exactly one
token (quote it in the shell for a value with spaces), and
``delete ... <leaf-list> <entry>`` deletes that one entry. Child
names may be written unqualified when unambiguous among siblings;
completion offers the qualified ``module:name`` form at the top
level, whenever the module changes, and whenever the bare name is
ambiguous among siblings.

``show <module:node> ...`` uses the same walk over config *and*
state nodes (``include_state=True``) to build an XPath filter for
the operational datastore; RPC/action/notification nodes never
take part in either tree.
"""

from __future__ import annotations

_NUMERIC_TYPES = {
    "int8", "int16", "int32", "int64",
    "uint8", "uint16", "uint32", "uint64", "decimal64",
}
_NON_DATA_KINDS = {"rpc", "action", "notification"}


def _in_parts(value: float, parts: list[str]) -> bool:
    """True when value falls in a YANG range/length part list
    (``"0..255"``, ``"1..10 | 20"`` as the client formats them).
    Unparseable parts do not reject: the server is the authority
    for anything this cannot read."""
    saw_part = False
    for entry in parts:
        for part in entry.split("|"):
            part = part.strip()
            if not part:
                continue
            try:
                if ".." in part:
                    low_text, high_text = part.split("..", 1)
                    low, high = float(low_text), float(high_text)
                else:
                    low = high = float(part)
            except ValueError:
                return True
            saw_part = True
            if low <= value <= high:
                return True
    return not saw_part


def _value_ok(node: dict, value: str) -> bool:
    """Record-time value check from the enumerated schema: the
    enumerated value set (boolean/enumeration/identityref), the
    empty type, plain numeric types with their ranges, and string
    lengths. Derived type names carry no basetype here, so those
    leaves are left to the server rather than guessed at."""
    values = node.get("values") or []
    if values and value not in values:
        return False
    type_name = node.get("type") or ""
    if type_name == "empty":
        return value == ""
    if type_name in _NUMERIC_TYPES:
        try:
            number = float(value) if type_name == "decimal64" \
                else int(value, 10)
        except ValueError:
            return False
        if type_name.startswith("uint") and number < 0:
            return False
        ranges = node.get("ranges") or []
        if ranges and not _in_parts(float(number), ranges):
            return False
    if type_name == "string":
        lengths = node.get("lengths") or []
        if lengths and not _in_parts(len(value), lengths):
            return False
    return True


class SchemaVocabulary:
    """Completion/typing tree built from enumerated YANG nodes.

    ``nodes`` is the client's schema_tree() list of dicts with
    path/parent/name/module/kind/config/mandatory/presence/
    augment/status/description/type/units/leafref_path/values/
    keys/defaults/ranges/lengths/patterns/min_elements/
    max_elements. Only config nodes take part in set/delete; the
    show tree additionally carries state nodes. RPC, action and
    notification nodes are excluded from both.
    """

    def __init__(self, nodes: list[dict]):
        # The same node can be enumerated more than once (augments
        # reached through several modules); keep the first copy so
        # completion has no duplicates and a bare name is not made
        # "ambiguous" by its own duplicate.
        unique: dict[str, dict] = {}
        for node in nodes:
            unique.setdefault(node["path"], node)
        all_nodes = list(unique.values())
        self.nodes = [node for node in all_nodes if node.get("config")]
        # Value-set lookups (datastores) live on RPC input nodes,
        # so keep every node addressable by path; only the
        # completion trees are filtered.
        self._by_path = unique
        self._children = self._build_children(
            node for node in self.nodes
            if node.get("kind") not in _NON_DATA_KINDS)
        self._children_all = self._build_children(
            node for node in all_nodes
            if node.get("kind") not in _NON_DATA_KINDS)

    @staticmethod
    def _build_children(nodes) -> dict[str, list[dict]]:
        children: dict[str, list[dict]] = {}
        for node in nodes:
            parent = node["path"].rsplit("/", 1)[0]
            children.setdefault(parent, []).append(node)
        for siblings in children.values():
            siblings.sort(key=lambda node: (node["module"], node["name"]))
        return children

    def _tree(self, include_state: bool) -> dict[str, list[dict]]:
        return self._children_all if include_state else self._children

    def modules(self) -> list[str]:
        return sorted({node["module"] for node in self._by_path.values()})

    # -- lookup ------------------------------------------------------
    def _child(self, parent_path: str, token: str,
               include_state: bool = False) -> dict | None:
        children = self._tree(include_state).get(parent_path, [])
        for node in children:
            if token == f"{node['module']}:{node['name']}":
                return node
        matches = [node for node in children if node["name"] == token]
        if len(matches) == 1:
            return matches[0]
        return None

    @staticmethod
    def _display(node: dict, parent: dict | None,
                 ambiguous: bool = False) -> str:
        if parent is None or parent["module"] != node["module"] \
                or ambiguous:
            return f"{node['module']}:{node['name']}"
        return node["name"]

    @staticmethod
    def _help_text(node: dict) -> str:
        help_text = node["kind"]
        if node.get("type"):
            help_text = f"{node['kind']} {node['type']}"
        if node["kind"] == "list" and node.get("keys"):
            help_text += f" [{' '.join(node['keys'])}]"
        if not node.get("config"):
            help_text += " state"
        if node.get("mandatory"):
            help_text += " mandatory"
        if node.get("defaults"):
            help_text += f" default {' '.join(node['defaults'])}"
        if node.get("ranges"):
            help_text += f" range {'; '.join(node['ranges'])}"
        if node.get("lengths"):
            help_text += f" length {'; '.join(node['lengths'])}"
        if node.get("units"):
            help_text += f" units {node['units']}"
        if node.get("status") and node["status"] != "current":
            help_text += f" {node['status']}"
        return help_text

    # -- token walking -------------------------------------------------
    def _walk(self, tokens: list[str], include_state: bool = False):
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
            child = self._child(parent_path, token, include_state)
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
        """Candidates for the last token of a set/delete/show line.

        ``tokens`` includes the leading verb and may end with an
        empty string to complete a fresh word. ``show`` completes
        over config and state nodes; set/delete config only.
        """
        if not tokens or tokens[0] not in ("set", "delete", "show"):
            return []
        include_state = tokens[0] == "show"
        prefix, current = tokens[1:-1], tokens[-1]
        node, _path, rest, expecting = self._walk(prefix, include_state)
        if rest:
            return []
        if expecting == "value":
            if node is None or tokens[0] == "show":
                return []
            # Deleting a leaf takes no value; deleting one
            # leaf-list entry names the entry, so its enumerated
            # values complete there too.
            if tokens[0] == "delete" and node["kind"] != "leaf-list":
                return []
            return sorted(
                (value, f"{node['module']}:{node['name']} value")
                for value in node.get("values") or []
                if value.startswith(current)
            )
        if expecting != "child":
            return []
        parent_path = node["path"] if node is not None else ""
        siblings = self._tree(include_state).get(parent_path, [])
        name_counts: dict[str, int] = {}
        for sibling in siblings:
            name_counts[sibling["name"]] = \
                name_counts.get(sibling["name"], 0) + 1
        results = []
        for child in siblings:
            display = self._display(
                child, node, ambiguous=name_counts[child["name"]] > 1)
            qualified = f"{child['module']}:{child['name']}"
            if display.startswith(current) or qualified.startswith(current) \
                    or child["name"].startswith(current):
                results.append((display, self._help_text(child)))
        return sorted(results)

    def help_rows(self, tokens: list[str],
                  include_state: bool = False) -> list[tuple[str, str]]:
        """Help rows for a schema path: the children of the node
        the tokens name (or the node itself for a leaf), as
        (display, description) pairs. Empty when the tokens do
        not name a schema node."""
        if not tokens:
            return []
        node, _path, rest, expecting = self._walk(tokens, include_state)
        if node is None or rest or expecting is None:
            return []
        if expecting in ("value", "key"):
            rows = [(f"{node['module']}:{node['name']}",
                     self._help_text(node))]
            if expecting == "key" and node.get("keys"):
                rows[0] = (rows[0][0] + f" <{' '.join(node['keys'])}>",
                           rows[0][1])
            description = (node.get("description") or "").strip()
            if description:
                rows.append(("", description.splitlines()[0]))
            return rows
        siblings = self._tree(include_state).get(node["path"], [])
        name_counts: dict[str, int] = {}
        for sibling in siblings:
            name_counts[sibling["name"]] = \
                name_counts.get(sibling["name"], 0) + 1
        rows = []
        for child in siblings:
            display = self._display(
                child, node, ambiguous=name_counts[child["name"]] > 1)
            if child["kind"] == "list" and child.get("keys"):
                display += f" <{' '.join(child['keys'])}>"
            description = (child.get("description") or "").strip()
            help_text = self._help_text(child)
            if description:
                help_text += f" -- {description.splitlines()[0]}"
            rows.append((display, help_text))
        return rows

    # -- execution ---------------------------------------------------------
    def translate(self, tokens: list[str], delete: bool) -> tuple[str, str | None] | None:
        """Translate set/delete path tokens to (yang-path, value).

        Value is None for delete, "" for creating a container or
        empty leaf. Returns None when the tokens do not name a
        config node of the enumerated schema, or the value does
        not fit the leaf.
        """
        if not tokens:
            return None
        node, path, rest, expecting = self._walk(tokens)
        if node is None or expecting is None or expecting == "key":
            return None
        if expecting == "value":
            if node["kind"] == "leaf-list":
                if not rest:
                    # Whole leaf-list: delete it, or (set) nothing
                    # to record without an entry.
                    return (path, None) if delete else None
                if len(rest) != 1 or "'" in rest[0] \
                        or not _value_ok(node, rest[0]):
                    return None
                if delete:
                    return f"{path}[.='{rest[0]}']", None
                return path, rest[0]
            if delete:
                return (path, None) if not rest else None
            if not rest:
                # Only an empty-typed leaf may be set without a value.
                return (path, "") if node.get("type") == "empty" else None
            if node.get("type") == "empty":
                return None
            value = " ".join(rest)
            if not _value_ok(node, value):
                return None
            return path, value
        # Container or list entry: create/delete the subtree itself.
        if rest:
            return None
        return path, None if delete else ""

    def translate_show(self, tokens: list[str]) -> str | None:
        """Translate show path tokens to an XPath filter over the
        operational datastore (config and state nodes). A list
        named without its keys shows every entry; a leaf takes no
        value token. None when the tokens name no schema node."""
        if not tokens:
            return None
        node, path, rest, expecting = self._walk(tokens, include_state=True)
        if node is None or expecting is None or rest:
            return None
        return path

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
