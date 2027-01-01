"""Netgraph configuration recording and show output."""

from __future__ import annotations

from . import output
from .tables import (NETGRAPH_LEAF_PATHS, NETGRAPH_LIST_LEAVES,
                     NETGRAPH_NODE_LEAVES, NETGRAPH_TYPED_LEAVES)


class NetgraphMixin:
    def _record_netgraph_tokens(self, tokens: list[str],
                                delete: bool) -> bool:
        """netgraph config forms (hierarchical and `set`/`delete` paths):

          netgraph node <name> type <type> [managed|manage-hooks <bool>]
          netgraph node <name> <leaf> <value...>
          netgraph node <name> <container> <leaf> <value>
          netgraph node <name> ether multicast-address <mac>
          netgraph node <name> one2many enabled-link <link>
          netgraph node <name> vlan filter <vid> <hook> [pcp cfi]
          netgraph node <name> pppoe session <hook> <role> [service...]
          netgraph node <name> bpf program <hook> <match|-> <not|-> <insns>
          netgraph node <name> ppp session <leaf...> <value>
              (lcp/auth/ipcp/ipv6cp/ccp/multilink bounds for the
              bypass daemon; delete ppp session removes it)
          netgraph node <name> pipe [downstream|upstream] <leaf> <value>
          netgraph node <name> atm cpcs <hook> <leaf> <value>
          netgraph node <name> tcpmss hook <in-hook> <leaf> <value>
          netgraph node <name> l2tp initial-sequence <leaf> <value>
          netgraph node <name> shutdown
          netgraph connect|disconnect <node> <hook> <peer> <peer-hook>
          netgraph connection <node> <hook> <peer> <peer-hook>
        With delete, the same forms record deletions.
        """
        if not tokens or tokens[0] != "netgraph":
            return False
        rest = tokens[1:]
        if len(rest) == 5 and rest[0] in ("connect", "disconnect",
                                          "connection"):
            removing = delete or rest[0] == "disconnect"
            self.record_netgraph(("connection", *rest[1:]),
                                 None if removing else "connect")
            return True
        if len(rest) < 2 or rest[0] != "node":
            return False
        name, tail = rest[1], rest[2:]
        if not tail:
            if delete:
                self.record_netgraph(("node", name), None)
                return True
            return False
        if tail == ["shutdown"]:
            self.record_netgraph(("node", name), None)
            return True
        if tail[0] == "type" and len(tail) >= 2:
            # Create form; trailing managed/manage-hooks pairs.
            # Deleting the type leaf is the one-token form below;
            # a delete carrying the create values is unknown.
            pairs = tail[2:]
            if delete or len(pairs) % 2 or any(
                    leaf not in ("managed", "manage-hooks", "interface",
                                 "description")
                    for leaf in pairs[::2]):
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            self.record_netgraph(("node", name, "type"), tail[1])
            for leaf, value in zip(pairs[::2], pairs[1::2]):
                self.record_netgraph(("node", name, leaf), value)
            return True
        if len(tail) >= 2 and tail[0] in NETGRAPH_NODE_LEAVES:
            if delete:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            self.record_netgraph(("node", name, tail[0]),
                                 " ".join(tail[1:]))
            return True
        if len(tail) == 3 and (tail[0], tail[1]) in NETGRAPH_TYPED_LEAVES:
            if delete:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            self.record_netgraph(("node", name, tail[0], tail[1]),
                                 tail[2])
            return True
        if len(tail) == 3 and tail[:2] == ["ether", "multicast-address"]:
            self.record_netgraph(
                ("node", name, "ether", "multicast-address", tail[2]),
                None if delete else tail[2])
            return True
        if len(tail) == 3 and tail[:2] == ["one2many", "enabled-link"]:
            self.record_netgraph(
                ("node", name, "one2many", "enabled-link", tail[2]),
                None if delete else tail[2])
            return True
        if len(tail) in (4, 6) and tail[:2] == ["vlan", "filter"]:
            if delete and len(tail) == 6:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            value = f"{tail[4]} {tail[5]}" if len(tail) == 6 else "- -"
            self.record_netgraph(
                ("node", name, "vlan", "filter", tail[2], tail[3]),
                None if delete else value)
            return True
        if tail[:2] == ["pppoe", "session"] and (
                len(tail) >= 4 or (delete and len(tail) == 3)):
            if delete and len(tail) > 3:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            self.record_netgraph(
                ("node", name, "pppoe", "session", tail[2]),
                None if delete else " ".join(tail[3:]))
            return True
        if tail[:2] == ["bpf", "program"] and (
                len(tail) == 6 or (delete and len(tail) == 3)):
            if delete and len(tail) == 6:
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            self.record_netgraph(
                ("node", name, "bpf", "program", tail[2]),
                None if delete else " ".join(tail[3:]))
            return True
        # Generic leaf paths: the longest known path prefix of
        # tail, with the remaining token(s) as the value. A
        # leaf-list path carries its value as the last token.
        for length in range(len(tail), 0, -1):
            candidate = tuple(tail[:length])
            if candidate in NETGRAPH_LEAF_PATHS:
                kind = NETGRAPH_LEAF_PATHS[candidate]
                rest = tail[length:]
                if kind == "presence" and not rest:
                    self.record_netgraph(("node", name, *candidate),
                                         None if delete else "true")
                    return True
                if kind.startswith("leaf-list:") and len(rest) == 1:
                    self.record_netgraph(
                        ("node", name, *candidate, rest[0]),
                        None if delete else rest[0])
                    return True
                if delete and not rest:
                    self.record_netgraph(("node", name, *candidate),
                                         None)
                    return True
                if not delete and rest:
                    self.record_netgraph(("node", name, *candidate),
                                         " ".join(rest))
                    return True
                break
        if len(tail) >= 3 and tuple(tail[:2]) in NETGRAPH_LIST_LEAVES:
            leaves = NETGRAPH_LIST_LEAVES[tuple(tail[:2])][1]
            if len(tail) == 3 and delete:
                self.record_netgraph(("node", name, *tail), None)
                return True
            if len(tail) >= 4 and tail[3] in leaves:
                kind = leaves[tail[3]]
                if kind.startswith("leaf-list:") and len(tail) == 5:
                    self.record_netgraph(("node", name, *tail),
                                         None if delete else tail[4])
                    return True
                if delete and len(tail) == 4:
                    self.record_netgraph(("node", name, *tail), None)
                    return True
                if not delete and len(tail) >= 5:
                    self.record_netgraph(("node", name, *tail[:4]),
                                         " ".join(tail[4:]))
                    return True
        if tail == ["ppp", "session"] and delete:
            self.record_netgraph(("node", name, "ppp", "session"), None)
            return True
        if delete and len(tail) == 1 and tail[0] in NETGRAPH_NODE_LEAVES:
            self.record_netgraph(("node", name, tail[0]), None)
            return True
        if delete and len(tail) == 2 and (tail[0], tail[1]) in \
                NETGRAPH_TYPED_LEAVES:
            self.record_netgraph(("node", name, tail[0], tail[1]), None)
            return True
        return False

    def do_show_netgraph(self, params: dict[str, str]) -> None:
        state = self.client.netgraph_state()
        if not state.get("available"):
            output.print_line(
                "netgraph unavailable: "
                + (state.get("error") or "no state reported"))
            return
        wanted = params.get("node")
        configured = {node["name"]: node
                      for node in state.get("configured") or []}
        rows = []
        for node in state.get("nodes") or []:
            if wanted and node["name"] != wanted:
                continue
            entry = configured.get(node["name"]) or {}
            rows.append([
                node["name"] or "(unnamed)",
                node["type"],
                str(node["id"]),
                str(node["hook_count"]),
                "yes" if entry else "no",
                ("true" if entry.get("managed") else "false")
                if entry else "-",
                entry.get("interface") or "-",
            ])
        for name, entry in configured.items():
            if wanted and name != wanted:
                continue
            if not entry.get("present"):
                rows.append([name, entry["type"], "-", "-",
                             "yes", "true" if entry.get("managed")
                             else "false",
                             entry.get("interface") or "-"])
        if not rows:
            output.print_line("(no netgraph nodes)")
            return
        output.print_table("Netgraph nodes",
            ["node", "type", "id", "hooks", "configured", "managed",
             "interface"], rows)
        sessions = [
            [name, entry.get("ppp_session_phase") or "-",
             "yes" if entry.get("ppp_daemon_reachable") else "no",
             entry.get("ppp_local_address") or "-",
             entry.get("ppp_peer_address") or "-",
             entry.get("ppp_primary_dns") or "-",
             entry.get("ppp_compression") or "-",
             entry.get("ppp_multilink_bundle") or "-",
             str(entry["ppp_links_up"])
             if entry.get("ppp_links_up") is not None else "-",
             entry.get("ppp_session_error") or "-"]
            for name, entry in configured.items()
            if entry.get("ppp_daemon_reachable") is not None
            or entry.get("ppp_session_phase")]
        if sessions:
            output.print_table("PPP sessions",
                ["node", "phase", "daemon", "local", "peer", "dns",
                 "compression", "bundle", "links", "error"], sessions)

    def do_show_netgraph_hooks(self, params: dict[str, str]) -> None:
        state = self.client.netgraph_state()
        if not state.get("available"):
            output.print_line(
                "netgraph unavailable: "
                + (state.get("error") or "no state reported"))
            return
        rows = []
        seen = set()
        for node in state.get("nodes") or []:
            for hook in node.get("hooks") or []:
                edge = tuple(sorted([
                    (node["name"] or f"[{node['id']}]", hook["name"]),
                    (hook["peer_node"] or f"[{hook['peer_id']}]",
                     hook["peer_hook"])]))
                if edge in seen:
                    continue
                seen.add(edge)
                rows.append([edge[0][0], edge[0][1], edge[1][0],
                             edge[1][1]])
        if not rows:
            output.print_line("(no netgraph hooks connected)")
            return
        output.print_table("Netgraph topology",
            ["node", "hook", "peer-node", "peer-hook"], rows)
        connections = state.get("connections") or []
        if connections:
            rows = [[c["node"], c["hook"], c["peer_node"], c["peer_hook"]]
                    for c in connections]
            output.print_table("Configured netgraph connections",
                ["node", "hook", "peer-node", "peer-hook"], rows)

    def do_show_netgraph_types(self, params: dict[str, str]) -> None:
        state = self.client.netgraph_state()
        if not state.get("available"):
            output.print_line(
                "netgraph unavailable: "
                + (state.get("error") or "no state reported"))
            return
        rows = [[entry["name"], str(entry["hook_count"])]
                for entry in state.get("types") or []]
        if not rows:
            output.print_line("(no netgraph node types installed)")
            return
        output.print_table("Netgraph node types", ["type", "hooks"], rows)
