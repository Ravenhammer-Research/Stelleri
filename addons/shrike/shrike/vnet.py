"""VNET jail bindings and epair pairs: recording and show."""

from __future__ import annotations

from . import output


class VnetMixin:
    def _record_vnet_tokens(self, tokens: list[str],
                            delete: bool) -> bool:
        """vnet config forms (hierarchical and `set`/`delete` paths):

          vnet jail <name>                      create/enable binding
          vnet jail <name> enabled true|false
          vnet jail <name> interface <ifname>   loan interface in
          vnet epair <epairN>                   create the pair
          vnet epair <epairN> a-jail|b-jail <name>
          create epair <epairN> [a-jail <name>] [b-jail <name>]
        With delete / `no`, the same forms reclaim and unbind.
        Creating a binding does not create a jail; that is
        `jail <name> ...` (sparverius supervises, stelleri
        configures). Assigning an interface to a jail that does
        not exist fails the commit naming that.
        """
        if tokens[:2] == ["create", "epair"] and len(tokens) >= 3:
            tokens = ["vnet", "epair", *tokens[2:]]
        if not tokens or tokens[0] != "vnet" or len(tokens) < 3:
            return False
        kind, name, tail = tokens[1], tokens[2], tokens[3:]
        if kind == "jail":
            if not tail:
                if delete:
                    self.record_vnet(("jail", name), None)
                else:
                    self.record_vnet(("jail", name, "enabled"), "true")
                return True
            if len(tail) % 2 or any(
                    leaf not in ("enabled", "interface")
                    for leaf in tail[::2]):
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            for leaf, value in zip(tail[::2], tail[1::2]):
                if leaf == "enabled":
                    if delete:
                        output.print_error(
                            "set enabled true/false, or delete the "
                            "whole binding")
                        return True
                    self.record_vnet(("jail", name, "enabled"), value)
                elif leaf == "interface":
                    self.record_vnet(("jail", name, "interface", value),
                                     None if delete else value)
                else:
                    output.print_error(
                        f"unknown command: {' '.join(tokens)}")
                    return True
            return True
        if kind == "epair":
            if not tail:
                self.record_vnet(("epair", name),
                                 None if delete else "")
                return True
            if len(tail) % 2 or any(
                    leaf not in ("a-jail", "b-jail")
                    for leaf in tail[::2]):
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            # Ensure the pair itself rides in the same candidate.
            self.record_vnet(("epair", name), "")
            for leaf, value in zip(tail[::2], tail[1::2]):
                self.record_vnet(("epair", name, leaf),
                                 None if delete else value)
            return True
        return False

    def do_show_vnet(self, params: dict[str, str]) -> None:
        """show vnet / show jails: jail bindings with kernel state
        and epair pairs with peer ends, all from NETCONF."""
        wanted = params.get("jail")
        jails = self.client.vnet_jails()
        rows = []
        for jail in jails:
            if wanted and jail["name"] != wanted:
                continue
            assigned = ", ".join(
                f"{entry['name']}:{entry['location']}"
                for entry in jail.get("assigned") or []) or "-"
            if jail.get("present_error"):
                inside = jail["present_error"]
            else:
                inside = ", ".join(
                    jail.get("interfaces_present") or []) or "-"
            rows.append([
                jail["name"],
                "yes" if jail.get("present") else "absent",
                "-" if jail.get("jid") is None else str(jail["jid"]),
                "true" if jail.get("vnet") else "false",
                "true" if jail.get("enabled") else "false",
                assigned,
                inside,
            ])
        if rows:
            output.print_table("Vnet jails",
                ["jail", "present", "jid", "vnet", "enabled",
                 "assigned", "interfaces in jail"], rows)
        elif wanted:
            output.print_line(f"(no vnet jail binding {wanted})")
        else:
            output.print_line("(no vnet jail bindings)")
        pairs = self.client.epair_pairs()
        rows = []
        for pair in pairs:
            rows.append([
                pair["name"],
                f"{pair['a_interface']} peer {pair['b_interface']}",
                pair.get("a_jail") or "host",
                pair.get("a_location") or "-",
                f"{pair['b_interface']} peer {pair['a_interface']}",
                pair.get("b_jail") or "host",
                pair.get("b_location") or "-",
            ])
        if rows:
            output.print_table("Epair pairs",
                ["pair", "a-end", "a-jail", "a-location",
                 "b-end", "b-jail", "b-location"], rows)
