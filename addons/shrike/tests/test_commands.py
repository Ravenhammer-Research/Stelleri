"""Unit tests for the CLI parser, completion and modes (no prompt_toolkit)."""

import unittest
from unittest import mock

from shrike import commands, modes
from shrike.shell import ConfigOperation, ConfigSession, Shell, network_instance_label


def sample_commands():
    C = commands.Command
    L = commands.literal
    P = commands.param
    return [
        C((L("show"), L("version")), lambda shell, params: None, frozenset({"enable"}),
          "show the version"),
        C((L("show"), L("interfaces")), lambda shell, params: None, frozenset({"enable"}),
          "show interfaces"),
        C((L("interface"), P("interface")), lambda shell, params: None,
          frozenset({"config"}), "configure an interface"),
        C((L("description"), P("text")), lambda shell, params: None,
          frozenset({"config-if"}), "set the description"),
    ]


class ParseTest(unittest.TestCase):
    def test_exact_match(self):
        match = commands.parse(["show", "version"], sample_commands(), "enable")
        self.assertIsNotNone(match)
        self.assertEqual(match.params, {})

    def test_partial_is_not_a_match(self):
        self.assertIsNone(commands.parse(["show"], sample_commands(), "enable"))

    def test_unknown_literal(self):
        self.assertIsNone(commands.parse(["show", "routes"], sample_commands(), "enable"))

    def test_mode_restricts(self):
        self.assertIsNone(commands.parse(["show", "version"], sample_commands(), "config"))
        self.assertIsNotNone(commands.parse(["interface", "igb0"], sample_commands(), "config"))

    def test_parameters_are_captured(self):
        match = commands.parse(["interface", "igb0"], sample_commands(), "config")
        self.assertEqual(match.params, {"interface": "igb0"})

    def test_incomplete_is_a_prefix_of_a_command(self):
        self.assertTrue(commands.is_incomplete(["show"], sample_commands(), "enable"))
        self.assertTrue(commands.is_incomplete(["interface"], sample_commands(), "config"))
        self.assertFalse(commands.is_incomplete(["show", "version"], sample_commands(), "enable"))
        self.assertFalse(commands.is_incomplete(["show", "routes"], sample_commands(), "enable"))
        self.assertFalse(commands.is_incomplete(["show"], sample_commands(), "config"))


class CompletionTest(unittest.TestCase):
    def candidates(self, tokens, mode="enable", sources=None):
        return commands.completion_candidates(tokens, sample_commands(), mode, sources)

    def test_literal_prefix(self):
        self.assertEqual([text for text, _ in self.candidates(["sh"])], ["show"])
        self.assertEqual(
            [text for text, _ in self.candidates(["show", ""])], ["interfaces", "version"]
        )

    def test_no_candidates_for_unknown_prefix(self):
        self.assertEqual(self.candidates(["zzz"]), [])

    def test_parameter_values_come_from_sources(self):
        sources = {"interface": lambda prefix: ["igb0", "igb1", "em0"]}
        texts = [text for text, _ in self.candidates(["interface", "igb"], "config", sources)]
        self.assertEqual(texts, ["igb0", "igb1"])

    def test_help_completes_command_names(self):
        def help_candidates(tokens):
            return [text for text, _ in commands.completion_candidates(
                tokens, sample_commands(), "enable")]

        self.assertIn("show", help_candidates(["help", "sh"]))
        self.assertEqual(help_candidates(["help", "show", ""]), ["interfaces", "version"])
        self.assertEqual(help_candidates(["help", "show", "i"]), ["interfaces"])

    def test_mode_restricts_completion(self):
        self.assertEqual(self.candidates(["show", ""], "config"), [])


class ModesTest(unittest.TestCase):
    def test_prompts(self):
        self.assertEqual(modes.prompt("exec"), "> ")
        self.assertEqual(modes.prompt("enable"), "# ")
        self.assertEqual(modes.prompt("config-if"), "(config-if)# ")

    def test_exit_walks_up(self):
        self.assertEqual(modes.parent("config-if"), "config")
        self.assertEqual(modes.parent("config"), "enable")
        self.assertEqual(modes.parent("enable"), "exec")
        self.assertEqual(modes.parent("exec"), "exec")


class SessionTest(unittest.TestCase):
    def test_render(self):
        session = ConfigSession()
        session.add(ConfigOperation(("interfaces", "interface", "igb0", "description"), "uplink"))
        session.add(ConfigOperation(("interfaces", "interface", "igb1"), None))
        self.assertEqual(
            session.render(),
            "interfaces interface igb0 description uplink\nno interfaces interface igb1",
        )
        session.clear()
        self.assertEqual(session.render(), "")


class DisplayTest(unittest.TestCase):
    def test_default_network_instance(self):
        self.assertEqual(network_instance_label(""), "default")
        self.assertEqual(network_instance_label("red"), "red")


class ShellTest(unittest.TestCase):
    def test_mode_transitions(self):
        shell = Shell()
        shell.mode = "enable"
        shell.execute("configure terminal")
        self.assertEqual(shell.mode, "config")
        shell.execute("interface igb0")
        self.assertEqual(shell.mode, "config-if")
        shell.execute("end")
        self.assertEqual(shell.mode, "enable")

    def test_unknown_command_is_not_shelled_out(self):
        shell = Shell()
        shell.mode = "exec"
        with mock.patch("shrike.shell.output.print_error") as print_error:
            shell.execute("echo hi")
        print_error.assert_called_once_with("unknown command: echo hi")

    def test_incomplete_command_shows_help(self):
        shell = Shell()
        shell.mode = "enable"
        with mock.patch.object(shell, "show_help") as show_help:
            shell.execute("show")
        show_help.assert_called_once_with(["show"])

    def test_config_line_is_recorded(self):
        shell = Shell()
        shell.mode = "config"
        shell.execute("interface igb0")
        shell.execute("description lab uplink")
        self.assertEqual(
            shell.session.operations,
            [ConfigOperation(("interfaces", "interface", "igb0", "description"), "lab uplink")],
        )
        shell.execute("rollback")
        self.assertEqual(shell.session.operations, [])

    def test_set_protocols_lldp(self):
        shell = Shell()
        shell.mode = "config"
        shell.execute("set protocols lldp enabled false")
        shell.execute("set protocols lldp system-name lab1")
        shell.execute("set protocols lldp interface swp0 enabled false")
        self.assertEqual(
            shell.session.operations,
            [
                ConfigOperation(("protocols", "lldp", "enabled"), "false"),
                ConfigOperation(("protocols", "lldp", "system-name"), "lab1"),
                ConfigOperation(("protocols", "lldp", "interface", "swp0", "enabled"), "false"),
            ],
        )

    def test_delete_protocols_lldp(self):
        shell = Shell()
        shell.mode = "config"
        shell.execute("set protocols lldp system-name lab1")
        shell.execute("delete protocols lldp system-name")
        self.assertEqual(
            shell.session.operations[-1],
            ConfigOperation(("protocols", "lldp", "system-name"), None),
        )

    def test_set_interfaces(self):
        shell = Shell()
        shell.mode = "config"
        shell.execute("set interfaces interface swp0 description lab uplink")
        self.assertEqual(
            shell.session.operations,
            [ConfigOperation(("interfaces", "interface", "swp0", "description"), "lab uplink")],
        )

    def test_set_completion(self):
        shell = Shell()
        shell.mode = "config"
        candidates = commands.completion_candidates(
            ["set", "protocols", "lldp", ""], shell.commands, shell.mode,
            shell.value_sources)
        self.assertEqual(
            [text for text, _ in candidates],
            ["enabled", "hello-timer", "interface", "system-description",
             "system-name", "ttl"])

    def test_incomplete_set_shows_help(self):
        shell = Shell()
        shell.mode = "config"
        with mock.patch.object(shell, "show_help") as show_help:
            shell.execute("set protocols lldp")
        show_help.assert_called_once_with(["set", "protocols", "lldp"])

    def test_show_protocols_lldp(self):
        class FakeClient:
            name = "fake"

            def lldp_state(self):
                return {
                    "available": True, "enabled": True, "hello_timer": 30,
                    "ttl": 120, "system_name": "lab1", "system_description": "Stelleri",
                    "interfaces": [{"name": "vtnet0", "enabled": True}],
                }

        shell = Shell(client=FakeClient())
        lines = []
        with mock.patch("shrike.shell.output.print_line", lines.append), \
                mock.patch("shrike.shell.output.print_table"):
            shell.execute("show protocols lldp")
        self.assertTrue(any("system-name: lab1" in line for line in lines))

    def test_show_instances_includes_local(self):
        from shrike.client import LocalInstance

        class Instance:
            name = "peer1"
            management_addresses = ["192.0.2.1"]
            local = False

        class FakeClient:
            name = "fake"

            def discover(self):
                return [LocalInstance(name="lab1", management_addresses=["10.0.0.1"]),
                        Instance()]

        shell = Shell(client=FakeClient())
        tables = []

        def fake_table(title, columns, rows):
            tables.append((title, columns, rows))

        with mock.patch("shrike.shell.output.print_table", fake_table):
            shell.execute("show instances")
        self.assertEqual(tables[0][2][0], ["lab1 (local)", "10.0.0.1"])
        self.assertEqual(tables[0][2][1], ["peer1", "192.0.2.1"])

    def test_set_lldp_interface_and_commit(self):
        calls = []

        class FakeClient:
            name = "fake"

            def apply_edit_batch(self, batch, commit=True):
                calls.extend(batch["lldp"])

        shell = Shell(client=FakeClient())
        shell.mode = "config"
        shell.execute("set protocols lldp interface vtnet0 enabled true")
        shell.execute("commit")
        self.assertEqual(
            calls,
            [{"interface_name": "vtnet0", "interface_enabled": True, "remove": False}])
        self.assertEqual(shell.session.operations, [])

    def test_protocols_command_and_commit(self):
        calls = []

        class FakeClient:
            name = "fake"

            def apply_edit_batch(self, batch, commit=True):
                calls.extend(batch["lldp"])

        shell = Shell(client=FakeClient())
        shell.mode = "config"
        shell.execute("protocols lldp hello-timer 10")
        shell.execute("commit")
        self.assertEqual(calls, [{"hello_timer": 10}])
        self.assertEqual(shell.session.operations, [])


if __name__ == "__main__":
    unittest.main()


class FakeClient:
    """Records every apply_* call; can be told to fail one method."""

    name = "fake"

    def __init__(self, fail_on=None):
        self.calls = []
        self.fail_on = fail_on
        self.discarded = 0
        self.advertised = []

    def _record(self, method, kwargs):
        self.calls.append((method, kwargs))
        if method == self.fail_on:
            from shrike.client import ClientError
            raise ClientError(f"{method} rejected by server")

    def apply_interface_edit(self, name, **kwargs):
        self._record("interface", {"name": name, **kwargs})

    def apply_lldp_edit(self, **kwargs):
        self._record("lldp", kwargs)

    def apply_address_edit(self, interface, family, ip, prefix_length, remove=False):
        self._record("address", {"interface": interface, "family": family,
                                 "ip": ip, "prefix_length": prefix_length,
                                 "remove": remove})

    def apply_neighbor_edit(self, interface, family, ip, link_layer_address=None,
                            remove=False):
        self._record("neighbor", {"interface": interface, "family": family,
                                  "ip": ip, "mac": link_layer_address,
                                  "remove": remove})

    def apply_static_route_edit(self, protocol, family, prefix, **kwargs):
        self._record("route", {"protocol": protocol, "family": family,
                               "prefix": prefix, **kwargs})

    def apply_network_instance_edit(self, name, **kwargs):
        self._record("network_instance", {"name": name, **kwargs})

    def apply_acl_edit(self, name, **kwargs):
        self._record("acl", {"name": name, **kwargs})

    def apply_edit_batch(self, batch, commit=True):
        # One atomic batch: a failing domain applies nothing, so the
        # expansion records below only appear on success.
        self.calls.append(("apply_edit_batch",
                           {"batch": batch, "commit": commit}))
        labels = {"interfaces": "interface", "addresses": "address",
                  "neighbors": "neighbor", "static_routes": "route",
                  "network_instances": "network_instance", "lldp": "lldp",
                  "acls": "acl", "acl_attachments": "apply_acl_attachment_edit",
                  "wireless": "wireless", "wireless_radios": "wireless_radio",
                  "system": "apply_system_edit",
                  "nacm": "apply_nacm_edit", "ipfw": "apply_ipfw_edit"}
        fail_domain = {"route": "static_routes"}.get(self.fail_on, self.fail_on)
        if fail_domain in batch:
            from shrike.client import ClientError
            raise ClientError(f"{self.fail_on} rejected by server")
        for domain, edits in batch.items():
            if domain == "leaf_edits":
                self.calls.append(("apply_leaf_edits", {"args": (edits,)}))
                continue
            for edit in edits:
                kwargs = dict(edit)
                if domain == "neighbors":
                    kwargs["mac"] = kwargs.pop("link_layer_address", None)
                if domain == "static_routes":
                    kwargs["protocol"] = kwargs.pop("protocol_name")
                    kwargs["prefix"] = kwargs.pop("destination_prefix")
                self.calls.append((labels[domain], kwargs))

    def discard(self):
        self.discarded += 1

    def advertise_instance(self, name, description="", management_pattern=""):
        self.advertised.append(name)

    def interfaces(self):
        return []

    def network_instances(self):
        return [{"name": "red", "fib": 10, "enabled": True, "description": "",
                 "root_type": "vrf-root", "firewall_set": 7}]

    def routes(self):
        return [{"fib": 10, "family": "ipv4", "destination": "203.0.113.0",
                 "prefix_length": 24, "destination_prefix": "203.0.113.0/24",
                 "gateway": "192.0.2.1", "interface": "em0", "flags": 0,
                 "network_instance": "red", "rib": "ipv4-red",
                 "address_family": "", "source_protocol": "ietf-routing:static",
                 "route_preference": None, "special_next_hop": "",
                 "next_hops": ["192.0.2.1"]}]

    def neighbors(self):
        return [{"interface": "em0", "family": "ipv4", "ip": "192.0.2.1",
                 "link_layer_address": "aa:bb:cc:dd:ee:ff"}]

    def acls(self):
        return [{"name": "edge", "type": "ietf-access-control-list:ipv4-acl-type",
                 "ipfw_set": 10, "aces": ["ace1"],
                 "ace_summaries": ["ace1 ipv4 6 192.0.2.0/24 203.0.113.0/24 accept"]}]

    def lldp_neighbors(self):
        return [{"interface": "em0", "id": "1", "port_id": "swp0",
                 "port_description": "", "chassis_id": "aa",
                 "system_name": "peer1", "system_description": "",
                 "ttl": 120, "age": 5}]

    def subscriptions(self):
        return [{"id": 3, "stream": "NETCONF", "datastore": "",
                 "stream_xpath_filter": "", "datastore_xpath_filter": "",
                 "stop_time": "", "encoding": "", "entries": []}]

    def system_config(self):
        return {"hostname": "lab1", "ntp_enabled": True,
                "ntp_servers": [{"name": "192.0.2.10",
                                 "address": "192.0.2.10",
                                 "association_type": "server",
                                 "iburst": True, "prefer": False}],
                "dns_servers": [{"name": "192.0.2.53",
                                 "address": "192.0.2.53"}],
                "dns_search": [],
                "dns_timeout": None, "dns_attempts": None,
                "gps_devices": []}

    def system_state(self):
        return {"available": True, "gps_fix": {"fix_mode": 3,
                "device": "/dev/cuaU0"}}


def config_shell(client=None):
    shell = Shell(client=client or FakeClient())
    shell.mode = "config"
    return shell


class UnifiedGrammarTest(unittest.TestCase):
    """One grammar, no per-vendor dialects: every spelling parses in
    the same session and there is no dialect to select."""

    def test_no_dialect_setting(self):
        shell = config_shell()
        lines = []
        with mock.patch("shrike.shell.output.print_line", lines.append), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("shrike settings dialect junos")
            shell.execute("show version")
            shell.execute("shrike settings")
        self.assertTrue(error.called)  # not a command any more
        self.assertFalse(hasattr(shell, "dialect"))
        self.assertTrue(any("Mode: config" in line for line in lines))
        self.assertTrue(any("mode: config" in line for line in lines))
        self.assertFalse(any("ialect" in line for line in lines))

    def test_mixed_forms_one_session(self):
        shell = config_shell()
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            # Hierarchical mode forms...
            shell.execute("interface igb0")
            self.assertEqual(shell.mode, "config-if")
            shell.execute("shutdown")
            shell.execute("exit")
            shell.execute("hostname lab1")
            # ...and set/delete path forms, same session, same candidate.
            shell.execute("set interfaces interface igb0 description uplink")
            shell.execute("set protocols lldp enabled true")
            shell.execute("delete interfaces interface igb0 mtu")
        self.assertFalse(error.called)
        self.assertEqual(
            shell.session.operations,
            [ConfigOperation(("interfaces", "interface", "igb0", "enabled"),
                             "false"),
             ConfigOperation(("system", "hostname"), "lab1"),
             ConfigOperation(("interfaces", "interface", "igb0",
                              "description"), "uplink"),
             ConfigOperation(("protocols", "lldp", "enabled"), "true"),
             ConfigOperation(("interfaces", "interface", "igb0", "mtu"),
                             None)])

    def test_show_aliases_all_parse(self):
        shell = config_shell()
        with mock.patch("shrike.shell.output.print_table") as table, \
                mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            for line in ("show routes", "show route", "show ip route",
                         "show ipv6 route", "show vrf",
                         "show routing-instances", "show route instance",
                         "show access-lists", "show firewall",
                         "show neighbors", "show arp"):
                shell.execute(line)
        self.assertFalse(error.called)
        self.assertEqual(table.call_count, 11)

    def test_completion_includes_all_spellings(self):
        shell = config_shell()
        candidates = [text for text, _ in commands.completion_candidates(
            ["show", ""], shell.commands, "enable", shell.value_sources)]
        for word in ("interfaces", "routes", "route", "ip", "ipv6",
                     "configuration", "running-config", "vrf",
                     "routing-instances", "access-lists", "firewall",
                     "neighbors", "arp"):
            self.assertIn(word, candidates)

    def test_advertise_uses_client_wrapper(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("shrike settings advertise lab1")
        self.assertEqual(client.advertised, ["lab1"])

class ValidationTest(unittest.TestCase):
    def test_boolean_and_numeric_validation_at_record_time(self):
        shell = config_shell()
        for line in ("set protocols lldp enabled yes",
                     "set protocols lldp enabled 1",
                     "set interfaces interface igb0 mtu abc",
                     "set interfaces interface igb0 mtu 70000",
                     "set protocols lldp hello-timer -5"):
            with mock.patch("shrike.shell.output.print_error") as error:
                shell.execute(line)
            self.assertTrue(error.called, line)
        self.assertEqual(shell.session.operations, [])

    def test_bare_description_is_not_a_delete(self):
        shell = config_shell()
        shell.execute("interface igb0")
        with mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("description")
        self.assertTrue(error.called)
        self.assertEqual(shell.session.operations, [])

    def test_unknown_hierarchical_line_not_recorded(self):
        shell = config_shell()
        shell.execute("interface igb0")
        with mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("frobnicate the widget")
        self.assertTrue(error.called)
        self.assertEqual(shell.session.operations, [])

    def test_address_and_prefix_validation(self):
        shell = config_shell()
        for line in ("set interfaces interface igb0 address 999.0.0.1/24",
                     "set interfaces interface igb0 address 192.0.2.1/33",
                     "set routing-options static route 999.0.0.0/24 next-hop 192.0.2.1",
                     "set interfaces interface igb0 neighbor 192.0.2.1 not-a-mac"):
            with mock.patch("shrike.shell.output.print_error") as error:
                shell.execute(line)
            self.assertTrue(error.called, line)
        self.assertEqual(shell.session.operations, [])


class CoverageTest(unittest.TestCase):
    def test_interface_coverage_and_commit_grouping(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("set interfaces interface igb0 media 1000baseT")
        shell.execute("set interfaces interface igb0 managed false")
        shell.execute("set interfaces interface igb0 network-instance red")
        shell.execute("set interfaces interface gif0 tunnel-network-instance red")
        shell.execute("set interfaces interface igb0 capabilities rxcsum")
        shell.execute("set interfaces interface igb0 address 192.0.2.1/24")
        shell.execute("set interfaces interface igb0 neighbor 192.0.2.2 aa:bb:cc:dd:ee:ff")
        shell.execute("commit")
        methods = [method for method, _ in client.calls]
        self.assertEqual(methods.count("interface"), 2)  # one edit per interface
        interface_kwargs = next(k for m, k in client.calls if m == "interface")
        self.assertEqual(interface_kwargs["media"], "1000baseT")
        self.assertEqual(interface_kwargs["managed"], False)
        self.assertEqual(interface_kwargs["network_instance"], "red")
        gif_kwargs = next(k for m, k in client.calls
                          if m == "interface" and k["name"] == "gif0")
        self.assertEqual(gif_kwargs["tunnel_network_instance"], "red")
        self.assertEqual(interface_kwargs["capabilities"], ["rxcsum"])
        self.assertIn("address", methods)
        self.assertIn("neighbor", methods)
        self.assertEqual(shell.session.operations, [])

    def test_clone_interface_line(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("interface vlan10 clone-type vlan parent-interface igb0 vlan-id 10")
        shell.execute("commit")
        kwargs = next(k for m, k in client.calls if m == "interface")
        self.assertEqual(kwargs["clone_type"], "vlan")
        self.assertEqual(kwargs["parent_interface"], "igb0")
        self.assertEqual(kwargs["vlan_id"], 10)

    def test_static_routing_forms(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("ip route 203.0.113.0/24 192.0.2.1")
        shell.execute("set routing-options static route 198.51.100.0/24 discard")
        shell.execute("router static")
        self.assertEqual(shell.mode, "config-router")
        shell.execute("route 192.0.2.0/24 em0")
        shell.execute("commit")
        routes = [k for m, k in client.calls if m == "route"]
        self.assertEqual(routes[0]["gateway"], "192.0.2.1")
        self.assertEqual(routes[1]["special_next_hop"], "blackhole")
        self.assertEqual(routes[2]["outgoing_interface"], "em0")

    def test_acl_and_network_instance_forms(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("access-list edge ipfw-set 10")
        shell.execute("access-list edge permit tcp 192.0.2.0/24 203.0.113.0/24")
        shell.execute("network-instance red fib 10")
        shell.execute("set network-instances network-instance red firewall-set 7")
        shell.execute("commit")
        acl = next(k for m, k in client.calls if m == "acl")
        self.assertEqual(acl["ipfw_set"], 10)
        self.assertEqual(acl["aces"][0][2], 6)  # tcp
        self.assertEqual(acl["aces"][0][5], "accept")
        ni = next(k for m, k in client.calls if m == "network_instance")
        self.assertEqual(ni["fib"], 10)
        self.assertEqual(ni["firewall_set"], 7)

    def test_delete_forms_commit(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("delete interfaces interface igb0 description")
        shell.execute("interface igb1")
        shell.execute("no mtu")
        shell.execute("no shutdown")
        shell.execute("delete interfaces interface igb2")
        shell.execute("commit")
        by_name = {k["name"]: k for m, k in client.calls if m == "interface"}
        self.assertEqual(by_name["igb0"]["remove_fields"], ["description"])
        self.assertEqual(by_name["igb1"]["remove_fields"], ["mtu"])
        self.assertEqual(by_name["igb1"]["enabled"], True)
        self.assertTrue(by_name["igb2"]["remove"])
        self.assertEqual(shell.session.operations, [])


class CommitTest(unittest.TestCase):
    def test_commit_rejection_applies_nothing(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.session.add(ConfigOperation(("bogus", "path"), "x"))
        with mock.patch("shrike.shell.output.print_error"):
            shell.execute("commit")
        self.assertEqual(client.calls, [])
        self.assertEqual(len(shell.session.operations), 1)

    def test_failed_commit_is_atomic_and_keeps_everything(self):
        client = FakeClient(fail_on="route")
        shell = config_shell(client)
        shell.execute("set interfaces interface igb0 description uplink")
        shell.execute("ip route 203.0.113.0/24 192.0.2.1")
        errors = []
        with mock.patch("shrike.shell.output.print_error", errors.append):
            shell.execute("commit")
        self.assertTrue(any("nothing was applied" in e for e in errors))
        self.assertTrue(any("kept in candidate" in e for e in errors))
        self.assertFalse(any("already applied" in e for e in errors))
        # One batch, one edit-config, one commit: the interface edit
        # was not applied ahead of the failing route, and both
        # operations stay in the candidate.
        batches = [k for m, k in client.calls if m == "apply_edit_batch"]
        self.assertEqual(len(batches), 1)
        self.assertEqual(set(batches[0]["batch"]),
                         {"interfaces", "static_routes"})
        self.assertEqual([m for m, _ in client.calls], ["apply_edit_batch"])
        self.assertEqual(len(shell.session.operations), 2)

    def test_rollback_calls_discard(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("set protocols lldp enabled true")
        shell.execute("rollback")
        self.assertEqual(client.discarded, 1)
        self.assertEqual(shell.session.operations, [])

    def test_rollback_failure_keeps_candidate(self):
        client = FakeClient()

        def failing_discard():
            from shrike.client import ClientError
            raise ClientError("no session")

        client.discard = failing_discard
        shell = config_shell(client)
        shell.execute("set protocols lldp enabled true")
        with mock.patch("shrike.shell.output.print_error"):
            shell.execute("rollback")
        self.assertEqual(len(shell.session.operations), 1)


class ShowTest(unittest.TestCase):
    def tables_for(self, line, client=None):
        shell = Shell(client=client or FakeClient())
        shell.mode = "enable"
        tables = []
        with mock.patch("shrike.shell.output.print_table",
                        lambda title, cols, rows: tables.append((title, cols, rows))), \
                mock.patch("shrike.shell.output.print_line"):
            shell.execute(line)
        return tables

    def test_show_aliases(self):
        for line, title in (("show access-lists", "ACLs"),
                            ("show ip access-lists", "ACLs"),
                            ("show firewall", "ACLs"),
                            ("show neighbors", "Neighbors"),
                            ("show arp", "Neighbors"),
                            ("show ip neighbors", "Neighbors"),
                            ("show lldp neighbors", "LLDP neighbors"),
                            ("show subscriptions", "Subscriptions"),
                            ("show route instance red", "Routes"),
                            ("show ip route vrf red", "Routes")):
            tables = self.tables_for(line)
            self.assertTrue(tables and tables[0][0] == title, line)

    def test_show_ip_is_real_output(self):
        client = FakeClient()
        client.interfaces = lambda: [{
            "name": "em0", "addresses": ["192.0.2.1/24"],
            "oper_status": "up", "network_instance": ""}]
        tables = self.tables_for("show ip", client)
        self.assertEqual(tables[0][2][0][1], "192.0.2.1/24")


class FullClient(FakeClient):
    """FakeClient plus the generic/ops/typed surface."""

    def __getattr__(self, name):
        if name.startswith(("apply_", "get", "show")) or name in (
                "lock", "unlock", "validate", "copy_config", "delete_config",
                "kill_session", "close_session", "cancel_commit", "commit",
                "edit_data", "set_current_datetime", "system_restart",
                "system_shutdown", "establish_subscription",
                "modify_subscription", "delete_subscription",
                "kill_subscription", "resync_subscription",
                "poll_notification", "running_config", "datastore_config",
                "get_config", "get_data", "get_schema", "wireless_states",
                "wireless_radios",
                "system_config", "system_state"):
            def record(*args, **kwargs):
                self.calls.append((name, {"args": args, **kwargs}))
                if name == "establish_subscription":
                    return {"id": 7}
                if name in ("running_config", "datastore_config",
                            "get_config", "get_data", "get"):
                    return [("/ietf-system:system/hostname", "lab1"),
                            ("/ietf-netconf-acm:nacm/enable-nacm", "true"),
                            ("/stelleri-ipfw:ipfw/nat44/instance[instance='1']"
                             "/interface", "em0"),
                            ("/ietf-netconf-server:netconf-server/listen"
                             "/idle-timeout", "60")]
                if name == "get_schema":
                    return "module ietf-system {}"
                if name == "poll_notification":
                    return None
                if name == "system_config":
                    return {"hostname": "lab1", "contact": "", "location": "",
                            "timezone_name": "America/Los_Angeles",
                            "timezone_utc_offset": None, "ntp_enabled": True,
                            "ntp_servers": [{"name": "192.0.2.10",
                                             "address": "192.0.2.10",
                                             "association_type": "server",
                                             "iburst": True, "prefer": True}],
                            "dns_search": ["example.org"],
                            "dns_servers": [{"name": "192.0.2.53",
                                             "address": "192.0.2.53"}],
                            "dns_timeout": 5, "dns_attempts": 2,
                            "entries": []}
                if name == "system_state":
                    return {"available": True, "os_name": "FreeBSD",
                            "os_release": "16.0-CURRENT", "os_version": "",
                            "machine": "amd64",
                            "current_datetime": "2026-12-27T00:00:00Z",
                            "boot_datetime": "2026-12-26T00:00:00Z",
                            "entries": []}
                if name == "wireless_radios":
                    return [{"name": "iwlwifi0", "driver": "iwlwifi",
                             "present": True, "vaps": ["wlan0"],
                             "supported_modes": ["station", "hostap"],
                             "bands": ["FREQ_2GHZ", "FREQ_5GHZ"],
                             "capabilities": ["background-scan"],
                             "crypto_capabilities": ["aes-ccm"],
                             "country": "US", "regdomain_sku": 16,
                             "tx_power_db": 15.0,
                             "tx_power_max_db": 15.0,
                             "channels": [
                                 {"frequency": 5180, "channel": 36,
                                  "flags": 0,
                                  "operating_frequency": "FREQ_5GHZ",
                                  "width_mhz": 80,
                                  "max_tx_power_db": 15.0}]}]
                if name == "wireless_states":
                    return [{"interface": "wlan0", "ssid": "Home",
                             "channel": 36, "signal_db": -42,
                             "operating_frequency": "FREQ_5GHZ",
                             "client_state": "AUTHENTICATED",
                             "key_management": "WPA-PSK"}]
                return None
            return record
        raise AttributeError(name)


def full_shell():
    client = FullClient()
    return config_shell(client), client


class CompletenessTest(unittest.TestCase):
    def test_system_nacm_ipfw_set_and_commit(self):
        shell, client = full_shell()
        shell.execute("set system host-name lab1")
        shell.execute("set system ntp server 192.0.2.10 prefer true")
        shell.execute("set system name-server 192.0.2.53")
        shell.execute("set nacm enable-nacm true")
        shell.execute("set nacm group ops user paige")
        shell.execute("set nacm rule-list ops group ops")
        shell.execute("set nacm rule-list ops rule no-write path "
                      "/ietf-interfaces:interfaces")
        shell.execute("set nacm rule-list ops rule no-write action deny")
        shell.execute("set firewall nat44 instance 1 interface em0")
        shell.execute("set firewall dummynet pipe 1 bandwidth 1000000")
        shell.execute("set firewall dummynet queue 2 pipe 1")
        shell.execute("set firewall dummynet queue 2 weight 10")
        shell.execute("commit")
        batches = [k for m, k in client.calls if m == "apply_edit_batch"]
        self.assertEqual(len(batches), 1)
        batch = batches[0]["batch"]
        self.assertEqual(set(batch), {"system", "nacm", "ipfw"})
        system = batch["system"][0]
        self.assertEqual(system["hostname"], "lab1")
        self.assertEqual(system["ntp_servers"][0]["prefer"], True)
        nacm = batch["nacm"][0]
        self.assertEqual(nacm["groups"][0]["user_names"], ["paige"])
        self.assertEqual(
            nacm["rule_lists"][0]["rules"][0]["action"], "deny")
        ipfw = batch["ipfw"][0]
        self.assertEqual(ipfw["nat44"][0]["interface"], "em0")
        self.assertEqual(ipfw["pipes"][0]["bandwidth"], 1000000)
        self.assertEqual(ipfw["queues"][0]["pipe"], 1)

    def test_hierarchical_system_forms(self):
        shell, client = full_shell()
        shell.execute("hostname lab2")
        shell.execute("ntp server 192.0.2.10 prefer")
        shell.execute("ip name-server 192.0.2.53")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        system = batch["system"][0]
        self.assertEqual(system["hostname"], "lab2")
        self.assertEqual(system["dns_servers"][0]["address"], "192.0.2.53")

    def test_yang_generic_and_netconf_server(self):
        shell, client = full_shell()
        shell.execute("set yang /ietf-keystore:keystore/asymmetric-keys"
                      "/asymmetric-key[name='k1']/name k1")
        shell.execute("set netconf-server idle-timeout 60")
        shell.execute("set netconf-server endpoint sctp1 sctp local-bind "
                      "0.0.0.0 port 6513")
        shell.execute("set netconf-server endpoint sctp1 sctp pam-service login")
        shell.execute("set netconf-server endpoint sctp1 sctp "
                      "server-identity host certificate ee")
        shell.execute("set netconf-server endpoint sctp1 sctp "
                      "client-authentication ca")
        shell.execute("set netconf-server endpoint unix1 unix socket-path "
                      "/var/run/stelleri/netconf.sock")
        shell.execute("delete yang /ietf-system:system/contact")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        edits = batch["leaf_edits"]
        paths = [path for path, _, _ in edits]
        self.assertTrue(any("ietf-keystore" in path for path in paths))
        self.assertTrue(any("local-bind[local-address='0.0.0.0']/local-port"
                            in path for path in paths))
        self.assertTrue(any("pam-service" in path for path in paths))
        # ietf-tls-server server-identity: asymmetric-key and its
        # certificate leaf must-reference each other, so both land.
        identity = [edit for edit in edits
                    if "server-identity/certificate"
                    "/central-keystore-reference" in edit[0]]
        self.assertEqual(
            {(path.rsplit("/", 1)[-1], value)
             for path, value, _op in identity},
            {("asymmetric-key", "host"), ("certificate", "ee")})
        self.assertTrue(any(
            "client-authentication/ca-certs"
            "/central-truststore-reference" in path
            for path in paths))
        self.assertTrue(any("libnetconf2-netconf-server:unix/socket-path"
                            in path for path in paths))
        self.assertEqual(edits[-1][2], "delete")

    def test_server_identity_without_certificate_is_unknown(self):
        # The one-reference form set only asymmetric-key, which the
        # schema's must '../certificate' can never validate.
        shell, _client = full_shell()
        errors = []
        with mock.patch("shrike.shell.output.print_error", errors.append), \
                mock.patch("shrike.shell.output.print_line"):
            shell.execute("set netconf-server endpoint sctp1 sctp "
                          "server-identity host")
        self.assertEqual(len(errors), 1)
        self.assertEqual(shell.session.operations, [])
        # Delete removes the whole identity container.
        shell.execute("delete netconf-server endpoint sctp1 sctp "
                      "server-identity")
        self.assertEqual(len(shell.session.operations), 1)
        operation = shell.session.operations[0]
        self.assertIsNone(operation.value)
        self.assertTrue(operation.path[1].endswith(
            "/tls-server-parameters/server-identity"))

    def test_interface_and_acl_extensions(self):
        shell, client = full_shell()
        shell.execute("set interfaces interface bridge0 member-interfaces em0")
        shell.execute("set interfaces interface lagg0 lagg-protocol lacp")
        shell.execute("set interfaces interface gif0 tunnel-source 192.0.2.1")
        shell.execute("set interfaces interface gif0 tunnel-destination 192.0.2.2")
        shell.execute("set interfaces interface em0 ipv6-forwarding true")
        shell.execute("set firewall acl edge ace ace1 logging true")
        shell.execute("set firewall acl edge ace ace1 destination-port eq:443")
        shell.execute("set firewall acl edge attachment ingress em0")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        self.assertIn("acl_attachments", batch)
        acl = batch["acls"][0]
        self.assertEqual(acl["ace_details"][0]["destination_port"], "eq:443")
        self.assertEqual(acl["ace_details"][0]["logging"], True)

    def test_netconf_operations(self):
        shell, client = full_shell()
        shell.mode = "enable"
        for line in ("lock candidate", "unlock candidate",
                     "validate candidate", "copy-config running startup",
                     "delete-config startup", "kill-session 9",
                     "show datastore candidate", "show system",
                     "show system-state",
                     "subscription establish stream subtree "
                     "/ietf-interfaces:interfaces",
                     "subscription establish datastore operational "
                     "periodic 1000 subtree /ietf-routing:routing",
                     "subscription modify 7 stream subtree "
                     "/ietf-system:system/hostname lab1",
                     "show nacm", "show ipfw", "show netconf-server",
                     "show schema ietf-system", "show notifications",
                     "subscription establish stream",
                     "subscription establish datastore operational periodic 1000",
                     "subscription delete 7", "subscription resync 7",
                     "subscription kill 7", "close-session"):
            shell.execute(line)
        methods = [method for method, _ in client.calls]
        for expected in ("lock", "unlock", "validate", "copy_config",
                         "delete_config", "kill_session", "get_config",
                         "running_config", "get_schema", "poll_notification",
                         "establish_subscription", "delete_subscription",
                         "resync_subscription", "kill_subscription",
                         "close_session"):
            self.assertIn(expected, methods)
        establish = [k for m, k in client.calls
                     if m == "establish_subscription"]
        self.assertEqual(establish[0]["stream_subtree_filter"],
                         [("/ietf-interfaces:interfaces", None)])
        self.assertEqual(establish[1]["datastore_subtree_filter"],
                         [("/ietf-routing:routing", None)])
        modify = next(k for m, k in client.calls
                      if m == "modify_subscription")
        self.assertEqual(modify["stream_subtree_filter"],
                         [("/ietf-system:system/hostname", "lab1")])

    def test_confirmed_commit_and_check(self):
        shell, client = full_shell()
        shell.execute("set system host-name lab1")
        shell.execute("commit check")
        # Edit-only batch apply + validate + discard; candidate kept.
        batch_call = next(k for m, k in client.calls
                          if m == "apply_edit_batch")
        self.assertEqual(batch_call["commit"], False)
        self.assertIn("validate", [m for m, _ in client.calls])
        self.assertEqual(len(shell.session.operations), 1)
        client.calls.clear()
        shell.execute("commit confirmed 120 persist boot1")
        batch_call = next(k for m, k in client.calls
                          if m == "apply_edit_batch")
        self.assertEqual(batch_call["commit"], False)
        commit = next(k for m, k in client.calls if m == "commit")
        self.assertEqual(commit["args"], ())
        self.assertTrue(commit["confirmed"])
        self.assertEqual(commit["confirm_timeout"], 120)
        self.assertEqual(commit["persist"], "boot1")
        self.assertEqual(shell.session.operations, [])
        shell.execute("commit")  # confirms the pending commit
        self.assertTrue(shell.confirmed_pending is False)

    def test_unknown_input_is_error(self):
        shell, _client = full_shell()
        errors = []
        with mock.patch("shrike.shell.output.print_error", errors.append):
            shell.execute("set system frobnicate yes")
            shell.execute("set yang not-a-path value")
            shell.execute("echo hi")
        self.assertEqual(len(errors), 3)
        self.assertEqual(shell.session.operations, [])


def typed_interface(name, type_name, **extra):
    interface = {"name": name, "type": type_name, "oper_status": "up",
                 "phys_address": "aa:bb:cc:dd:ee:ff", "if_index": 1,
                 "speed": 1000000000, "media": "1000baseT",
                 "media_active": "1000baseT", "media_supported": [],
                 "capabilities_enabled": [], "capabilities_supported": [],
                 "network_instance": "", "managed": True,
                 "addresses": ["192.0.2.1/24"], "in_octets": 10,
                 "out_octets": 20, "in_packets": 1, "out_packets": 2,
                 "in_multicast": 0, "out_multicast": 0, "in_errors": 0,
                 "out_errors": 0, "in_drops": 0, "out_drops": 0,
                 "clone_type": "", "parent_interface": "", "vlan_id": None,
                 "member_interfaces": [], "lagg_protocol": "",
                 "tunnel_source": "", "tunnel_destination": "",
                 "entries": []}
    interface.update(extra)
    return interface


class InterfaceTypeTableTest(unittest.TestCase):
    def tables_for(self, line, interfaces, client=None):
        client = client or FullClient()
        client.interfaces = lambda: interfaces
        shell = Shell(client=client)
        shell.mode = "enable"
        tables = []
        errors = []
        with mock.patch("shrike.shell.output.print_table",
                        lambda title, cols, rows: tables.append(
                            (title, cols, rows))), \
                mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error", errors.append):
            shell.execute(line)
        return tables, errors

    def test_type_tables(self):
        interfaces = [
            typed_interface("em0", "iana-if-type:ethernetCsmacd"),
            typed_interface("lo0", "iana-if-type:softwareLoopback"),
            typed_interface("vlan10", "iana-if-type:l2vlan",
                            clone_type="vlan", parent_interface="em0",
                            vlan_id=10),
            typed_interface("bridge0", "iana-if-type:bridge",
                            member_interfaces=["em0", "em1"]),
            typed_interface("lagg0", "iana-if-type:ieee8023adLag",
                            lagg_protocol="lacp",
                            member_interfaces=["em0", "em1"]),
            typed_interface("gif0", "iana-if-type:tunnel", clone_type="gif",
                            tunnel_source="192.0.2.1",
                            tunnel_destination="198.51.100.1",
                            tunnel_network_instance="red", tunnel_fib=3),
            typed_interface("wlan0", "iana-if-type:ieee80211"),
        ]
        for kind, title, needle in (
                ("ethernet", "Ethernet interfaces", "1000Mb/s"),
                ("loopback", "Loopback interfaces", "lo0"),
                ("vlan", "Vlan interfaces", "10"),
                ("bridge", "Bridge interfaces", "em0, em1"),
                ("lagg", "Lagg interfaces", "lacp"),
                ("tunnel", "Tunnel interfaces", "red (fib 3)"),
                ("wireless", "Wireless interfaces", "Home")):
            tables, errors = self.tables_for(
                f"show interfaces {kind}", interfaces)
            self.assertEqual(errors, [], kind)
            self.assertEqual(tables[0][0], title, kind)
            self.assertIn(needle, str(tables[0][2]), kind)
        # Wireless columns carry SSID/channel/signal/mode/security.
        tables, _ = self.tables_for("show interfaces wireless", interfaces)
        self.assertEqual(tables[0][1][:7],
                         ["name", "oper", "ssid", "channel", "signal",
                          "mode", "security"])
        self.assertIn("-42 dBm", str(tables[0][2]))
        self.assertIn("WPA-PSK", str(tables[0][2]))

    def test_general_and_single_forms_still_work(self):
        interfaces = [typed_interface("em0", "iana-if-type:ethernetCsmacd")]
        tables, errors = self.tables_for("show interfaces", interfaces)
        self.assertEqual(tables[0][0], "Interfaces")
        lines = []
        client = FullClient()
        client.interfaces = lambda: interfaces
        shell = Shell(client=client)
        shell.mode = "enable"
        with mock.patch("shrike.shell.output.print_line", lines.append):
            shell.execute("show interfaces em0")
        self.assertTrue(any("em0" in line for line in lines))

    def test_unknown_type_is_error(self):
        interfaces = [typed_interface("em0", "iana-if-type:ethernetCsmacd")]
        _tables, errors = self.tables_for("show interfaces frobnicate",
                                          interfaces)
        self.assertTrue(errors)
        self.assertIn("ethernet/wireless/loopback/vlan/bridge/lagg/tunnel",
                      errors[0])

    def test_type_completion_and_help(self):
        shell = Shell(client=FullClient())
        shell.mode = "enable"
        candidates = commands.completion_candidates(
            ["show", "interfaces", ""], shell.commands, shell.mode,
            shell.value_sources)
        texts = [text for text, _ in candidates]
        for kind in ("ethernet", "wireless", "loopback", "vlan", "bridge",
                     "lagg", "tunnel"):
            self.assertIn(kind, texts)


class InterfaceCreationTest(unittest.TestCase):
    """Every clone type Paige asked for, with its parameters, in one
    atomic batch."""

    CASES = [
        ("create interface vlan10 vlan parent-interface igb0 vlan-id 10 "
         "mtu 1500 address 192.0.2.1/24 description lab vlan",
         "vlan10", "vlan"),
        ("create interface bridge0 bridge member-interfaces igb0 "
         "member-interfaces igb1", "bridge0", "bridge"),
        ("create interface lagg0 lagg member-interfaces igb0 "
         "member-interfaces igb1 lagg-protocol lacp", "lagg0", "lagg"),
        ("create interface lo1 lo address 127.0.0.2/8", "lo1", "lo"),
        ("create interface epair0a epair", "epair0a", "epair"),
        ("create interface tap0 tap", "tap0", "tap"),
        ("create interface tun0 tun", "tun0", "tun"),
        ("create interface gif0 gif tunnel-source 192.0.2.1 "
         "tunnel-destination 198.51.100.1", "gif0", "gif"),
        ("create interface gre0 gre tunnel-source 192.0.2.1 "
         "tunnel-destination 198.51.100.1", "gre0", "gre"),
        ("create interface vxlan0 vxlan tunnel-source 192.0.2.1 "
         "tunnel-destination 198.51.100.1", "vxlan0", "vxlan"),
        ("create interface wg0 wg", "wg0", "wg"),
        ("create interface stf0 stf", "stf0", "stf"),
        ("create interface ovpn0 ovpn", "ovpn0", "ovpn"),
        ("create interface me0 me", "me0", "me"),
        ("create interface carp0 carp address 192.0.2.10/24",
         "carp0", "carp"),
        ("create interface disc0 disc", "disc0", "disc"),
        ("create interface enc0 enc", "enc0", "enc"),
        ("create interface pflog0 pflog", "pflog0", "pflog"),
        ("create interface pfsync0 pfsync", "pfsync0", "pfsync"),
        ("create interface faith0 faith", "faith0", "faith"),
        ("create interface ppp0 ppp", "ppp0", "ppp"),
        ("create interface sppp0 sppp", "sppp0", "sppp"),
        ("create interface wlan0 wlan parent-device iwlwifi0 "
         "mode hostap mac-address 02:00:00:00:00:01 beacons true",
         "wlan0", "wlan"),
    ]

    def test_every_clone_type_creates_in_one_batch(self):
        for line, name, clone in self.CASES:
            with self.subTest(clone=clone):
                client = FakeClient()
                shell = config_shell(client)
                shell.execute(line)
                self.assertTrue(shell.session.operations, line)
                shell.execute("commit")
                batches = [k for m, k in client.calls
                           if m == "apply_edit_batch"]
                self.assertEqual(len(batches), 1)
                batch = batches[0]["batch"]
                edit = next(e for e in batch["interfaces"]
                            if e["name"] == name)
                self.assertEqual(edit["clone_type"], clone)

    def test_creation_parameters_land_in_batch(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute(
            "create interface lagg0 lagg member-interfaces igb0 "
            "member-interfaces igb1 lagg-protocol lacp mtu 9000 "
            "capabilities rxcsum media-options full-duplex "
            "address 192.0.2.1/24 neighbor 192.0.2.2 02:00:00:00:00:02 "
            "description uplink bundle")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        edit = batch["interfaces"][0]
        self.assertEqual(edit["member_interfaces"], ["igb0", "igb1"])
        self.assertEqual(edit["lagg_protocol"], "lacp")
        self.assertEqual(edit["mtu"], 9000)
        self.assertEqual(edit["capabilities"], ["rxcsum"])
        self.assertEqual(edit["media_options"], ["full-duplex"])
        self.assertEqual(edit["description"], "uplink bundle")
        self.assertEqual(batch["addresses"][0]["ip"], "192.0.2.1")
        self.assertEqual(batch["neighbors"][0]["link_layer_address"],
                         "02:00:00:00:00:02")

    def test_wlan_vap_parameters_land_in_wireless_edit(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute(
            "create interface wlan0 wlan parent-device iwlwifi0 "
            "mode station country US roaming auto power-save true "
            "background-scan true scan-interval 30 "
            "signal-threshold-db -70 short-interval 5 long-interval 30 "
            "relative-rssi 10")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        wireless = batch["wireless"][0]
        self.assertEqual(wireless["parent_device"], "iwlwifi0")
        self.assertEqual(wireless["mode"], "station")
        self.assertEqual(wireless["country"], "US")
        self.assertEqual(wireless["scan_interval"], 30)
        self.assertEqual(wireless["signal_threshold_db"], -70)
        self.assertEqual(wireless["relative_rssi"], 10)
        # The parent-device leafref target is recorded too.
        self.assertEqual(batch["wireless_radios"],
                         [{"name": "iwlwifi0"}])

    def test_bad_creation_records_nothing(self):
        for line in (
                "create interface vlan10 vlan vlan-id 10",
                "create interface wlan0 wlan mode station",
                "create interface gif0 gif tunnel-source 192.0.2.1",
                "create interface igb9 vlan parent-interface igb0 "
                "vlan-id 10",
                "create interface bogus0 bogus"):
            with self.subTest(line=line):
                shell = config_shell(FakeClient())
                errors = []
                with mock.patch("shrike.shell.output.print_error",
                                errors.append):
                    shell.execute(line)
                self.assertEqual(shell.session.operations, [])
                self.assertTrue(errors)

    def test_delete_interface(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("delete interface vlan10")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        self.assertEqual(batch["interfaces"],
                         [{"name": "vlan10", "remove": True}])

    def test_wireless_network_new_leaves(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("interface wlan0")
        for leaf, value in (
                ("security", "WPA3_ENTERPRISE"),
                ("fast-transition", "true"),
                ("proactive-key-caching", "true"),
                ("fils", "true"),
                ("wps-disabled", "true"),
                ("frequency", "5180"),
                ("eap-method", "FAST"),
                ("identity", "paige"),
                ("password-keystore-ref", "wifi-password"),
                ("pin", "1234"),
                ("phase1", "peaplabel=0"),
                ("pac-file", "/etc/wpa/pac"),
                ("key-id", "key1")):
            shell.execute(f"wireless network lab {leaf} {value}")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        wireless = batch["wireless"][0]
        self.assertTrue(wireless["fast_transition"])
        self.assertTrue(wireless["fils"])
        self.assertEqual(wireless["frequencies"], [5180])
        self.assertEqual(wireless["eap_method"], "FAST")
        self.assertEqual(wireless["password_keystore_ref"],
                         "wifi-password")
        self.assertEqual(wireless["pin"], "1234")
        self.assertEqual(wireless["pac_file"], "/etc/wpa/pac")

    def test_create_wireless_vap_parent_mode_params(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute(
            "create wireless vap wlan1 parent ath0 mode wds "
            "mac-address 02:00:00:00:00:02 unique-bssid true")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        wireless = batch["wireless"][0]
        self.assertEqual(wireless["interface"], "wlan1")
        self.assertEqual(wireless["parent_device"], "ath0")
        self.assertEqual(wireless["mode"], "wds")
        self.assertEqual(wireless["mac_address"], "02:00:00:00:00:02")
        self.assertTrue(wireless["unique_bssid"])
        self.assertEqual(batch["wireless_radios"], [{"name": "ath0"}])
        edit = next(e for e in batch["interfaces"]
                    if e["name"] == "wlan1")
        self.assertEqual(edit["clone_type"], "wlan")

    def test_wireless_radio_config_commands(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("wireless radio iwlwifi0 country US")
        shell.execute("wireless radio iwlwifi0 tx-power-max 15.5")
        shell.execute("set wireless radio ath0 regdomain FCC")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        radios = {r["name"]: r for r in batch["wireless_radios"]}
        self.assertEqual(radios["iwlwifi0"]["country"], "US")
        self.assertEqual(radios["iwlwifi0"]["tx_power_max"], 15.5)
        self.assertEqual(radios["ath0"]["regdomain"], "FCC")

    def test_wireless_radio_delete_forms(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("delete wireless radio iwlwifi0 tx-power-max")
        shell.execute("delete wireless radio ath0")
        shell.execute("commit")
        batch = next(k["batch"] for m, k in client.calls
                     if m == "apply_edit_batch")
        radios = batch["wireless_radios"]
        self.assertIn({"name": "iwlwifi0",
                       "remove_fields": ["tx-power-max"]}, radios)
        self.assertIn({"name": "ath0", "remove": True}, radios)

    def test_wireless_radio_bad_values_record_nothing(self):
        shell = config_shell(FakeClient())
        errors = []
        with mock.patch("shrike.shell.output.print_error",
                        errors.append):
            shell.execute("wireless radio iwlwifi0 tx-power-max 15.3")
            shell.execute("wireless radio iwlwifi0 country usa")
            shell.execute("create wireless vap wlan0 parent ath0 "
                          "mode bogus")
        self.assertEqual(shell.session.operations, [])
        self.assertEqual(len(errors), 3)

    def test_show_wireless_radios(self):
        client = FullClient()
        shell = Shell(client=client)
        shell.mode = "enable"
        tables = []
        with mock.patch("shrike.shell.output.print_table",
                        lambda title, cols, rows: tables.append(
                            (title, cols, rows))), \
                mock.patch("shrike.shell.output.print_line"):
            shell.execute("show wireless radios")
            shell.execute("show wireless radio iwlwifi0")
        self.assertEqual(tables[0][0], "Wireless parent radios")
        self.assertIn("iwlwifi0", str(tables[0][2]))
        self.assertIn("wlan0", str(tables[0][2]))
        self.assertIn("station,hostap", str(tables[0][2]))
        self.assertEqual(tables[2][0], "Channels of iwlwifi0")
        self.assertIn("5180 MHz", str(tables[2][2]))

