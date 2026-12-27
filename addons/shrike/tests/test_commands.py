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
        print_error.assert_called_once_with("unknown command: echo")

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

            def apply_lldp_edit(self, **kwargs):
                calls.append(kwargs)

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

            def apply_lldp_edit(self, **kwargs):
                calls.append(kwargs)

        shell = Shell(client=FakeClient())
        shell.mode = "config"
        shell.execute("protocols lldp hello-timer 10")
        shell.execute("commit")
        self.assertEqual(calls, [{"hello_timer": 10, "remove": False}])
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

    def discard(self):
        self.discarded += 1

    def advertise_instance(self, name, description="", management_pattern=""):
        self.advertised.append(name)

    def interfaces(self):
        return []

    def network_instances(self):
        return [{"name": "red", "fib": 10, "enabled": True, "description": "",
                 "root_type": "fib-root", "firewall_set": 7}]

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


def config_shell(client=None):
    shell = Shell(client=client or FakeClient())
    shell.mode = "config"
    return shell


class DialectTest(unittest.TestCase):
    def test_settings_dialect_switch_and_show_version(self):
        shell = config_shell()
        lines = []
        with mock.patch("shrike.shell.output.print_line", lines.append):
            shell.execute("shrike settings dialect junos")
            shell.execute("show version")
            shell.execute("shrike settings")
        self.assertEqual(shell.dialect, "junos")
        self.assertTrue(any("Dialect: junos" in line for line in lines))
        self.assertTrue(any("dialect: junos" in line for line in lines))

    def test_invalid_dialect_rejected(self):
        shell = config_shell()
        with mock.patch("shrike.shell.output.print_error"):
            shell.execute("shrike settings dialect iosxr")
        self.assertEqual(shell.dialect, "all")

    def test_junos_dialect_rejects_hierarchical_and_cisco_show(self):
        shell = config_shell()
        shell.dialect = "junos"
        shell.execute("interface igb0")
        self.assertEqual(shell.mode, "config")  # cisco/frr command filtered out
        shell.execute("set interfaces interface igb0 description uplink")
        self.assertEqual(len(shell.session.operations), 1)
        with mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("show ip route")
        self.assertTrue(error.called)

    def test_cisco_dialect_rejects_set(self):
        shell = config_shell()
        shell.dialect = "cisco"
        with mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("set protocols lldp enabled true")
        self.assertTrue(error.called)
        self.assertEqual(shell.session.operations, [])
        shell.execute("interface igb0")
        shell.execute("shutdown")
        self.assertEqual(
            shell.session.operations,
            [ConfigOperation(("interfaces", "interface", "igb0", "enabled"), "false")])

    def test_completion_and_help_filtered_by_dialect(self):
        shell = config_shell()
        junos = [text for text, _ in commands.completion_candidates(
            ["show", ""], shell.commands, "enable", shell.value_sources, "junos")]
        self.assertIn("route", junos)
        self.assertNotIn("ip", junos)
        cisco = [text for text, _ in commands.completion_candidates(
            ["show", ""], shell.commands, "enable", shell.value_sources, "cisco")]
        self.assertIn("ip", cisco)
        self.assertIn("interfaces", cisco)  # common in every dialect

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
        shell.execute("set interfaces interface igb0 capabilities rxcsum")
        shell.execute("set interfaces interface igb0 address 192.0.2.1/24")
        shell.execute("set interfaces interface igb0 neighbor 192.0.2.2 aa:bb:cc:dd:ee:ff")
        shell.execute("commit")
        methods = [method for method, _ in client.calls]
        self.assertEqual(methods.count("interface"), 1)  # grouped into one edit
        interface_kwargs = next(k for m, k in client.calls if m == "interface")
        self.assertEqual(interface_kwargs["media"], "1000baseT")
        self.assertEqual(interface_kwargs["managed"], False)
        self.assertEqual(interface_kwargs["network_instance"], "red")
        self.assertEqual(interface_kwargs["capabilities"], ["rxcsum"])
        self.assertIn("address", methods)
        self.assertIn("neighbor", methods)
        self.assertEqual(shell.session.operations, [])

    def test_clone_interface_line(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("interface vlan10 clone-type vlan parent-interface igb0 vlan-id 10")
        shell.execute("commit")
        kwargs = client.calls[0][1]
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

    def test_partial_commit_reports_applied_and_keeps_rest(self):
        client = FakeClient(fail_on="route")
        shell = config_shell(client)
        shell.execute("set interfaces interface igb0 description uplink")
        shell.execute("ip route 203.0.113.0/24 192.0.2.1")
        errors = []
        with mock.patch("shrike.shell.output.print_error", errors.append):
            shell.execute("commit")
        self.assertTrue(any("already applied" in e for e in errors))
        self.assertTrue(any("kept in candidate" in e for e in errors))
        # The route operation remains; the interface operation was applied.
        self.assertEqual([op.path[0] for op in shell.session.operations], ["routing"])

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
