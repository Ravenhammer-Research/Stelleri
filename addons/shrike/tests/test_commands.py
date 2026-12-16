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
