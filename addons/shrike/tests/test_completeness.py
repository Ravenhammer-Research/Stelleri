"""Completeness audit regressions: schema-driven config/show,
unknown-input handling, and help/completion.

Every form completion offers must execute, deleting a leaf takes
no value token, unknown input records nothing (not even the first
half of a line), and help works for incomplete lines carrying
real parameter values and for schema paths.
"""

import unittest
from unittest import mock

from shrike import commands
from shrike.completion import ShrikeCompleter, schema_candidates
from shrike.schema import SchemaVocabulary
from shrike.shell import Shell


def node(path, kind, config=True, type="", values=None, keys=None, **extra):
    module, name = path.rsplit("/", 1)[-1].split(":", 1)
    result = {"path": path, "name": name, "module": module, "kind": kind,
              "config": config, "type": type, "values": values or [],
              "keys": keys or []}
    result.update(extra)
    return result


NODES = [
    node("/ietf-interfaces:interfaces", "container"),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface", "list",
         keys=["name"]),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface"
         "/ietf-interfaces:name", "leaf", type="string"),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface"
         "/ietf-interfaces:description", "leaf", type="string",
         description="A textual description of the interface."),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface"
         "/ietf-interfaces:enabled", "leaf", type="boolean",
         values=["false", "true"]),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface"
         "/ietf-interfaces:oper-status", "leaf", config=False,
         type="enumeration", values=["up", "down"]),
    node("/ietf-system:system", "container"),
    node("/ietf-system:system/ietf-system:hostname", "leaf",
         type="string", lengths=["1..64"]),
    node("/ietf-system:system/ietf-system:clock", "container"),
    node("/ietf-system:system/ietf-system:clock"
         "/ietf-system:timezone-name", "leaf", type="string"),
    node("/m1:root", "container"),
    node("/m1:root/m1:child", "leaf", type="string"),
    node("/m1:root/m2:child", "leaf", type="string"),
    node("/m1:root/m1:tags", "leaf-list", type="string",
         values=["red", "blue"]),
    node("/m1:root/m1:empty-leaf", "leaf", type="empty"),
    node("/m1:root/m1:count", "leaf", type="uint32", ranges=["0..255"]),
]


class FakeClient:
    name = "fake"

    def __init__(self):
        self.calls = []

    def schema_tree(self):
        return NODES

    def get_data(self, datastore, xpath_filter=None):
        self.calls.append(("get_data", datastore, xpath_filter))
        return [("/ietf-system:system/hostname", "lab1")]

    def __getattr__(self, name):
        def call(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            return []
        return call


def config_shell(mode="config"):
    shell = Shell(client=FakeClient())
    shell.mode = mode
    return shell


def execute(shell, line):
    errors, lines, tables = [], [], []
    with mock.patch("shrike.output.print_error",
                    lambda message: errors.append(message)), \
            mock.patch("shrike.output.print_line",
                       lambda message="": lines.append(str(message))), \
            mock.patch("shrike.output.print_table",
                       lambda title, headers, rows:
                       tables.append((title, headers, rows))):
        shell.execute(line)
    return errors, lines, tables


class SchemaVocabularyCompletenessTest(unittest.TestCase):
    def setUp(self):
        self.vocab = SchemaVocabulary(NODES)

    def test_ambiguous_bare_name_completes_qualified(self):
        texts = [text for text, _ in self.vocab.completion_candidates(
            ["set", "m1:root", "ch"])]
        self.assertEqual(texts, ["m1:child", "m2:child"])
        self.assertIsNone(self.vocab.translate(
            ["m1:root", "child", "x"], False))
        self.assertEqual(
            self.vocab.translate(["m1:root", "m2:child", "x"], False),
            ("/m1:root/m2:child", "x"))

    def test_duplicate_nodes_do_not_duplicate_completion(self):
        vocab = SchemaVocabulary(NODES + NODES)
        texts = [text for text, _ in vocab.completion_candidates(
            ["set", ""])]
        self.assertEqual(len(texts), len(set(texts)))
        self.assertEqual(
            vocab.translate(["ietf-system:system", "hostname", "lab1"],
                            False),
            ("/ietf-system:system/hostname", "lab1"))

    def test_empty_leaf_takes_no_value(self):
        self.assertEqual(
            self.vocab.translate(["m1:root", "empty-leaf"], False),
            ("/m1:root/empty-leaf", ""))
        self.assertIsNone(self.vocab.translate(
            ["m1:root", "empty-leaf", "x"], False))

    def test_leaf_list_entry_set_and_delete(self):
        self.assertEqual(
            self.vocab.translate(["m1:root", "tags", "red"], False),
            ("/m1:root/tags", "red"))
        self.assertIsNone(self.vocab.translate(
            ["m1:root", "tags", "red", "blue"], False))
        self.assertEqual(
            self.vocab.translate(["m1:root", "tags", "red"], True),
            ("/m1:root/tags[.='red']", None))
        self.assertEqual(
            self.vocab.translate(["m1:root", "tags"], True),
            ("/m1:root/tags", None))
        texts = [text for text, _ in self.vocab.completion_candidates(
            ["delete", "m1:root", "tags", ""])]
        self.assertEqual(texts, ["blue", "red"])

    def test_numeric_range_and_string_length_checked(self):
        self.assertIsNone(self.vocab.translate(
            ["m1:root", "count", "abc"], False))
        self.assertIsNone(self.vocab.translate(
            ["m1:root", "count", "256"], False))
        self.assertIsNone(self.vocab.translate(
            ["m1:root", "count", "-1"], False))
        self.assertEqual(
            self.vocab.translate(["m1:root", "count", "255"], False),
            ("/m1:root/count", "255"))
        self.assertIsNone(self.vocab.translate(
            ["ietf-system:system", "hostname", "x" * 65], False))

    def test_show_tree_includes_state(self):
        self.assertEqual(
            self.vocab.translate_show(
                ["ietf-interfaces:interfaces", "interface", "em0",
                 "oper-status"]),
            "/ietf-interfaces:interfaces/interface[name='em0']"
            "/oper-status")
        self.assertEqual(
            self.vocab.translate_show(
                ["ietf-interfaces:interfaces", "interface"]),
            "/ietf-interfaces:interfaces/interface")
        self.assertIsNone(self.vocab.translate_show(
            ["ietf-interfaces:interfaces", "interface", "em0",
             "oper-status", "extra"]))
        texts = [text for text, _ in self.vocab.completion_candidates(
            ["show", "ietf-interfaces:interfaces", "interface", "em0", ""])]
        self.assertIn("oper-status", texts)
        texts = [text for text, _ in self.vocab.completion_candidates(
            ["set", "ietf-interfaces:interfaces", "interface", "em0", ""])]
        self.assertNotIn("oper-status", texts)

    def test_help_rows_for_container_and_leaf(self):
        rows = dict(self.vocab.help_rows(["ietf-system:system"]))
        self.assertIn("hostname", rows)
        self.assertIn("clock", rows)
        rows = self.vocab.help_rows(
            ["ietf-interfaces:interfaces", "interface", "em0",
             "description"])
        self.assertEqual(rows[0][0], "ietf-interfaces:description")
        self.assertIn("textual description", rows[1][1])
        self.assertEqual(self.vocab.help_rows(["ietf-system:bogus"]), [])


class UnknownHandlingTest(unittest.TestCase):
    def test_delete_leaf_with_value_records_nothing(self):
        for line in (
                "delete interfaces interface em0 description extra",
                "delete interfaces interface em0 mtu 9000",
                "delete system hostname extra",
                "delete protocols lldp enabled true",
                "delete nacm enable-nacm true",
                "delete firewall acl a1 type ipv4-acl-type",
                "delete firewall acl a1 ace e1 family ipv4",
                "delete network-instances network-instance red fib 3",
                "delete keystore symmetric-key k cleartext-key abc",
                "delete truststore certificate-bag ca description text",
                "delete jail web enabled true",
                "delete netgraph node n0 description text",
                "delete routing rib fib0-ipv4 lookup-algorithm radix",
        ):
            shell = config_shell()
            errors, _, _ = execute(shell, line)
            self.assertEqual(shell.session.operations, [], line)
            self.assertTrue(errors, line)

    def test_delete_routing_multipath_with_value_does_not_set_it(self):
        shell = config_shell()
        errors, _, _ = execute(shell, "delete routing multipath true")
        self.assertEqual(shell.session.operations, [])
        self.assertTrue(errors)

    def test_entry_deletes_still_work(self):
        shell = config_shell()
        for line in (
                "delete interfaces interface em0 capabilities vlan-mtu",
                "delete nacm group admins user paige",
                "delete firewall acl a1 attachment ingress em0",
                "delete jail web ip4-address 192.0.2.2",
                "delete jail web enabled",
                "delete netgraph node n0 ether multicast-address "
                "aa:bb:cc:dd:ee:ff",
                "delete netconf-server endpoint e1 unix user-mapping "
                "paige",
        ):
            errors, _, _ = execute(shell, line)
            self.assertEqual(errors, [], line)
        self.assertEqual(len(shell.session.operations), 7)

    def test_value_spelled_delete_is_a_value(self):
        shell = config_shell()
        errors, _, _ = execute(shell, "set system hostname delete")
        self.assertEqual(errors, [])
        self.assertEqual(
            [(op.path, op.value) for op in shell.session.operations],
            [(("system", "hostname"), "delete")])

    def test_unknown_tail_records_nothing_partial(self):
        for line in (
                "set netconf-server endpoint e1 sctp local-bind "
                "192.0.2.1 bogus 123",
                "ntp server 192.0.2.1 bogusflag",
                "jail web enabled true bogus-leaf x",
                "vm web cpus 2 bogus-leaf x",
                "netgraph node n0 type bridge bogus-leaf x",
                "vnet epair epair0 bogus-leaf web",
                "set netconf-server endpoint e1 sctp",
                "set netconf-server endpoint e1 unix",
        ):
            shell = config_shell()
            errors, _, _ = execute(shell, line)
            self.assertEqual(shell.session.operations, [], line)
            self.assertTrue(errors, line)

    def test_datastore_names_checked_locally(self):
        for line in ("lock bogus", "unlock operational",
                     "validate bogus", "copy-config bogus startup",
                     "copy-config running operational",
                     "delete-config running", "delete-config bogus",
                     "kill-session 0"):
            shell = config_shell("enable")
            errors, _, _ = execute(shell, line)
            self.assertTrue(errors, line)
            self.assertEqual(shell.client.calls, [], line)

    def test_numeric_parameters_do_not_crash(self):
        for mode, line in (
                ("enable", "subscription modify bogus periodic 100"),
                ("enable", "subscription modify 1 periodic bogus"),
                ("enable", "subscription modify 1 periodic 0"),
                ("enable",
                 "subscription establish datastore operational "
                 "periodic bogus"),
                ("enable", "show notifications bogus"),
                ("config", "commit confirmed bogus"),
                ("config", "commit confirmed -5"),
        ):
            shell = config_shell(mode)
            errors, _, _ = execute(shell, line)
            self.assertTrue(errors, line)


    def test_execute_reports_success_for_exit_status(self):
        shell = config_shell("enable")
        self.assertTrue(shell.execute("help show"))
        self.assertFalse(shell.execute("help bogus"))
        self.assertFalse(shell.execute("show"))
        self.assertFalse(shell.execute("bogus command"))


class SchemaConfigShowTest(unittest.TestCase):
    def test_schema_fallback_covers_friendly_prefixes(self):
        shell = config_shell()
        errors, _, _ = execute(
            shell, "set system clock timezone-name Europe/Paris")
        self.assertEqual(errors, [])
        self.assertEqual(
            [(op.path, op.value) for op in shell.session.operations],
            [(("yang", "/ietf-system:system/clock/timezone-name"),
              "Europe/Paris")])

    def test_schema_fallback_qualified_child(self):
        shell = config_shell()
        errors, _, _ = execute(
            shell,
            "set interfaces interface em0 ietf-interfaces:description x")
        self.assertEqual(errors, [])
        self.assertEqual(shell.session.operations[0].path,
                         ("yang", "/ietf-interfaces:interfaces"
                          "/interface[name='em0']/description"))

    def test_show_schema_path_reads_operational(self):
        shell = config_shell("enable")
        errors, lines, _ = execute(shell, "show ietf-system:system")
        self.assertEqual(errors, [])
        self.assertEqual(
            shell.client.calls,
            [("get_data", "operational", "/ietf-system:system")])
        self.assertIn("/ietf-system:system/hostname = lab1", lines)

    def test_show_unknown_schema_path_is_error(self):
        shell = config_shell("enable")
        errors, _, _ = execute(shell, "show ietf-system:bogus")
        self.assertEqual(errors, ["unknown command: show ietf-system:bogus"])
        self.assertEqual(shell.client.calls, [])


class HelpCompletionTest(unittest.TestCase):
    def test_incomplete_line_with_parameter_value_shows_help(self):
        shell = config_shell()
        errors, lines, tables = execute(
            shell, "set interfaces interface em0 description")
        self.assertEqual(errors, [])
        self.assertEqual(lines, [])
        self.assertEqual(len(tables), 1)
        self.assertIn("set interfaces interface <interface> description <text>",
                      [row[0] for row in tables[0][2]])

    def test_help_path_skips_parameters(self):
        shell = config_shell()
        _, lines, tables = execute(shell, "help wireless interface network")
        self.assertEqual(lines, [])
        self.assertTrue(tables)
        self.assertTrue(all("network" in row[0] for row in tables[0][2]))

    def test_help_completion_skips_parameters(self):
        shell = config_shell()
        texts = [text for text, _ in commands.completion_candidates(
            ["help", "wireless", "interface", "net"],
            shell.commands, shell.mode, shell.value_sources)]
        self.assertEqual(texts, ["network"])
        texts = [text for text, _ in commands.completion_candidates(
            ["help", "wireless", "interface", "wlan0", "net"],
            shell.commands, shell.mode, shell.value_sources)]
        self.assertEqual(texts, ["network"])

    def test_schema_help(self):
        shell = config_shell()
        _, lines, tables = execute(shell, "set ietf-system:system ?")
        self.assertEqual(lines, [])
        self.assertIn("hostname", [row[0] for row in tables[0][2]])
        _, _, tables = execute(shell, "help set")
        self.assertTrue(any("<module:node>" in row[0]
                            for row in tables[0][2]))
        _, _, tables = execute(shell, "help show")
        self.assertTrue(any("<module:node>" in row[0]
                            for row in tables[0][2]))

    def test_glued_question_mark_only_where_not_a_value(self):
        shell = config_shell("config-if")
        shell.context["interface"] = "em0"
        errors, _, tables = execute(shell, "description what?")
        self.assertEqual(errors, [])
        self.assertEqual(tables, [])
        self.assertEqual(shell.session.operations[0].value, "what?")
        shell = config_shell("enable")
        _, _, tables = execute(shell, "show?")
        self.assertTrue(tables)

    def test_show_and_help_schema_completion(self):
        shell = config_shell("enable")
        texts = [text for text, _ in schema_candidates(
            shell, ["show", "ietf-sys"])]
        self.assertEqual(texts, ["ietf-system:system"])
        texts = [text for text, _ in schema_candidates(
            shell, ["help", "show", "ietf-system:system", ""])]
        self.assertEqual(texts, ["clock", "hostname"])
        # Friendly show forms keep their own completion.
        self.assertEqual(
            schema_candidates(shell, ["show", "interfaces", ""]), [])

    def test_value_source_completion(self):
        shell = config_shell("enable")
        texts = [text for text, _ in commands.completion_candidates(
            ["lock", ""], shell.commands, shell.mode,
            shell.value_sources)]
        self.assertNotIn("operational", texts)
        self.assertIn("candidate", texts)
        texts = [text for text, _ in commands.completion_candidates(
            ["delete-config", ""], shell.commands, shell.mode,
            shell.value_sources)]
        self.assertEqual(texts, ["startup"])
        shell.mode = "config"
        texts = [text for text, _ in commands.completion_candidates(
            ["create", "interface", "vlan10", "vl"],
            shell.commands, shell.mode, shell.value_sources)]
        self.assertEqual(texts, ["vlan"])
        texts = [text for text, _ in commands.completion_candidates(
            ["show", "schema", "ietf-sys"],
            shell.commands, shell.mode, shell.value_sources)]
        self.assertEqual(texts, ["ietf-system"])

    def test_netgraph_and_lifecycle_forms_complete_and_help(self):
        shell = config_shell()
        for tokens, expected in (
                (["netg"], "netgraph"),
                (["set", "netg"], "netgraph"),
                (["set", "ja"], "jail"),
                (["jail", "web", "vn"], "vnet"),
                (["vm", "web", "mem"], "memory-mib"),
                (["zfs", "pool", "tank", "scr"], "scrub"),
                (["wireless", "interface", "wlan0", "long-tail", "ampdu-t"],
                 "ampdu-tx"),
        ):
            texts = [text for text, _ in commands.completion_candidates(
                tokens, shell.commands, shell.mode, shell.value_sources)]
            self.assertIn(expected, texts, tokens)
        _, lines, tables = execute(shell, "help netgraph")
        self.assertEqual(lines, [])
        self.assertTrue(tables)
        errors, _, _ = execute(shell, "set jail web vnet new")
        self.assertEqual(errors, [])
        errors, _, _ = execute(shell, "delete jail web vnet")
        self.assertEqual(errors, [])

    def test_config_if_leaves_complete(self):
        shell = config_shell("config-if")
        shell.context["interface"] = "em0"
        for tokens, expected in (
                (["prom"], "promisc"),
                (["bridge", "time"], "timeout"),
                (["wireless", "net"], "network"),
                (["wireless", "network", "Home", "sec"], "security"),
                (["carp", "1", "adv"], "advbase"),
        ):
            texts = [text for text, _ in commands.completion_candidates(
                tokens, shell.commands, shell.mode, shell.value_sources)]
            self.assertIn(expected, texts, tokens)
        errors, _, _ = execute(shell, "promisc true")
        self.assertEqual(errors, [])
        self.assertEqual(shell.session.operations[0].path[-1], "promisc")

    def test_completer_merges_schema_show(self):
        shell = config_shell("enable")
        completer = ShrikeCompleter(shell)

        class Document:
            current_line_before_cursor = "show ietf-system:system "

        texts = [completion.text for completion in
                 completer.get_completions(Document(), None)]
        self.assertEqual(texts, ["clock", "hostname"])


if __name__ == "__main__":
    unittest.main()
