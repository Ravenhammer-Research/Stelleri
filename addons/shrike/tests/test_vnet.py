"""Vnet shell tests: candidate operations, commit planning and
show tables, all against a fake NETCONF client. Shrike never
talks to the kernel; jail bindings and epair pairs go through
the client library like everything else. Creating a binding
does not create a jail (sparverius supervises jails)."""

import unittest
from unittest import mock

from shrike.shell import ConfigOperation, Shell, validate_operation


class FakeClient:
    name = "fake"

    def __init__(self):
        self.batches = []
        self.discarded = 0

    def apply_edit_batch(self, batch, commit=True):
        self.batches.append((batch, commit))

    def discard(self):
        self.discarded += 1

    def vnet_jails(self):
        return [
            {"name": "web", "enabled": True, "interfaces": ["igb1"],
             "present": True, "jid": 7, "vnet": True, "persist": True,
             "path": "/jails/web", "hostname": "web.example",
             "interfaces_present": ["lo0", "igb1", "epair0b"],
             "present_error": "",
             "assigned": [{"name": "igb1", "location": "jail"},
                          {"name": "epair0b", "location": "jail"}]},
            {"name": "ghost", "enabled": True, "interfaces": [],
             "present": False, "jid": None, "vnet": False,
             "persist": False, "path": "", "hostname": "",
             "interfaces_present": [], "present_error": "",
             "assigned": []},
        ]

    def jails(self):
        return [
            {"name": "web", "enabled": True, "jid": 7, "vnet": True,
             "path": "/jails/web", "supervisor": "sparverius", "error": ""},
        ]

    def epair_pairs(self):
        return [
            {"name": "epair0", "a_interface": "epair0a",
             "b_interface": "epair0b", "a_jail": "", "b_jail": "web",
             "a_location": "host", "b_location": "jail"},
        ]


def config_shell(client=None):
    shell = Shell(client=client or FakeClient())
    shell.mode = "config"
    return shell


class VnetConfigTest(unittest.TestCase):
    def test_create_binding_assign_and_commit(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("vnet jail web")
            shell.execute("vnet jail web interface igb1")
            shell.execute("commit")
        error.assert_not_called()
        self.assertEqual(len(client.batches), 1)
        batch, commit = client.batches[0]
        self.assertTrue(commit)
        self.assertEqual(batch["vnet_jails"], [
            {"name": "web", "enabled": True, "interfaces": ["igb1"]}])

    def test_create_epair_with_peer_in_jail(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("create epair epair0 b-jail web")
            shell.execute("commit")
        error.assert_not_called()
        batch, _ = client.batches[0]
        self.assertEqual(batch["epair_pairs"], [
            {"name": "epair0", "b_jail": "web"}])

    def test_epair_both_ends_and_disable_binding(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("vnet epair epair1 a-jail db b-jail web")
            shell.execute("vnet jail web enabled false")
            shell.execute("commit")
        error.assert_not_called()
        batch, _ = client.batches[0]
        self.assertEqual(batch["epair_pairs"], [
            {"name": "epair1", "a_jail": "db", "b_jail": "web"}])
        self.assertEqual(batch["vnet_jails"], [
            {"name": "web", "enabled": False}])

    def test_no_forms_reclaim_and_unbind(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("no vnet jail web interface igb1")
            shell.execute("no vnet epair epair0 b-jail web")
            shell.execute("commit")
        error.assert_not_called()
        batch, _ = client.batches[0]
        self.assertEqual(batch["vnet_jails"], [
            {"name": "web", "remove_interfaces": ["igb1"]}])
        self.assertEqual(batch["epair_pairs"], [
            {"name": "epair0", "remove_fields": ["b-jail"]}])

    def test_delete_binding_and_pair(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("no vnet jail web")
            shell.execute("no vnet epair epair0")
            shell.execute("commit")
        error.assert_not_called()
        batch, _ = client.batches[0]
        self.assertEqual(batch["vnet_jails"],
                         [{"name": "web", "remove": True}])
        self.assertEqual(batch["epair_pairs"],
                         [{"name": "epair0", "remove": True}])

    def test_set_delete_forms(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("set vnet jail web interface igb1")
            shell.execute("delete vnet jail web interface igb2")
            shell.execute("set vnet epair epair0 b-jail web")
            shell.execute("commit")
        error.assert_not_called()
        batch, _ = client.batches[0]
        self.assertEqual(batch["vnet_jails"], [
            {"name": "web", "interfaces": ["igb1"],
             "remove_interfaces": ["igb2"]}])
        self.assertEqual(batch["epair_pairs"], [
            {"name": "epair0", "b_jail": "web"}])

    def test_unknown_vnet_form_is_error(self):
        shell = config_shell()
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("vnet jail web hostname web.example")
        error.assert_called()
        self.assertEqual(shell.session.operations, [])


class VnetValidationTest(unittest.TestCase):
    def test_valid_operations(self):
        self.assertIsNone(validate_operation(
            ConfigOperation(("vnet", "jail", "web", "enabled"), "true")))
        self.assertIsNone(validate_operation(
            ConfigOperation(("vnet", "jail", "web", "interface", "igb1"),
                            "igb1")))
        self.assertIsNone(validate_operation(
            ConfigOperation(("vnet", "epair", "epair0", "b-jail"), "web")))
        self.assertIsNone(validate_operation(
            ConfigOperation(("vnet", "epair", "epair0"), "")))

    def test_invalid_operations(self):
        # Dot means a hierarchical child jail, not a binding.
        self.assertIsNotNone(validate_operation(
            ConfigOperation(("vnet", "jail", "parent.child", "enabled"),
                            "true")))
        # lo0 cannot be loaned; a vnet jail has its own.
        self.assertIsNotNone(validate_operation(
            ConfigOperation(("vnet", "jail", "web", "interface", "lo0"),
                            "lo0")))
        # An end is not a pair name.
        self.assertIsNotNone(validate_operation(
            ConfigOperation(("vnet", "epair", "epair0a"), "")))
        self.assertIsNotNone(validate_operation(
            ConfigOperation(("vnet", "jail", "web", "enabled"), "yes")))


class VnetShowTest(unittest.TestCase):
    def test_show_vnet_table(self):
        shell = Shell(client=FakeClient())
        shell.mode = "enable"
        tables = []
        lines = []
        with mock.patch("shrike.shell.output.print_table",
                        lambda title, columns, rows:
                        tables.append((title, columns, rows))), \
                mock.patch("shrike.shell.output.print_line",
                           lines.append):
            shell.execute("show vnet")
        self.assertEqual([title for title, _, _ in tables],
                         ["Vnet jails", "Epair pairs"])
        jail_rows = tables[0][2]
        self.assertEqual(jail_rows[0][0], "web")
        self.assertEqual(jail_rows[0][1], "yes")
        self.assertEqual(jail_rows[0][2], "7")
        self.assertIn("igb1:jail", jail_rows[0][5])
        self.assertIn("lo0", jail_rows[0][6])
        # Absent jail is reported absent, not invented.
        self.assertEqual(jail_rows[1][0], "ghost")
        self.assertEqual(jail_rows[1][1], "absent")
        pair_rows = tables[1][2]
        self.assertEqual(pair_rows[0][0], "epair0")
        self.assertIn("epair0a peer epair0b", pair_rows[0][1])
        self.assertEqual(pair_rows[0][2], "host")
        self.assertEqual(pair_rows[0][5], "web")
        self.assertEqual(pair_rows[0][6], "jail")

    def test_show_jails_alias_and_one_jail(self):
        shell = Shell(client=FakeClient())
        shell.mode = "enable"
        tables = []
        with mock.patch("shrike.shell.output.print_table",
                        lambda title, columns, rows:
                        tables.append((title, columns, rows))), \
                mock.patch("shrike.shell.output.print_line"):
            shell.execute("show jails")
            shell.execute("show vnet jail web")
        web_rows = [row for title, _, rows in tables
                    if title == "Vnet jails" for row in rows]
        self.assertIn("web", [row[0] for row in web_rows])


if __name__ == "__main__":
    unittest.main()
