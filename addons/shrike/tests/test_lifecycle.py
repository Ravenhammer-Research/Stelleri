"""Jail/VM/ZFS shell tests: candidate operations, commit planning
and show tables against a fake NETCONF client. Sparverius
supervises; shrike only records NETCONF edits."""

import unittest
from unittest import mock

from shrike.shell import Shell


class FakeClient:
    name = "fake"

    def __init__(self):
        self.batches = []
        self.discarded = 0

    def apply_edit_batch(self, batch, commit=True):
        self.batches.append((batch, commit))

    def discard(self):
        self.discarded += 1

    def jails(self):
        return [{"name": "web", "enabled": True, "path": "/srv/jails/web",
                 "dataset": "", "hostname": "web", "vnet": "new",
                 "supervisor": "running", "jid": 7, "present": True,
                 "error": "", "entries": []}]

    def virtual_machines(self):
        return [{"name": "db", "enabled": True, "cpus": 2,
                 "memory_mib": 8192, "supervisor": "unavailable",
                 "pid": None, "console_device": "",
                 "error": "sparverius socket absent", "entries": []}]

    def zfs_pools(self):
        return [{"name": "tank", "enabled": True,
                 "supervisor": "imported", "health": "online",
                 "size_bytes": 100, "allocated_bytes": 40,
                 "free_bytes": 60, "scrub_state": "idle", "error": "",
                 "datasets": [{"name": "tank/jails/web",
                               "type": "filesystem",
                               "mountpoint": "/srv/jails/web",
                               "present": True, "used_bytes": 10,
                               "available_bytes": 50, "error": ""}],
                 "snapshots": [], "entries": []}]


def config_shell(client=None):
    shell = Shell(client=client or FakeClient())
    shell.mode = "config"
    return shell


class LifecycleConfigTest(unittest.TestCase):
    def test_jail_vm_zfs_one_atomic_batch(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("zfs dataset tank tank/jails/web "
                          "mountpoint /srv/jails/web")
            shell.execute("jail web dataset tank/jails/web vnet new")
            shell.execute("jail web exec-start /usr/sbin/sshd -D")
            shell.execute("vnet jail web interface epair0b")
            shell.execute("vm db memory-mib 8192 cpus 2")
            shell.execute("vm db disk root source zvol")
            shell.execute("vm db disk root dataset tank/vm/db-disk0")
            shell.execute("commit")
        error.assert_not_called()
        self.assertEqual(len(client.batches), 1)
        batch, commit = client.batches[0]
        self.assertTrue(commit)
        self.assertEqual(batch["zfs_pools"][0]["fields"][
            "dataset[name='tank/jails/web']/mountpoint"],
            "/srv/jails/web")
        self.assertEqual(batch["jails"][0]["fields"]["vnet"], "new")
        self.assertEqual(batch["jails"][0]["lists"]["exec-start"],
                         ["/usr/sbin/sshd", "-D"])
        self.assertEqual(batch["virtual_machines"][0]["fields"][
            "disk[name='root']/dataset"], "tank/vm/db-disk0")
        self.assertIn("vnet_jails", batch)

    def test_delete_jail_and_unknown_leaf(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("jail web shell-command rm")
            shell.execute("no jail web")
            shell.execute("commit")
        self.assertTrue(error.called)
        batch, _ = client.batches[0]
        self.assertEqual(batch["jails"],
                         [{"name": "web", "remove": True}])

    def test_show_tables(self):
        shell = config_shell()
        shell.mode = "enable"
        with mock.patch("shrike.lifecycle.output.print_table") as table, \
                mock.patch("shrike.lifecycle.output.print_line"):
            shell.execute("show jails")
            shell.execute("show vms")
            shell.execute("show zfs")
        titles = [call.args[0] for call in table.call_args_list]
        self.assertTrue(any("Jails" in title for title in titles))
        self.assertTrue(any("Virtual machines" in title
                            for title in titles))
        self.assertTrue(any("ZFS pools" in title for title in titles))


if __name__ == "__main__":
    unittest.main()
