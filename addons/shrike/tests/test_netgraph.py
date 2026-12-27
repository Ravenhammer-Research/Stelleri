"""Netgraph shell tests: candidate operations, commit planning and
show tables, all against a fake NETCONF client. Shrike has no
netgraph socket; everything goes through the client library."""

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

    def netgraph_state(self):
        return {
            "available": True,
            "error": "",
            "configured": [
                {"name": "br0", "type": "bridge", "managed": True,
                 "manage_hooks": None, "description": "",
                 "interface": "", "present": True, "id": 11,
                 "hook_count": 1},
                {"name": "gone0", "type": "tee", "managed": True,
                 "manage_hooks": None, "description": "",
                 "interface": "", "present": False, "id": None,
                 "hook_count": None},
            ],
            "connections": [
                {"node": "br0", "hook": "link0", "peer_node": "em0",
                 "peer_hook": "lower"},
            ],
            "nodes": [
                {"id": 11, "name": "br0", "type": "bridge",
                 "hook_count": 1,
                 "hooks": [{"name": "link0", "peer_node": "em0",
                            "peer_hook": "lower", "peer_id": 7,
                            "peer_type": "ether"}]},
                {"id": 7, "name": "em0", "type": "ether", "hook_count": 1,
                 "hooks": [{"name": "lower", "peer_node": "br0",
                            "peer_hook": "link0", "peer_id": 11,
                            "peer_type": "bridge"}]},
                {"id": 1, "name": "", "type": "socket", "hook_count": 0,
                 "hooks": []},
            ],
            "types": [{"name": "bridge", "hook_count": 1},
                      {"name": "ether", "hook_count": 1}],
        }


def config_shell(client=None):
    shell = Shell(client=client or FakeClient())
    shell.mode = "config"
    return shell


class NetgraphConfigTest(unittest.TestCase):
    def test_create_connect_typed_and_commit(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("netgraph node br0 type bridge")
            shell.execute("netgraph node br0 bridge loop-timeout 30")
            shell.execute("netgraph node em0 type ether managed false")
            shell.execute("netgraph connect br0 link0 em0 lower")
            shell.execute("commit")
        error.assert_not_called()
        self.assertEqual(len(client.batches), 1)
        batch, commit = client.batches[0]
        self.assertTrue(commit)
        edits = batch["netgraph"]
        by_name = {edit["name"]: edit for edit in edits
                   if "peer_node" not in edit}
        self.assertEqual(by_name["br0"]["type"], "bridge")
        self.assertEqual(by_name["br0"]["bridge_loop_timeout"], 30)
        self.assertEqual(by_name["em0"]["managed"], False)
        connections = [edit for edit in edits if "peer_node" in edit]
        self.assertEqual(connections, [{
            "name": "br0", "hook": "link0", "peer_node": "em0",
            "peer_hook": "lower", "remove": False}])

    def test_shutdown_and_disconnect(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error"):
            shell.execute("netgraph disconnect br0 link0 em0 lower")
            shell.execute("netgraph node br0 shutdown")
            shell.execute("commit")
        batch, _ = client.batches[0]
        self.assertIn({"name": "br0", "hook": "link0",
                       "peer_node": "em0", "peer_hook": "lower",
                       "remove": True}, batch["netgraph"])
        self.assertIn({"name": "br0", "remove": True}, batch["netgraph"])

    def test_set_delete_path_forms(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error"):
            shell.execute("set netgraph node vlan0 type vlan")
            shell.execute("set netgraph node vlan0 vlan filter 20 v20 5 0")
            shell.execute("set netgraph node vlan0 vlan encap-from-filter true")
            shell.execute("delete netgraph node old0")
            shell.execute("commit")
        batch, _ = client.batches[0]
        edits = {edit["name"]: edit for edit in batch["netgraph"]}
        self.assertEqual(edits["vlan0"]["vlan_filters"], [{
            "vid": 20, "hook": "v20", "pcp": 5, "cfi": 0,
            "remove": False}])
        self.assertEqual(edits["vlan0"]["vlan_encap_from_filter"], True)
        self.assertEqual(edits["old0"], {"name": "old0", "remove": True})

    def test_pppoe_session_and_bpf_program(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error"):
            shell.execute("netgraph node pppoe0 type pppoe")
            shell.execute(
                "netgraph node pppoe0 pppoe session sess0 client isp")
            shell.execute("netgraph node bpf0 type bpf")
            shell.execute(
                "netgraph node bpf0 bpf program in out - 6,0,0,0")
            shell.execute("commit")
        batch, _ = client.batches[0]
        edits = {edit["name"]: edit for edit in batch["netgraph"]}
        self.assertEqual(edits["pppoe0"]["pppoe_sessions"], [{
            "hook": "sess0", "role": "client", "service_name": "isp",
            "remove": False}])
        program = edits["bpf0"]["bpf_programs"][0]
        self.assertEqual(program["match_hook"], "out")
        self.assertIsNone(program["not_match_hook"])
        self.assertEqual(program["instructions"], [{
            "index": 0, "code": 6, "jt": 0, "jf": 0, "k": 0}])

    def test_validation(self):
        bad = [
            ConfigOperation(("netgraph", "node", "bad.name", "type"),
                            "bridge"),
            ConfigOperation(("netgraph", "node", "br0", "managed"), "yes"),
            ConfigOperation(("netgraph", "node", "br0", "bridge",
                             "loop-timeout"), "soon"),
            ConfigOperation(("netgraph", "node", "pppoe0", "pppoe",
                             "mode"), "weird"),
            ConfigOperation(("netgraph", "node", "o0", "one2many",
                             "transmit-algorithm"), "lacp"),
            ConfigOperation(("netgraph", "connection", "br0", "link0",
                             "em0", "lower"), "maybe"),
            ConfigOperation(("netgraph", "node", "v0", "vlan", "filter",
                             "5000", "v20"), "- -"),
        ]
        for operation in bad:
            self.assertIsNotNone(validate_operation(operation), operation)
        good = ConfigOperation(
            ("netgraph", "node", "ks0", "ksocket", "bind-port"), "51820")
        self.assertIsNone(validate_operation(good))


    def test_ppp_session_and_typed_leaf_edits(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("netgraph node ppp0 type ppp")
            shell.execute("netgraph node ppp0 ppp session role client")
            shell.execute(
                "netgraph node ppp0 ppp session auth protocol chap")
            shell.execute(
                "netgraph node ppp0 ppp session auth "
                "password-keystore-ref ppp-secret")
            shell.execute("netgraph node ppp0 ppp session lcp mru 1492")
            shell.execute(
                "netgraph node ppp0 ppp session ipcp request-dns true")
            shell.execute(
                "netgraph node ppp0 ppp session ccp protocol deflate")
            shell.execute(
                "netgraph node ppp0 ppp session multilink enabled true")
            shell.execute("netgraph node pipe0 type pipe")
            shell.execute("netgraph node pipe0 pipe bandwidth 1000000")
            shell.execute(
                "netgraph node pipe0 pipe downstream duplicate 5")
            shell.execute("netgraph node atm0 type atm managed false")
            shell.execute("netgraph node atm0 atm cpcs vcc0 vci 35")
            shell.execute("netgraph node atm0 atm cpcs vcc0 aal aal5")
            shell.execute("netgraph node atm0 atm cpcs vcc0 flags pvc")
            shell.execute("netgraph node mss0 type tcpmss")
            shell.execute("netgraph node mss0 tcpmss hook in out-hook out")
            shell.execute("netgraph node mss0 tcpmss hook in max-mss 1452")
            shell.execute("netgraph node l2tp0 type l2tp")
            shell.execute(
                "netgraph node l2tp0 l2tp initial-sequence ns 10")
            shell.execute("commit")
        error.assert_not_called()
        batch, _ = client.batches[0]
        edits = {edit["name"]: edit for edit in batch["netgraph"]}
        self.assertEqual(edits["ppp0"]["leaf_edits"], {
            "ppp/session/role": "client",
            "ppp/session/auth/protocol": "chap",
            "ppp/session/auth/password-keystore-ref": "ppp-secret",
            "ppp/session/lcp/mru": "1492",
            "ppp/session/ipcp/request-dns": "true",
            "ppp/session/ccp/protocol": "deflate",
            "ppp/session/multilink/enabled": "true",
        })
        self.assertEqual(edits["pipe0"]["leaf_edits"], {
            "pipe/bandwidth": "1000000",
            "pipe/downstream/duplicate": "5",
        })
        self.assertEqual(edits["atm0"]["leaf_edits"], {
            "atm/cpcs[hook='vcc0']/vci": "35",
            "atm/cpcs[hook='vcc0']/aal": "aal5",
            "atm/cpcs[hook='vcc0']/flags": "pvc",
        })
        self.assertEqual(edits["mss0"]["leaf_edits"], {
            "tcpmss/hook[in-hook='in']/out-hook": "out",
            "tcpmss/hook[in-hook='in']/max-mss": "1452",
        })
        self.assertEqual(edits["l2tp0"]["leaf_edits"], {
            "l2tp/initial-sequence/ns": "10",
        })

    def test_ppp_session_delete_and_validation(self):
        client = FakeClient()
        shell = config_shell(client)
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error"):
            shell.execute("delete netgraph node ppp0 ppp session")
            shell.execute(
                "delete netgraph node ppp0 ppp session auth protocol")
            shell.execute("delete netgraph node atm0 atm cpcs vcc0")
            shell.execute("commit")
        batch, _ = client.batches[0]
        edits = {edit["name"]: edit for edit in batch["netgraph"]}
        self.assertIn("ppp/session", edits["ppp0"]["remove_fields"])
        self.assertIn("ppp/session/auth/protocol",
                      edits["ppp0"]["remove_fields"])
        self.assertIn("atm/cpcs[hook='vcc0']",
                      edits["atm0"]["remove_fields"])

        bad = [
            ConfigOperation(("netgraph", "node", "ppp0", "ppp",
                             "session", "role"), "middle"),
            ConfigOperation(("netgraph", "node", "ppp0", "ppp",
                             "session", "daemon-socket"), "relative.sock"),
            ConfigOperation(("netgraph", "node", "ppp0", "ppp",
                             "session", "auth", "protocol"), "mschap"),
            ConfigOperation(("netgraph", "node", "atm0", "atm",
                             "cpcs", "vcc0", "aal"), "aal2"),
            ConfigOperation(("netgraph", "node", "pipe0", "pipe",
                             "downstream", "duplicate"), "soon"),
        ]
        for operation in bad:
            self.assertIsNotNone(validate_operation(operation), operation)
        # The secret value is never echoed in a validation error.
        secret = ConfigOperation(
            ("netgraph", "node", "ppp0", "ppp", "session", "auth",
             "password"), "hunter2")
        self.assertIsNone(validate_operation(secret))


class NetgraphShowTest(unittest.TestCase):
    def test_show_tables(self):
        shell = config_shell()
        tables = []
        with mock.patch("shrike.shell.output.print_table",
                        lambda title, columns, rows: tables.append(
                            (title, rows))), \
                mock.patch("shrike.shell.output.print_line"):
            shell.execute("show netgraph")
            shell.execute("show netgraph hooks")
            shell.execute("show netgraph types")
        titles = [title for title, _ in tables]
        # No PPP session in the fake state: no session table.
        self.assertNotIn("PPP sessions", titles)
        self.assertIn("Netgraph nodes", titles)
        self.assertIn("Netgraph topology", titles)
        self.assertIn("Netgraph node types", titles)
        nodes = dict(tables)["Netgraph nodes"]
        self.assertTrue(any(row[0] == "br0" for row in nodes))
        self.assertTrue(any(row[0] == "(unnamed)" for row in nodes))
        self.assertTrue(any(row[0] == "gone0" for row in nodes))
        topology = dict(tables)["Netgraph topology"]
        # The edge appears once, not once from each end.
        self.assertEqual(len(topology), 1)

    def test_show_ppp_session(self):
        client = FakeClient()
        state = client.netgraph_state()
        state["configured"].append({
            "name": "ppp0", "type": "ppp", "managed": True,
            "manage_hooks": None, "description": "", "interface": "ng0",
            "present": True, "id": 21, "hook_count": 3,
            "ppp_daemon_reachable": True, "ppp_session_phase": "open",
            "ppp_session_error": "", "ppp_local_address": "192.0.2.2",
            "ppp_peer_address": "192.0.2.1",
            "ppp_primary_dns": "192.0.2.53", "ppp_compression": "",
            "ppp_multilink_bundle": "", "ppp_links_up": 1})
        client.netgraph_state = lambda: state
        shell = config_shell(client)
        tables = []
        with mock.patch("shrike.shell.output.print_table",
                        lambda title, columns, rows: tables.append(
                            (title, rows))), \
                mock.patch("shrike.shell.output.print_line"):
            shell.execute("show netgraph")
        sessions = dict(tables)["PPP sessions"]
        self.assertEqual(sessions[0][0], "ppp0")
        self.assertEqual(sessions[0][1], "open")
        self.assertEqual(sessions[0][3], "192.0.2.2")

    def test_show_unavailable(self):
        client = FakeClient()
        client.netgraph_state = lambda: {
            "available": False, "error": "Protocol not supported",
            "configured": [], "connections": [], "nodes": [], "types": []}
        shell = config_shell(client)
        lines = []
        with mock.patch("shrike.shell.output.print_line", lines.append):
            shell.execute("show netgraph")
        self.assertTrue(any("unavailable" in line for line in lines))


if __name__ == "__main__":
    unittest.main()
