"""Unit tests for the shrike client wrapper (fake bindings, no server)."""

import os
import unittest
from unittest import mock

from shrike.client import ClientError, StelleriClient


class FakeEntry:
    def __init__(self, path, value):
        self.path = path
        self.value = value


class FakeSession:
    def __init__(self):
        self.calls = []
        self.discarded = 0

    def discard(self):
        self.discarded += 1

    def routes(self):
        route = mock.Mock()
        route.fib = 10
        route.family = "ipv4"
        route.destination = "203.0.113.0"
        route.prefix_length = 24
        route.destination_prefix = "203.0.113.0/24"
        route.gateway = "192.0.2.1"
        route.interface = "em0"
        route.flags = 3
        route.network_instance = "red"
        route.rib = "ipv4-red"
        route.address_family = "ietf-ipv4-unicast-routing:ipv4-unicast"
        route.source_protocol = "ietf-routing:static"
        route.route_preference = None
        route.special_next_hop = ""
        route.next_hops = ["192.0.2.1"]
        return [route]

    def network_instances(self):
        instance = mock.Mock()
        instance.name = "red"
        instance.fib = 10
        instance.enabled = True
        instance.description = ""
        instance.root_type = "vrf-root"
        instance.firewall_set = 7
        return [instance]

    def establish_subscription(self, **kwargs):
        self.calls.append(("establish", kwargs))
        established = mock.Mock()
        established.id = 42
        established.replay_start_time_revision = ""
        return established

    def modify_subscription(self, subscription_id, **kwargs):
        self.calls.append(("modify", subscription_id, kwargs))

    def delete_subscription(self, subscription_id):
        self.calls.append(("delete", subscription_id))

    def poll_notification(self, timeout_ms):
        notification = mock.Mock()
        notification.module = "ietf-yang-push"
        notification.name = "push-update"
        notification.event_time = "2026-12-27T00:00:00Z"
        notification.subscription_id = 42
        notification.reason = ""
        notification.incomplete_update = False
        notification.entries = [FakeEntry("/ietf-routing:routing/ribs", "")]
        notification.changes = []
        return notification

    def system_config(self):
        config = mock.Mock()
        config.contact = ""
        config.hostname = "lab1"
        config.location = ""
        config.timezone_name = "America/Los_Angeles"
        config.timezone_utc_offset = None
        config.ntp_enabled = True
        server = mock.Mock()
        server.name = "192.0.2.10"
        server.address = "192.0.2.10"
        server.association_type = "server"
        server.iburst = True
        server.prefer = True
        config.ntp_servers = [server]
        config.dns_search = ["example.org"]
        dns = mock.Mock()
        dns.name = "192.0.2.53"
        dns.address = "192.0.2.53"
        config.dns_servers = [dns]
        config.dns_timeout = 5
        config.dns_attempts = 2
        config.gps_devices = []
        config.entries = [("/ietf-system:system/hostname", "lab1")]
        return config

    def system_state(self):
        state = mock.Mock()
        state.available = True
        state.os_name = "FreeBSD"
        state.os_release = "16.0-CURRENT"
        state.os_version = ""
        state.machine = "amd64"
        state.current_datetime = "2026-12-27T00:00:00Z"
        state.boot_datetime = "2026-12-26T00:00:00Z"
        state.entries = []
        return state

    def advertise_instance(self, *args):
        self.calls.append(("advertise_instance", args))

    def lldp_state(self):
        state = mock.Mock()
        state.available = True
        state.enabled = True
        state.hello_timer = 30
        state.ttl = 120
        state.system_name = "lab1"
        state.system_description = "Stelleri instance lab1"
        state.interfaces = []
        return state

    def interfaces(self):
        interface = mock.Mock()
        interface.name = "em0"
        interface.addresses = ["192.0.2.1/24"]
        for attr in ("media_supported", "capabilities_enabled",
                     "capabilities_supported", "member_interfaces",
                     "media_options", "capabilities", "entries"):
            setattr(interface, attr, [])
        return [interface]

    def apply_interface_edit(self, *args):
        self.calls.append(("interface", args))
        raise RuntimeError("rejected")


def client_with_session(session):
    client = StelleriClient.__new__(StelleriClient)
    client.host = None
    client.socket = "/nonexistent.sock"
    client.yang_dir = "/nonexistent"
    client._session_cache = session
    client._bindings = object()
    return client


class WrapperTest(unittest.TestCase):
    def test_routes_and_instances_structured(self):
        client = client_with_session(FakeSession())
        route = client.routes()[0]
        self.assertEqual(route["destination_prefix"], "203.0.113.0/24")
        self.assertEqual(route["network_instance"], "red")
        self.assertEqual(route["flags"], 3)
        instance = client.network_instances()[0]
        self.assertEqual(instance["root_type"], "vrf-root")
        self.assertEqual(instance["firewall_set"], 7)

    def test_subscription_wrappers(self):
        session = FakeSession()
        client = client_with_session(session)
        established = client.establish_subscription(
            datastore="operational", trigger="periodic", period_centiseconds=1000,
            datastore_subtree_filter=[("/ietf-routing:routing", None)])
        self.assertEqual(session.calls[-1][1]["datastore_subtree_filter"],
                         [("/ietf-routing:routing", None)])
        self.assertEqual(established["id"], 42)
        client.modify_subscription(42, datastore="operational", trigger="on-change")
        client.delete_subscription(42)
        notification = client.poll_notification(0)
        self.assertEqual(notification["name"], "push-update")
        self.assertEqual(notification["subscription_id"], 42)
        self.assertEqual([call[0] for call in session.calls],
                         ["establish", "modify", "delete"])

    def test_system_config_and_state_structured(self):
        client = client_with_session(FakeSession())
        config = client.system_config()
        self.assertEqual(config["hostname"], "lab1")
        self.assertEqual(config["timezone_name"], "America/Los_Angeles")
        self.assertEqual(config["ntp_servers"][0]["address"], "192.0.2.10")
        self.assertTrue(config["ntp_servers"][0]["prefer"])
        self.assertEqual(config["dns_servers"][0]["address"], "192.0.2.53")
        state = client.system_state()
        self.assertTrue(state["available"])
        self.assertEqual(state["os_name"], "FreeBSD")
        self.assertEqual(state["machine"], "amd64")

    def test_failed_edit_discards_candidate(self):
        session = FakeSession()
        client = client_with_session(session)
        with self.assertRaises(ClientError):
            client.apply_interface_edit("igb0", description="uplink")
        self.assertEqual(session.discarded, 1)

    def test_discard_without_session_is_noop(self):
        client = client_with_session(FakeSession())
        client._session_cache = None
        client.discard()  # must not try to connect

    def test_advertise_instance(self):
        # Advertising goes through the NETCONF session, never a
        # module-level (lldpd/kernel) binding.
        session = FakeSession()
        client = client_with_session(session)
        client.advertise_instance("lab1")
        self.assertEqual(session.calls[-1][0], "advertise_instance")
        self.assertEqual(session.calls[-1][1][0], "lab1")
        self.assertIn("Stelleri", session.calls[-1][1][1])

    def test_discover_instances_over_lldp(self):
        # Discovery is the exception to the NETCONF-only client rule:
        # it goes through the module-level LLDP binding (local lldpd),
        # not the NETCONF session. Only the synthesized local instance
        # is read over NETCONF.
        session = FakeSession()
        client = client_with_session(session)
        peer = mock.Mock()
        peer.name = "lab2"
        peer.management_addresses = ["192.0.2.2"]
        client._bindings = mock.Mock()
        client._bindings.discover_instances.return_value = [peer]
        instances = client.discover()
        client._bindings.discover_instances.assert_called_once_with()
        self.assertNotIn(("discover_instances", ()), session.calls)
        self.assertTrue(instances[0].local)
        self.assertEqual(instances[0].name, "lab1")
        self.assertEqual(instances[0].management_addresses, ["192.0.2.1"])
        self.assertEqual(instances[1].name, "lab2")


class TransportSelectionTest(unittest.TestCase):
    def make_client(self):
        client = StelleriClient.__new__(StelleriClient)
        client.host = None
        client.socket = "/nonexistent.sock"
        client.yang_dir = "/yang"
        client._session_cache = None
        client._bindings = mock.Mock()
        return client

    def test_plain_sctp_env_rejected(self):
        client = self.make_client()
        with mock.patch.dict(os.environ, {"STELLERI_SCTP": "host:6513"}, clear=True):
            with self.assertRaises(ClientError) as caught:
                client._session()
        self.assertIn("plain SCTP", str(caught.exception))

    def test_dtls_requires_certificate_material(self):
        client = self.make_client()
        with mock.patch.dict(os.environ,
                             {"STELLERI_SCTP_DTLS": "host:6513"}, clear=True):
            with self.assertRaises(ClientError) as caught:
                client._session()
        self.assertIn("STELLERI_DTLS_CERT", str(caught.exception))

    def test_dtls_bad_target_rejected(self):
        client = self.make_client()
        env = {"STELLERI_SCTP_DTLS": "host:notaport",
               "STELLERI_DTLS_CERT": "c", "STELLERI_DTLS_KEY": "k",
               "STELLERI_DTLS_CA": "ca"}
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(ClientError):
                client._session()

    def test_dtls_connect_arguments(self):
        client = self.make_client()
        env = {"STELLERI_SCTP_DTLS": "[2001:db8::1]:6513",
               "STELLERI_DTLS_CERT": "cert.pem", "STELLERI_DTLS_KEY": "key.pem",
               "STELLERI_DTLS_CA": "ca.pem", "STELLERI_USERNAME": "paige"}
        with mock.patch.dict(os.environ, env, clear=True):
            client._session()
        args = client._bindings.NetconfSession.connect_sctp_dtls.call_args[0]
        self.assertEqual(args[:5], ("2001:db8::1", 6513, "cert.pem", "key.pem", "ca.pem"))
        self.assertEqual(args[6], "paige")

    def test_session_info_dtls_reports_certificate_user(self):
        client = self.make_client()
        env = {"STELLERI_SCTP_DTLS": "127.0.0.1:16830",
               "STELLERI_USERNAME": "sctptest",
               "STELLERI_PASSWORD": "secret"}
        with mock.patch.dict(os.environ, env, clear=True):
            info = client.session_info()
        self.assertEqual(info["user"], "sctptest")
        self.assertIn("DTLS-over-SCTP", info["transport"])
        self.assertIn("PAM password", info["authentication"])

    def test_session_info_unix_reports_peer_credentials(self):
        client = self.make_client()
        with mock.patch.dict(os.environ, {}, clear=True):
            info = client.session_info()
        self.assertIn("UNIX socket", info["transport"])
        self.assertIn("peer credentials", info["authentication"])


class FullWrapperTest(unittest.TestCase):
    def test_generic_and_ops_wrappers(self):
        session = FakeSession()
        calls = []

        def record(name):
            def method(*args, **kwargs):
                calls.append((name, args, kwargs))
                if name in ("get", "get_config", "get_data",
                            "datastore_config"):
                    return [FakeEntry("/ietf-system:system/hostname", "lab1")]
                if name == "get_schema":
                    return "module ietf-system {}"
                return None
            return method

        for name in ("get", "get_config", "get_data", "datastore_config",
                     "apply_leaf_edits", "edit_config", "edit_data",
                     "apply_edit_batch",
                     "apply_system_edit", "apply_nacm_edit",
                     "apply_ipfw_edit", "apply_acl_attachment_edit",
                     "copy_config", "delete_config", "lock", "unlock",
                     "commit", "cancel_commit", "validate", "kill_session",
                     "close_session", "get_schema", "set_current_datetime",
                     "system_restart", "system_shutdown",
                     "kill_subscription"):
            setattr(session, name, record(name))
        client = client_with_session(session)
        self.assertEqual(client.get_config("candidate"),
                         [("/ietf-system:system/hostname", "lab1")])
        self.assertEqual(client.get_data("operational",
                                         xpath_filter="/ietf-system:system"),
                         [("/ietf-system:system/hostname", "lab1")])
        client.apply_leaf_edits([("/ietf-system:system/hostname", "lab1")],
                                commit=False)
        client.apply_edit_batch(
            {"system": [{"hostname": "lab1"}],
             "interfaces": [{"name": "igb0", "description": "uplink"}]},
            commit=False)
        client.apply_system_edit(hostname="lab1")
        client.apply_nacm_edit(enable_nacm=True)
        client.apply_ipfw_edit(pipes=[{"pipe": 1, "bandwidth": 1000}])
        client.lock("candidate")
        client.commit(confirmed=True, confirm_timeout=60, persist="boot1")
        client.cancel_commit("boot1")
        client.validate("candidate")
        client.kill_session(9)
        self.assertIn("ietf-system", client.get_schema("ietf-system"))
        client.kill_subscription(7)
        client.close_session()
        self.assertIsNone(client._session_cache)
        names = [name for name, _, _ in calls]
        for expected in ("apply_leaf_edits", "apply_edit_batch",
                         "apply_system_edit",
                         "apply_nacm_edit", "apply_ipfw_edit", "lock",
                         "commit", "cancel_commit", "validate",
                         "kill_session", "kill_subscription",
                         "close_session"):
            self.assertIn(expected, names)
