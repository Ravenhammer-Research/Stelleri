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
        instance.root_type = "fib-root"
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
        self.assertEqual(instance["root_type"], "fib-root")
        self.assertEqual(instance["firewall_set"], 7)

    def test_subscription_wrappers(self):
        session = FakeSession()
        client = client_with_session(session)
        established = client.establish_subscription(
            datastore="operational", trigger="periodic", period_centiseconds=1000)
        self.assertEqual(established["id"], 42)
        client.modify_subscription(42, datastore="operational", trigger="on-change")
        client.delete_subscription(42)
        notification = client.poll_notification(0)
        self.assertEqual(notification["name"], "push-update")
        self.assertEqual(notification["subscription_id"], 42)
        self.assertEqual([call[0] for call in session.calls],
                         ["establish", "modify", "delete"])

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
        client = client_with_session(FakeSession())
        calls = []
        client._bindings = mock.Mock()
        client._bindings.advertise_instance = lambda *args: calls.append(args)
        client.advertise_instance("lab1")
        self.assertEqual(calls[0][0], "lab1")
        self.assertIn("Stelleri", calls[0][1])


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
