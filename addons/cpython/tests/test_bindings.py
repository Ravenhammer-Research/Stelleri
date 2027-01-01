"""CPython bindings tests. Skipped when the stelleri module is not built.

Wire into CTest with the built module on PYTHONPATH, e.g.
  PYTHONPATH=build/addons/cpython python3 -m unittest discover \
      -s addons/cpython/tests -p 'test_*.py'
"""

import unittest

try:
    import stelleri
except ImportError:
    stelleri = None


@unittest.skipIf(stelleri is None, "stelleri CPython bindings not built")
class BindingsTest(unittest.TestCase):
    def test_surface(self):
        for name in ("looks_like_stelleri", "parse_host_port", "Instance",
                     "Interface", "Route", "NetworkInstance", "Neighbor",
                     "Acl", "LldpState", "LldpNeighbor", "ConfigEntry",
                     "SystemConfig", "SystemState", "SystemNtpServer",
                     "SystemDnsServer",
                     "SubscriptionEstablished", "SubscriptionInfo",
                     "Notification", "NotificationChange", "NetconfSession",
                     "NetgraphState", "NetgraphNodeState",
                     "NetgraphHookState", "NetgraphTypeState",
                     "NetgraphConfiguredNode", "NetgraphConnection",
                     "VnetJail", "VnetAssignedInterface", "EpairPair"):
            self.assertTrue(hasattr(stelleri, name), name)
        for method in ("connect_unix", "connect_sctp_dtls", "interfaces",
                       "routes", "network_instances", "neighbors", "acls",
                       "lldp_state", "lldp_neighbors",
                       "advertise_instance", "running_config",
                       "system_config", "system_state", "apply_edit_batch",
                       "apply_interface_edit", "apply_lldp_edit",
                       "apply_neighbor_edit", "apply_address_edit",
                       "apply_static_route_edit",
                       "apply_network_instance_edit", "apply_acl_edit",
                       "establish_subscription", "modify_subscription",
                       "delete_subscription", "resync_subscription",
                       "subscriptions", "poll_notification", "discard",
                       "get", "get_config", "get_data", "datastore_config",
                       "apply_leaf_edits", "edit_config", "edit_data",
                       "apply_system_edit", "apply_nacm_edit", "apply_ipfw_edit",
                       "apply_acl_attachment_edit", "netgraph_state",
                       "apply_netgraph_edit", "vnet_jails", "epair_pairs",
                       "apply_vnet_jail_edit", "apply_epair_pair_edit",
                       "copy_config",
                       "delete_config", "lock", "unlock", "commit",
                       "cancel_commit", "validate", "kill_session",
                       "close_session", "get_schema", "schema_modules",
                       "schema_tree", "set_current_datetime",
                       "system_restart", "system_shutdown",
                       "kill_subscription"):
            self.assertTrue(hasattr(stelleri.NetconfSession, method), method)
        # Deleted with the XML-string policy and plain SCTP.
        self.assertFalse(hasattr(stelleri.NetconfSession, "running_config_xml"))
        self.assertFalse(hasattr(stelleri.NetconfSession, "connect_sctp"))
        # LLDP instance discovery is the exception to the NETCONF-only
        # client rule: a module-level entry point that queries the
        # local lldpd. Advertising stays a NETCONF session operation;
        # there is no module-level advertise/kernel entry point.
        self.assertTrue(hasattr(stelleri, "discover_instances"))
        self.assertFalse(hasattr(stelleri, "advertise_instance"))
        self.assertFalse(hasattr(stelleri.NetconfSession, "discover_instances"))

    def test_looks_like_stelleri(self):
        self.assertTrue(stelleri.looks_like_stelleri("", "Stelleri instance"))
        self.assertFalse(stelleri.looks_like_stelleri("host", "FreeBSD"))

    def test_parse_host_port(self):
        self.assertEqual(stelleri.parse_host_port("router:6513"), ("router", 6513))
        self.assertEqual(stelleri.parse_host_port("[2001:db8::1]:6513"),
                         ("2001:db8::1", 6513))
        for bad in ("router", "router:0", "router:6513x", "2001:db8::1:6513"):
            with self.assertRaises(RuntimeError):
                stelleri.parse_host_port(bad)

    def test_clone_types_surface(self):
        self.assertTrue(hasattr(stelleri, "interface_clone_types"))
        self.assertTrue(hasattr(stelleri, "clone_type_identity"))

    def test_system_defaults(self):
        config = stelleri.SystemConfig()
        self.assertEqual(config.hostname, "")
        self.assertEqual(config.ntp_servers, [])
        self.assertIsNone(config.ntp_enabled)
        state = stelleri.SystemState()
        self.assertFalse(state.available)
        self.assertEqual(state.os_name, "")

    def test_route_and_instance_defaults(self):
        route = stelleri.Route()
        self.assertEqual(route.destination_prefix, "")
        self.assertEqual(route.next_hops, [])
        instance = stelleri.NetworkInstance()
        self.assertEqual(instance.root_type, "")
        self.assertIsNone(instance.firewall_set)

    def test_vnet_defaults(self):
        jail = stelleri.VnetJail()
        self.assertEqual(jail.name, "")
        self.assertTrue(jail.enabled)
        self.assertFalse(jail.present)
        self.assertIsNone(jail.jid)
        self.assertEqual(jail.interfaces, [])
        self.assertEqual(jail.assigned, [])
        pair = stelleri.EpairPair()
        self.assertEqual(pair.name, "")
        self.assertEqual(pair.b_jail, "")

    def test_connect_unix_missing_socket_raises(self):
        with self.assertRaises(RuntimeError):
            stelleri.NetconfSession.connect_unix("/nonexistent/stelleri.sock", "")

    def test_dtls_without_certificates_raises(self):
        # Plain SCTP does not exist: no certificate material, no connect.
        with self.assertRaises(RuntimeError) as caught:
            stelleri.NetconfSession.connect_sctp_dtls(
                "router.example", 6513, "", "", "")
        self.assertIn("plain SCTP", str(caught.exception))
