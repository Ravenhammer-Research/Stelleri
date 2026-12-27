"""Keystore/truststore, ACL eth fields, wireless RPC commands.

Fake client only; secret values must be masked in every display
path (candidate render, record echo, show tables, flattened
entries) and land in the one atomic edit batch.
"""

import unittest
from unittest import mock

from shrike.shell import Shell, masked_entry_value


class FakeClient:
    name = "fake"

    def __init__(self):
        self.calls = []
        self.batch = None

    def apply_edit_batch(self, batch, commit=True):
        self.batch = batch
        self.calls.append(("apply_edit_batch", batch))

    def discard(self):
        self.calls.append(("discard", None))

    def keystore(self):
        return {
            "symmetric_keys": [{
                "name": "wifi",
                "key_format": "ietf-crypto-types:octet-string-key-format",
                "key_type": "cleartext",
                "encrypted_value_format": "",
                "encrypted_by_symmetric_key_ref": "",
                "encrypted_by_asymmetric_key_ref": "",
            }],
            "asymmetric_keys": [{
                "name": "host",
                "public_key_format":
                    "ietf-crypto-types:subject-public-key-info-format",
                "has_public_key": True,
                "private_key_format":
                    "ietf-crypto-types:one-asymmetric-key-format",
                "private_key_type": "cleartext",
                "encrypted_value_format": "",
                "encrypted_by_symmetric_key_ref": "",
                "encrypted_by_asymmetric_key_ref": "",
                "certificates": ["ee"],
            }],
        }

    def truststore(self):
        return {
            "certificates": [{
                "bag": "ca", "bag_description": "client CA",
                "name": "root", "has_cert_data": True,
            }],
            "public_keys": [],
        }

    def acls(self):
        return [{
            "name": "mix",
            "type": "ietf-access-control-list:mixed-eth-ipv4-acl-type",
            "ipfw_set": 20,
            "aces": ["web"],
            "ace_summaries": [
                "web ipv4 - - 192.0.2.2/32 accept eth - "
                "02:00:00:00:00:02 ipv4"],
            "ace_details": [{
                "name": "web", "family": "ipv4", "protocol": "",
                "source_network": "",
                "destination_network": "192.0.2.2/32",
                "forwarding": "accept",
                "eth_source_mac": "", "eth_source_mac_mask": "",
                "eth_destination_mac": "02:00:00:00:00:02",
                "eth_destination_mac_mask": "",
                "ethertype": "ipv4",
            }],
        }]

    def wireless_states(self):
        self.calls.append(("wireless_states", None))
        return [{"interface": "wlan0", "scan_results": [{
            "bssid": "aa:bb:cc:dd:ee:ff", "ssid": "Home",
            "channel": 36, "frequency": 5180, "signal_db": -42,
            "security": "WPA2_PERSONAL",
            "key_management": ["PSK"], "beacon_interval_ms": 100,
        }]}]

    def wireless_scan(self, interface):
        self.calls.append(("wireless_scan", interface))
        return [{
            "interface": interface, "bssid": "aa:bb:cc:dd:ee:ff",
            "ssid": "Home", "frequency": 5180, "channel": 36,
            "signal_db": -42, "security": "WPA2_PERSONAL",
        }]

    def wps_push_button(self, interface, bssid=None):
        self.calls.append(("wps_push_button", (interface, bssid)))

    def wps_pin(self, interface, bssid=None, pin=None):
        self.calls.append(("wps_pin", (interface, bssid, pin)))
        return pin or "12345670"

    def dpp_bootstrap_qr_code(self, interface, uri):
        self.calls.append(("dpp_bootstrap_qr_code", (interface, uri)))


def config_shell(client=None):
    shell = Shell(client=client or FakeClient())
    shell.mode = "config"
    return shell


class KeystoreTruststoreConfigTest(unittest.TestCase):
    def test_set_forms_commit_in_one_batch_and_mask(self):
        client = FakeClient()
        shell = config_shell(client)
        lines = []
        with mock.patch("shrike.shell.output.print_line", lines.append):
            shell.execute(
                "set keystore symmetric-key wifi key-format "
                "octet-string-key-format")
            shell.execute(
                "set keystore symmetric-key wifi cleartext-key c2VjcmV0")
            shell.execute(
                "set keystore asymmetric-key host private-key-format "
                "one-asymmetric-key-format")
            shell.execute(
                "set keystore asymmetric-key host cleartext-private-key "
                "cHJpdg==")
            shell.execute(
                "set keystore asymmetric-key host certificate ee "
                "cert-data Y2VydA==")
            shell.execute(
                "set truststore certificate-bag ca description client CA")
            shell.execute(
                "set truststore certificate-bag ca certificate root "
                "cert-data Y2VydA==")
            shell.execute("show candidate-config")
            shell.execute("commit")
        # Secrets never echoed in record/candidate display.
        self.assertFalse(any("c2VjcmV0" in line for line in lines))
        self.assertFalse(any("cHJpdg==" in line for line in lines))
        self.assertFalse(any("Y2VydA==" in line for line in lines))
        self.assertTrue(any("********" in line for line in lines))
        batch = client.batch
        self.assertEqual(batch["symmetric_keys"], [{
            "name": "wifi",
            "key_format": "octet-string-key-format",
            "cleartext_key": "c2VjcmV0",
        }])
        self.assertEqual(batch["asymmetric_keys"][0]["certificates"],
                         [{"name": "ee", "cert_data": "Y2VydA=="}])
        self.assertIn({"bag": "ca", "name": "",
                       "bag_description": "client CA"},
                      batch["truststore_certificates"])
        self.assertIn({"bag": "ca", "name": "root",
                       "cert_data": "Y2VydA=="},
                      batch["truststore_certificates"])
        self.assertEqual(shell.session.operations, [])

    def test_delete_forms(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("delete keystore symmetric-key wifi")
        shell.execute("delete truststore certificate-bag ca")
        shell.execute(
            "delete truststore public-key-bag keys public-key k1")
        shell.execute("commit")
        self.assertEqual(client.batch["symmetric_keys"],
                         [{"name": "wifi", "remove": True}])
        self.assertEqual(client.batch["truststore_certificates"],
                         [{"bag": "ca", "remove_bag": True}])
        self.assertEqual(client.batch["truststore_public_keys"],
                         [{"bag": "keys", "name": "k1", "remove": True}])

    def test_hierarchical_forms(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute(
            "keystore symmetric-key wifi cleartext-key c2VjcmV0")
        shell.execute("commit")
        self.assertEqual(client.batch["symmetric_keys"][0]["cleartext_key"],
                         "c2VjcmV0")

    def test_show_keystore_truststore_masked_tables(self):
        shell = Shell(client=FakeClient())
        shell.mode = "enable"
        tables = []
        with mock.patch(
                "shrike.shell.output.print_table",
                lambda title, cols, rows: tables.append((title, cols, rows))), \
                mock.patch("shrike.shell.output.print_line"):
            shell.execute("show keystore")
            shell.execute("show truststore")
        titles = [title for title, _cols, _rows in tables]
        self.assertIn("Keystore symmetric keys", titles)
        self.assertIn("Keystore asymmetric keys", titles)
        self.assertIn("Truststore certificates", titles)
        flat = str(tables)
        self.assertIn("********", flat)
        self.assertNotIn("c2VjcmV0", flat)

    def test_masked_entry_value(self):
        self.assertEqual(
            masked_entry_value(
                "/ietf-keystore:keystore/symmetric-keys"
                "/symmetric-key[name='wifi']/cleartext-symmetric-key",
                "c2VjcmV0"),
            "********")
        self.assertEqual(
            masked_entry_value("/ietf-system:system/hostname", "lab1"),
            "lab1")


class AclEthTest(unittest.TestCase):
    def test_eth_and_mixed_ace_commit(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute("set firewall acl mix type mixed-eth-ipv4-acl-type")
        shell.execute("set firewall acl mix ipfw-set 20")
        shell.execute("set firewall acl mix ace web family ipv4")
        shell.execute(
            "set firewall acl mix ace web destination 192.0.2.2/32")
        shell.execute(
            "set firewall acl mix ace web eth-destination-mac "
            "02:00:00:00:00:02")
        shell.execute("set firewall acl mix ace web ethertype ipv4")
        shell.execute("set firewall acl mix ace web forwarding accept")
        shell.execute("set firewall acl mix ace arp family eth")
        shell.execute(
            "set firewall acl mix ace arp eth-source-mac "
            "02:00:00:00:00:01")
        shell.execute(
            "set firewall acl mix ace arp eth-source-mac-mask "
            "ff:ff:ff:00:00:00")
        shell.execute("set firewall acl mix ace arp ethertype arp")
        shell.execute("set firewall acl mix ace arp forwarding drop")
        shell.execute("commit")
        acl = client.batch["acls"][0]
        self.assertEqual(acl["acl_type"], "mixed-eth-ipv4-acl-type")
        details = {d["name"]: d for d in acl["ace_details"]}
        self.assertEqual(details["web"]["eth_destination_mac"],
                         "02:00:00:00:00:02")
        self.assertEqual(details["web"]["ethertype"], "ipv4")
        self.assertEqual(details["arp"]["eth_source_mac"],
                         "02:00:00:00:00:01")
        self.assertEqual(details["arp"]["eth_source_mac_mask"],
                         "ff:ff:ff:00:00:00")
        families = {ace[0]: ace[1] for ace in acl["aces"]}
        self.assertEqual(families, {"web": "ipv4", "arp": "eth"})

    def test_bad_mac_and_ethertype_rejected_at_record(self):
        shell = config_shell()
        errors = []
        with mock.patch("shrike.shell.output.print_error", errors.append):
            shell.execute(
                "set firewall acl l2 ace a eth-source-mac not-a-mac")
            shell.execute(
                "set firewall acl l2 ace a ethertype 'ARP!'")
        self.assertEqual(len(errors), 2)
        self.assertEqual(shell.session.operations, [])

    def test_show_acls_eth_column(self):
        shell = Shell(client=FakeClient())
        shell.mode = "enable"
        tables = []
        with mock.patch(
                "shrike.shell.output.print_table",
                lambda title, cols, rows: tables.append((title, cols, rows))), \
                mock.patch("shrike.shell.output.print_line"):
            shell.execute("show access-lists")
        _title, cols, rows = tables[0]
        self.assertIn("eth (src -> dst type)", cols)
        self.assertIn("02:00:00:00:00:02", rows[0][-1])


class WirelessRpcTest(unittest.TestCase):
    def test_scan_wps_dpp_commands(self):
        client = FakeClient()
        shell = Shell(client=client)
        shell.mode = "enable"
        lines = []
        with mock.patch("shrike.shell.output.print_line", lines.append), \
                mock.patch("shrike.shell.output.print_table"):
            shell.execute("show wifi ap-scan wlan0")
            shell.execute("wireless wps-push-button wlan0")
            shell.execute(
                "wireless wps-push-button wlan0 aa:bb:cc:dd:ee:ff")
            shell.execute("wireless wps-pin wlan0")
            shell.execute("wireless wps-pin wlan0 87654321")
            shell.execute(
                "wireless wps-pin wlan0 aa:bb:cc:dd:ee:ff")
            shell.execute(
                "wireless dpp-bootstrap wlan0 DPP:C:81/1;K:abc;;")
        self.assertIn(("wireless_scan", "wlan0"), client.calls)
        self.assertIn(("wps_push_button", ("wlan0", None)), client.calls)
        self.assertIn(("wps_push_button",
                       ("wlan0", "aa:bb:cc:dd:ee:ff")), client.calls)
        self.assertIn(("wps_pin", ("wlan0", None, None)), client.calls)
        self.assertIn(("wps_pin", ("wlan0", None, "87654321")),
                      client.calls)
        self.assertIn(("wps_pin",
                       ("wlan0", "aa:bb:cc:dd:ee:ff", None)), client.calls)
        self.assertIn(("dpp_bootstrap_qr_code",
                       ("wlan0", "DPP:C:81/1;K:abc;;")), client.calls)
        self.assertTrue(any("12345670" in line for line in lines))

    def test_ap_scan_show_enables_brief_scan(self):
        # Paige's UX: `show wifi ap-scan` enables scanning briefly
        # and displays the AP table; there is no raw RPC-shaped
        # scan command. Bare cached show forms never scan.
        client = FakeClient()
        shell = Shell(client=client)
        shell.mode = "enable"
        tables = []
        errors = []
        with mock.patch(
                "shrike.shell.output.print_table",
                lambda title, cols, rows: tables.append((title, cols, rows))), \
                mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error",
                           errors.append):
            for command in ("show wlan ap", "show wlan access-points",
                            "show wireless ap", "show wlan scan",
                            "show wireless scan"):
                shell.execute(command)
            self.assertNotIn(("wireless_scan", "wlan0"), client.calls)
            self.assertEqual(
                client.calls.count(("wireless_states", None)), 5)
            # Cached table carries the beacon-interval-ms state leaf.
            self.assertIn("beacon", tables[0][1])
            self.assertIn("100 ms", tables[0][2][0])
            # No interface: scan every reported wireless interface.
            shell.execute("show wifi ap-scan")
            shell.execute("show wifi ap-scan wlan0")
            shell.execute("show wlan ap-scan wlan0")
            # Raw RPC-shaped scan commands do not exist.
            shell.execute("wireless scan wlan0")
            shell.execute("wlan scan wlan0")
            shell.execute("show wlan ap scan wlan0")
            shell.execute("show wlan bogus")
        self.assertEqual(
            client.calls.count(("wireless_scan", "wlan0")), 3)
        self.assertTrue(any(
            title == "Access points (ap-scan)"
            for title, _cols, _rows in tables))
        self.assertEqual(len(errors), 4)

class WirelessLongTailTest(unittest.TestCase):
    def test_long_tail_forms_commit_in_one_batch(self):
        client = FakeClient()
        shell = config_shell(client)
        shell.execute(
            "set interfaces interface wlan0 wireless long-tail "
            "ampdu-tx true")
        shell.execute(
            "set interfaces interface wlan0 wireless long-tail "
            "desired-channel channel 36")
        shell.execute(
            "set interfaces interface wlan0 wireless long-tail "
            "tx-params ieee11a unicast-rate 54.0")
        shell.execute(
            "set interfaces interface wlan0 wireless long-tail "
            "chan-list 36")
        shell.execute(
            "set interfaces interface wlan0 wireless long-tail "
            "chan-list 40")
        shell.execute(
            "delete interfaces interface wlan0 wireless long-tail "
            "hide-ssid")
        shell.execute("commit")
        self.assertEqual(client.batch["wireless"], [{
            "interface": "wlan0",
            "long_tail": {
                "ampdu-tx": "true",
                "desired-channel/channel": "36",
                "tx-params[mode='ieee11a']/unicast-rate": "54.0",
            },
            "long_tail_lists": {"chan-list": ["36", "40"]},
            "remove_long_tail_fields": ["hide-ssid"],
        }])

    def test_long_tail_invalid_leaf_rejected(self):
        client = FakeClient()
        shell = config_shell(client)
        errors = []
        with mock.patch("shrike.shell.output.print_error",
                        errors.append):
            shell.execute(
                "set interfaces interface wlan0 wireless long-tail "
                "ampdu-tx maybe")
            shell.execute(
                "set interfaces interface wlan0 wireless long-tail "
                "not-a-leaf true")
        self.assertEqual(shell.session.operations, [])
        self.assertEqual(len(errors), 2)


if __name__ == "__main__":
    unittest.main()
