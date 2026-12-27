"""GPS exposure and DNS stub-option refusal in shrike.

Written 2026-12-27, NOT run (Paige: other model runs tests).
"""

import unittest
from unittest import mock

from shrike.config import ConfigOperation
from tests.test_commands import config_shell


class SystemGpsDnsTest(unittest.TestCase):
    def test_gps_device_recorded(self):
        shell = config_shell()
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("set system gps-device main path /dev/cuaU0")
        self.assertFalse(error.called)
        self.assertIn(
            ConfigOperation(("system", "gps-device", "main", "path"),
                            "/dev/cuaU0"),
            shell.session.operations)

    def test_dns_search_refused_at_record_time(self):
        shell = config_shell()
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("set system dns-search example.org")
            shell.execute("ip domain-search example.org")
        self.assertTrue(error.called)
        self.assertEqual(shell.session.operations, [])

    def test_dns_timeout_attempts_refused_at_record_time(self):
        shell = config_shell()
        with mock.patch("shrike.shell.output.print_line"), \
                mock.patch("shrike.shell.output.print_error") as error:
            shell.execute("set system dns timeout 5")
            shell.execute("set system dns attempts 2")
        self.assertTrue(error.called)
        self.assertEqual(shell.session.operations, [])


if __name__ == "__main__":
    unittest.main()
