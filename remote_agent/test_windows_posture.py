import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from windows_posture import collect_windows_posture


class WindowsPostureTests(unittest.TestCase):
    @patch('windows_posture.subprocess.run')
    @patch('windows_posture.platform.system', return_value='Windows')
    @patch('windows_posture.sys.getwindowsversion', create=True, return_value=SimpleNamespace(platform_version=(10, 0, 26100)))
    def test_unavailable_check_does_not_discard_successful_results(self, version, system, run):
        run.side_effect = [
            subprocess.CalledProcessError(1, 'powershell.exe'),
            subprocess.TimeoutExpired('powershell.exe', 8),
            subprocess.CompletedProcess([], 0, '{"count":0}'),
        ]

        report = collect_windows_posture()

        self.assertEqual(report['operating_system']['version'], '10.0')
        self.assertEqual(report['operating_system']['build'], '26100')
        self.assertIn('permissions', report['firewall']['reason'])
        self.assertIn('timed out', report['bitlocker']['reason'])
        self.assertEqual(report['updates']['count'], 0)
        self.assertIn('checked_at', report)
        self.assertIn('$searcher.Online = $false', run.call_args.args[0][-1])
        self.assertEqual(run.call_args.kwargs['timeout'], 15)

    @patch('windows_posture.subprocess.run')
    @patch('windows_posture.platform.system', return_value='Linux')
    def test_non_windows_skips_powershell(self, system, run):
        self.assertIsNone(collect_windows_posture())
        run.assert_not_called()
