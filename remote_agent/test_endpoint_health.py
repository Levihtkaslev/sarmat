import json
import unittest
from unittest.mock import patch

from endpoint_health import collect_endpoint_protection


class EndpointProtectionStatusTests(unittest.TestCase):
    def test_windows_requires_antivirus_and_realtime_protection(self):
        response = {
            'AntivirusEnabled': True,
            'RealTimeProtectionEnabled': False,
            'AntivirusSignatureVersion': '1.2.3',
            'AntivirusSignatureLastUpdated': '2025-01-01',
        }
        with patch('endpoint_health.subprocess.run') as run:
            run.return_value.stdout = json.dumps(response)

            status = collect_endpoint_protection('Windows')

        self.assertEqual(status['status'], 'DEGRADED')
        self.assertFalse(status['real_time_protection'])

    def test_windows_reports_protected_when_both_defender_controls_are_enabled(self):
        response = {'AntivirusEnabled': True, 'RealTimeProtectionEnabled': True}
        with patch('endpoint_health.subprocess.run') as run:
            run.return_value.stdout = json.dumps(response)

            status = collect_endpoint_protection('Windows')

        self.assertEqual(status['status'], 'PROTECTED')
        self.assertTrue(status['real_time_protection'])

    def test_linux_reports_protected_only_when_clamav_on_access_scan_is_active(self):
        with (
            patch('endpoint_health.shutil.which', return_value='clamav-binary'),
            patch('endpoint_health._clamav_daemon_active', return_value=True),
            patch('endpoint_health._clamav_on_access_active', return_value=True),
        ):
            status = collect_endpoint_protection('Linux')

        self.assertEqual(status['status'], 'PROTECTED')
        self.assertTrue(status['real_time_protection'])

    def test_unsupported_platform_reports_unknown(self):
        status = collect_endpoint_protection('Plan9')

        self.assertEqual(status['status'], 'UNKNOWN')
        self.assertEqual(status['real_time_protection'], 'UNKNOWN')


if __name__ == '__main__':
    unittest.main()
