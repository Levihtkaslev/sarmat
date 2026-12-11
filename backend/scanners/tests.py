import subprocess
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from xml.etree import ElementTree as ET

from django.conf import settings
from django.test import SimpleTestCase, TestCase, override_settings

from assets.models import Asset, AssetCriticality, AssetType, Environment
from audits.models import AuditProject, AuditType, ScanProfile
from findings.models import Finding
from tenants.models import Tenant
from web_security.models import WebAssessment, WebTarget

from .nmap_parser import parse_nmap_xml
from .homepage_review import review_contact_form_abuse, review_requested_zap_alerts
from .normalizer import normalize_nmap_xml
from .service import _run_zap_process, _zap_alert_metadata, execute_trivy_for_job, execute_zap_for_assessment


class NmapNormalizationTests(SimpleTestCase):
    def test_parses_open_and_closed_ports(self):
        xml = '''<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="localhost"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
      </port>
      <port protocol="tcp" portid="81">
        <state state="closed"/>
        <service name="unknown"/>
      </port>
    </ports>
  </host>
</nmaprun>'''

        hosts = parse_nmap_xml(xml)
        findings = normalize_nmap_xml(hosts)

        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]['address'], '127.0.0.1')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, 'Exposed network service on 127.0.0.1:80')
        self.assertEqual(findings[0].severity, 'MEDIUM')
        self.assertEqual(findings[0].evidence['service'], 'http')


class SupplementalHomepageAlertCheckTests(SimpleTestCase):
    def test_reports_passive_indicators_and_marks_user_agent_fuzzing_not_tested(self):
        html = '''
        <!-- TODO: verify configuration -->
        <script src="https://cdn.example.test/app.js"></script>
        <form method="post"><input name="email"></form>
        <p>updated_at: 1700000000</p>
        '''
        headers = Message()
        headers.add_header('X-Frame-Options', 'DENY')
        headers.add_header('X-Frame-Options', 'SAMEORIGIN')

        checks = review_requested_zap_alerts(html, 'https://example.test/', headers)
        by_name = {check['name']: check for check in checks}

        self.assertEqual(len(checks), 10)
        self.assertEqual(by_name['User Agent Fuzzer']['status'], 'Not tested')
        self.assertEqual(by_name['Re-examine Cache-control Directives']['status'], 'Review recommended')
        self.assertEqual(by_name['Information Disclosure - Suspicious Comments']['status'], 'Review recommended')
        self.assertEqual(by_name['Timestamp Disclosure - Unix']['status'], 'Review recommended')
        self.assertEqual(by_name['Cross-Domain JavaScript Source File Inclusion']['status'], 'Observed')
        self.assertEqual(by_name['Sub Resource Integrity Attribute Missing']['status'], 'Review recommended')
        self.assertEqual(by_name['Multiple X-Frame-Options Header Entries']['status'], 'Review recommended')
        self.assertEqual(by_name['Content Security Policy (CSP) Header Not Set']['status'], 'Review recommended')
        self.assertEqual(by_name['Absence of Anti-CSRF Tokens']['status'], 'Review recommended')
        self.assertEqual(by_name['Modern Web Application']['status'], 'Observed')
        self.assertIn('not a vulnerability', by_name['Modern Web Application']['evidence'])

    def test_contact_form_review_reports_visible_signals_without_submitting(self):
        html = '''
        <form method="post">
          <input type="text" name="name">
          <input type="email" name="email">
          <input type="tel" name="phone">
          <textarea name="message"></textarea>
        </form>
        '''

        review = review_contact_form_abuse(html, 'https://example.test/contact')
        by_name = {check['name']: check for check in review['checks']}

        self.assertEqual(review['contact_forms_detected'], 1)
        self.assertEqual(by_name['Contact form']['status'], 'Observed')
        self.assertEqual(by_name['CAPTCHA / anti-bot marker']['status'], 'Not observed in markup')
        self.assertEqual(by_name['Per-IP rate limiting']['status'], 'Not tested')
        self.assertEqual(by_name['Repeated-submission resistance']['status'], 'Not tested')
        self.assertIn('No form submissions', by_name['Per-IP rate limiting']['evidence'])


class TrivyRootRestrictionTests(SimpleTestCase):
    def test_trivy_refuses_a_directory_outside_the_configured_root(self):
        scan_job = SimpleNamespace(
            status='QUEUED',
            configuration={'target': '..'},
            save=Mock(),
        )
        with (
            override_settings(TRIVY_SCAN_ROOT=r'C:\approved-root'),
            patch('scanners.service._find_trivy', return_value=r'C:\tools\trivy.exe'),
            patch('scanners.service.subprocess.run') as run,
        ):
            finding_count = execute_trivy_for_job(scan_job)

        self.assertEqual(finding_count, 0)
        self.assertEqual(scan_job.status, 'FAILED')
        self.assertIn('inside the configured TRIVY_SCAN_ROOT', scan_job.configuration['error'])
        run.assert_not_called()
        scan_job.save.assert_called_once_with(update_fields=['status', 'configuration'])


class ZapHomeIsolationTests(TestCase):
    def setUp(self):
        tenant = Tenant.objects.create(code='ZAP_TEST', name='ZAP Test')
        asset_type = AssetType.objects.create(name='Website', code='ZAP_WEBSITE')
        criticality = AssetCriticality.objects.create(name='Medium', code='ZAP_MEDIUM', score=3)
        environment = Environment.objects.create(name='Test', code='ZAP_TEST')
        asset = Asset.objects.create(
            tenant=tenant,
            asset_type=asset_type,
            criticality=criticality,
            environment=environment,
            name='Test website',
        )
        audit_type = AuditType.objects.create(tenant=tenant, name='Web', code='ZAP_WEB')
        audit = AuditProject.objects.create(tenant=tenant, audit_type=audit_type, name='ZAP test audit')
        profile = ScanProfile.objects.create(tenant=tenant, name='Web scan', code='ZAP_WEB')
        target = WebTarget.objects.create(
            tenant=tenant,
            asset=asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test',
        )
        self.assessment = WebAssessment.objects.create(
            tenant=tenant,
            audit=audit,
            target=target,
            profile=profile,
        )

    def test_zap_uses_an_assessment_specific_home_directory(self):
        zap_jar = r'C:\Program Files\ZAP\Zed Attack Proxy\zap-2.17.1.jar'
        zap_root = Path(settings.BASE_DIR) / '.runtime' / 'zap'
        zap_home = str(zap_root / f'sarmat-zap-{self.assessment.id}-test')
        with (
            patch('scanners.service.shutil.which', return_value='java.exe'),
            patch('scanners.service.os.path.isfile', side_effect=lambda path: path == zap_jar),
            patch('scanners.service.tempfile.mkdtemp', return_value=zap_home) as make_zap_home,
            patch('scanners.service._get_free_local_port', return_value=49123),
            patch('scanners.service.os.makedirs'),
            patch('scanners.service._run_zap_process') as run,
        ):
            run.return_value = SimpleNamespace(returncode=1, stderr='simulated ZAP failure')

            finding_count = execute_zap_for_assessment(self.assessment)

        self.assertEqual(finding_count, 0)
        command = run.call_args.args[0]
        home_index = command.index('-dir') + 1
        self.assertEqual(command[home_index], zap_home)
        self.assertEqual(command[command.index('-quickout') + 1], str(Path(zap_home) / 'report.xml'))
        make_zap_home.assert_called_once_with(
            prefix=f'sarmat-zap-{self.assessment.id}-',
            dir=str(zap_root),
        )
        self.assertIn('network.localServers.mainProxy.address=127.0.0.1', command)
        self.assertIn('network.localServers.mainProxy.port=49123', command)
        self.assertIn('-quickprogress', command)
        self.assessment.refresh_from_db()
        self.assertEqual(self.assessment.status, WebAssessment.Status.FAILED)
        self.assertEqual(self.assessment.configuration['error'], 'simulated ZAP failure')

    def test_zap_marks_assessment_failed_when_no_local_proxy_port_is_available(self):
        zap_jar = r'C:\Program Files\ZAP\Zed Attack Proxy\zap-2.17.1.jar'
        with (
            patch('scanners.service.shutil.which', return_value='java.exe'),
            patch('scanners.service.os.path.isfile', side_effect=lambda path: path == zap_jar),
            patch('scanners.service._get_free_local_port', side_effect=OSError('no free port')),
            patch('scanners.service._run_zap_process') as run,
        ):
            finding_count = execute_zap_for_assessment(self.assessment)

        self.assertEqual(finding_count, 0)
        self.assessment.refresh_from_db()
        self.assertEqual(self.assessment.status, WebAssessment.Status.FAILED)
        self.assertIn('Could not reserve a local port for ZAP', self.assessment.configuration['error'])
        run.assert_not_called()

    def test_zap_timeout_marks_the_assessment_failed(self):
        zap_jar = r'C:\Program Files\ZAP\Zed Attack Proxy\zap-2.17.1.jar'
        with (
            override_settings(WEB_ASSESSMENT_TIMEOUT=1),
            patch('scanners.service.shutil.which', return_value='java.exe'),
            patch('scanners.service.os.path.isfile', side_effect=lambda path: path == zap_jar),
            patch('scanners.service.tempfile.mkdtemp', return_value=r'C:\zap-work\sarmat-zap-test'),
            patch('scanners.service._get_free_local_port', return_value=49123),
            patch('scanners.service.os.makedirs'),
            patch('scanners.service._run_zap_process', side_effect=subprocess.TimeoutExpired(cmd='java', timeout=1)),
        ):
            finding_count = execute_zap_for_assessment(self.assessment)

        self.assertEqual(finding_count, 0)
        self.assessment.refresh_from_db()
        self.assertEqual(self.assessment.status, WebAssessment.Status.FAILED)
        self.assertIn('1-second time limit', self.assessment.configuration['error'])


    def test_finished_report_saves_findings_and_clears_previous_failure(self):
        self.assessment.configuration = {'error': 'Previous run timed out.'}
        self.assessment.save(update_fields=['configuration'])
        report = ET.ElementTree(ET.fromstring(
            '<OWASPZAPReport><site name="https://example.test" host="example.test" port="443" ssl="true">'
            '<alerts><alertitem><name>Missing response header</name>'
            '<riskdesc>Low</riskdesc><instances><instance><uri>https://example.test/</uri></instance></instances>'
            '</alertitem></alerts></site></OWASPZAPReport>'
        ))
        with (
            patch('scanners.service.shutil.which', return_value='java.exe'),
            patch('scanners.service.os.path.isfile', return_value=True),
            patch('scanners.service.tempfile.mkdtemp', return_value=r'C:\zap-work\sarmat-zap-test'),
            patch('scanners.service._get_free_local_port', return_value=49123),
            patch('scanners.service.os.makedirs'),
            patch('scanners.service._run_zap_process', return_value=SimpleNamespace(returncode=0)),
            patch('scanners.service.ET.parse', return_value=report),
        ):
            self.assertEqual(execute_zap_for_assessment(self.assessment), 1)

        self.assessment.refresh_from_db()
        self.assertEqual(self.assessment.status, WebAssessment.Status.COMPLETED)
        self.assertEqual(self.assessment.configuration['findings_created'], 1)
        self.assertEqual(self.assessment.configuration['coverage']['alert_groups'], 1)
        self.assertEqual(self.assessment.configuration['coverage']['alert_instances'], 1)
        self.assertFalse(self.assessment.configuration['coverage']['registered_api_paths_included'])
        self.assertNotIn('error', self.assessment.configuration)
        self.assertTrue(Finding.objects.filter(
            tenant=self.assessment.tenant,
            normalized_data__assessment_id=str(self.assessment.id),
            title='Missing response header',
        ).exists())

    def test_zero_alert_report_completes_only_when_zap_reports_a_scanned_site(self):
        zap_jar = r'C:\Program Files\ZAP\Zed Attack Proxy\zap-2.17.1.jar'
        report = ET.ElementTree(ET.fromstring(
            '<OWASPZAPReport><site name="https://example.test" host="example.test" port="443" ssl="true">'
            '<alerts /></site></OWASPZAPReport>'
        ))
        with (
            patch('scanners.service.shutil.which', return_value='java.exe'),
            patch('scanners.service.os.path.isfile', return_value=True),
            patch('scanners.service.tempfile.mkdtemp', return_value=r'C:\zap-work\sarmat-zap-test'),
            patch('scanners.service._get_free_local_port', return_value=49123),
            patch('scanners.service.os.makedirs'),
            patch('scanners.service._run_zap_process', return_value=SimpleNamespace(returncode=0)),
            patch('scanners.service.ET.parse', return_value=report),
        ):
            self.assertEqual(execute_zap_for_assessment(self.assessment), 0)

        self.assessment.refresh_from_db()
        self.assertEqual(self.assessment.status, WebAssessment.Status.COMPLETED)
        self.assertEqual(self.assessment.configuration['findings_created'], 0)
        self.assertEqual(len(self.assessment.configuration['coverage']['reported_sites']), 1)

        no_site_report = ET.ElementTree(ET.fromstring('<OWASPZAPReport />'))
        self.assessment.status = WebAssessment.Status.QUEUED
        self.assessment.configuration = {}
        self.assessment.save(update_fields=['status', 'configuration'])
        with (
            patch('scanners.service.shutil.which', return_value='java.exe'),
            patch('scanners.service.os.path.isfile', return_value=True),
            patch('scanners.service.tempfile.mkdtemp', return_value=r'C:\zap-work\sarmat-zap-test'),
            patch('scanners.service._get_free_local_port', return_value=49123),
            patch('scanners.service.os.makedirs'),
            patch('scanners.service._run_zap_process', return_value=SimpleNamespace(returncode=0)),
            patch('scanners.service.ET.parse', return_value=no_site_report),
        ):
            self.assertEqual(execute_zap_for_assessment(self.assessment), 0)

        self.assessment.refresh_from_db()
        self.assertEqual(self.assessment.status, WebAssessment.Status.FAILED)
        self.assertIn('without reporting a scanned site', self.assessment.configuration['error'])


class ZapAlertMetadataTests(SimpleTestCase):
    def test_stopping_assessment_kills_the_process(self):
        with (
            patch('scanners.service.WebAssessment.objects.filter') as filter_assessment,
            patch('scanners.service.subprocess.Popen') as popen,
        ):
            filter_assessment.return_value.exists.side_effect = [True, True, False]
            process = popen.return_value.__enter__.return_value
            process.poll.return_value = None
            process.communicate.side_effect = [subprocess.TimeoutExpired('java', 1), ('', '')]
            self.assertIsNone(_run_zap_process(['java'], 'assessment-id', 30))
            process.kill.assert_called_once_with()

    def test_extracts_description_and_remediation_fields(self):
        alert = ET.fromstring(
            '<alertitem>'
            '<cweid>352</cweid>'
            '<riskdesc>Medium (High)</riskdesc>'
            '<desc>A cross-site request forgery risk was detected.</desc>'
            '<solution>Use server-side CSRF validation.</solution>'
            '<reference>https://example.test/security</reference>'
            '<uri>https://example.test/form</uri>'
            '<method>POST</method>'
            '<param>csrf_token</param>'
            '<attack>crafted request</attack>'
            '<evidence>missing token</evidence>'
            '</alertitem>'
        )

        metadata = _zap_alert_metadata(alert, 'https://example.test')

        self.assertEqual(metadata['description'], 'A cross-site request forgery risk was detected.')
        self.assertEqual(metadata['solution'], 'Use server-side CSRF validation.')
        self.assertEqual(metadata['reference'], 'https://example.test/security')
        self.assertEqual(metadata['uri'], 'https://example.test/form')
        self.assertEqual(metadata['method'], 'POST')
        self.assertEqual(metadata['parameter'], 'csrf_token')
        self.assertEqual(metadata['evidence'], 'missing token')
