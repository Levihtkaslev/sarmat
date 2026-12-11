import json
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from accounts.models import TenantMembership
from findings.models import Finding, Vulnerability
from tenants.models import Tenant
from web_security.models import DomainOwnershipVerification, WebTarget

from .models import Asset, AssetAddress, AssetCriticality, AssetType, Environment


class RegisteredSubdomainInventoryTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='DOMAIN_TEST', name='Domain Test')
        self.other_tenant = Tenant.objects.create(code='DOMAIN_OTHER', name='Other Domain Tenant')
        self.user = get_user_model().objects.create_user(
            email='domain-user@example.com',
            password='test-password',
        )
        TenantMembership.objects.create(user=self.user, tenant=self.tenant)
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

        self.asset_type = AssetType.objects.create(name='Web server', code='DOMAIN_WEB')
        self.criticality = AssetCriticality.objects.create(name='Medium', code='DOMAIN_MEDIUM', score=3)
        self.environment = Environment.objects.create(name='Test', code='DOMAIN_TEST')
        self.root = self.create_asset(self.tenant, 'Main domain', 'example.test')
        self.child = self.create_asset(self.tenant, 'API subdomain', 'api.example.test')
        self.unrelated = self.create_asset(self.tenant, 'Lookalike domain', 'notexample.test')
        self.other_child = self.create_asset(self.other_tenant, 'Other tenant subdomain', 'admin.example.test')
        AssetAddress.objects.create(
            asset=self.child,
            address_type=AssetAddress.AddressType.URL,
            address='https://api.example.test/v1',
        )

        vulnerability = Vulnerability.objects.create(
            title='Missing response security header',
            cwe='693',
        )
        self.finding = Finding.objects.create(
            tenant=self.tenant,
            asset=self.child,
            vulnerability=vulnerability,
            title='X-Content-Type-Options header missing',
            severity='LOW',
        )

    def create_asset(self, tenant, name, hostname):
        return Asset.objects.create(
            tenant=tenant,
            asset_type=self.asset_type,
            criticality=self.criticality,
            environment=self.environment,
            name=name,
            hostname=hostname,
        )

    def test_inventory_lists_registered_subdomains_and_their_findings(self):
        response = self.client.get(f'/api/v1/assets/{self.root.id}/subdomains/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.data), 1)
        self.assertEqual(response.data[0]['domain'], 'example.test')
        self.assertEqual(response.data[0]['subdomains'][0]['hostname'], 'api.example.test')
        self.assertEqual(response.data[0]['subdomains'][0]['asset_id'], str(self.child.id))
        self.assertEqual(
            response.data[0]['subdomains'][0]['findings'][0]['id'],
            str(self.finding.id),
        )
        listed_hosts = {item['hostname'] for item in response.data[0]['subdomains']}
        self.assertNotIn('notexample.test', listed_hosts)
        self.assertNotIn('admin.example.test', listed_hosts)

    def test_inventory_requires_authenticated_membership(self):
        client = APIClient()
        client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

        response = client.get(f'/api/v1/assets/{self.root.id}/subdomains/')

        self.assertEqual(response.status_code, 401)

        client = APIClient()
        client.force_authenticate(self.user)
        client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

        response = client.get(f'/api/v1/assets/{self.other_child.id}/subdomains/')

        self.assertEqual(response.status_code, 403)

        client.defaults['HTTP_X_TENANT_ID'] = str(self.other_tenant.id)
        response = client.get(f'/api/v1/assets/{self.root.id}/subdomains/')
        self.assertEqual(response.status_code, 403)

    def test_registered_web_target_url_can_be_the_main_domain(self):
        website = self.create_asset(self.tenant, 'Website', '')
        subdomain = self.create_asset(self.tenant, 'Portal', 'portal.site.test')
        WebTarget.objects.create(
            tenant=self.tenant,
            asset=website,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://site.test',
        )

        response = self.client.get(f'/api/v1/assets/{website.id}/subdomains/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data[0]['domain'], 'site.test')
        self.assertEqual(response.data[0]['subdomains'][0]['asset_id'], str(subdomain.id))

    def test_www_root_asset_shows_already_registered_subdomains(self):
        root = self.create_asset(self.tenant, 'WWW main domain', 'www.site.test')
        subdomain = self.create_asset(self.tenant, 'Portal', 'portal.site.test')

        response = self.client.get(f'/api/v1/assets/{root.id}/subdomains/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data[0]['domain'], 'site.test')
        self.assertEqual(
            [item['hostname'] for item in response.data[0]['subdomains']],
            ['portal.site.test'],
        )
        self.assertEqual(response.data[0]['subdomains'][0]['asset_id'], str(subdomain.id))

    def test_asset_address_validates_ip_version_and_accepts_matching_address(self):
        response = self.client.post(
            '/api/v1/asset-addresses/',
            {
                'asset': str(self.child.id),
                'address_type': AssetAddress.AddressType.IPV4,
                'address': 'www.example.test',
            },
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('address', response.data)

        response = self.client.post(
            '/api/v1/asset-addresses/',
            {
                'asset': str(self.child.id),
                'address_type': AssetAddress.AddressType.URL,
                'address': 'https://api.example.test/v1',
            },
            format='json',
        )

        self.assertEqual(response.status_code, 201)

        response = self.client.post(
            '/api/v1/asset-addresses/',
            {
                'asset': str(self.child.id),
                'address_type': AssetAddress.AddressType.IPV4,
                'address': '192.0.2.10',
            },
            format='json',
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data['address'], '192.0.2.10')

        response = self.client.post(
            '/api/v1/asset-addresses/',
            {
                'asset': str(self.child.id),
                'address_type': AssetAddress.AddressType.IPV4,
                'address': '2001:db8::10',
            },
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('address', response.data)

    def test_discovery_challenge_requires_authentication(self):
        client = APIClient()
        client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

        response = client.post(
            f'/api/v1/assets/{self.root.id}/discovery-challenge/',
            {'domain': 'example.test'},
            format='json',
        )

        self.assertEqual(response.status_code, 401)

    def test_domain_ownership_can_be_verified_with_dns_txt(self):
        challenge = self.client.post(
            f'/api/v1/assets/{self.root.id}/discovery-challenge/',
            {'domain': 'example.test'},
            format='json',
        )
        self.assertEqual(challenge.status_code, 200)
        token = challenge.data['txt_record_value']
        record = SimpleNamespace(strings=(token.encode('utf-8'),))

        with patch('assets.views.dns.resolver.resolve', return_value=[record]):
            response = self.client.post(
                f'/api/v1/assets/{self.root.id}/verify-domain/',
                {'domain': 'example.test'},
                format='json',
            )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(DomainOwnershipVerification.objects.get().verified_at)

    def test_passive_certificate_suggestions_are_boundary_checked(self):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def geturl(self):
                return 'https://crt.sh/?q=%25.example.test&output=json'

            def read(self, _limit):
                return json.dumps([
                    {'name_value': 'api.example.test\n*.portal.example.test'},
                    {'name_value': 'notexample.test'},
                ]).encode('utf-8')

        class FakeOpener:
            def open(self, _request, timeout):
                self.timeout = timeout
                return FakeResponse()

        with patch('assets.views.dns.resolver.resolve') as resolve_dns, patch(
            'assets.views.build_opener',
            return_value=FakeOpener(),
        ):
            response = self.client.post(
                f'/api/v1/assets/{self.root.id}/discover-subdomains/',
                {'domain': 'example.test'},
                format='json',
            )

        resolve_dns.assert_not_called()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.data['candidates'],
            ['api.example.test', 'portal.example.test'],
        )
        self.assertFalse(response.data['complete'])

    def test_selected_passive_subdomain_imports_inactive_target(self):
        DomainOwnershipVerification.objects.create(
            tenant=self.tenant,
            asset=self.root,
            domain='example.test',
            token='verified-token',
            discovered_hostnames=['new.example.test'],
            last_discovered_at=timezone.now(),
        )

        response = self.client.post(
            f'/api/v1/assets/{self.root.id}/import-subdomains/',
            {'domain': 'example.test', 'hostnames': ['new.example.test']},
            format='json',
        )

        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.data['imported'][0]['asset_created'])
        target = WebTarget.objects.get(base_url='https://new.example.test')
        self.assertFalse(target.is_active)

    def test_reimport_reuses_existing_subdomain_and_target(self):
        DomainOwnershipVerification.objects.create(
            tenant=self.tenant,
            asset=self.root,
            domain='example.test',
            token='verified-token',
            discovered_hostnames=['new.example.test'],
            last_discovered_at=timezone.now(),
        )
        existing_asset = self.create_asset(self.tenant, 'Existing host record', 'new.example.test')
        existing_asset.description = 'Keep this description.'
        existing_asset.save(update_fields=['description'])
        payload = {'domain': 'example.test', 'hostnames': ['new.example.test']}

        first_response = self.client.post(
            f'/api/v1/assets/{self.root.id}/import-subdomains/',
            payload,
            format='json',
        )
        second_response = self.client.post(
            f'/api/v1/assets/{self.root.id}/import-subdomains/',
            payload,
            format='json',
        )

        existing_asset.refresh_from_db()
        self.assertEqual(first_response.status_code, 201)
        self.assertFalse(first_response.data['imported'][0]['asset_created'])
        self.assertTrue(first_response.data['imported'][0]['target_created'])
        self.assertEqual(second_response.status_code, 201)
        self.assertFalse(second_response.data['imported'][0]['asset_created'])
        self.assertFalse(second_response.data['imported'][0]['target_created'])
        self.assertEqual(Asset.objects.filter(tenant=self.tenant, hostname='new.example.test').count(), 1)
        self.assertEqual(WebTarget.objects.filter(base_url='https://new.example.test').count(), 1)
        self.assertEqual(existing_asset.name, 'Existing host record')
        self.assertEqual(existing_asset.description, 'Keep this description.')

    def test_import_rejects_hostnames_not_in_the_passive_results(self):
        DomainOwnershipVerification.objects.create(
            tenant=self.tenant,
            asset=self.root,
            domain='example.test',
            token='verified-token',
            discovered_hostnames=['api.example.test'],
            last_discovered_at=timezone.now(),
        )

        response = self.client.post(
            f'/api/v1/assets/{self.root.id}/import-subdomains/',
            {'domain': 'example.test', 'hostnames': ['new.example.test']},
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertFalse(Asset.objects.filter(tenant=self.tenant, hostname='new.example.test').exists())
