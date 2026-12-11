from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from accounts.models import TenantMembership
from tenants.models import Tenant

from .models import ManualLocalIP
from .network_inventory import parse_linux_neighbors, parse_windows_arp


class LocalNetworkIPTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='LOCAL_IP_TEST', name='Local IP Test')
        self.user = get_user_model().objects.create_user(email='local-ip@example.com', password='test-password')
        TenantMembership.objects.create(user=self.user, tenant=self.tenant)
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

    def test_windows_neighbor_parser_only_returns_private_unicast_entries(self):
        output = """Interface: 192.168.1.20 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
Interface: 10.19.63.154 --- 0x8
  10.19.63.126          00-11-22-33-44-55     dynamic
  8.8.8.8               00-11-22-33-44-55     dynamic
"""

        self.assertEqual(parse_windows_arp(output), [{
            'ip_address': '192.168.1.1',
            'mac_address': 'aa-bb-cc-dd-ee-ff',
            'interface': '192.168.1.20',
            'state': 'DYNAMIC',
        }, {
            'ip_address': '10.19.63.126',
            'mac_address': '00-11-22-33-44-55',
            'interface': '10.19.63.154',
            'state': 'DYNAMIC',
        }])

    def test_linux_neighbor_parser_ignores_outside_and_unavailable_neighbors(self):
        output = """192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
172.20.0.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE
172.32.0.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE
192.168.1.2 dev eth0 FAILED
"""

        self.assertEqual(parse_linux_neighbors(output), [{
            'ip_address': '192.168.1.1',
            'mac_address': 'aa:bb:cc:dd:ee:ff',
            'interface': 'eth0',
            'state': 'REACHABLE',
        }, {
            'ip_address': '172.20.0.1',
            'mac_address': '00:11:22:33:44:55',
            'interface': 'eth0',
            'state': 'REACHABLE',
        }])

    @patch('remote_control.views.get_local_network_entries')
    def test_list_merges_observed_neighbors_with_manual_names(self, get_local_network_entries):
        get_local_network_entries.return_value = [
            {'ip_address': '192.168.1.10', 'name': 'printer.local', 'mac_address': 'aa:bb:cc:dd:ee:01', 'interface': 'Wi-Fi', 'state': 'REACHABLE'},
            {'ip_address': '192.168.1.20', 'name': 'laptop.local', 'mac_address': 'aa:bb:cc:dd:ee:02', 'interface': 'Wi-Fi', 'state': 'THIS SERVER'},
        ]
        manual = ManualLocalIP.objects.create(
            tenant=self.tenant,
            ip_address='192.168.1.10',
            name='Office printer',
            created_by=self.user,
        )

        response = self.client.get('/api/v1/local-network-ips/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.data['results']), 2)
        printer = response.data['results'][0]
        self.assertEqual(printer['id'], str(manual.id))
        self.assertEqual(printer['name'], 'Office printer')
        self.assertEqual(printer['source'], 'Saved + neighbor table')
        self.assertEqual(response.data['results'][1]['name'], 'laptop.local')

    def test_manual_ip_can_be_added_and_rejects_non_192_168_addresses(self):
        response = self.client.post('/api/v1/local-network-ips/', {
            'ip_address': '192.168.1.50',
            'name': 'Meeting room display',
        }, format='json')

        self.assertEqual(response.status_code, 201)
        self.assertTrue(ManualLocalIP.objects.filter(tenant=self.tenant, ip_address='192.168.1.50').exists())

        invalid_response = self.client.post('/api/v1/local-network-ips/', {
            'ip_address': '10.0.0.50',
            'name': 'Outside subnet',
        }, format='json')

        self.assertEqual(invalid_response.status_code, 400)
        self.assertIn('ip_address', invalid_response.data)

    def test_manual_ip_delete_is_limited_to_the_selected_tenant(self):
        other_tenant = Tenant.objects.create(code='LOCAL_IP_OTHER', name='Other Tenant')
        manual = ManualLocalIP.objects.create(
            tenant=other_tenant,
            ip_address='192.168.1.51',
            name='Other tenant device',
            created_by=self.user,
        )

        response = self.client.delete(f'/api/v1/local-network-ips/{manual.id}/')

        self.assertEqual(response.status_code, 404)
        self.assertTrue(ManualLocalIP.objects.filter(id=manual.id).exists())

