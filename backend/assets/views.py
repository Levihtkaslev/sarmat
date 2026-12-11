import json
import ipaddress
import secrets
from collections import defaultdict
from datetime import timedelta
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import dns.exception
import dns.resolver
from django.db import transaction
from django.shortcuts import render
from django.utils import timezone
from rest_framework import permissions, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response

from accounts.models import TenantMembership
from findings.models import Finding
from web_security.models import DomainOwnershipVerification, WebTarget
from .models import (
    Asset,
    AssetAddress,
    AssetCriticality,
    AssetHistory,
    AssetRelationship,
    AssetType,
    Environment,
    Tag,
)
from .serializers import (
    AssetAddressSerializer,
    AssetCriticalitySerializer,
    AssetHistorySerializer,
    AssetRelationshipSerializer,
    AssetSerializer,
    AssetTypeSerializer,
    EnvironmentSerializer,
    TagSerializer,
)


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, _request, _file_pointer, _code, _message, _headers, _new_url):
        return None


class ReadWriteViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.AllowAny,)


class AssetTypeViewSet(ReadWriteViewSet):
    queryset = AssetType.objects.all()
    serializer_class = AssetTypeSerializer


class AssetCriticalityViewSet(ReadWriteViewSet):
    queryset = AssetCriticality.objects.all()
    serializer_class = AssetCriticalitySerializer


class EnvironmentViewSet(ReadWriteViewSet):
    queryset = Environment.objects.all()
    serializer_class = EnvironmentSerializer


class TagViewSet(ReadWriteViewSet):
    queryset = Tag.objects.all()
    serializer_class = TagSerializer


class AssetViewSet(ReadWriteViewSet):
    queryset = Asset.objects.select_related('tenant', 'asset_type', 'criticality', 'environment').prefetch_related('tags', 'addresses')
    serializer_class = AssetSerializer

    def _require_tenant_asset(self, request, pk):
        tenant_id = request.headers.get('X-Tenant-ID')
        membership = TenantMembership.objects.filter(
            user=request.user,
            tenant_id=tenant_id,
            is_active=True,
        ).select_related('tenant').first() if tenant_id else None
        if not membership:
            raise PermissionDenied('A valid X-Tenant-ID membership is required.')
        asset = Asset.objects.filter(tenant=membership.tenant, pk=pk).prefetch_related('addresses').first()
        if not asset:
            raise PermissionDenied('The selected asset is not available in this tenant.')
        return membership.tenant, asset

    @action(detail=True, methods=['get'], permission_classes=(permissions.IsAuthenticated,))
    def subdomains(self, request, pk=None):
        tenant, root_asset = self._require_tenant_asset(request, pk)

        tenant_assets = list(
            Asset.objects.filter(tenant=tenant)
            .select_related('asset_type')
            .prefetch_related('addresses')
            .order_by('name')
        )
        domains_by_asset = {
            asset.id: set(_asset_domain_names(asset))
            for asset in tenant_assets
        }
        for target in WebTarget.objects.filter(tenant=tenant, asset_id__in=[asset.id for asset in tenant_assets]):
            hostname = _domain_host(target.base_url)
            if hostname:
                domains_by_asset[target.asset_id].add(hostname)
        domains_by_asset = {
            asset_id: sorted(domains)
            for asset_id, domains in domains_by_asset.items()
        }
        root_domains = sorted({
            hostname.removeprefix('www.')
            for hostname in domains_by_asset.get(root_asset.id, [])
        })
        if not root_domains:
            return Response([])

        findings_by_asset = defaultdict(list)
        tenant_asset_ids = [asset.id for asset in tenant_assets]
        for finding in Finding.objects.filter(
            tenant=tenant,
            asset_id__in=tenant_asset_ids,
        ).select_related('vulnerability').order_by('-first_detected_at'):
            findings_by_asset[finding.asset_id].append({
                'id': str(finding.id),
                'title': finding.title,
                'severity': finding.severity,
                'status': finding.status,
                'vulnerability': finding.vulnerability.title,
                'cve': finding.vulnerability.cve,
                'cwe': finding.vulnerability.cwe,
                'target': (
                    (finding.normalized_data or {}).get('target')
                    or (finding.normalized_data or {}).get('uri')
                    or ''
                ),
                'first_detected_at': finding.first_detected_at.isoformat(),
            })

        groups = []
        for domain in root_domains:
            subdomains = []
            for asset in tenant_assets:
                if asset.id == root_asset.id:
                    continue
                for hostname in domains_by_asset[asset.id]:
                    if hostname.endswith(f'.{domain}'):
                        subdomains.append({
                            'hostname': hostname,
                            'asset_id': str(asset.id),
                            'asset_name': asset.name,
                            'asset_status': asset.status,
                            'findings': findings_by_asset[asset.id],
                        })
            groups.append({
                'domain': domain,
                'main_asset_name': root_asset.name,
                'findings': findings_by_asset[root_asset.id],
                'subdomains': sorted(subdomains, key=lambda item: (item['hostname'], item['asset_name'])),
            })
        return Response(groups)

    @action(detail=True, methods=['post'], permission_classes=(permissions.IsAuthenticated,), url_path='discovery-challenge')
    def discovery_challenge(self, request, pk=None):
        tenant, asset = self._require_tenant_asset(request, pk)
        domain = _validated_asset_domain(asset, request.data.get('domain'))
        if not domain:
            return Response(
                {'detail': 'The domain must be the asset hostname or a parent domain of an asset hostname.'},
                status=400,
            )
        verification, created = DomainOwnershipVerification.objects.get_or_create(
            tenant=tenant,
            asset=asset,
            domain=domain,
            defaults={'token': secrets.token_urlsafe(32)},
        )
        if not created and verification.verified_at and timezone.now() - verification.verified_at < timedelta(days=7):
            return Response({'domain': domain, 'verified': True})
        verification.token = secrets.token_urlsafe(32)
        verification.verified_at = None
        verification.discovered_hostnames = []
        verification.discovery_truncated = False
        verification.last_discovered_at = None
        verification.save(update_fields=[
            'token',
            'verified_at',
            'created_at',
            'discovered_hostnames',
            'discovery_truncated',
            'last_discovered_at',
        ])
        return Response({
            'domain': domain,
            'verified': False,
            'txt_record_name': f'_sarmat-verification.{domain}',
            'txt_record_value': verification.token,
            'expires_in_minutes': 60,
        })

    @action(detail=True, methods=['post'], permission_classes=(permissions.IsAuthenticated,), url_path='verify-domain')
    def verify_domain(self, request, pk=None):
        tenant, asset = self._require_tenant_asset(request, pk)
        domain = _validated_asset_domain(asset, request.data.get('domain'))
        if not domain:
            return Response({'detail': 'The requested domain is not in this asset scope.'}, status=400)
        verification = DomainOwnershipVerification.objects.filter(
            tenant=tenant,
            asset=asset,
            domain=domain,
        ).first()
        if not verification:
            return Response({'detail': 'Generate a DNS verification record first.'}, status=400)
        if verification.verified_at:
            return Response({'domain': domain, 'verified': True})
        if timezone.now() - verification.created_at > timedelta(hours=1):
            return Response({'detail': 'The DNS verification token expired. Generate a new one.'}, status=400)
        try:
            answers = dns.resolver.resolve(
                f'_sarmat-verification.{domain}',
                'TXT',
                lifetime=5,
            )
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return Response({'detail': 'The verification TXT record was not found yet.'}, status=400)
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            return Response({'detail': 'DNS verification could not reach a resolver. Try again shortly.'}, status=502)
        except dns.exception.DNSException:
            return Response({'detail': 'DNS verification failed. Check the TXT record and try again.'}, status=502)
        found = any(
            secrets.compare_digest(
                b''.join(record.strings).decode('utf-8', errors='replace'),
                verification.token,
            )
            for record in answers
        )
        if not found:
            return Response({'detail': 'The TXT record does not contain the expected verification token.'}, status=400)
        verification.verified_at = timezone.now()
        verification.save(update_fields=['verified_at'])
        return Response({'domain': domain, 'verified': True})

    @action(detail=True, methods=['post'], permission_classes=(permissions.IsAuthenticated,), url_path='discover-subdomains')
    def discover_subdomains(self, request, pk=None):
        tenant, asset = self._require_tenant_asset(request, pk)
        domain = _validated_asset_domain(asset, request.data.get('domain'))
        if not domain:
            return Response({'detail': 'The requested domain is not in this asset scope.'}, status=400)
        cache, _ = DomainOwnershipVerification.objects.get_or_create(
            tenant=tenant,
            asset=asset,
            domain=domain,
            defaults={'token': ''},
        )
        if cache.last_discovered_at and timezone.now() - cache.last_discovered_at < timedelta(minutes=10):
            return _passive_suggestion_response(
                domain,
                cache.discovered_hostnames,
                cached=True,
                truncated=cache.discovery_truncated,
                last_discovered_at=cache.last_discovered_at,
            )

        query = urlencode({'q': f'%.{domain}', 'output': 'json'})
        request_url = f'https://crt.sh/?{query}'
        ct_request = Request(
            request_url,
            headers={
                'Accept': 'application/json',
                'User-Agent': 'Sarmat-Passive-Inventory/1.0',
            },
        )
        try:
            with build_opener(_RejectRedirects()).open(ct_request, timeout=15) as response:
                if (urlsplit(response.geturl()).hostname or '').lower() != 'crt.sh':
                    return Response({'detail': 'The certificate data source redirected unexpectedly.'}, status=502)
                raw_data = response.read(4 * 1024 * 1024 + 1)
        except (HTTPError, URLError, TimeoutError, OSError):
            return Response({'detail': 'The passive certificate data source is temporarily unavailable.'}, status=502)
        if len(raw_data) > 4 * 1024 * 1024:
            return Response({'detail': 'The passive certificate response exceeded the size limit.'}, status=502)
        try:
            certificate_records = json.loads(raw_data)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return Response({'detail': 'The passive certificate data source returned invalid JSON.'}, status=502)
        if not isinstance(certificate_records, list):
            return Response({'detail': 'The passive certificate data source returned an unexpected response.'}, status=502)
        candidates = set()
        for record in certificate_records:
            if not isinstance(record, dict):
                continue
            names = [record.get('name_value', ''), record.get('common_name', '')]
            for value in names:
                if not isinstance(value, str):
                    continue
                for candidate in value.splitlines():
                    candidate = candidate.strip().removeprefix('*.').rstrip('.')
                    hostname = _domain_host(candidate)
                    if hostname and hostname.endswith(f'.{domain}'):
                        candidates.add(hostname)
        ordered_candidates = sorted(candidates)
        cache.discovered_hostnames = ordered_candidates[:500]
        cache.discovery_truncated = len(ordered_candidates) > 500
        cache.last_discovered_at = timezone.now()
        cache.save(update_fields=['discovered_hostnames', 'discovery_truncated', 'last_discovered_at'])
        return _passive_suggestion_response(
            domain,
            cache.discovered_hostnames,
            cached=False,
            truncated=cache.discovery_truncated,
            last_discovered_at=cache.last_discovered_at,
        )

    @action(detail=True, methods=['post'], permission_classes=(permissions.IsAuthenticated,), url_path='import-subdomains')
    def import_subdomains(self, request, pk=None):
        tenant, root_asset = self._require_tenant_asset(request, pk)
        domain = _validated_asset_domain(root_asset, request.data.get('domain'))
        hostnames = request.data.get('hostnames')
        if not domain:
            return Response({'detail': 'The requested domain is not in this asset scope.'}, status=400)
        cache = DomainOwnershipVerification.objects.filter(
            tenant=tenant,
            asset=root_asset,
            domain=domain,
        ).first()
        if not cache or not cache.last_discovered_at:
            return Response({'detail': 'Fetch passive suggestions before importing subdomains.'}, status=400)
        if not isinstance(hostnames, list) or not hostnames or len(hostnames) > 200:
            return Response({'detail': 'Select between 1 and 200 subdomain suggestions to import.'}, status=400)
        normalized_hostnames = []
        for value in hostnames:
            hostname = _domain_host(value) if isinstance(value, str) else None
            if not hostname or hostname == domain or not hostname.endswith(f'.{domain}'):
                return Response({'detail': 'Every selected hostname must be a subdomain of the requested domain.'}, status=400)
            if hostname not in cache.discovered_hostnames:
                return Response({'detail': 'Import only hostnames returned by the latest passive discovery results.'}, status=400)
            normalized_hostnames.append(hostname)
        if len(set(normalized_hostnames)) != len(normalized_hostnames):
            return Response({'detail': 'Duplicate hostnames were selected.'}, status=400)

        imported = []
        with transaction.atomic():
            for hostname in normalized_hostnames:
                asset = Asset.objects.filter(tenant=tenant, hostname__iexact=hostname).first()
                created_asset = asset is None
                if created_asset:
                    asset = Asset.objects.create(
                        tenant=tenant,
                        asset_type=root_asset.asset_type,
                        criticality=root_asset.criticality,
                        environment=root_asset.environment,
                        name=hostname,
                        hostname=hostname,
                        description='Imported from reviewed passive certificate-transparency suggestions.',
                    )
                target_url = f'https://{hostname}'
                target = WebTarget.objects.filter(
                    tenant=tenant,
                    asset=asset,
                    base_url__iexact=target_url,
                ).first()
                created_target = target is None
                if created_target:
                    target = WebTarget.objects.create(
                        tenant=tenant,
                        asset=asset,
                        target_type=WebTarget.TargetType.WEBSITE,
                        base_url=target_url,
                        authentication_required=False,
                        is_active=False,
                    )
                imported.append({
                    'hostname': hostname,
                    'asset_id': str(asset.id),
                    'asset_created': created_asset,
                    'target_id': str(target.id),
                    'target_created': created_target,
                })
        return Response({'imported': imported}, status=201)


class AssetAddressViewSet(ReadWriteViewSet):
    queryset = AssetAddress.objects.select_related('asset')
    serializer_class = AssetAddressSerializer


class AssetRelationshipViewSet(ReadWriteViewSet):
    queryset = AssetRelationship.objects.select_related('source_asset', 'target_asset')
    serializer_class = AssetRelationshipSerializer


class AssetHistoryViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = AssetHistory.objects.select_related('asset').order_by('-created_at')
    serializer_class = AssetHistorySerializer
    permission_classes = (permissions.AllowAny,)

# Create your views here.


def _asset_domain_names(asset):
    candidates = [asset.hostname]
    candidates.extend(
        address.address
        for address in asset.addresses.all()
        if address.address_type in (
            AssetAddress.AddressType.HOSTNAME,
            AssetAddress.AddressType.DOMAIN,
            AssetAddress.AddressType.URL,
        )
    )
    domains = set()
    for candidate in candidates:
        value = candidate.strip()
        if not value:
            continue
        hostname = _domain_host(value)
        if hostname:
            domains.add(hostname)
    return sorted(domains)


def _validated_asset_domain(asset, value):
    domain = _domain_host(value) if isinstance(value, str) else None
    if not domain:
        return None
    if any(hostname == domain or hostname.endswith(f'.{domain}') for hostname in _asset_domain_names(asset)):
        return domain
    return None


def _passive_suggestion_response(domain, candidates, cached, truncated=False, last_discovered_at=None):
    return Response({
        'domain': domain,
        'source': 'Certificate Transparency',
        'complete': False,
        'candidates': candidates,
        'truncated': truncated,
        'cached': cached,
        'last_discovered_at': last_discovered_at.isoformat() if last_discovered_at else None,
        'note': 'Passive certificate records are suggestions, not a complete DNS inventory. No hosts were contacted.',
    })


def _domain_host(value):
    try:
        parsed = urlsplit(value if '://' in value else f'//{value}')
        hostname = parsed.hostname
    except ValueError:
        return None
    if not hostname:
        return None
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass
    try:
        hostname = hostname.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        return None
    labels = hostname.split('.')
    if len(hostname) > 253 or len(labels) < 2:
        return None
    if any(
        not label
        or len(label) > 63
        or not label[0].isalnum()
        or not label[-1].isalnum()
        or any(not (character.isalnum() or character == '-') for character in label)
        for label in labels
    ):
        return None
    return hostname
