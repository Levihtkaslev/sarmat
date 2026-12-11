from uuid import UUID

from django.db.models import Q
from django.shortcuts import render
from rest_framework import permissions, viewsets

from .models import Finding, FindingEvidence, FindingReview, Vulnerability
from .serializers import FindingEvidenceSerializer, FindingReviewSerializer, FindingSerializer, VulnerabilitySerializer


class ReadWriteViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.AllowAny,)


class VulnerabilityViewSet(ReadWriteViewSet):
    queryset = Vulnerability.objects.all()
    serializer_class = VulnerabilitySerializer


class FindingViewSet(ReadWriteViewSet):
    queryset = Finding.objects.select_related('tenant', 'asset', 'execution', 'vulnerability').prefetch_related('evidence').order_by('-first_detected_at')
    serializer_class = FindingSerializer

    def get_queryset(self):
        queryset = super().get_queryset()
        imported = Q(normalized_data__has_key='scanner', normalized_data__scanner__in=[
            'ZAP_REPORT_IMPORT', 'OFFLINE_HTML_REVIEW', 'SOURCE_SECURITY_REVIEW', 'PASSIVE_SECURITY_REVIEW',
        ])
        if self.request.user.is_authenticated:
            try:
                tenant_id = UUID(self.request.headers.get('X-Tenant-ID', ''))
            except ValueError:
                tenant_id = None
            if tenant_id and self.request.user.memberships.filter(tenant_id=tenant_id, is_active=True).exists():
                return queryset.filter(~imported | Q(tenant_id=tenant_id))
        return queryset.exclude(imported)


class FindingEvidenceViewSet(ReadWriteViewSet):
    queryset = FindingEvidence.objects.select_related('finding')
    serializer_class = FindingEvidenceSerializer


class FindingReviewViewSet(ReadWriteViewSet):
    queryset = FindingReview.objects.select_related('finding', 'reviewer')
    serializer_class = FindingReviewSerializer
