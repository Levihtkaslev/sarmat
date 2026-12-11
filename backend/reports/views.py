from django.shortcuts import render
from django.http import FileResponse
from django.conf import settings
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from pathlib import Path

from .models import EmailLog, GeneratedReport, Notification, NotificationRecipient, NotificationRule, ReportTemplate
from .serializers import (
    EmailLogSerializer,
    GeneratedReportSerializer,
    NotificationRecipientSerializer,
    NotificationRuleSerializer,
    NotificationSerializer,
    ReportTemplateSerializer,
)


class ReadWriteViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.AllowAny,)


class ReportTemplateViewSet(ReadWriteViewSet):
    queryset = ReportTemplate.objects.all()
    serializer_class = ReportTemplateSerializer


class GeneratedReportViewSet(ReadWriteViewSet):
    queryset = GeneratedReport.objects.select_related('tenant', 'audit', 'template', 'generated_by')
    serializer_class = GeneratedReportSerializer

    @action(detail=False, methods=['post'])
    def generate(self, request):
        tenant_id = request.headers.get('X-Tenant-ID')
        membership = request.user.memberships.filter(tenant_id=tenant_id, is_active=True).select_related('tenant').first() if request.user.is_authenticated else None
        if not membership:
            return Response({'detail': 'Valid tenant membership is required.'}, status=status.HTTP_403_FORBIDDEN)

        template_id = request.data.get('template')
        template = ReportTemplate.objects.filter(id=template_id).filter(tenant=None) .first()
        if not template:
            template = ReportTemplate.objects.filter(id=template_id, tenant=membership.tenant).first()
        if not template:
            return Response({'detail': 'Report template not found.'}, status=status.HTTP_404_NOT_FOUND)

        audit_id = request.data.get('audit')
        audit = None
        if audit_id:
            from audits.models import AuditProject
            audit = AuditProject.objects.filter(id=audit_id, tenant=membership.tenant).first()
            if not audit:
                return Response({'detail': 'Audit not found.'}, status=status.HTTP_404_NOT_FOUND)

        report = GeneratedReport.objects.create(
            tenant=membership.tenant,
            audit=audit,
            template=template,
            report_type=template.report_type,
            parameters=request.data.get('parameters') or {},
            generated_by=request.user,
        )
        from .service import generate_report
        generate_report(report)
        report.refresh_from_db()
        return Response(self.get_serializer(report).data)

    @action(detail=True, methods=['get'])
    def download(self, request, pk=None):
        report = self.get_object()
        tenant_id = request.headers.get('X-Tenant-ID')
        if not tenant_id or not request.user.is_authenticated:
            return Response({'detail': 'Authentication and tenant context are required.'}, status=status.HTTP_403_FORBIDDEN)
        membership = request.user.memberships.filter(tenant_id=tenant_id, tenant=report.tenant, is_active=True).exists()
        if not membership:
            return Response({'detail': 'Not authorized for this report.'}, status=status.HTTP_403_FORBIDDEN)
        if report.file_reference:
            file_path = Path(settings.MEDIA_ROOT) / report.file_reference
            if file_path.is_file():
                media_type = 'application/pdf' if file_path.suffix.lower() == '.pdf' else 'text/csv'
                return FileResponse(file_path.open('rb'), as_attachment=True, filename=file_path.name, content_type=media_type)
        return Response({'detail': 'Generated report file is unavailable.'}, status=status.HTTP_404_NOT_FOUND)


class NotificationRuleViewSet(ReadWriteViewSet):
    queryset = NotificationRule.objects.select_related('tenant')
    serializer_class = NotificationRuleSerializer


class NotificationViewSet(ReadWriteViewSet):
    queryset = Notification.objects.select_related('tenant')
    serializer_class = NotificationSerializer


class NotificationRecipientViewSet(ReadWriteViewSet):
    queryset = NotificationRecipient.objects.select_related('notification', 'user')
    serializer_class = NotificationRecipientSerializer


class EmailLogViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = EmailLog.objects.select_related('notification').order_by('-sent_at')
    serializer_class = EmailLogSerializer
    permission_classes = (permissions.AllowAny,)

# Create your views here.
