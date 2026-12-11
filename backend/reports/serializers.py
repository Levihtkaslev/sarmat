from rest_framework import serializers

from .models import EmailLog, GeneratedReport, Notification, NotificationRecipient, NotificationRule, ReportTemplate


class ReportTemplateSerializer(serializers.ModelSerializer):
    class Meta:
        model = ReportTemplate
        fields = ('id', 'tenant', 'name', 'report_type', 'format', 'template_data', 'is_active')


class GeneratedReportSerializer(serializers.ModelSerializer):
    class Meta:
        model = GeneratedReport
        fields = ('id', 'tenant', 'audit', 'template', 'report_type', 'file_reference', 'status', 'parameters', 'generated_by', 'created_at', 'completed_at')
        read_only_fields = ('id', 'created_at', 'completed_at')


class NotificationRuleSerializer(serializers.ModelSerializer):
    class Meta:
        model = NotificationRule
        fields = ('id', 'tenant', 'event_type', 'channels', 'is_active')


class NotificationSerializer(serializers.ModelSerializer):
    class Meta:
        model = Notification
        fields = ('id', 'tenant', 'event_type', 'message', 'payload', 'status', 'created_at')
        read_only_fields = ('id', 'created_at')


class NotificationRecipientSerializer(serializers.ModelSerializer):
    class Meta:
        model = NotificationRecipient
        fields = ('id', 'notification', 'user', 'delivered', 'delivered_at')


class EmailLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = EmailLog
        fields = ('id', 'notification', 'recipient_email', 'delivery_status', 'provider_message_id', 'error_message', 'sent_at')
