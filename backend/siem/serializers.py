from rest_framework import serializers

from .models import DetectionRule, IndicatorOfCompromise, SecurityAlert, SecurityEvent, ThreatCorrelation, ThreatFeed


class SecurityEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityEvent
        fields = ('id', 'tenant', 'asset', 'source', 'event_type', 'severity', 'raw_payload', 'normalized_payload', 'occurred_at', 'ingested_at')
        read_only_fields = ('id', 'ingested_at')


class DetectionRuleSerializer(serializers.ModelSerializer):
    class Meta:
        model = DetectionRule
        fields = ('id', 'tenant', 'name', 'rule_type', 'query', 'severity', 'is_active')


class SecurityAlertSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityAlert
        fields = ('id', 'tenant', 'rule', 'event', 'incident', 'title', 'status', 'severity', 'details', 'created_at')
        read_only_fields = ('id', 'created_at')


class ThreatFeedSerializer(serializers.ModelSerializer):
    class Meta:
        model = ThreatFeed
        fields = ('id', 'tenant', 'name', 'feed_type', 'source_url', 'is_active')


class IndicatorOfCompromiseSerializer(serializers.ModelSerializer):
    class Meta:
        model = IndicatorOfCompromise
        fields = ('id', 'tenant', 'feed', 'ioc_type', 'value', 'confidence', 'source', 'first_seen_at', 'last_seen_at')
        read_only_fields = ('id', 'first_seen_at', 'last_seen_at')


class ThreatCorrelationSerializer(serializers.ModelSerializer):
    class Meta:
        model = ThreatCorrelation
        fields = ('id', 'tenant', 'event', 'ioc', 'confidence', 'detected_at')
        read_only_fields = ('id', 'detected_at')
