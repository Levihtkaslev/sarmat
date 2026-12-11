from rest_framework import serializers

from .models import Finding, FindingEvidence, FindingReview, Vulnerability


class VulnerabilitySerializer(serializers.ModelSerializer):
    class Meta:
        model = Vulnerability
        fields = ('id', 'cve', 'cwe', 'title', 'description')


class FindingEvidenceSerializer(serializers.ModelSerializer):
    class Meta:
        model = FindingEvidence
        fields = ('id', 'finding', 'evidence_type', 'storage_reference', 'content_hash', 'metadata', 'collected_at')
        read_only_fields = ('id', 'collected_at')


class FindingReviewSerializer(serializers.ModelSerializer):
    class Meta:
        model = FindingReview
        fields = ('id', 'finding', 'reviewer', 'decision', 'comments', 'reviewed_at')
        read_only_fields = ('id', 'reviewed_at')


class FindingSerializer(serializers.ModelSerializer):
    evidence = FindingEvidenceSerializer(many=True, read_only=True)

    class Meta:
        model = Finding
        fields = ('id', 'tenant', 'asset', 'execution', 'vulnerability', 'title', 'description', 'severity', 'cvss_score', 'status', 'normalized_data', 'evidence', 'first_detected_at', 'last_seen_at')
        read_only_fields = ('id', 'first_detected_at', 'last_seen_at')
