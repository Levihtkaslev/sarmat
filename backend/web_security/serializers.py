from uuid import UUID

from rest_framework import serializers

from .models import APIEndpoint, WebAssessment, WebTarget


class WebTargetSerializer(serializers.ModelSerializer):
    class Meta:
        model = WebTarget
        fields = ('id', 'tenant', 'asset', 'target_type', 'base_url', 'authentication_required', 'is_active', 'created_at')
        read_only_fields = ('id', 'created_at')


class APIEndpointSerializer(serializers.ModelSerializer):
    class Meta:
        model = APIEndpoint
        fields = ('id', 'tenant', 'target', 'method', 'path', 'requires_authentication', 'description')
        read_only_fields = ('id',)


class WebAssessmentSerializer(serializers.ModelSerializer):
    def validate(self, attrs):
        if 'status' in self.initial_data:
            raise serializers.ValidationError({
                'status': 'Assessment status is managed by assessment execution.',
            })
        if self.instance is not None and 'configuration' in self.initial_data:
            raise serializers.ValidationError({
                'configuration': 'Assessment configuration cannot be changed after creation.',
            })
        return attrs

    def validate_configuration(self, value):
        if not isinstance(value, dict):
            raise serializers.ValidationError('Expected an object.')

        allowed_keys = {'scanner', 'api_endpoint', 'homepage_method'}
        unexpected_keys = set(value) - allowed_keys
        if unexpected_keys:
            raise serializers.ValidationError(
                f'Unsupported assessment configuration fields: {", ".join(sorted(unexpected_keys))}.'
            )

        scanner = value.get('scanner', 'ZAP')
        if scanner not in ('ZAP', 'API_ENDPOINT_CHECK', 'SAFE_WEB_CHECK'):
            raise serializers.ValidationError('Unsupported scanner.')

        if scanner == 'ZAP' and ('api_endpoint' in value or 'homepage_method' in value):
            raise serializers.ValidationError('API check options require the API endpoint check scanner.')

        if scanner in ('API_ENDPOINT_CHECK', 'SAFE_WEB_CHECK'):
            has_endpoint = 'api_endpoint' in value
            has_homepage_method = 'homepage_method' in value
            if has_endpoint == has_homepage_method:
                raise serializers.ValidationError(
                    'Provide either an API endpoint or a homepage method.'
                )
            if has_homepage_method and value['homepage_method'] not in ('GET', 'HEAD'):
                raise serializers.ValidationError('Homepage checks support GET or HEAD only.')
            if scanner == 'SAFE_WEB_CHECK' and (
                has_endpoint or not has_homepage_method or value['homepage_method'] != 'GET'
            ):
                raise serializers.ValidationError(
                    'Safe web reviews require a homepage GET check.'
                )
            if has_endpoint:
                try:
                    value = {**value, 'api_endpoint': str(UUID(str(value['api_endpoint'])))}
                except (TypeError, ValueError, AttributeError) as error:
                    raise serializers.ValidationError('The API endpoint ID must be a UUID.') from error

        return value

    class Meta:
        model = WebAssessment
        fields = ('id', 'tenant', 'audit', 'target', 'profile', 'status', 'configuration', 'created_at')
        read_only_fields = ('id', 'status', 'created_at')


class AssessmentUploadScopeSerializer(serializers.Serializer):
    target = serializers.UUIDField()
    audit = serializers.UUIDField()


class ZAPReportUploadSerializer(AssessmentUploadScopeSerializer):
    report = serializers.FileField()
