from rest_framework import serializers

from .models import ScannerEngine


class ScannerEngineSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScannerEngine
        fields = ('id', 'tenant', 'code', 'name', 'version', 'is_active')
        read_only_fields = ('id',)
