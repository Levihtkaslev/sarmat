import ipaddress

from rest_framework import serializers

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


class AssetTypeSerializer(serializers.ModelSerializer):
    class Meta:
        model = AssetType
        fields = ('id', 'tenant', 'name', 'code', 'is_active')


class AssetCriticalitySerializer(serializers.ModelSerializer):
    class Meta:
        model = AssetCriticality
        fields = ('id', 'tenant', 'name', 'code', 'score')


class EnvironmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Environment
        fields = ('id', 'tenant', 'name', 'code')


class TagSerializer(serializers.ModelSerializer):
    class Meta:
        model = Tag
        fields = ('id', 'tenant', 'name')


class AssetAddressSerializer(serializers.ModelSerializer):
    class Meta:
        model = AssetAddress
        fields = ('id', 'asset', 'address_type', 'address')

    def validate(self, attrs):
        address_type = attrs.get('address_type', self.instance.address_type if self.instance else None)
        address = attrs.get('address', self.instance.address if self.instance else '')
        if address_type in (AssetAddress.AddressType.IPV4, AssetAddress.AddressType.IPV6):
            try:
                parsed_address = ipaddress.ip_address(address)
            except ValueError as error:
                raise serializers.ValidationError({'address': 'Enter a valid IP address.'}) from error
            expected_version = 4 if address_type == AssetAddress.AddressType.IPV4 else 6
            if parsed_address.version != expected_version:
                raise serializers.ValidationError({
                    'address': f'Enter a valid IPv{expected_version} address.',
                })
        return attrs


class AssetRelationshipSerializer(serializers.ModelSerializer):
    class Meta:
        model = AssetRelationship
        fields = ('id', 'source_asset', 'target_asset', 'relationship_type', 'created_at')
        read_only_fields = ('id', 'created_at')


class AssetHistorySerializer(serializers.ModelSerializer):
    class Meta:
        model = AssetHistory
        fields = ('id', 'asset', 'action', 'old_value', 'new_value', 'created_at')
        read_only_fields = ('id', 'created_at')


class AssetSerializer(serializers.ModelSerializer):
    addresses = AssetAddressSerializer(many=True, read_only=True)

    class Meta:
        model = Asset
        fields = (
            'id', 'tenant', 'asset_type', 'criticality', 'environment',
            'name', 'hostname', 'description', 'status', 'tags', 'metadata',
            'addresses', 'created_at', 'updated_at',
        )
        read_only_fields = ('id', 'created_at', 'updated_at')
