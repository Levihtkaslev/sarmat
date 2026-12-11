from rest_framework import serializers

from .models import Branch, Organization


class BranchSerializer(serializers.ModelSerializer):
    class Meta:
        model = Branch
        fields = ('id', 'tenant', 'organization', 'name', 'code', 'is_active')
        read_only_fields = ('id',)


class OrganizationSerializer(serializers.ModelSerializer):
    branches = BranchSerializer(many=True, read_only=True)

    class Meta:
        model = Organization
        fields = ('id', 'tenant', 'name', 'code', 'is_active', 'created_at', 'updated_at', 'branches')
        read_only_fields = ('id', 'created_at', 'updated_at')
