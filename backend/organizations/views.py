from django.shortcuts import render
from rest_framework import permissions, viewsets

from .models import Branch, Organization
from .serializers import BranchSerializer, OrganizationSerializer


class OrganizationViewSet(viewsets.ModelViewSet):
    queryset = Organization.objects.select_related('tenant').prefetch_related('branches')
    serializer_class = OrganizationSerializer
    permission_classes = (permissions.AllowAny,)


class BranchViewSet(viewsets.ModelViewSet):
    queryset = Branch.objects.select_related('tenant', 'organization')
    serializer_class = BranchSerializer
    permission_classes = (permissions.AllowAny,)

# Create your views here.
