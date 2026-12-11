from django.shortcuts import render
from rest_framework import permissions, viewsets

from .models import Permission, Role, TenantMembership, User
from .serializers import (
    CreateUserSerializer,
    PermissionSerializer,
    RoleSerializer,
    TenantMembershipSerializer,
    UserSerializer,
)


class UserViewSet(viewsets.ModelViewSet):
    queryset = User.objects.all()
    permission_classes = (permissions.AllowAny,)

    def get_serializer_class(self):
        if self.action == 'create':
            return CreateUserSerializer
        return UserSerializer


class PermissionViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = Permission.objects.all().order_by('module', 'code')
    serializer_class = PermissionSerializer
    permission_classes = (permissions.AllowAny,)


class RoleViewSet(viewsets.ModelViewSet):
    queryset = Role.objects.select_related('tenant').prefetch_related('permissions')
    serializer_class = RoleSerializer
    permission_classes = (permissions.AllowAny,)


class TenantMembershipViewSet(viewsets.ModelViewSet):
    queryset = TenantMembership.objects.select_related('tenant', 'user').prefetch_related('roles')
    serializer_class = TenantMembershipSerializer
    permission_classes = (permissions.AllowAny,)

# Create your views here.
