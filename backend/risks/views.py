from django.shortcuts import render
from rest_framework import permissions, viewsets

from .models import ResidualRisk, RiskAcceptance, RiskAssessment, RiskLevel, RiskRegister, RiskTreatment
from .serializers import (
    ResidualRiskSerializer,
    RiskAcceptanceSerializer,
    RiskAssessmentSerializer,
    RiskLevelSerializer,
    RiskRegisterSerializer,
    RiskTreatmentSerializer,
)


class ReadWriteViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.AllowAny,)


class RiskLevelViewSet(ReadWriteViewSet):
    queryset = RiskLevel.objects.all()
    serializer_class = RiskLevelSerializer


class RiskRegisterViewSet(ReadWriteViewSet):
    queryset = RiskRegister.objects.select_related('tenant', 'asset', 'finding', 'owner')
    serializer_class = RiskRegisterSerializer


class RiskAssessmentViewSet(ReadWriteViewSet):
    queryset = RiskAssessment.objects.select_related('risk', 'risk_level')
    serializer_class = RiskAssessmentSerializer


class RiskTreatmentViewSet(ReadWriteViewSet):
    queryset = RiskTreatment.objects.select_related('risk')
    serializer_class = RiskTreatmentSerializer


class RiskAcceptanceViewSet(ReadWriteViewSet):
    queryset = RiskAcceptance.objects.select_related('risk', 'approved_by')
    serializer_class = RiskAcceptanceSerializer


class ResidualRiskViewSet(ReadWriteViewSet):
    queryset = ResidualRisk.objects.select_related('risk', 'residual_level')
    serializer_class = ResidualRiskSerializer
