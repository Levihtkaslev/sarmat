from django.urls import path
from rest_framework.routers import DefaultRouter

from accounts.views import PermissionViewSet, RoleViewSet, TenantMembershipViewSet, UserViewSet
from agents.policy import EndpointPolicyViewSet, EndpointResponseViewSet
from agents.views import (
    AgentCapabilityViewSet,
    AgentCertificateViewSet,
    AgentHeartbeatViewSet,
    AgentJobViewSet,
    AgentUpdateViewSet,
    AgentViewSet,
)
from ai_engine.views import (
    AIAnalysisJobViewSet,
    AIConversationMessageViewSet,
    AIConversationViewSet,
    AIModelViewSet,
    AIProviderViewSet,
    AIPromptTemplateViewSet,
    AIRecommendationViewSet,
    AIUsageLogViewSet,
)
from assets.views import (
    AssetAddressViewSet,
    AssetCriticalityViewSet,
    AssetHistoryViewSet,
    AssetRelationshipViewSet,
    AssetTypeViewSet,
    AssetViewSet,
    EnvironmentViewSet,
    TagViewSet,
)
from audits.views import (
    AuditAssignmentViewSet,
    AuditProjectViewSet,
    AuditScheduleViewSet,
    AuditScopeViewSet,
    AuditTypeViewSet,
    ScanExecutionViewSet,
    ScanJobViewSet,
    ScanProfileViewSet,
)
from compliance.views import (
    ComplianceControlViewSet,
    ComplianceFrameworkViewSet,
    ComplianceGapViewSet,
    ComplianceReportViewSet,
    ControlAssessmentViewSet,
    ControlEvidenceViewSet,
    FrameworkVersionViewSet,
)
from findings.views import FindingEvidenceViewSet, FindingReviewViewSet, FindingViewSet, VulnerabilityViewSet
from incidents.views import (
    IncidentInvestigationViewSet,
    IncidentViewSet,
    RemediationHistoryViewSet,
    RemediationTaskViewSet,
    RemediationVerificationViewSet,
)
from organizations.views import BranchViewSet, OrganizationViewSet
from reports.views import (
    EmailLogViewSet,
    GeneratedReportViewSet,
    NotificationRecipientViewSet,
    NotificationRuleViewSet,
    NotificationViewSet,
    ReportTemplateViewSet,
)
from remote_control.views import (
    LocalNetworkIPDetailView,
    LocalNetworkIPListView,
    RemoteApprovalViewSet,
    RemoteAuditEventViewSet,
    RemoteFileTransferViewSet,
    RemoteSessionViewSet,
)
from risks.views import ResidualRiskViewSet, RiskAcceptanceViewSet, RiskAssessmentViewSet, RiskLevelViewSet, RiskRegisterViewSet, RiskTreatmentViewSet
from scanners.views import ScannerEngineViewSet
from siem.views import (
    DetectionRuleViewSet,
    IndicatorOfCompromiseViewSet,
    SecurityAlertViewSet,
    SecurityEventViewSet,
    ThreatCorrelationViewSet,
    ThreatFeedViewSet,
)
from tenants.views import SubscriptionPlanViewSet, SubscriptionViewSet, TenantUsageViewSet, TenantViewSet
from web_security.views import APIEndpointViewSet, WebAssessmentViewSet, WebTargetViewSet

router = DefaultRouter()
router.register('users', UserViewSet, basename='user')
router.register('permissions', PermissionViewSet, basename='permission')
router.register('roles', RoleViewSet, basename='role')
router.register('memberships', TenantMembershipViewSet, basename='membership')
router.register('tenants', TenantViewSet, basename='tenant')
router.register('subscription-plans', SubscriptionPlanViewSet, basename='subscription-plan')
router.register('subscriptions', SubscriptionViewSet, basename='subscription')
router.register('tenant-usage', TenantUsageViewSet, basename='tenant-usage')
router.register('organizations', OrganizationViewSet, basename='organization')
router.register('branches', BranchViewSet, basename='branch')
router.register('asset-types', AssetTypeViewSet, basename='asset-type')
router.register('asset-criticalities', AssetCriticalityViewSet, basename='asset-criticality')
router.register('environments', EnvironmentViewSet, basename='environment')
router.register('asset-tags', TagViewSet, basename='asset-tag')
router.register('assets', AssetViewSet, basename='asset')
router.register('asset-addresses', AssetAddressViewSet, basename='asset-address')
router.register('asset-relationships', AssetRelationshipViewSet, basename='asset-relationship')
router.register('asset-history', AssetHistoryViewSet, basename='asset-history')
router.register('agents', AgentViewSet, basename='agent')
router.register('endpoint-policies', EndpointPolicyViewSet, basename='endpoint-policy')
router.register('endpoint-responses', EndpointResponseViewSet, basename='endpoint-response')
router.register('agent-capabilities', AgentCapabilityViewSet, basename='agent-capability')
router.register('agent-certificates', AgentCertificateViewSet, basename='agent-certificate')
router.register('agent-heartbeats', AgentHeartbeatViewSet, basename='agent-heartbeat')
router.register('agent-jobs', AgentJobViewSet, basename='agent-job')
router.register('agent-updates', AgentUpdateViewSet, basename='agent-update')
router.register('audit-types', AuditTypeViewSet, basename='audit-type')
router.register('audits', AuditProjectViewSet, basename='audit')
router.register('audit-scopes', AuditScopeViewSet, basename='audit-scope')
router.register('audit-assignments', AuditAssignmentViewSet, basename='audit-assignment')
router.register('audit-schedules', AuditScheduleViewSet, basename='audit-schedule')
router.register('scan-profiles', ScanProfileViewSet, basename='scan-profile')
router.register('scan-jobs', ScanJobViewSet, basename='scan-job')
router.register('scan-executions', ScanExecutionViewSet, basename='scan-execution')
router.register('scanner-engines', ScannerEngineViewSet, basename='scanner-engine')
router.register('ai-providers', AIProviderViewSet, basename='ai-provider')
router.register('ai-models', AIModelViewSet, basename='ai-model')
router.register('ai-prompt-templates', AIPromptTemplateViewSet, basename='ai-prompt-template')
router.register('ai-analysis-jobs', AIAnalysisJobViewSet, basename='ai-analysis-job')
router.register('ai-recommendations', AIRecommendationViewSet, basename='ai-recommendation')
router.register('ai-conversations', AIConversationViewSet, basename='ai-conversation')
router.register('ai-conversation-messages', AIConversationMessageViewSet, basename='ai-conversation-message')
router.register('ai-usage', AIUsageLogViewSet, basename='ai-usage')
router.register('compliance-frameworks', ComplianceFrameworkViewSet, basename='compliance-framework')
router.register('framework-versions', FrameworkVersionViewSet, basename='framework-version')
router.register('compliance-controls', ComplianceControlViewSet, basename='compliance-control')
router.register('control-assessments', ControlAssessmentViewSet, basename='control-assessment')
router.register('control-evidence', ControlEvidenceViewSet, basename='control-evidence')
router.register('compliance-gaps', ComplianceGapViewSet, basename='compliance-gap')
router.register('compliance-reports', ComplianceReportViewSet, basename='compliance-report')
router.register('report-templates', ReportTemplateViewSet, basename='report-template')
router.register('generated-reports', GeneratedReportViewSet, basename='generated-report')
router.register('notification-rules', NotificationRuleViewSet, basename='notification-rule')
router.register('notifications', NotificationViewSet, basename='notification')
router.register('notification-recipients', NotificationRecipientViewSet, basename='notification-recipient')
router.register('email-logs', EmailLogViewSet, basename='email-log')
router.register('incidents', IncidentViewSet, basename='incident')
router.register('incident-investigations', IncidentInvestigationViewSet, basename='incident-investigation')
router.register('remediation-tasks', RemediationTaskViewSet, basename='remediation-task')
router.register('remediation-verifications', RemediationVerificationViewSet, basename='remediation-verification')
router.register('remediation-history', RemediationHistoryViewSet, basename='remediation-history')
router.register('vulnerabilities', VulnerabilityViewSet, basename='vulnerability')
router.register('findings', FindingViewSet, basename='finding')
router.register('finding-evidence', FindingEvidenceViewSet, basename='finding-evidence')
router.register('finding-reviews', FindingReviewViewSet, basename='finding-review')
router.register('risk-levels', RiskLevelViewSet, basename='risk-level')
router.register('risks', RiskRegisterViewSet, basename='risk')
router.register('risk-assessments', RiskAssessmentViewSet, basename='risk-assessment')
router.register('risk-treatments', RiskTreatmentViewSet, basename='risk-treatment')
router.register('risk-acceptances', RiskAcceptanceViewSet, basename='risk-acceptance')
router.register('residual-risks', ResidualRiskViewSet, basename='residual-risk')
router.register('web-targets', WebTargetViewSet, basename='web-target')
router.register('api-endpoints', APIEndpointViewSet, basename='api-endpoint')
router.register('web-assessments', WebAssessmentViewSet, basename='web-assessment')
router.register('remote-sessions', RemoteSessionViewSet, basename='remote-session')
router.register('remote-approvals', RemoteApprovalViewSet, basename='remote-approval')
router.register('remote-audit-events', RemoteAuditEventViewSet, basename='remote-audit-event')
router.register('remote-file-transfers', RemoteFileTransferViewSet, basename='remote-file-transfer')
router.register('security-events', SecurityEventViewSet, basename='security-event')
router.register('detection-rules', DetectionRuleViewSet, basename='detection-rule')
router.register('security-alerts', SecurityAlertViewSet, basename='security-alert')
router.register('threat-feeds', ThreatFeedViewSet, basename='threat-feed')
router.register('iocs', IndicatorOfCompromiseViewSet, basename='ioc')
router.register('threat-correlations', ThreatCorrelationViewSet, basename='threat-correlation')

urlpatterns = [
    path('local-network-ips/', LocalNetworkIPListView.as_view(), name='local-network-ip-list'),
    path('local-network-ips/<uuid:pk>/', LocalNetworkIPDetailView.as_view(), name='local-network-ip-detail'),
] + router.urls
