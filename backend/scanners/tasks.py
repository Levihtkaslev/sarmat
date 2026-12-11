import logging

from celery import shared_task
from django.utils import timezone

from audits.models import AuditScope, AuditType
from web_security.models import APIEndpoint, WebAssessment


logger = logging.getLogger(__name__)


@shared_task(bind=True)
def execute_nmap_scan(self, scan_job_id: str):
    return {
        'scan_job_id': scan_job_id,
        'status': 'QUEUED_FOR_AGENT',
        'message': 'Nmap execution must be performed by an authorized customer agent.',
    }


def _fail_web_assessment(assessment_id, message):
    current = WebAssessment.objects.filter(
        pk=assessment_id,
        status__in=(WebAssessment.Status.QUEUED, WebAssessment.Status.RUNNING),
    ).values('configuration').first()
    if not current:
        return False

    configuration = dict(current['configuration'] or {})
    configuration['error'] = message
    configuration['progress'] = {
        'phase': 'failed',
        'message': message,
        'updated_at': timezone.now().isoformat(),
    }
    return bool(WebAssessment.objects.filter(
        pk=assessment_id,
        status__in=(WebAssessment.Status.QUEUED, WebAssessment.Status.RUNNING),
    ).update(status=WebAssessment.Status.FAILED, configuration=configuration))


@shared_task(bind=True, name='scanners.execute_web_assessment')
def execute_web_assessment(self, assessment_id: str):
    try:
        assessment = WebAssessment.objects.select_related(
            'tenant', 'audit', 'target', 'target__asset',
        ).get(pk=assessment_id)
    except WebAssessment.DoesNotExist:
        logger.warning('Web assessment %s no longer exists.', assessment_id)
        return {'assessment_id': assessment_id, 'status': 'MISSING'}

    task_id = str(self.request.id or '')
    configuration = dict(assessment.configuration or {})
    if assessment.status != WebAssessment.Status.QUEUED:
        return {'assessment_id': assessment_id, 'status': assessment.status, 'skipped': True}
    if not task_id or configuration.get('task_id') != task_id:
        logger.warning('Ignoring an untracked or stale task for web assessment %s.', assessment_id)
        return {'assessment_id': assessment_id, 'status': assessment.status, 'skipped': True}

    configuration['started_at'] = timezone.now().isoformat()
    configuration['progress'] = {
        'phase': 'validating',
        'message': 'Revalidating the target, audit status, and authorized scope.',
        'updated_at': timezone.now().isoformat(),
    }
    claimed = WebAssessment.objects.filter(
        pk=assessment.pk,
        status=WebAssessment.Status.QUEUED,
        configuration__task_id=task_id,
    ).update(status=WebAssessment.Status.RUNNING, configuration=configuration)
    if not claimed:
        assessment.refresh_from_db()
        return {'assessment_id': assessment_id, 'status': assessment.status, 'skipped': True}

    try:
        assessment.refresh_from_db()
        if assessment.audit.status != 'IN_PROGRESS':
            message = 'The audit is no longer in progress; the assessment was not started.'
            _fail_web_assessment(assessment_id, message)
            return {'assessment_id': assessment_id, 'status': 'FAILED', 'message': message}
        if not assessment.target.is_active:
            message = 'The target is paused; the assessment was not started.'
            _fail_web_assessment(assessment_id, message)
            return {'assessment_id': assessment_id, 'status': 'FAILED', 'message': message}
        if not AuditScope.objects.filter(
            audit=assessment.audit,
            asset=assessment.target.asset,
            included=True,
        ).exists():
            message = 'The target asset is no longer included in the audit scope.'
            _fail_web_assessment(assessment_id, message)
            return {'assessment_id': assessment_id, 'status': 'FAILED', 'message': message}

        scanner = assessment.configuration.get('scanner')
        if assessment.audit.audit_type.code == AuditType.PASSIVE_WEB_REVIEW and scanner not in ('API_ENDPOINT_CHECK', 'SAFE_WEB_CHECK'):
            message = 'This audit is scoped to passive HTTP checks.'
            _fail_web_assessment(assessment_id, message)
            return {'assessment_id': assessment_id, 'status': 'FAILED', 'message': message}

        if scanner in ('API_ENDPOINT_CHECK', 'SAFE_WEB_CHECK'):
            homepage_method = assessment.configuration.get('homepage_method')
            if scanner == 'SAFE_WEB_CHECK':
                endpoint = APIEndpoint(method='GET', path='/', target=assessment.target, tenant=assessment.tenant)
            elif homepage_method in ('GET', 'HEAD') and not assessment.configuration.get('api_endpoint'):
                endpoint = APIEndpoint(method=homepage_method, path='/', target=assessment.target, tenant=assessment.tenant)
            else:
                endpoint = APIEndpoint.objects.filter(
                    pk=assessment.configuration.get('api_endpoint'),
                    tenant=assessment.tenant,
                    target=assessment.target,
                ).first()
            if not endpoint:
                message = 'The registered API endpoint no longer belongs to this tenant and target.'
                _fail_web_assessment(assessment_id, message)
                return {'assessment_id': assessment_id, 'status': 'FAILED', 'message': message}
            from .service import execute_api_endpoint_check

            execute_api_endpoint_check(assessment, endpoint)
        else:
            from .service import execute_zap_for_assessment

            execute_zap_for_assessment(assessment)
    except Exception as error:
        logger.exception('Web assessment %s failed in its background task.', assessment_id)
        _fail_web_assessment(assessment_id, f'Background assessment failed: {error}')
        raise

    assessment.refresh_from_db()
    return {
        'assessment_id': assessment_id,
        'status': assessment.status,
        'findings_created': assessment.configuration.get('findings_created', 0),
    }
