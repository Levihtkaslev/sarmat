from django.db import migrations


DEFAULT_TYPES = (
    ('WEB_APPLICATION', 'Web Application Security'),
    ('API_SECURITY', 'API Security'),
    ('NETWORK_SECURITY', 'Network Security'),
)


def create_default_audit_types(apps, schema_editor):
    AuditType = apps.get_model('audits', 'AuditType')
    for code, name in DEFAULT_TYPES:
        AuditType.objects.get_or_create(
            tenant=None,
            code=code,
            defaults={'name': name},
        )


def remove_default_audit_types(apps, schema_editor):
    AuditType = apps.get_model('audits', 'AuditType')
    for code, _ in DEFAULT_TYPES:
        AuditType.objects.filter(
            tenant=None,
            code=code,
            projects__isnull=True,
        ).delete()


class Migration(migrations.Migration):

    dependencies = [
        ('audits', '0001_initial'),
    ]

    operations = [
        migrations.RunPython(create_default_audit_types, remove_default_audit_types),
    ]
