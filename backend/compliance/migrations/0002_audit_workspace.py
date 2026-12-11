from django.db import migrations, models


def seed_internal_controls(apps, schema_editor):
    Framework = apps.get_model('compliance', 'ComplianceFramework')
    Version = apps.get_model('compliance', 'FrameworkVersion')
    Control = apps.get_model('compliance', 'ComplianceControl')
    framework, _ = Framework.objects.get_or_create(
        tenant=None, code='SARMAT-ENDPOINT',
        defaults={'name': 'Sarmat Endpoint Baseline', 'description': 'Internal Windows endpoint and remediation controls.'},
    )
    version, _ = Version.objects.get_or_create(framework=framework, version='1.0')
    for code, title in (
        ('EP-01', 'Antivirus and real-time protection'),
        ('EP-02', 'Windows firewall profiles'),
        ('EP-03', 'System drive encryption'),
        ('EP-04', 'OS and software update visibility'),
        ('VM-01', 'Vulnerability remediation and verification'),
    ):
        Control.objects.get_or_create(framework_version=version, control_code=code, defaults={'title': title})


class Migration(migrations.Migration):
    dependencies = [('compliance', '0001_initial')]

    operations = [
        migrations.AddField(model_name='compliancereport', name='snapshot', field=models.JSONField(blank=True, default=dict)),
        migrations.RunPython(seed_internal_controls, migrations.RunPython.noop),
    ]
