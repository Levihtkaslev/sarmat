from django.core.management.base import BaseCommand

from accounts.models import Permission


PERMISSIONS = (
    ('ASSETS_VIEW', 'Assets', 'View assets'),
    ('ASSETS_MANAGE', 'Assets', 'Create and manage assets'),
    ('AUDITS_VIEW', 'Audits', 'View audits'),
    ('AUDITS_MANAGE', 'Audits', 'Create and manage audits'),
    ('AGENTS_VIEW', 'Agents', 'View scan agents'),
    ('AGENTS_MANAGE', 'Agents', 'Register and manage scan agents'),
    ('FINDINGS_VIEW', 'Findings', 'View security findings'),
    ('FINDINGS_REVIEW', 'Findings', 'Review and approve findings'),
    ('RISK_VIEW', 'Risk', 'View risk assessments'),
    ('RISK_MANAGE', 'Risk', 'Manage risk treatment'),
    ('REPORTS_VIEW', 'Reports', 'View reports'),
    ('REPORTS_GENERATE', 'Reports', 'Generate reports'),
    ('USERS_MANAGE', 'Administration', 'Manage users and memberships'),
    ('ROLES_MANAGE', 'Administration', 'Manage roles and permissions'),
)


class Command(BaseCommand):
    help = 'Create the initial platform permission catalog'

    def handle(self, *args, **options):
        created_count = 0
        for code, module, name in PERMISSIONS:
            _, created = Permission.objects.update_or_create(
                code=code,
                defaults={'module': module, 'name': name},
            )
            created_count += int(created)
        self.stdout.write(self.style.SUCCESS(f'Seeded {len(PERMISSIONS)} permissions ({created_count} new).'))
