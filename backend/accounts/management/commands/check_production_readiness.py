import socket

from django.conf import settings
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = 'Report local production readiness and configuration gaps'

    def handle(self, *args, **options):
        checks = []

        checks.append(('Database', 'PASS' if settings.DATABASES['default']['ENGINE'].endswith('postgresql') else 'WARN', 'PostgreSQL is recommended for production'))
        checks.append(('Debug mode', 'PASS' if not settings.DEBUG else 'WARN', 'DEBUG should be false'))
        secret = settings.SECRET_KEY
        weak_secret = len(secret) < 50 or secret == 'development-only-secret-key'
        checks.append(('Secret key', 'FAIL' if weak_secret else 'PASS', 'Use a long random secret'))
        checks.append(('SSL redirect', 'PASS' if settings.SECURE_SSL_REDIRECT else 'WARN', 'Enable behind HTTPS or at the reverse proxy'))
        checks.append(('Secure cookies', 'PASS' if settings.SESSION_COOKIE_SECURE and settings.CSRF_COOKIE_SECURE else 'WARN', 'Enable when HTTPS is active'))
        checks.append(('HSTS', 'PASS' if settings.SECURE_HSTS_SECONDS else 'WARN', 'Configure after HTTPS is verified'))

        redis_port_open = False
        try:
            with socket.create_connection(('127.0.0.1', 6379), timeout=1):
                redis_port_open = True
        except OSError:
            pass
        checks.append(('Redis', 'PASS' if redis_port_open else 'WARN', 'Required for Celery workers'))

        for name, result, detail in checks:
            style = self.style.SUCCESS if result == 'PASS' else self.style.WARNING if result == 'WARN' else self.style.ERROR
            self.stdout.write(f'{style(result):<6} {name:<16} {detail}')
