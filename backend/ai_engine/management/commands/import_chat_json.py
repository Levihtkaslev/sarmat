import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from accounts.models import User
from ai_engine.models import AIConversation, AIConversationMessage
from tenants.models import Tenant


class Command(BaseCommand):
    help = 'Import a Copilot chat.json export into AI conversations'

    def add_arguments(self, parser):
        parser.add_argument('file', type=str)
        parser.add_argument('--email', type=str)
        parser.add_argument('--tenant', type=str)
        parser.add_argument('--replace', action='store_true')

    def handle(self, *args, **options):
        file_path = Path(options['file']).expanduser()
        if not file_path.is_file():
            raise CommandError(f'Chat file does not exist: {file_path}')

        try:
            with file_path.open('r', encoding='utf-8') as chat_file:
                payload = json.load(chat_file)
        except json.JSONDecodeError as exc:
            raise CommandError(f'Invalid JSON: {exc}')

        requests = payload.get('requests')
        if not isinstance(requests, list):
            raise CommandError('Invalid chat export: expected a "requests" list')

        user = self._get_user(options['email'])
        tenant = self._get_tenant(options['tenant'], user)

        if options['replace']:
            AIConversation.objects.filter(tenant=tenant, user=user).delete()

        imported_conversations = 0
        imported_messages = 0

        with transaction.atomic():
            for index, request in enumerate(requests, start=1):
                if not isinstance(request, dict):
                    continue

                message = request.get('message') or {}
                user_text = message.get('text') if isinstance(message, dict) else ''
                if not isinstance(user_text, str):
                    user_text = ''

                if not user_text.strip():
                    continue

                title = ' '.join(user_text.split())
                title = (title[:297] + '...') if len(title) > 300 else title
                conversation = AIConversation.objects.create(
                    tenant=tenant,
                    user=user,
                    title=title,
                )

                AIConversationMessage.objects.create(
                    conversation=conversation,
                    role=AIConversationMessage.Role.USER,
                    content=user_text,
                )
                imported_messages += 1

                assistant_text = self._assistant_text(request.get('response'))
                if assistant_text:
                    AIConversationMessage.objects.create(
                        conversation=conversation,
                        role=AIConversationMessage.Role.ASSISTANT,
                        content=assistant_text,
                    )
                    imported_messages += 1

                imported_conversations += 1

        self.stdout.write(
            self.style.SUCCESS(
                f'Imported {imported_conversations} conversations and '
                f'{imported_messages} messages.'
            )
        )

    def _get_user(self, email):
        if email:
            try:
                return User.objects.get(email=email)
            except User.DoesNotExist:
                raise CommandError(f'User not found: {email}')

        user = User.objects.filter(is_active=True).order_by('date_joined').first()
        if not user:
            raise CommandError('No active platform user found')
        return user

    def _get_tenant(self, tenant_code, user):
        if tenant_code:
            try:
                return Tenant.objects.get(code=tenant_code)
            except Tenant.DoesNotExist:
                raise CommandError(f'Tenant not found: {tenant_code}')

        membership = user.memberships.filter(is_active=True).select_related('tenant').first()
        if not membership:
            raise CommandError(f'No active tenant membership found for {user.email}')
        return membership.tenant

    @staticmethod
    def _assistant_text(response):
        if not isinstance(response, list):
            return ''

        fragments = []
        for item in response:
            if not isinstance(item, dict):
                continue
            kind = item.get('kind')
            value = item.get('value')
            if kind not in (None, 'value'):
                continue
            if isinstance(value, str) and value.strip():
                fragments.append(value.strip())
            elif isinstance(value, list):
                for entry in value:
                    if isinstance(entry, str) and entry.strip():
                        fragments.append(entry.strip())

        deduplicated = []
        seen = set()
        for fragment in fragments:
            if fragment not in seen:
                seen.add(fragment)
                deduplicated.append(fragment)
        return '\n\n'.join(deduplicated)
