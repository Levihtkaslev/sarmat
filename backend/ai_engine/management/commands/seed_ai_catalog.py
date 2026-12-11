from django.core.management.base import BaseCommand
from django.conf import settings

from ai_engine.models import AIModel, AIProvider, AIPromptTemplate


class Command(BaseCommand):
    help = 'Seed local AI provider and safe prompt templates'

    def handle(self, *args, **options):
        provider, _ = AIProvider.objects.update_or_create(
            tenant=None,
            name='Local Ollama',
            defaults={
                'provider_type': 'LOCAL',
                'base_url': getattr(settings, 'OLLAMA_URL', 'http://127.0.0.1:11434/api/chat'),
                'is_active': True,
            },
        )
        model_identifier = getattr(settings, 'OLLAMA_MODEL', 'llama3.2:3b')
        AIModel.objects.update_or_create(
            provider=provider,
            model_identifier=model_identifier,
            defaults={'name': model_identifier, 'is_active': True},
        )

        prompts = (
            ('Finding Analyst', 'FINDING_ANALYSIS', 'Explain the verified finding using only supplied evidence. Respond in English, state uncertainty clearly, do not invent vulnerabilities or system details, and recommend verification before remediation when evidence is insufficient.'),
            ('Remediation Assistant', 'REMEDIATION', 'Recommend safe, environment-specific remediation steps. Require auditor approval and include verification steps. Do not execute changes.'),
            ('Risk Analyst', 'RISK_ANALYSIS', 'Explain business risk based on asset criticality, finding evidence and likelihood-impact data. Distinguish verified facts from assumptions.'),
            ('Report Generator', 'REPORT_SUMMARY', 'Generate a concise audit summary from verified findings and evidence. Preserve source references and avoid unsupported conclusions.'),
        )

        for name, purpose, template in prompts:
            AIPromptTemplate.objects.update_or_create(
                tenant=None,
                name=name,
                purpose=purpose,
                defaults={'version': 1, 'template': template},
            )

        self.stdout.write(self.style.SUCCESS(
            f'Seeded local Ollama provider, {model_identifier}, and {len(prompts)} prompt templates.'
        ))
