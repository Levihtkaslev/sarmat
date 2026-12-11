import hashlib
import hmac

from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed

from .models import Agent


class AgentPrincipal:
    is_authenticated = True
    is_anonymous = False


class AgentCredentialAuthentication(BaseAuthentication):
    def authenticate(self, request):
        agent_id = request.headers.get('X-Agent-ID')
        supplied_token = request.headers.get('X-Agent-Token')
        if not agent_id and not supplied_token:
            return None
        if not agent_id or not supplied_token:
            raise AuthenticationFailed('Both X-Agent-ID and X-Agent-Token are required.')

        try:
            agent = Agent.objects.get(id=agent_id)
        except (Agent.DoesNotExist, ValueError):
            raise AuthenticationFailed('Invalid agent credentials.') from None

        if agent.status != Agent.Status.ACTIVE or not agent.credential_hash:
            raise AuthenticationFailed('Agent credentials are inactive.')
        token_hash = hashlib.sha256(supplied_token.encode('utf-8')).hexdigest()
        if not hmac.compare_digest(agent.credential_hash, token_hash):
            raise AuthenticationFailed('Invalid agent credentials.')
        return AgentPrincipal(), agent

    def authenticate_header(self, request):
        return 'Agent'
