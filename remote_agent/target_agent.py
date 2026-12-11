import base64
import io
import json
import os
import platform
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import requests
from mss import mss
from PIL import Image

from endpoint_health import collect_endpoint_protection
from windows_posture import collect_windows_posture


DEFAULT_API_URL = 'http://127.0.0.1:8000'
AGENT_VERSION = '0.3.0'
POSTURE_INTERVAL_SECONDS = 15 * 60


class SarmatTargetAgent:
    def __init__(self, api_url, agent_id, agent_token):
        parsed_url = urlsplit(api_url)
        hostname = (parsed_url.hostname or '').lower()
        local_http = parsed_url.scheme == 'http' and hostname in ('localhost', '127.0.0.1', '::1')
        if (parsed_url.scheme != 'https' and not local_http) or not hostname or parsed_url.username or parsed_url.password:
            raise ValueError('Use an HTTPS Sarmat URL; HTTP is allowed only for localhost testing.')
        self.api_url = api_url.rstrip('/')
        self.agent_id = agent_id
        self.agent_token = agent_token
        self.sequence = 0
        self.last_heartbeat_at = 0
        self.windows_posture = None

    def agent_headers(self):
        return {'X-Agent-ID': self.agent_id, 'X-Agent-Token': self.agent_token}

    def poll_jobs(self):
        response = requests.get(
            f'{self.api_url}/api/v1/agent-jobs/poll/',
            headers=self.agent_headers(),
            timeout=15,
        )
        response.raise_for_status()
        payload = response.json()
        if isinstance(payload, list):
            return payload
        return payload.get('results', payload)

    def capture_frame(self):
        with mss() as screen:
            monitor = screen.monitors[1]
            screenshot = screen.grab(monitor)
            image = Image.frombytes('RGB', screenshot.size, screenshot.rgb)
            buffer = io.BytesIO()
            image.save(buffer, format='JPEG', quality=65)
            return buffer.getvalue(), screenshot.width, screenshot.height

    def upload_frame(self, job):
        frame, width, height = self.capture_frame()
        session_payload = job.get('payload', {})
        session_id = session_payload.get('session_id')
        session_token = session_payload.get('session_token')
        if not session_id or not session_token:
            return

        self.sequence += 1
        response = requests.post(
            f'{self.api_url}/api/v1/remote-sessions/{session_id}/upload-frame/',
            headers={'X-Agent-ID': self.agent_id, 'X-Session-Token': session_token},
            json={
                'image': base64.b64encode(frame).decode('ascii'),
                'sequence': self.sequence,
                'width': width,
                'height': height,
            },
            timeout=20,
        )
        response.raise_for_status()

    def send_heartbeat(self):
        details = {
            'platform': platform.platform(),
            'processor': platform.processor(),
            'hostname': socket.gethostname(),
            'agent_version': AGENT_VERSION,
            'endpoint_protection': collect_endpoint_protection(),
        }
        if self.windows_posture is not None:
            details['windows_posture'] = self.windows_posture
        requests.post(
            f'{self.api_url}/api/v1/agent-heartbeats/',
            headers=self.agent_headers(),
            json={'health_status': 'HEALTHY', 'details': details},
            timeout=15,
        ).raise_for_status()

    def write_status(self, message):
        try:
            log_dir = os.environ.get('SARMAT_LOG_DIR', os.path.join(os.environ.get('PROGRAMDATA', '.'), 'SarmatAgent'))
            os.makedirs(log_dir, exist_ok=True)
            with open(os.path.join(log_dir, 'status.log'), 'a', encoding='utf-8') as log_file:
                log_file.write(f'{time.strftime("%Y-%m-%d %H:%M:%S")} {message}\n')
        except Exception:
            pass

    def run(self):
        if platform.system() != 'Windows':
            self.run_loop()
            return
        with ThreadPoolExecutor(max_workers=1) as posture_worker:
            self.run_loop(posture_worker)

    def run_loop(self, posture_worker=None):
        posture_check = None
        next_posture_check = 0
        while True:
            try:
                now = time.monotonic()
                if posture_check is not None and posture_check.done():
                    completed_check, posture_check = posture_check, None
                    self.windows_posture = completed_check.result()
                    self.last_heartbeat_at = now - 60
                if posture_worker is not None and posture_check is None and now >= next_posture_check:
                    posture_check = posture_worker.submit(collect_windows_posture)
                    next_posture_check = now + POSTURE_INTERVAL_SECONDS
                if now - self.last_heartbeat_at >= 60:
                    self.send_heartbeat()
                    self.last_heartbeat_at = now
                jobs = self.poll_jobs()
                for job in jobs:
                    if job.get('status') in ('ASSIGNED', 'RUNNING') and job.get('job_type') == 'REMOTE_SESSION':
                        self.upload_frame(job)
            except requests.RequestException as error:
                self.write_status(f'Connection error: {error}')
                print(f'Agent connection error: {error}')
            except Exception as error:
                self.write_status(f'Agent error: {error}')
                print(f'Agent error: {error}')
            time.sleep(2)


if __name__ == '__main__':
    config_path = os.environ.get('SARMAT_AGENT_CONFIG')
    config = {}
    if config_path:
        with open(config_path, 'r', encoding='utf-8-sig') as config_file:
            config = json.load(config_file)
    agent_id = os.environ.get('SARMAT_AGENT_ID') or config.get('agent_id')
    agent_token = os.environ.get('SARMAT_AGENT_TOKEN') or config.get('agent_token')
    if not agent_id or not agent_token:
        raise RuntimeError('An agent ID and token are required for an enrolled agent.')

    agent = SarmatTargetAgent(
        api_url=os.environ.get('SARMAT_API_URL') or config.get('api_url') or DEFAULT_API_URL,
        agent_id=agent_id,
        agent_token=agent_token,
    )
    agent.run()
