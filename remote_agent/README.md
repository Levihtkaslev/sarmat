# Sarmat Target Agent

The target agent uses a pre-enrolled agent ID and one-time-issued token to authenticate its heartbeats and job polling. The token is stored as a hash by Sarmat and is only returned during enrollment or token rotation. Protect the token like a password and do not send it over an untrusted connection.

The current agent reports host details and locally detected endpoint-protection posture. This is inventory/status reporting only: it is not an antivirus scanner, EDR prevention engine, or proof that a host is protected. Windows checks Microsoft Defender; Linux checks for ClamAV components; macOS reports XProtect metadata without asserting real-time protection.

Agent 0.3.0 adds **Windows device checks** under **Remote Systems → Managed systems**. It reports the Windows version and build, firewall profiles, BitLocker for the system drive, and pending software updates visible in the local Windows Update catalog. The local catalog can be out of date. The agent checks on startup and every 15 minutes and shows unavailable checks with a reason when Windows cannot read them. Use the updated source-based agent on enrolled Windows devices to receive this data.

## Enroll and install on Windows

1. In Sarmat, open **Remote Systems** and enroll an agent. Copy the agent ID and one-time token from the result dialog. The token is not recoverable later; rotate it if lost.
2. Transfer this `remote_agent` folder to the target using a trusted channel.
3. Use a valid HTTPS Sarmat URL unless testing locally on the same machine. Do not send the token to a server over plain HTTP.
4. Open Administrator PowerShell in this folder and run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install.ps1 -AgentId '<agent ID>' -ApiUrl 'https://sarmat.example.com'
```

The installer prompts for the token using a masked input. It writes the token to `agent-config.json` with a restrictive Windows ACL and registers a per-user logon task. The token is not placed in the task command line or a batch file. The installer uses an existing Python installation or offers Python 3.12 through `winget`.

The task runs when the installing Windows user logs on. This prototype does not yet install a Windows service or guarantee operation before that user logs in.

## Run manually on Linux or macOS

Install Python 3.12 and the packages from `requirements.txt`, then create a JSON config file readable only by the agent's service account:

```json
{
  "api_url": "https://sarmat.example.com",
  "agent_id": "<agent ID>",
  "agent_token": "<one-time token>"
}
```

Set `SARMAT_AGENT_CONFIG` to the config file path and run `python target_agent.py` from this folder. Configure the operating system's service manager and file permissions before using it unattended.

## Limitations

- The agent currently authenticates heartbeats and polls jobs; full multi-platform packaging, secure update signing, telemetry ingestion, detection, prevention, and response are future phases.
- Remote screen-session capability is separate from endpoint-protection status reporting.
