import { useState } from 'react'

function powerShellLiteral(value: string) {
  return "'" + value.replaceAll("'", "''") + "'"
}

export function AgentInstallCommand({ agentId, serverUrl }: { agentId: string; serverUrl: string }) {
  const [feedback, setFeedback] = useState('')
  const command = [
    "Set-Location 'C:\\Sarmat\\remote_agent'",
    '.\\install.ps1 -AgentId ' + powerShellLiteral(agentId) + ' -ApiUrl ' + powerShellLiteral(serverUrl),
  ].join('\n')

  async function copyCommand() {
    try {
      await navigator.clipboard.writeText(command)
      setFeedback('PowerShell command copied.')
    } catch {
      setFeedback('Copy the command directly from the text box.')
    }
  }

  return (
    <>
      <p>Copy the remote_agent folder to C:\Sarmat\remote_agent on the target PC. Run these commands in Windows PowerShell as Administrator, then paste the token when prompted.</p>
      <label>PowerShell installation command<textarea rows={4} readOnly value={command} onFocus={(event) => event.currentTarget.select()} /></label>
      <button type="button" className="master-tab" onClick={copyCommand}>Copy PowerShell command</button>
      {feedback && <small role="status">{feedback}</small>}
    </>
  )
}
