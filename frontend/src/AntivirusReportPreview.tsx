import { useState } from 'react'
import { getSignatureUpdatedAt } from './endpointProtection'

type Report = {
  format: string
  provider: string
  checked_at: string
  antivirus_enabled?: boolean | null
  real_time_protection?: boolean | null
  signature_last_updated?: string | null
  reason?: string | null
}

function formatDate(value?: string | null) {
  return getSignatureUpdatedAt(value)?.toLocaleString() ?? 'Unknown'
}

function protectionValue(value?: boolean | null) {
  return value === true ? 'Enabled' : value === false ? 'Disabled' : 'Unknown'
}

export function AntivirusReportPreview() {
  const [report, setReport] = useState<Report | null>(null)
  const [error, setError] = useState('')

  async function preview(file?: File) {
    setReport(null)
    setError('')
    if (!file) return
    try {
      if (file.size > 32_768) throw new Error('Report is too large.')
      const data = JSON.parse((await file.text()).replace(/^\uFEFF/, '')) as Report | null
      if (data?.format !== 'sarmat-antivirus-v1' || data.provider !== 'Microsoft Defender' ||
          typeof data.checked_at !== 'string' || !getSignatureUpdatedAt(data.checked_at)) {
        throw new Error('Select a Sarmat antivirus report.')
      }
      setReport(data)
    } catch (error) {
      setError(error instanceof SyntaxError ? 'Select a valid Sarmat antivirus JSON report.' : error instanceof Error ? error.message : 'Unable to open the report.')
    }
  }

  return (
    <details className="remote-windows-posture">
      <summary>View an antivirus report</summary>
      <p>Open a report shared by the device owner. The preview stays in this browser.</p>
      <label>Antivirus report <input type="file" accept=".json,application/json" onChange={(event) => void preview(event.target.files?.[0])} /></label>
      {error && <p role="alert">{error}</p>}
      {report && <div className="remote-health">
        <dl>
          <dt>Provider</dt><dd>{report.provider}</dd>
          <dt>Checked at</dt><dd>{formatDate(report.checked_at)}</dd>
          <dt>Antivirus</dt><dd>{protectionValue(report.antivirus_enabled)}</dd>
          <dt>Real-time protection</dt><dd>{protectionValue(report.real_time_protection)}</dd>
          <dt>Signatures updated</dt><dd>{formatDate(report.signature_last_updated)}</dd>
        </dl>
        {typeof report.reason === 'string' && report.reason && <small>{report.reason}</small>}
      </div>}
    </details>
  )
}
