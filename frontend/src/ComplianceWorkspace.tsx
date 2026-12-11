import { useEffect, useState, type FormEvent } from 'react'

type Choice = { id: string; name: string }
type Control = {
  id: string; code: string; title: string; version: string; status: string; notes: string
  evidence: { reference: string; notes: string }[]
}
type Review = {
  controls: Control[]
  assets: Choice[]
  agents: Choice[]
  findings: { id: string; title: string }[]
  gaps: { control: string; description: string; status: string }[]
  overdue: { title: string; finding: string; due_at: string; status: string; owner: string }[]
}
export type ComplianceReportRecord = { id: string; framework: string; audit: string; generated_at: string; has_snapshot: boolean }
const statuses = ['NOT_ASSESSED', 'COMPLIANT', 'PARTIAL', 'NON_COMPLIANT', 'NOT_APPLICABLE']
const label = (value: string) => value.toLowerCase().replaceAll('_', ' ')

async function readJson<T>(response: Response): Promise<T> {
  const body = await response.json()
  if (!response.ok) {
    const message = Object.values(body as Record<string, unknown>).flat().find((value) => typeof value === 'string')
    throw new Error(typeof message === 'string' ? message : 'The compliance request failed.')
  }
  return body
}

export function ComplianceWorkspace({ audits, frameworks, reports, request, onReport }: {
  audits: Choice[]
  frameworks: Choice[]
  reports: ComplianceReportRecord[]
  request: (path: string, options?: RequestInit) => Promise<Response>
  onReport: (report: ComplianceReportRecord) => void
}) {
  const [audit, setAudit] = useState('')
  const [framework, setFramework] = useState('')
  const [review, setReview] = useState<Review | null>(null)
  const [controlId, setControlId] = useState('')
  const [source, setSource] = useState('')
  const [revision, setRevision] = useState(0)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const control = review?.controls.find((item) => item.id === controlId)

  useEffect(() => {
    if (!audit || !framework) return
    const controller = new AbortController()
    const query = new URLSearchParams({ audit, framework })
    void request(`control-assessments/audit-review/?${query}`, { signal: controller.signal })
      .then(readJson<Review>)
      .then((data) => { if (!controller.signal.aborted) setReview(data) })
      .catch((error: Error) => { if (!controller.signal.aborted) setError(error.message) })
    return () => controller.abort()
  }, [audit, framework, request, revision])

  function resetSelection() {
    setReview(null)
    setControlId('')
    setSource('')
    setError('')
    setMessage('')
  }

  async function submit(path: string, fields: Record<string, unknown>, generate = false) {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const response = await request(path, { method: 'POST', body: JSON.stringify({ audit, framework, ...fields }) })
      if (generate) {
        onReport(await readJson<ComplianceReportRecord>(response))
        setMessage('Report generated. Download it from Generated reports.')
      } else {
        await readJson(response)
        setReview(null)
        setSource('')
        setRevision((value) => value + 1)
        setMessage('Control assessment saved.')
      }
    } catch (error) {
      setError(error instanceof Error ? error.message : 'The compliance request failed.')
    } finally {
      setBusy(false)
    }
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const evidence = source === 'finding' ? { finding: data.get('finding') }
      : source === 'endpoint' ? { agent: data.get('agent'), asset: data.get('asset'), check: data.get('check') } : {}
    void submit('control-assessments/audit-review/', { control: controlId, status: data.get('status'), notes: data.get('notes'), ...evidence })
  }

  async function download(report: ComplianceReportRecord) {
    setError('')
    try {
      const response = await request(`compliance-reports/${report.id}/download/`)
      if (!response.ok) throw new Error('Unable to download the report.')
      const url = URL.createObjectURL(await response.blob())
      const link = document.createElement('a')
      link.href = url
      link.download = `compliance-${report.id}.csv`
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Unable to download the report.')
    }
  }

  return (
    <section className="panel compliance-panel compliance-workspace">
      <h2>Audit control review</h2>
      <div className="finding-task-form">
        <label>Audit<select value={audit} disabled={busy} onChange={(event) => { resetSelection(); setAudit(event.target.value) }}>
          <option value="">Select an audit</option>{audits.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select></label>
        <label>Framework<select value={framework} disabled={busy} onChange={(event) => { resetSelection(); setFramework(event.target.value) }}>
          <option value="">Select a framework</option>{frameworks.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select></label>
      </div>
      {error && <p role="alert" className="web-target-error">{error}</p>}
      {message && <p role="status">{message}</p>}
      {audit && framework && !review && !error && <p role="status">Loading audit controls…</p>}
      {review && <>
        <button type="button" className="master-tab" disabled={busy} onClick={() => void submit('compliance-reports/generate/', {}, true)}>Generate CSV report</button>
        <ul className="finding-task-list">
          {review.controls.map((item) => <li key={item.id}><button type="button" className="master-tab" aria-pressed={controlId === item.id} disabled={busy} onClick={() => { setControlId(item.id); setSource('') }}>{item.code} · {item.title} · {label(item.status)}</button></li>)}
        </ul>
        {review.controls.length === 0 && <p>No controls are configured for the current framework version.</p>}
        {control && <form key={control.id} className="finding-task-form" onSubmit={save}>
          <h3>{control.title}</h3>
          <label>Assessment status<select name="status" defaultValue={control.status}>{statuses.map((status) => <option key={status} value={status}>{label(status)}</option>)}</select></label>
          <label>Assessment or exception notes<textarea name="notes" maxLength={10000} defaultValue={control.notes} /></label>
          <label>Attach evidence<select value={source} onChange={(event) => setSource(event.target.value)}>
            <option value="">No new evidence</option><option value="finding">Audit-scope finding</option><option value="endpoint">Endpoint check</option>
          </select></label>
          {source === 'finding' && <label>Finding<select name="finding" defaultValue="" required><option value="">Select a finding</option>{review.findings.map((item) => <option key={item.id} value={item.id}>{item.title}</option>)}</select></label>}
          {source === 'endpoint' && <>
            <label>Scoped asset represented by this agent<select name="asset" defaultValue="" required><option value="">Select an asset</option>{review.assets.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
            <label>Reporting agent<select name="agent" defaultValue="" required><option value="">Select an agent</option>{review.agents.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
            <label>Check<select name="check"><option value="endpoint_protection">Antivirus and real-time protection</option><option value="operating_system">Operating system</option><option value="firewall">Firewall</option><option value="bitlocker">BitLocker</option><option value="updates">Pending updates</option></select></label>
          </>}
          <button type="submit" className="master-tab" disabled={busy}>Save assessment</button>
          {control.evidence.length > 0 && <ul className="finding-task-list">{control.evidence.map((item, index) => <li key={index}><b>{item.reference}</b><small>{item.notes}</small></li>)}</ul>}
        </form>}
        <h3>Compliance gaps</h3>
        {review.gaps.length ? <ul className="finding-task-list">{review.gaps.map((gap, index) => <li key={index}>{gap.control} · {gap.description} · {label(gap.status)}</li>)}</ul> : <p>No gaps recorded for this review.</p>}
        <h3>Overdue remediation</h3>
        {review.overdue.length ? <ul className="finding-task-list">{review.overdue.map((task, index) => <li key={index}><b>{task.title}</b><small>{task.finding} · {task.owner || 'Unassigned'} · Due {new Date(task.due_at).toLocaleString()}</small></li>)}</ul> : <p>No overdue tasks for this audit scope.</p>}
      </>}
      <h3>Generated reports</h3>
      {reports.length ? <ul className="finding-task-list">{reports.map((report) => <li key={report.id}>
        <span>{audits.find((item) => item.id === report.audit)?.name || 'Audit'} · {frameworks.find((item) => item.id === report.framework)?.name || 'Framework'} · {new Date(report.generated_at).toLocaleString()}</span>
        {report.has_snapshot && <button type="button" className="master-tab" onClick={() => void download(report)}>Download CSV</button>}
      </li>)}</ul> : <p>No compliance reports generated.</p>}
    </section>
  )
}
