import { useEffect, useState, type FormEvent } from 'react'

type Device = { id: string; name: string }
type Evaluation = Device & { status: string; checks: Record<string, string> }
type Policy = { id: string; name: string; checks: string[]; agents: Evaluation[] }
type Catalog = {
  can_administer: boolean
  checks: Record<string, string>
  response_actions: Record<string, string>
  agents: Device[]
  policies: Policy[]
}
type ResponseRecord = {
  id: string; agent_name: string; action: string; tool: string; reason: string; status: string
  history: { status: string; actor: string; at: string; notes: string; reference: string }[]
}
type Props = {
  request: (path: string, options?: RequestInit) => Promise<Response>
  readList: <T>(path: string, signal?: AbortSignal) => Promise<T[]>
}

const labels: Record<string, string> = { MET: 'Meets policy', UNMET: 'Needs attention', UNKNOWN: 'Unknown' }
const displayStatus = (status: string) => labels[status] || status.toLowerCase().replaceAll('_', ' ')

async function json<T>(response: Response): Promise<T> {
  const data = await response.json()
  if (!response.ok) {
    const reason = Object.values(data as Record<string, unknown>).flat().find((value) => typeof value === 'string')
    throw new Error(typeof reason === 'string' ? reason : 'The endpoint policy request failed.')
  }
  return data
}

export function EndpointPolicies({ request, readList }: Props) {
  const [catalog, setCatalog] = useState<Catalog | null>(null)
  const [records, setRecords] = useState<ResponseRecord[]>([])
  const [revision, setRevision] = useState(0)
  const [editing, setEditing] = useState<Policy | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [loadError, setLoadError] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    void Promise.all([
      request('endpoint-policies/', { signal: controller.signal }).then(json<Catalog>),
      readList<ResponseRecord>('endpoint-responses/', controller.signal),
    ]).then(([policies, responses]) => {
      if (controller.signal.aborted) return
      setCatalog(policies)
      setRecords(responses)
      setLoadError('')
    }).catch((error: Error) => { if (!controller.signal.aborted) setLoadError(error.message) })
    return () => controller.abort()
  }, [request, readList, revision])

  async function submit<T>(path: string, method: string, data: object, saved: (result: T) => void) {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      saved(await json<T>(await request(path, { method, body: JSON.stringify(data) })))
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Unable to save your changes.')
    } finally {
      setBusy(false)
    }
  }

  function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    void submit<Policy>(editing ? `endpoint-policies/${editing.id}/` : 'endpoint-policies/', editing ? 'PUT' : 'POST', {
      name: form.get('name'), checks: form.getAll('checks'), agents: form.getAll('agents'),
    }, (policy) => {
      setCatalog((current) => current && {
        ...current, policies: [...current.policies.filter((item) => item.id !== policy.id), policy].sort((a, b) => a.name.localeCompare(b.name)),
      })
      setEditing(policy)
      setMessage('Policy saved.')
    })
  }

  function requestResponse(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    void submit<ResponseRecord>('endpoint-responses/', 'POST', Object.fromEntries(new FormData(form)), (response) => {
      setRecords((items) => [response, ...items])
      form.reset()
      setMessage('Response request submitted for review.')
    })
  }

  function recordTransition(event: FormEvent<HTMLFormElement>, record: ResponseRecord) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const data = Object.fromEntries(form)
    if (!data.reference) delete data.reference
    void submit<ResponseRecord>(`endpoint-responses/${record.id}/transition/`, 'POST', data, (response) => {
      setRecords((items) => items.map((item) => item.id === response.id ? response : item))
      setMessage('Response history updated.')
    })
  }

  return (
    <section className="panel compliance-panel compliance-workspace">
      <h2>Endpoint policies</h2>
      <button type="button" className="master-tab" disabled={busy} onClick={() => setRevision((value) => value + 1)}>Refresh policy results</button>
      {loadError && <p role="alert">{loadError}</p>}
      {error && <p className="web-target-error" role="alert">{error}</p>}
      {message && <p role="status">{message}</p>}
      {!catalog && !loadError && <p role="status">Loading endpoint policies…</p>}
      {catalog && <>
        {!catalog.policies.length && <p>No device group policies yet.</p>}
        {catalog.policies.map((policy) => <article key={policy.id} className="finding-task-form">
          <h3>{policy.name}</h3>
          <small>{policy.agents.filter((agent) => agent.status === 'UNMET').length} need attention · {policy.agents.filter((agent) => agent.status === 'UNKNOWN').length} unknown</small>
          {policy.agents.length === 0 && <p>No devices assigned.</p>}
          <ul className="finding-task-list">{policy.agents.map((agent) => <li key={agent.id}>
            <b>{agent.name} · {displayStatus(agent.status)}</b>
            <small>{Object.entries(agent.checks).map(([key, state]) => `${catalog.checks[key]}: ${displayStatus(state)}`).join(' · ')}</small>
          </li>)}</ul>
          {catalog.can_administer && <button type="button" disabled={busy} className="master-tab" onClick={() => setEditing(policy)}>Edit policy</button>}
        </article>)}
        {catalog.can_administer && <form key={editing?.id || 'new'} className="finding-task-form" onSubmit={savePolicy}>
          <h3>{editing ? `Edit ${editing.name}` : 'Create a device group policy'}</h3>
          <label>Group name<input name="name" maxLength={120} defaultValue={editing?.name} required /></label>
          <label>Devices<select name="agents" multiple required defaultValue={editing?.agents.map((agent) => agent.id)}>
            {catalog.agents.map((agent) => <option key={agent.id} value={agent.id}>{agent.name}</option>)}
          </select></label>
          <label>Required checks<select name="checks" multiple required defaultValue={editing?.checks}>
            {Object.entries(catalog.checks).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
          </select></label>
          <button type="submit" className="master-tab" disabled={busy}>Save policy</button>
          {editing && <button type="button" className="master-tab" disabled={busy} onClick={() => setEditing(null)}>New policy</button>}
        </form>}
        <form className="finding-task-form" onSubmit={requestResponse}>
          <h3>Request an endpoint response</h3>
          <p>After approval, use your endpoint tool and record its result here.</p>
          <label>Device<select name="agent" defaultValue="" required><option value="">Select a device</option>
            {catalog.agents.map((agent) => <option key={agent.id} value={agent.id}>{agent.name}</option>)}
          </select></label>
          <label>Action<select name="action" required>{Object.entries(catalog.response_actions).map(([key, name]) => <option key={key} value={key}>{name}</option>)}</select></label>
          <label>Endpoint tool<input name="tool" maxLength={100} required /></label>
          <label>Reason<textarea name="reason" maxLength={4000} required /></label>
          <button type="submit" className="master-tab" disabled={busy}>Submit request</button>
        </form>
        <h3>Response history</h3>
        {records.length === 0 && <p>No endpoint response requests.</p>}
        {records.map((record) => <details className="remote-windows-posture" key={record.id}>
          <summary>{record.agent_name} · {catalog.response_actions[record.action] || record.action} · {displayStatus(record.status)}</summary>
          <p>{record.tool}</p>
          <ul className="finding-task-list">{record.history.map((entry) => <li key={`${entry.at}:${entry.status}`}>
            <b>{displayStatus(entry.status)} · {entry.actor}</b>
            <small>{new Date(entry.at).toLocaleString()}</small>
            <span>{entry.notes}{entry.reference && ` · Reference ${entry.reference}`}</span>
          </li>)}</ul>
          {catalog.can_administer && ['REQUESTED', 'APPROVED'].includes(record.status) && (
            <form key={record.status} className="finding-task-form" onSubmit={(event) => recordTransition(event, record)}>
              <label>{record.status === 'REQUESTED' ? 'Decision' : 'Result'}<select name="status">
                {record.status === 'REQUESTED' ? <><option value="APPROVED">Approve</option><option value="REJECTED">Reject</option></> : <><option value="SUCCEEDED">Succeeded</option><option value="FAILED">Failed</option></>}
              </select></label>
              <label>Notes<textarea name="notes" maxLength={4000} required /></label>
              {record.status === 'APPROVED' && <label>Endpoint tool ticket or result reference<input name="reference" maxLength={300} required /></label>}
              <button type="submit" className="master-tab" disabled={busy}>Save {record.status === 'REQUESTED' ? 'decision' : 'result'}</button>
            </form>
          )}
        </details>)}
      </>}
    </section>
  )
}
