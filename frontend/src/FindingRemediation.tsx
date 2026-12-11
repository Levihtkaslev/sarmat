import { useEffect, useState, type FormEvent } from 'react'

const editableStatuses = ['OPEN', 'ASSIGNED', 'IN_PROGRESS', 'VERIFYING', 'BLOCKED', 'CANCELLED'] as const
const statusLabel = (status: string) => status.toLowerCase().replaceAll('_', ' ')

export type RemediationTaskRecord = {
  id: string
  title: string
  description: string
  assigned_to: string | null
  assignee_email: string | null
  status: string
  due_at: string | null
  completed_at: string | null
}
type Assignee = { id: string; email: string }
type Verification = { id: string; is_verified: boolean; verified_at: string; evidence_reference: string; notes: string }
type Props = {
  findingId: string
  findingTitle: string
  request: (path: string, options?: RequestInit) => Promise<Response>
  readList: <T>(path: string, signal?: AbortSignal) => Promise<T[]>
  onSaved: (task: RemediationTaskRecord) => void
}

function localDateInput(timestamp: string | null) {
  if (!timestamp) return ''
  const date = new Date(timestamp)
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
}

async function readTask(response: Response): Promise<RemediationTaskRecord> {
  const body = await response.json()
  if (!response.ok) {
    const detail = Object.values(body as Record<string, unknown>).flat().find((value) => typeof value === 'string')
    throw new Error(typeof detail === 'string' ? detail : 'Unable to save the remediation task.')
  }
  return body
}

export function FindingRemediation({ findingId, findingTitle, request, readList, onSaved }: Props) {
  const [tasks, setTasks] = useState<RemediationTaskRecord[]>([])
  const [assignees, setAssignees] = useState<Assignee[]>([])
  const [selected, setSelected] = useState<RemediationTaskRecord | null>(null)
  const [editing, setEditing] = useState(false)
  const [verifications, setVerifications] = useState<Verification[]>([])
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [verificationError, setVerificationError] = useState('')
  const taskId = selected?.id
  const taskStatus = selected?.status

  useEffect(() => {
    const controller = new AbortController()
    void Promise.all([
      readList<RemediationTaskRecord>(`remediation-tasks/?finding=${findingId}`, controller.signal),
      readList<Assignee>('remediation-tasks/assignees/', controller.signal),
    ]).then(([records, members]) => {
      if (controller.signal.aborted) return
      setTasks(records)
      setAssignees(members)
    }).catch(() => {
      if (!controller.signal.aborted) setError('Unable to load remediation tasks or assignees.')
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false)
    })
    return () => controller.abort()
  }, [findingId, readList])

  useEffect(() => {
    if (!taskId) return
    const controller = new AbortController()
    void readList<Verification>(`remediation-verifications/?task=${taskId}`, controller.signal).then((records) => {
      if (!controller.signal.aborted) setVerifications(records)
    }).catch(() => {
      if (!controller.signal.aborted) setVerificationError('Unable to load verification history.')
    })
    return () => controller.abort()
  }, [taskId, taskStatus, readList])

  function selectTask(task: RemediationTaskRecord | null) {
    if (editing && task?.id === selected?.id) return
    setSelected(task)
    setVerifications([])
    setVerificationError('')
    setError('')
    setEditing(true)
  }

  async function submit(path: string, method: string, data: Record<string, unknown>) {
    setSaving(true)
    setError('')
    try {
      const task = await readTask(await request(path, { method, body: JSON.stringify(data) }))
      setTasks((current) => current.some((item) => item.id === task.id)
        ? current.map((item) => item.id === task.id ? task : item)
        : [task, ...current])
      setSelected(task)
      onSaved(task)
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Unable to save the remediation task.')
    } finally {
      setSaving(false)
    }
  }

  function saveTask(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const dueDate = String(form.get('due_at') || '')
    const data = {
      title: form.get('title'),
      description: form.get('description'),
      assigned_to: form.get('assigned_to') || null,
      due_at: dueDate ? new Date(dueDate).toISOString() : null,
      status: form.get('status'),
    }
    void (selected
      ? submit(`remediation-tasks/${selected.id}/`, 'PATCH', data)
      : submit('remediation-tasks/', 'POST', { ...data, finding: findingId }))
  }

  function verifyTask(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!selected) return
    const form = new FormData(event.currentTarget)
    void submit(`remediation-tasks/${selected.id}/verify/`, 'POST', {
      is_verified: form.get('result') === 'verified',
      evidence_reference: form.get('evidence'),
      notes: form.get('notes'),
    })
  }

  return (
    <section className="finding-detail-section finding-task-section">
      <h3>Remediation tasks</h3>
      {loading && <p role="status">Loading tasks…</p>}
      {error && <p className="web-target-error" role="alert">{error}</p>}
      {tasks.length > 0 && <ul className="finding-task-list">{tasks.map((task) => (
        <li key={task.id}>
          <button type="button" className="master-tab" aria-pressed={selected?.id === task.id} disabled={saving} onClick={() => selectTask(task)}>
            {task.title} · {statusLabel(task.status)}
          </button>
          <small>{task.assignee_email || 'Unassigned'}{task.due_at ? ` · Due ${new Date(task.due_at).toLocaleString()}` : ''}</small>
        </li>
      ))}</ul>}
      {!loading && <button type="button" className="master-tab" disabled={saving} onClick={() => selectTask(null)}>Create task</button>}
      {editing && selected?.status !== 'COMPLETED' && (
        <form key={selected?.id ?? 'new'} className="finding-task-form" onSubmit={saveTask}>
          <label>Title<input name="title" maxLength={300} defaultValue={selected?.title ?? findingTitle} required /></label>
          <label>Work to complete<textarea name="description" defaultValue={selected?.description ?? ''} /></label>
          <label>Owner<select name="assigned_to" defaultValue={selected?.assigned_to ?? ''}>
            <option value="">Unassigned</option>
            {selected?.assigned_to && !assignees.some((person) => person.id === selected.assigned_to) && <option value={selected.assigned_to}>{selected.assignee_email ?? 'Former member'}</option>}
            {assignees.map((person) => <option key={person.id} value={person.id}>{person.email}</option>)}
          </select></label>
          <label>Due date and time<input name="due_at" type="datetime-local" defaultValue={localDateInput(selected?.due_at ?? null)} /></label>
          <label>Status<select key={selected?.status} name="status" defaultValue={selected?.status ?? 'OPEN'}>
            {editableStatuses.map((status) => <option key={status} value={status}>{statusLabel(status)}</option>)}
          </select></label>
          <button className="login-button" type="submit" disabled={saving}>Save task</button>
        </form>
      )}
      {selected?.status === 'VERIFYING' && (
        <form className="finding-task-form" onSubmit={verifyTask}>
          <h4>Record verification</h4>
          <label>Result<select name="result" defaultValue="" required>
            <option value="" disabled>Select a result</option>
            <option value="verified">Fix verified</option>
            <option value="failed">Fix failed verification</option>
          </select></label>
          <label>Evidence reference<input name="evidence" maxLength={1000} required /></label>
          <label>Notes<textarea name="notes" /></label>
          <button className="login-button" type="submit" disabled={saving}>Save verification</button>
        </form>
      )}
      {selected?.completed_at && <p>Completed {new Date(selected.completed_at).toLocaleString()}</p>}
      {verificationError && <p role="alert">{verificationError}</p>}
      {verifications.length > 0 && <ul className="finding-task-list">{verifications.map((result) => (
        <li key={result.id}>
          <strong>{result.is_verified ? 'Fix verified' : 'Verification failed'}</strong>
          <small>{new Date(result.verified_at).toLocaleString()}</small>
          <p>{result.evidence_reference}</p>
          {result.notes && <p>{result.notes}</p>}
        </li>
      ))}</ul>}
    </section>
  )
}
