import { useEffect, useState } from 'react'

type EndpointEvent = {
  id: string
  event_type: string
  severity: string
  occurred_at: string
  normalized_payload: { title?: string }
}
type TimelinePage = { results: EndpointEvent[]; next: string | null }

export function EndpointTimeline({ agentId, request }: {
  agentId: string
  request: (path: string, options?: RequestInit) => Promise<Response>
}) {
  const [open, setOpen] = useState(false)
  const [page, setPage] = useState(1)
  const [refresh, setRefresh] = useState(0)
  const [result, setResult] = useState<TimelinePage | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!open) return
    const controller = new AbortController()
    void request(`agents/${agentId}/security-timeline/?page=${page}`, { signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error('Unable to load device events.')
        const data = await response.json() as TimelinePage | EndpointEvent[]
        if (controller.signal.aborted) return
        setResult(Array.isArray(data) ? { results: data, next: null } : data)
        setError('')
      })
      .catch(() => {
        if (!controller.signal.aborted) setError('Unable to load device events.')
      })
    return () => controller.abort()
  }, [open, agentId, page, refresh, request])

  function changePage(nextPage: number) {
    setResult(null)
    setError('')
    setPage(nextPage)
  }

  return (
    <details className="remote-windows-posture remote-endpoint-timeline" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>Security timeline</summary>
      {open && (
        <>
          <div className="remote-protection-filters">
            <button className="master-tab" type="button" onClick={() => { changePage(1); setRefresh((current) => current + 1) }}>Refresh</button>
            {page > 1 && <button className="master-tab" type="button" onClick={() => changePage(page - 1)}>Previous</button>}
            {result?.next && <button className="master-tab" type="button" onClick={() => changePage(page + 1)}>Next</button>}
          </div>
          {error ? <p role="alert">{error}</p> : !result ? <p role="status">Loading device events…</p> : result.results.length === 0 ? <p>No protection changes recorded.</p> : (
            <ul>{result.results.map((event) => (
              <li key={event.id}>
                <b>{event.normalized_payload.title || event.event_type}</b>
                <small>{event.severity} · <time dateTime={event.occurred_at}>{new Date(event.occurred_at).toLocaleString()}</time></small>
              </li>
            ))}</ul>
          )}
        </>
      )}
    </details>
  )
}
