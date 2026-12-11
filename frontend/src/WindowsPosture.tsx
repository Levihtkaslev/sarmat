type CheckResult = { reason?: string }

export type WindowsPostureReport = {
  checked_at?: string
  operating_system?: CheckResult & { name?: string; version?: string; build?: string }
  firewall?: CheckResult & { profiles?: Partial<Record<'Domain' | 'Private' | 'Public', string>> }
  bitlocker?: CheckResult & { drive?: string; protection?: string; volume_status?: string }
  updates?: CheckResult & { count?: number }
}

function unavailable(result?: CheckResult) {
  return <span>Unavailable{result?.reason ? ` · ${result.reason}` : ''}</span>
}

export function WindowsPosture({ report, offline }: { report?: WindowsPostureReport; offline: boolean }) {
  if (!report) return <small>Windows device checks have not been reported. Requires agent 0.3.0 or later.</small>

  const checkedAt = report.checked_at ? new Date(report.checked_at) : null
  const os = report.operating_system
  const profiles = report.firewall?.profiles
  const bitlocker = report.bitlocker
  const pending = report.updates?.count
  return (
    <details className="remote-windows-posture">
      <summary>Windows device checks{offline ? ' (last reported)' : ''}</summary>
      <dl>
        <dt>Last checked</dt>
        <dd>{checkedAt && Number.isFinite(checkedAt.getTime()) ? <time dateTime={checkedAt.toISOString()}>{checkedAt.toLocaleString()}</time> : 'Unknown'}</dd>
        <dt>OS version</dt>
        <dd>{os?.version ? [os.name, os.version, os.build && `Build ${os.build}`].filter(Boolean).join(' · ') : unavailable(os)}</dd>
        <dt>Firewall profiles</dt>
        <dd>{profiles && Object.keys(profiles).length > 0 ? (
          <ul>
            {(['Domain', 'Private', 'Public'] as const).map((name) => (
              <li key={name}>{name} · {profiles[name] === 'True' ? 'On' : profiles[name] === 'False' ? 'Off' : 'Unknown'}</li>
            ))}
          </ul>
        ) : unavailable(report.firewall)}</dd>
        <dt>BitLocker (system drive)</dt>
        <dd>{bitlocker?.protection ? [
          bitlocker.drive,
          bitlocker.protection === 'On' ? 'Protection on' : bitlocker.protection === 'Off' ? 'Protection off' : 'Protection unknown',
          bitlocker.volume_status,
        ].filter(Boolean).join(' · ') : unavailable(bitlocker)}</dd>
        <dt>Pending software updates (local catalog)</dt>
        <dd>{typeof pending === 'number' ? pending : unavailable(report.updates)}</dd>
      </dl>
    </details>
  )
}
