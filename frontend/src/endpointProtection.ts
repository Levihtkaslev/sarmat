export type EndpointProtection = {
  provider?: string | null
  status?: string
  antivirus_enabled?: boolean
  real_time_protection?: boolean | string | null
  signature_last_updated?: string | null
  reason?: string
}

export const protectionStatuses = ['Protected', 'Needs attention', 'Unknown', 'Offline'] as const
export type ProtectionStatus = typeof protectionStatuses[number]

const offlineAfterMs = 3 * 60 * 1000

export function getProtectionSummary(
  agentStatus: string,
  lastSeenAt: string | null,
  protection: EndpointProtection | undefined,
  now: number,
): { status: ProtectionStatus; reason: string } {
  if (agentStatus === 'DISABLED' || agentStatus === 'REVOKED') {
    return { status: 'Offline', reason: agentStatus === 'DISABLED' ? 'Agent disabled' : 'Agent access revoked' }
  }
  const lastSeen = lastSeenAt ? Date.parse(lastSeenAt) : NaN
  if (!Number.isFinite(lastSeen)) return { status: 'Unknown', reason: 'Waiting for a valid check-in' }
  if (now - lastSeen >= offlineAfterMs) return { status: 'Offline', reason: 'No check-in in the last 3 minutes' }
  if (protection?.antivirus_enabled === false) return { status: 'Needs attention', reason: 'Antivirus is disabled' }
  if (protection?.real_time_protection === false) return { status: 'Needs attention', reason: 'Real-time protection is disabled' }
  if (protection?.status === 'DEGRADED' || protection?.status === 'NOT_DETECTED') {
    return { status: 'Needs attention', reason: protection.reason || 'The agent reported degraded protection' }
  }
  if (protection?.status === 'PROTECTED') return { status: 'Protected', reason: 'The latest check reported active protection' }
  return { status: 'Unknown', reason: protection?.reason || 'The agent has not verified active protection' }
}

export function getSignatureUpdatedAt(value?: string | null): Date | null {
  if (typeof value !== 'string' || !value.trim()) return null
  // Windows PowerShell ConvertTo-Json serializes dates as /Date(milliseconds)/.
  const powerShellDate = /^\/Date\((-?\d+)(?:[+-]\d{4})?\)\/$/.exec(value)
  const timestamp = powerShellDate ? Number(powerShellDate[1]) : Date.parse(value)
  const date = new Date(timestamp)
  return Number.isFinite(date.getTime()) ? date : null
}
