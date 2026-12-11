import { AnimatedPopup } from './AnimatedPopup'
import { Children, isValidElement, type CSSProperties, type FormEvent, type ReactNode, useCallback, useEffect, useRef, useState } from 'react'
import { FindingRemediation, type RemediationTaskRecord } from './FindingRemediation'
import { EndpointTimeline } from './EndpointTimeline'
import { EndpointPolicies } from './EndpointPolicies'
import { AgentInstallCommand } from './AgentInstallCommand'
import { VulnerabilityRules, VulnerabilityRulesCatalog } from './VulnerabilityRules'
import { ComplianceWorkspace, type ComplianceReportRecord } from './ComplianceWorkspace'
import { getProtectionSummary, getSignatureUpdatedAt, protectionStatuses, type EndpointProtection, type ProtectionStatus } from './endpointProtection'
import { WindowsPosture, type WindowsPostureReport } from './WindowsPosture'
import { NavLink, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome'
import type { IconDefinition } from '@fortawesome/fontawesome-svg-core'
import {
  faBell,
  faBolt,
  faCircleCheck,
  faCircleInfo,
  faCircleQuestion,
  faClock,
  faClipboardCheck,
  faCode,
  faDatabase,
  faDesktop,
  faFileLines,
  faDownload,
  faEye,
  faEnvelope,
  faGlobe,
  faGaugeHigh,
  faMagnifyingGlass,
  faLock,
  faNetworkWired,
  faPaperPlane,
  faPenToSquare,
  faPlay,
  faPlus,
  faRightFromBracket,
  faServer,
  faSliders,
  faStop,
  faShieldHalved,
  faTrashCan,
  faTriangleExclamation,
  faWandMagicSparkles,
  faXmark,
} from '@fortawesome/free-solid-svg-icons'
import { Column } from 'primereact/column'
import { DataTable } from 'primereact/datatable'
import type { DataTableFilterMeta, DataTableSortEvent } from 'primereact/datatable'
import { FilterMatchMode } from 'primereact/api'
import { Dialog } from 'primereact/dialog'
import { OrderList } from 'primereact/orderlist'
import { Dropdown } from 'primereact/dropdown'
import { InputText } from 'primereact/inputtext'
import { MultiSelect } from 'primereact/multiselect'
import 'primereact/resources/themes/lara-dark-green/theme.css'
import 'primeicons/primeicons.css'
import './App.css'

const moduleIcons: Record<string, IconDefinition> = {
  Dashboard: faGaugeHigh,
  'Remote Systems': faDesktop,
  Masters: faDatabase,
  Assets: faServer,
  Audits: faClipboardCheck,
  'Network Security': faNetworkWired,
  Vulnerabilities: faShieldHalved,
  'Web & API Security': faGlobe,
  'Risk Management': faTriangleExclamation,
  'AI Security': faWandMagicSparkles,
  Compliance: faCircleCheck,
  Reports: faFileLines,
  Incidents: faBell,
  'Endpoint Security': faBolt,
}

const modules = [
  'Dashboard',
  'Remote Systems',
  'Masters',
  'Assets',
  'Audits',
  'Web & API Security',
  'Vulnerabilities',
  'Network Security',
  'Risk Management',
  'AI Security',
  'Compliance',
  'Reports',
  'Incidents',
  'Endpoint Security',
]

const zapFindingGuidance: Record<string, { meaning: string; solution: string }> = {
  'absence of anti-csrf tokens': {
    meaning: 'The scanner did not find an anti-CSRF token on the tested page. This is a warning, not proof that a state-changing request can be forged; verify the affected forms and endpoints.',
    solution: 'For state-changing requests, use your framework’s CSRF protection and validate the Origin header where appropriate. Keep state changes out of GET requests, and use SameSite cookies as an additional layer.',
  },
  'content security policy (csp) header not set': {
    meaning: 'The response does not set a Content-Security-Policy header, so the browser has fewer restrictions on where scripts and other resources may load from.',
    solution: 'Start with a report-only policy based on the site’s required sources, review violations, then enforce a restrictive policy. Avoid broad unsafe-inline or wildcard sources where possible.',
  },
  'multiple x-frame-options header entries': {
    meaning: 'The response contains more than one X-Frame-Options value. Browsers may handle conflicting values inconsistently, weakening protection against clickjacking.',
    solution: 'Configure the web server or application to emit one X-Frame-Options value (DENY or SAMEORIGIN). Prefer a compatible Content-Security-Policy frame-ancestors directive for modern browsers.',
  },
  'sub resource integrity attribute missing': {
    meaning: 'A script or stylesheet loaded from another origin does not include an integrity hash, so the browser cannot verify that the downloaded file matches the expected content.',
    solution: 'Use Subresource Integrity hashes for stable third-party resources and set crossorigin appropriately. Prefer trusted, version-pinned providers and review updates before changing hashes.',
  },
  'cross-domain javascript source file inclusion': {
    meaning: 'The page loads JavaScript from a different domain. If that provider or resource is compromised or changed, the code runs with the page’s privileges.',
    solution: 'Remove unnecessary third-party scripts. For required resources, use a trusted provider, pin versions, add Subresource Integrity when supported, and monitor changes.',
  },
  'strict-transport-security header not set': {
    meaning: 'The HTTPS response does not tell browsers to prefer HTTPS for future visits, leaving users more exposed to downgrade or insecure first-visit connections.',
    solution: 'After confirming the whole site is HTTPS, add a Strict-Transport-Security header with a suitable max-age. Include subdomains only after verifying they all support HTTPS.',
  },
  'timestamp disclosure - unix': {
    meaning: 'A response exposed a Unix timestamp. This is usually informational; check whether it reveals internal timing or data that should not be public.',
    solution: 'If the timestamp is not needed by users or integrations, remove it from public responses. Otherwise, confirm it does not disclose sensitive operational details.',
  },
  'information disclosure - suspicious comments': {
    meaning: 'The scanner found comments in a response that may contain internal notes or implementation details. Review the exact comment before treating it as sensitive.',
    solution: 'Remove internal or sensitive comments from production output and configure the build pipeline to strip development-only comments.',
  },
  'modern web application': {
    meaning: 'The scanner recognized modern application behavior. This is an informational observation and does not by itself identify a vulnerability.',
    solution: 'No remediation is required for this observation. Review the other findings separately and validate any security-relevant behavior.',
  },
  're-examine cache-control directives': {
    meaning: 'The response’s cache directives may merit review, especially if it contains account-specific or sensitive information.',
    solution: 'For sensitive or personalized responses, use appropriate private or no-store cache directives. Keep public caching only for content intended to be shared.',
  },
  'user agent fuzzer': {
    meaning: 'The scanner varied the User-Agent header and recorded the server response. This is a probing observation and does not necessarily mean a vulnerability exists.',
    solution: 'Review whether unusual User-Agent values affect access control, content, or server behavior. Do not rely on User-Agent values for authentication or authorization.',
  },
}

function getZapFindingGuidance(title: string) {
  return zapFindingGuidance[title.trim().toLowerCase()]
}

function formatSeverity(severity: string) {
  const normalized = severity.toLowerCase()
  return normalized.charAt(0).toUpperCase() + normalized.slice(1)
}

function formatStatus(status: string) {
  const normalized = status.toLowerCase().replaceAll('_', ' ')
  return normalized.charAt(0).toUpperCase() + normalized.slice(1)
}

function isValidIPv4Address(value: string) {
  const octets = value.split('.')
  return octets.length === 4 && octets.every((octet) => {
    if (!/^(0|[1-9]\d{0,2})$/.test(octet)) return false
    const number = Number(octet)
    return number >= 0 && number <= 255
  })
}

async function readPaginatedResults<T>(
  initialResponse: Response,
  endpointURL: string,
  headers: Record<string, string>,
  signal?: AbortSignal,
): Promise<T[]> {
  const allowedOrigin = new URL(endpointURL).origin
  let response = initialResponse
  const results: T[] = []
  while (true) {
    const payload = await response.json() as { results?: T[]; next?: string | null } | T[]
    if (!response.ok) {
      const detail = !Array.isArray(payload) && 'detail' in payload && typeof payload.detail === 'string'
        ? payload.detail
        : 'Unable to load API endpoint records.'
      throw new Error(detail)
    }
    if (Array.isArray(payload)) {
      results.push(...payload)
      return results
    }
    if (!Array.isArray(payload.results)) throw new Error('The API endpoint list returned an unexpected response.')
    results.push(...payload.results)
    if (!payload.next) return results
    const nextURL = new URL(payload.next, endpointURL)
    if (nextURL.origin !== allowedOrigin) throw new Error('The API endpoint list returned an unsafe page URL.')
    response = await fetch(nextURL.toString(), { headers, signal })
  }
}

async function fetchWithFreshAccessToken(
  url: string,
  options: RequestInit,
  expireSession: () => void,
): Promise<Response> {
  const headers = new Headers(options.headers)
  const accessToken = localStorage.getItem('access_token')
  if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`)
  let response = await fetch(url, { ...options, headers })
  if (response.status !== 401) return response

  const refreshToken = localStorage.getItem('refresh_token')
  if (!refreshToken) {
    expireSession()
    throw new Error('Your sign-in expired. Please sign in again.')
  }
  const refreshResponse = await fetch('http://127.0.0.1:8000/api/auth/refresh/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refresh: refreshToken }),
  })
  if (!refreshResponse.ok) {
    expireSession()
    throw new Error('Your sign-in expired. Please sign in again.')
  }
  const refreshed = await refreshResponse.json() as { access?: string; refresh?: string }
  if (!refreshed.access) {
    expireSession()
    throw new Error('Your sign-in expired. Please sign in again.')
  }
  localStorage.setItem('access_token', refreshed.access)
  if (refreshed.refresh) localStorage.setItem('refresh_token', refreshed.refresh)
  headers.set('Authorization', `Bearer ${refreshed.access}`)
  response = await fetch(url, { ...options, headers })
  if (response.status === 401) {
    expireSession()
    throw new Error('Your sign-in expired. Please sign in again.')
  }
  return response
}

type AppTableColumn<T> = {
  header: string
  body: (record: T) => ReactNode
  align?: 'left' | 'center' | 'right'
  width?: number
  filterValue?: (record: T) => string
  sortValue?: (record: T) => string | number
}

type AppTableRow<T> = {
  id: string
  searchText: string
  record: T
}

function SummaryCard({ label, value, icon, tone, children }: {
  label: string
  value: ReactNode
  icon: IconDefinition
  tone?: string
  children?: ReactNode
}) {
  return (
    <article className="panel summary-card" data-tone={tone}>
      <span className="summary-card-icon"><FontAwesomeIcon icon={icon} aria-hidden="true" /></span>
      <h3>{label}</h3>
      <span className="summary-card-value">{value}</span>
      {children && <div className="summary-card-detail">{children}</div>}
    </article>
  )
}

function severityCardIcon(severity: string) {
  if (severity === 'CRITICAL') return faBolt
  if (severity === 'HIGH') return faTriangleExclamation
  if (severity === 'LOW') return faShieldHalved
  return faCircleInfo
}

function getTableCreatedAt(record: object): string | null {
  if ('created_at' in record && typeof record.created_at === 'string') return record.created_at
  if ('first_detected_at' in record && typeof record.first_detected_at === 'string') return record.first_detected_at
  return null
}

function formatTableCreatedAt(value: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString()
}

function tableCellText(cell: ReactNode): string {
  if (typeof cell === 'string' || typeof cell === 'number') return String(cell)
  if (Array.isArray(cell)) return cell.map(tableCellText).join(' ').trim()
  if (!isValidElement<{ children?: ReactNode; value?: unknown }>(cell) || cell.type === 'button') return ''
  const { value, children } = cell.props
  return typeof value === 'string' || typeof value === 'number' ? String(value) : tableCellText(children)
}

function AppDataTable<T extends { id: string }>({
  value,
  columns,
  searchText,
  searchPlaceholder,
  emptyMessage,
  toolbarControls,
  tableTitle = 'Expanded table',
}: {
  value: T[]
  columns: AppTableColumn<T>[]
  searchText: (record: T) => string
  searchPlaceholder: string
  emptyMessage: string
  toolbarControls?: ReactNode
  tableTitle?: string
}) {
  const [query, setQuery] = useState('')
  const [first, setFirst] = useState(0)
  const [rows, setRows] = useState(10)
  const [columnOrder, setColumnOrder] = useState<string[]>([])
  const [hiddenColumns, setHiddenColumns] = useState<string[]>([])
  const [columnManagerOpen, setColumnManagerOpen] = useState(false)
  const [expanded, setExpanded] = useState(false)
  const [columnFilters, setColumnFilters] = useState<DataTableFilterMeta>(() =>
    Object.fromEntries(['Created date', ...columns.map((column) => column.header)]
      .map((header) => [`filterValues.${header}`, { value: null, matchMode: FilterMatchMode.CONTAINS }])))
  const [tableSort, setTableSort] = useState<Pick<DataTableSortEvent, 'sortField' | 'sortOrder'>>()
  const dateColumnIndex = columns.findIndex((column) => /^(created|created date|date|time|first detected)$/i.test(column.header.trim()))
  const dateColumn = dateColumnIndex >= 0
    ? { ...columns[dateColumnIndex], header: 'Created date', width: columns[dateColumnIndex].width || 16 }
    : value.some((record) => getTableCreatedAt(record) !== null)
      ? {
          header: 'Created date',
          width: 16,
          body: (record: T) => formatTableCreatedAt(getTableCreatedAt(record)),
          filterValue: (record: T) => formatTableCreatedAt(getTableCreatedAt(record)),
          sortValue: (record: T) => Date.parse(getTableCreatedAt(record) || '') || 0,
        }
      : null
  const allColumns = dateColumn
    ? [dateColumn, ...columns.filter((_, index) => index !== dateColumnIndex)]
    : columns
  const orderedColumns = [
    ...columnOrder.flatMap((header) => allColumns.filter((column) => column.header === header)),
    ...allColumns.filter((column) => !columnOrder.includes(column.header)),
  ]
  const tableColumns = orderedColumns.filter((column) => !hiddenColumns.includes(column.header))
  const isDataColumn = (column: AppTableColumn<T>) => !/^actions?$/i.test(column.header)
  const tableRows = value
    .map((record) => ({ id: record.id, record, searchText: searchText(record) }))
    .filter((row) => row.searchText.toLowerCase().includes(query.toLowerCase()))
    .map((row) => {
      const filterValues: Record<string, string> = {}
      const sortValues: Record<string, string | number> = {}
      for (const column of allColumns.filter(isDataColumn)) {
        filterValues[column.header] = column.filterValue?.(row.record) ?? tableCellText(column.body(row.record))
        sortValues[column.header] = column.sortValue?.(row.record) ?? filterValues[column.header]
      }
      return { ...row, filterValues, sortValues }
    })
  const serialWidth = 80
  const minimumColumnWidth = (column: AppTableColumn<T>) => {
    if (!isDataColumn(column)) return 86
    return Math.max(152, column.header.length * 8 + 74)
  }
  const columnWidth = (column: AppTableColumn<T>) => {
    if (!isDataColumn(column)) return Math.max(100, (column.width ?? 9) * 8)
    const widthHint = (column.width ?? 0) * 12
    if (/url|hostname|website/i.test(column.header)) return Math.max(370, widthHint)
    if (/name|title|finding|description|message|target|platform/i.test(column.header)) return Math.max(235, widthHint, minimumColumnWidth(column))
    return Math.max(175, widthHint, minimumColumnWidth(column))
  }
  const minimumTableWidth = serialWidth + tableColumns.reduce((total, column) => total + columnWidth(column), 0)
  const firstVisibleRow = Math.min(first, Math.max(0, Math.ceil(tableRows.length / rows) - 1) * rows)
  const tableHeader = (
    <div className="app-table-toolbar flex w-full items-center">
      <label className="app-table-row-count">
        <span>Rows</span>
        <Dropdown
          value={rows}
          options={[5, 10, 20, 50]}
          onChange={(event) => {
            const nextRows = Number(event.value)
            if (Number.isFinite(nextRows) && nextRows > 0) {
              setRows(nextRows)
              setFirst(0)
            }
          }}
          aria-label="Rows per page"
          className="app-table-rows-dropdown"
          panelClassName="app-table-rows-dropdown-panel"
        />
      </label>
      <div className="app-table-toolbar-filters">
        {toolbarControls}
        <label className="app-table-search-control">
          <FontAwesomeIcon className="app-table-search-icon" icon={faMagnifyingGlass} aria-hidden="true" />
          <InputText
            className="app-table-search w-full"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value)
              setFirst(0)
            }}
            placeholder={searchPlaceholder}
            aria-label={searchPlaceholder}
          />
        </label>
          <button type="button" className="table-action table-icon-action" title="Manage columns" aria-label="Manage columns" onClick={() => setColumnManagerOpen(true)}><FontAwesomeIcon icon={faSliders} aria-hidden="true" /></button>
          {!expanded && <button type="button" className="table-action table-icon-action" title="Expand table" aria-label="Expand table" onClick={() => setExpanded(true)}><i className="pi pi-window-maximize" aria-hidden="true" /></button>}
      </div>
    </div>
  )

  const table = (
    <div className="app-data-table app-table-column-tools w-full">
      <DataTable
        key={tableColumns.map((column) => column.header).join('|')}
        value={tableRows}
        dataKey="id"
        header={tableHeader}
        resizableColumns
        columnResizeMode="expand"
        filterDisplay="menu"
        filterIcon={<FontAwesomeIcon icon={faMagnifyingGlass} aria-hidden="true" />}
        filters={columnFilters}
        onFilter={(event) => { setFirst(0); setColumnFilters(event.filters) }}
        sortField={tableSort?.sortField}
        sortOrder={tableSort?.sortOrder}
        onSort={(event) => { setFirst(0); setTableSort(event) }}
        removableSort
        paginator
        first={firstVisibleRow}
        rows={rows}
        paginatorTemplate="FirstPageLink PrevPageLink PageLinks NextPageLink LastPageLink CurrentPageReport"
        currentPageReportTemplate="Showing {first} to {last} of {totalRecords}"
        onPage={(event) => {
          setFirst(event.first)
          setRows(event.rows)
        }}
        emptyMessage={emptyMessage}
        tableStyle={{
          tableLayout: 'fixed',
          width: '100%',
          '--app-table-min-width': `${minimumTableWidth}px`,
        } as CSSProperties}
        className="w-full"
      >
        <Column header={<span className="app-table-header-label app-table-cell-center">S.No</span>} body={(_, options) => options.rowIndex + 1} headerClassName="app-table-cell-center app-table-serial" bodyClassName="app-table-cell-center app-table-serial" headerStyle={{ textAlign: 'center', width: serialWidth, minWidth: 70 }} bodyStyle={{ textAlign: 'center' }} />
        {tableColumns.map((column) => {
          const alignmentClass = `app-table-cell-${column.align || 'left'}`
          const alignmentStyle: CSSProperties | undefined = column.align ? { textAlign: column.align } : undefined
          return (
            <Column
              key={column.header}
              field={`filterValues.${column.header}`}
              sortField={`sortValues.${column.header}`}
              sortable={isDataColumn(column)}
              filter={isDataColumn(column)}
              filterMatchMode={FilterMatchMode.CONTAINS}
              filterPlaceholder={`Search ${column.header.toLowerCase()}`}
              showFilterMatchModes={false}
              showFilterOperator={false}
              showAddButton={false}
              header={<span className={`app-table-header-label ${alignmentClass}`}>{column.header}</span>}
              body={(row: AppTableRow<T>) => expanded && !isDataColumn(column)
                ? <span onClickCapture={() => setExpanded(false)}>{column.body(row.record)}</span>
                : column.body(row.record)}
              headerClassName={alignmentClass}
              bodyClassName={alignmentClass}
              headerStyle={{ ...alignmentStyle, width: columnWidth(column), minWidth: minimumColumnWidth(column) }}
              bodyStyle={alignmentStyle}
            />
          )
        })}
      </DataTable>
    </div>
  )

  return <>
    {!expanded && table}
      <Dialog header={tableTitle} visible={expanded} onHide={() => setExpanded(false)} modal maximizable maskClassName="findings-dialog-mask" className="findings-expanded-dialog" style={{ width: 'min(1500px, 96vw)' }}>
        {expanded && table}
      </Dialog>
      <Dialog header="Manage columns" visible={columnManagerOpen} onHide={() => setColumnManagerOpen(false)} modal maskClassName="findings-dialog-mask" className="findings-expanded-dialog" style={{ width: 'min(420px, 94vw)' }}>
        <OrderList
          value={orderedColumns.map(({ header }) => ({ header }))}
          dataKey="header"
          dragdrop
          pt={{ controls: { hidden: true }, item: { className: 'table-column-draggable' } }}
          onChange={(event) => setColumnOrder(event.value.map((item: { header: string }) => item.header))}
          itemTemplate={({ header }: { header: string }) => {
            const hidden = hiddenColumns.includes(header)
            const label = `${hidden ? 'Show' : 'Hide'} ${header}`
            return <div className="table-column-option">
              <span><i className="pi pi-bars" aria-hidden="true" />{header}</span>
              <button className="table-action table-icon-action" type="button" title={label} aria-label={label} disabled={!hidden && tableColumns.length === 1} onClick={(event) => {
                event.stopPropagation()
                setHiddenColumns((current) => hidden ? current.filter((item) => item !== header) : [...current, header])
                if (!hidden) {
                  if (allColumns.some((column) => column.header === header && isDataColumn(column))) {
                    setColumnFilters((current) => ({
                      ...current,
                      [`filterValues.${header}`]: { value: null, matchMode: FilterMatchMode.CONTAINS },
                    }))
                  }
                  if (tableSort?.sortField === `sortValues.${header}`) setTableSort(undefined)
                }
              }}><i className={hidden ? 'pi pi-eye-slash' : 'pi pi-eye'} aria-hidden="true" /></button>
            </div>
          }}
        />
      </Dialog>
  </>
}

type NativeSelectOption = { value?: string | number; children?: ReactNode; disabled?: boolean }

function AppSelect({
  children,
  value,
  onChange,
  disabled,
  required,
  className,
  id,
  name,
  'aria-label': ariaLabel,
}: {
  children: ReactNode
  value: string
  onChange: (event: { target: { value: string } }) => void
  disabled?: boolean
  required?: boolean
  className?: string
  id?: string
  name?: string
  'aria-label'?: string
}) {
  const options = Children.toArray(children).flatMap((child) => {
    if (!isValidElement<NativeSelectOption>(child) || child.type !== 'option') return []
    return [{
      label: child.props.children,
      value: String(child.props.value ?? ''),
      disabled: child.props.disabled,
    }]
  })

  return (
    <Dropdown
      inputId={id}
      name={name}
      value={value}
      options={options}
      onChange={(event) => onChange({ target: { value: String(event.value ?? '') } })}
      disabled={disabled}
      required={required}
      aria-label={ariaLabel}
      className={`app-select w-full ${className || ''}`}
    />
  )
}

function App() {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [authenticated, setAuthenticated] = useState(Boolean(localStorage.getItem('access_token')))
  const [sidebarWidth, setSidebarWidth] = useState(280)
  const [findingDrawerWidth, setFindingDrawerWidth] = useState(480)
  const location = useLocation()
  const navigate = useNavigate()
  const activeModule = modules.find((module) => {
    const path = module === 'Endpoint Security' ? '/endpoint-security' : `/${module.toLowerCase().replaceAll(' ', '-').replace('&', 'and')}`
    return location.pathname === path || (module === 'Endpoint Security' && location.pathname === '/siem-and-threat-intelligence')
  }) || 'Dashboard'
  const [tenantId, setTenantId] = useState('')
  const [homepageCheckMethod, setHomepageCheckMethod] = useState<'GET' | 'HEAD'>(() =>
    localStorage.getItem('sarmat-homepage-check-method') === 'HEAD' ? 'HEAD' : 'GET',
  )
  const expireSession = useCallback(() => {
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
    setError('Your session expired. Please sign in again.')
    setAuthenticated(false)
  }, [])
  const tenantApiRequest = useCallback((path: string, options?: RequestInit) => fetchWithFreshAccessToken(
    `http://127.0.0.1:8000/api/v1/${path}`,
    { ...options, headers: options?.body instanceof FormData
      ? { 'X-Tenant-ID': tenantId }
      : { 'X-Tenant-ID': tenantId, 'Content-Type': 'application/json' } },
    expireSession,
  ), [tenantId, expireSession])
  const readTenantList = useCallback(async <T,>(path: string, signal?: AbortSignal) => {
    const response = await tenantApiRequest(path, { signal })
    return readPaginatedResults<T>(response, `http://127.0.0.1:8000/api/v1/${path}`, {
      'X-Tenant-ID': tenantId,
      Authorization: `Bearer ${localStorage.getItem('access_token')}`,
    }, signal)
  }, [tenantApiRequest, tenantId])
  type AgentRecord = {
    id: string
    name: string
    status: string
    last_seen_at: string | null
    metadata: {
      platform?: string
      health?: {
        platform?: string
        processor?: string
        hostname?: string
        agent_version?: string
        endpoint_protection?: EndpointProtection
        windows_posture?: WindowsPostureReport
      }
    }
  }
  type AgentEnrollmentResult = { id: string; name: string; agent_token: string; server_url: string }
  type LocalIPRecord = {
    id: string
    manual_id: string
    ip_address: string
    name: string
    mac_address: string
    interface: string
    state: string
    source: string
  }
  type LocalIPForm = { ip_address: string; name: string }
  const [agents, setAgents] = useState<AgentRecord[]>([])
  const [remoteTab, setRemoteTab] = useState<'managed' | 'local-ips' | 'policies'>('managed')
  const [protectionFilter, setProtectionFilter] = useState<ProtectionStatus | 'All'>('All')
  const [managedSystemDetailId, setManagedSystemDetailId] = useState('')
  const [protectionClock, setProtectionClock] = useState(Date.now)
  const [protectionLoadError, setProtectionLoadError] = useState('')
  const managedSystems = activeModule === 'Remote Systems' && remoteTab === 'managed'
    ? agents.map((agent) => ({
        agent,
        ...getProtectionSummary(agent.status, agent.last_seen_at, agent.metadata.health?.endpoint_protection, protectionClock),
      }))
    : []
  const visibleSystems = managedSystems.filter(({ status }) => protectionFilter === 'All' || status === protectionFilter)
    .map((system) => ({ ...system, id: system.agent.id }))
  const selectedManagedSystem = managedSystems.find(({ agent }) => agent.id === managedSystemDetailId)
  const [localIPs, setLocalIPs] = useState<LocalIPRecord[]>([])
  const [localIPsLoading, setLocalIPsLoading] = useState(false)
  const [localIPsError, setLocalIPsError] = useState('')
  const [localIPsDiscoveryWarning, setLocalIPsDiscoveryWarning] = useState('')
  const [localIPDialogOpen, setLocalIPDialogOpen] = useState(false)
  const [localIPForm, setLocalIPForm] = useState<LocalIPForm>({ ip_address: '', name: '' })
  const [localIPSaving, setLocalIPSaving] = useState(false)
  const [agentEnrollOpen, setAgentEnrollOpen] = useState(false)
  const [agentEnrollName, setAgentEnrollName] = useState('')
  const [agentServerUrl, setAgentServerUrl] = useState('http://127.0.0.1:8000')
  const [agentEnrollmentResult, setAgentEnrollmentResult] = useState<AgentEnrollmentResult | null>(null)
  type AssetRecord = {
    id: string
    name: string
    hostname: string
    description: string
    status: string
    asset_type: string
    criticality: string
    environment: string
    addresses: Array<{ id: string; address_type: string; address: string }>
  }
  type CatalogRecord = { id: string; name: string; code: string; score?: number }
  type MasterKind = 'asset-type' | 'criticality' | 'environment'
  type MasterTab = MasterKind | 'asset' | 'subdomains' | 'audit-type' | 'audit'
  type AuditScopeRecord = { id: string; asset: string; included: boolean }
  type AuditRecord = { id: string; tenant?: string; name: string; description: string; status: string; audit_type: string; created_at: string; scope_items?: AuditScopeRecord[] }
  type AuditTypeRecord = { id: string; name: string; code: string; tenant: string | null }
  type PendingDelete =
    | { kind: 'asset'; record: AssetRecord }
    | { kind: 'master'; record: CatalogRecord; masterKind: MasterKind }
    | { kind: 'audit'; record: AuditRecord }
    | { kind: 'audit-type'; record: AuditTypeRecord }
    | { kind: 'web-target'; record: WebTargetRecord }
    | { kind: 'api-endpoint'; record: APIEndpointRecord }

  const [assets, setAssets] = useState<AssetRecord[]>([])
  const [assetTypes, setAssetTypes] = useState<CatalogRecord[]>([])
  const [criticalities, setCriticalities] = useState<CatalogRecord[]>([])
  const [environments, setEnvironments] = useState<CatalogRecord[]>([])
  const [assetFormOpen, setAssetFormOpen] = useState(false)
  const [assetForm, setAssetForm] = useState({ name: '', hostname: '', description: '', asset_type: '', criticality: '', environment: '', address: '', status: 'ACTIVE' })
  const [assetFormError, setAssetFormError] = useState('')
  const [assetSaving, setAssetSaving] = useState(false)
  const [editingAssetId, setEditingAssetId] = useState('')
  const [masterForm, setMasterForm] = useState<{ kind: MasterKind; name: string; code: string; score: string }>({ kind: 'asset-type', name: '', code: '', score: '3' })
  const [masterTab, setMasterTab] = useState<MasterTab>('asset-type')
  const currentMasterTab: MasterTab = location.pathname === '/assets'
    ? 'asset'
    : location.pathname === '/audits'
      ? 'audit'
      : masterTab
  const [masterDialogOpen, setMasterDialogOpen] = useState(false)
  const [editingMasterId, setEditingMasterId] = useState('')
  const [pendingDelete, setPendingDelete] = useState<PendingDelete | null>(null)
  const [deleteInProgress, setDeleteInProgress] = useState(false)
  const [deleteError, setDeleteError] = useState('')
  const [audits, setAudits] = useState<AuditRecord[]>([])
  const [auditTypes, setAuditTypes] = useState<AuditTypeRecord[]>([])
  const [auditFormOpen, setAuditFormOpen] = useState(false)
  const [auditForm, setAuditForm] = useState({ name: '', description: '', audit_type: '', status: 'DRAFT' })
  const [editingAuditId, setEditingAuditId] = useState('')
  const [auditFormError, setAuditFormError] = useState('')
  const [auditTypeFormOpen, setAuditTypeFormOpen] = useState(false)
  const [auditTypeForm, setAuditTypeForm] = useState({ name: '', code: '' })
  const [editingAuditTypeId, setEditingAuditTypeId] = useState('')
  const [auditTypeError, setAuditTypeError] = useState('')
  const [scopeAudit, setScopeAudit] = useState<AuditRecord | null>(null)
  const [scopeAssetIds, setScopeAssetIds] = useState<string[]>([])
  const [scopeError, setScopeError] = useState('')
  const [scopeSaving, setScopeSaving] = useState(false)
  type ScannerRecord = { id: string; code: string; name: string; version: string; is_active: boolean }
  type ScanJobRecord = { id: string; scan_type: string; status: string; created_at: string; configuration: Record<string, unknown> }
  type FindingRecord = { id: string; title: string; description?: string; severity: string; status: string; first_detected_at?: string; last_seen_at?: string; normalized_data: Record<string, unknown> }
  const [scannerEngines, setScannerEngines] = useState<ScannerRecord[]>([])
  const [scanJobs, setScanJobs] = useState<ScanJobRecord[]>([])
  const [networkFindings, setNetworkFindings] = useState<FindingRecord[]>([])
  const [networkSecurityTab, setNetworkSecurityTab] = useState<'engines' | 'scans' | 'findings'>('engines')
  const [findingSeverities, setFindingSeverities] = useState<string[]>([])
  const [findingStatusDraft, setFindingStatusDraft] = useState('OPEN')
  const [findingStatusSaving, setFindingStatusSaving] = useState(false)
  const [findingStatusError, setFindingStatusError] = useState('')
  const [findingDrawerOpen, setFindingDrawerOpen] = useState(false)
  const [findingDrawerClosing, setFindingDrawerClosing] = useState(false)
  const [selectedWebAssessment, setSelectedWebAssessment] = useState<WebAssessmentRecord | null>(null)
  const [webAssessmentDrawerOpen, setWebAssessmentDrawerOpen] = useState(false)
  const [webAssessmentDrawerClosing, setWebAssessmentDrawerClosing] = useState(false)
  const [webAssessmentFindings, setWebAssessmentFindings] = useState<FindingRecord[]>([])
  const [webAssessmentFindingsLoading, setWebAssessmentFindingsLoading] = useState(false)
  const [webAssessmentFindingsError, setWebAssessmentFindingsError] = useState('')
  type WebTargetRecord = { id: string; asset: string; target_type: string; base_url: string; authentication_required: boolean; is_active: boolean }
  type APIEndpointRecord = { id: string; target: string; method: string; path: string; requires_authentication: boolean; description: string }
  type PublicInfoRecord = {
    target_url: string
    request_url: string
    final_url: string
    request_method: string
    checked_at: string
    http_status: number
    http_reason: string
    content_type: string
    redirect_location: string | null
    redirect_chain: Array<{ status: number; source_url: string; destination_url: string; followed: boolean }>
    redirect_note?: string
    tls: { verified: boolean; subject?: string; issuer?: string; valid_from?: string; valid_until?: string; days_until_expiry?: number; error?: string } | null
    dns_addresses: string[]
    headers: Record<string, string>
    cookies: Array<{ secure: boolean; http_only: boolean; same_site: string }>
    page: {
      title: string
      generator: string
      language: string
      description: string
      keywords: string
      viewport: string
      robots: string
      canonical_url: string
      form_count: number
      script_count: number
      stylesheet_count: number
      resource_host_count: number
      resource_hosts: string[]
      external_resource_host_count: number
      external_resource_hosts: string[]
      technology_hints: Array<{ name: string; evidence: string; confidence: string }>
      language_hints: Array<{ name: string; evidence: string; confidence: string }>
      html_truncated: boolean
    } | null
    subdomains: {
      domain: string
      registered_count: number
      registered_hostnames: string[]
      registered_truncated: boolean
      certificate_transparency: {
        available: boolean
        source: string
        count: number | null
        hostnames: string[]
        truncated: boolean
        last_checked_at: string | null
        note: string
        error?: string
        cached?: boolean
      }
    } | null
    subdomain_lookup?: {
      hostname: string
      source: 'tenant_inventory' | 'certificate_transparency'
      label: string
      scope_note: string
    }
    security_indicators: {
      present_count: number
      evaluated_count: number
      percentage_present: number | null
      checks: Array<{ name: string; status: string; evidence: string }>
      disclaimer: string
    }
    license_links: Array<{ label: string; url: string; same_origin: boolean }>
    license_note: string
    observations: string[]
    authentication_required: boolean
  }
  type WebAssessmentRecord = {
    id: string
    target: string
    status: string
    created_at: string
    configuration: {
      error?: string
      findings_created?: number
      scanner?: string
      api_endpoint?: string
      homepage_method?: 'GET' | 'HEAD'
      endpoint_url?: string
      requested_method?: string
      tested_method?: string
      http_status?: number
      response_headers?: Record<string, string>
      observations?: string[]
      progress?: {
        phase?: string
        message?: string
        elapsed_seconds?: number
        timeout_seconds?: number
      }
      coverage?: {
        mode?: string
        requested_url?: string
        requested_method?: string
        tested_method?: string
        http_status?: number
        response_body_inspected?: boolean
        reviewed_files?: string[]
        rule_results?: Record<string, { status: string; evidence: string }>
        checks?: { area: string; outcome: string; detail: string }[]
        reported_sites?: Array<{ name?: string; host?: string; port?: string; ssl?: boolean }>
        alert_groups?: number
        alert_instances?: number
        alerted_url_count?: number
        registered_api_paths_included?: boolean
        supplemental_checks?: { name: string; status: string; evidence: string }[]
        contact_form_review?: {
          contact_forms_detected: number
          checks: { name: string; status: string; evidence: string }[]
          disclaimer: string
        }
      }
    }
  }
  const [webTargets, setWebTargets] = useState<WebTargetRecord[]>([])
  type SubdomainFindingRecord = {
    id: string
    title: string
    severity: string
    status: string
    vulnerability: string
    cve: string
    cwe: string
    target: string
    first_detected_at: string
  }
  type SubdomainAssetRecord = {
    hostname: string
    asset_id: string
    asset_name: string
    asset_status: string
    findings: SubdomainFindingRecord[]
  }
  type SubdomainGroup = {
    domain: string
    main_asset_name: string
    findings: SubdomainFindingRecord[]
    subdomains: SubdomainAssetRecord[]
  }
  const [subdomainAsset, setSubdomainAsset] = useState<AssetRecord | null>(null)
  const [subdomainDiscoveryDialogOpen, setSubdomainDiscoveryDialogOpen] = useState(false)
  const [subdomainFilterDomains, setSubdomainFilterDomains] = useState<string[]>([])
  const [subdomainGroups, setSubdomainGroups] = useState<SubdomainGroup[]>([])
  const [subdomainLoading, setSubdomainLoading] = useState(false)
  const [subdomainError, setSubdomainError] = useState('')
  const [passiveDiscoveryDomain, setPassiveDiscoveryDomain] = useState('')
  const [passiveDiscoveryCandidates, setPassiveDiscoveryCandidates] = useState<string[]>([])
  const [selectedPassiveCandidates, setSelectedPassiveCandidates] = useState<string[]>([])
  const [passiveDiscoveryError, setPassiveDiscoveryError] = useState('')
  const [passiveDiscoveryMessage, setPassiveDiscoveryMessage] = useState('')
  const [passiveDiscoveryBusy, setPassiveDiscoveryBusy] = useState(false)
  const [apiEndpoints, setAPIEndpoints] = useState<APIEndpointRecord[]>([])
  const [publicInfoTarget, setPublicInfoTarget] = useState<WebTargetRecord | null>(null)
  const [publicInfoEndpoint, setPublicInfoEndpoint] = useState<APIEndpointRecord | null>(null)
  const [publicInfoSubdomain, setPublicInfoSubdomain] = useState('')
  const [publicInfoData, setPublicInfoData] = useState<PublicInfoRecord | null>(null)
  const [publicInfoLoading, setPublicInfoLoading] = useState(false)
  const [publicInfoError, setPublicInfoError] = useState('')
  const publicInfoRequestRef = useRef<AbortController | null>(null)
  const [publicSubdomainInfoHostname, setPublicSubdomainInfoHostname] = useState('')
  const [publicSubdomainInfoData, setPublicSubdomainInfoData] = useState<PublicInfoRecord | null>(null)
  const [publicSubdomainInfoLoading, setPublicSubdomainInfoLoading] = useState(false)
  const [publicSubdomainInfoError, setPublicSubdomainInfoError] = useState('')
  const publicSubdomainInfoRequestRef = useRef<AbortController | null>(null)
  const [webAssessments, setWebAssessments] = useState<WebAssessmentRecord[]>([])
  const [webAssessmentsRefreshing, setWebAssessmentsRefreshing] = useState(false)
  const [reportImportOpen, setReportImportOpen] = useState<false | 'zap' | 'html'>(false)
  const [reportImportTargetId, setReportImportTargetId] = useState('')
  const [reportImportBusy, setReportImportBusy] = useState(false)
  const [reportImportError, setReportImportError] = useState('')
  type ScanProfileRecord = { id: string; name: string; code: string }
  const [scanProfiles, setScanProfiles] = useState<ScanProfileRecord[]>([])
  const [webTargetFormOpen, setWebTargetFormOpen] = useState(false)
  const [webTargetForm, setWebTargetForm] = useState({ target_type: 'WEBSITE', base_url: '', authentication_required: false, asset_id: '', is_active: true })
  const [editingWebTargetId, setEditingWebTargetId] = useState('')
  const [webTargetError, setWebTargetError] = useState('')
  const [webTargetNotice, setWebTargetNotice] = useState('')
  const [trackedWebAssessmentId, setTrackedWebAssessmentId] = useState('')
  const [webTargetSaving, setWebTargetSaving] = useState(false)
  const [apiEndpointFormOpen, setAPIEndpointFormOpen] = useState(false)
  const [apiEndpointForm, setAPIEndpointForm] = useState({ target_id: '', method: 'GET', path: '', requires_authentication: false, description: '' })
  const [editingAPIEndpointId, setEditingAPIEndpointId] = useState('')
  const [apiEndpointError, setAPIEndpointError] = useState('')
  const [apiEndpointSaving, setAPIEndpointSaving] = useState(false)
  const [apiDiscoveryDialogOpen, setAPIDiscoveryDialogOpen] = useState(false)
  const [apiDiscoveryTargetId, setAPIDiscoveryTargetId] = useState('')
  const [apiDiscoveryAuthorized, setAPIDiscoveryAuthorized] = useState(false)
  const [apiDiscoveryError, setAPIDiscoveryError] = useState('')
  const [apiDiscoveryBusy, setAPIDiscoveryBusy] = useState(false)
  const [openAPIImportOpen, setOpenAPIImportOpen] = useState(false)
  const [openAPIImportTargetId, setOpenAPIImportTargetId] = useState('')
  const [openAPIImportFile, setOpenAPIImportFile] = useState<File | null>(null)
  const [openAPIImportError, setOpenAPIImportError] = useState('')
  const [openAPIImportBusy, setOpenAPIImportBusy] = useState(false)
  const [webAssessmentSaving, setWebAssessmentSaving] = useState('')
  const [webSecurityTab, setWebSecurityTab] = useState<'targets' | 'endpoints' | 'assessments'>('targets')
  type RiskRecord = { id: string; name: string; description: string; status: string; asset: string | null; finding: string | null }
  type RiskLevelRecord = { id: string; name: string; code: string; minimum_score: number; maximum_score: number }
  const [risks, setRisks] = useState<RiskRecord[]>([])
  const [riskLevels, setRiskLevels] = useState<RiskLevelRecord[]>([])
  const [riskFormOpen, setRiskFormOpen] = useState(false)
  const [riskForm, setRiskForm] = useState({ name: '', description: '', asset: '', finding: '', status: 'OPEN' })
  type AIJobRecord = { id: string; status: string; finding: string; output: Record<string, unknown>; created_at: string }
  type AIRecommendationRecord = { id: string; recommendation: string; rationale: string; approved: boolean | null; requires_approval: boolean; analysis: string }
  type AIConversationRecord = { id: string; title: string; created_at: string; messages: Array<{ id: string; role: string; content: string; created_at: string }> }
  type AIModelRecord = { id: string; name: string; model_identifier: string; is_active: boolean }
  type AIPromptRecord = { id: string; name: string; purpose: string }
  const [aiJobs, setAIJobs] = useState<AIJobRecord[]>([])
  const [aiRecommendations, setAIRecommendations] = useState<AIRecommendationRecord[]>([])
  const [aiConversations, setAIConversations] = useState<AIConversationRecord[]>([])
  const [aiModels, setAIModels] = useState<AIModelRecord[]>([])
  const [aiPrompts, setAIPrompts] = useState<AIPromptRecord[]>([])
  const [aiAnalysisFindingId, setAIAnalysisFindingId] = useState('')
  const [aiAnalysisModelId, setAIAnalysisModelId] = useState('')
  const [aiAnalysisLoading, setAIAnalysisLoading] = useState(false)
  const [aiAnalysisError, setAIAnalysisError] = useState('')
  const [aiChatError, setAIChatError] = useState('')
  const [aiChatConversationId, setAIChatConversationId] = useState('')
  const [aiChatInput, setAIChatInput] = useState('')
  const [aiChatLoading, setAIChatLoading] = useState(false)
  const [scanFormOpen, setScanFormOpen] = useState(false)
  const [scanForm, setScanForm] = useState({ audit_id: '', scan_type: 'NMAP', profile_id: '', target: '.' })
  const [scanFormError, setScanFormError] = useState('')
  const [scanSaving, setScanSaving] = useState(false)
  const [scanExecutionId, setScanExecutionId] = useState('')
  const [scanError, setScanError] = useState('')
  const [availableScanTypes, setAvailableScanTypes] = useState<string[]>(['NMAP'])
  const [trivyRootRequired, setTrivyRootRequired] = useState(false)
  type ComplianceFrameworkRecord = { id: string; code: string; name: string; description: string; is_active: boolean }
  const [complianceFrameworks, setComplianceFrameworks] = useState<ComplianceFrameworkRecord[]>([])
  const [complianceReports, setComplianceReports] = useState<ComplianceReportRecord[]>([])
  type ReportTemplateRecord = { id: string; name: string; report_type: string; format: string; is_active: boolean }
  type GeneratedReportRecord = { id: string; report_type: string; file_reference: string; status: string; created_at: string }
  type NotificationRecord = { id: string; event_type: string; message: string; status: string; created_at: string }
  const [reportTemplates, setReportTemplates] = useState<ReportTemplateRecord[]>([])
  const [reportsTab, setReportsTab] = useState<'templates' | 'generated' | 'notifications'>('templates')
  type IncidentRecord = { id: string; title: string; description: string; category: string; severity: string; status: string; detected_at: string }
  const [incidents, setIncidents] = useState<IncidentRecord[]>([])
  const [remediationTasks, setRemediationTasks] = useState<RemediationTaskRecord[]>([])
  const [incidentSearch] = useState('')
  const [incidentFormOpen, setIncidentFormOpen] = useState(false)
  const [incidentForm, setIncidentForm] = useState({ title: '', description: '', category: 'SECURITY', severity: 'MEDIUM', status: 'NEW' })
  type SecurityEventRecord = { id: string; asset: string | null; source: string; event_type: string; severity: string; occurred_at: string; normalized_payload?: { title?: string; agent_name?: string } }
  type SecurityAlertRecord = { id: string; event: string; incident: string | null; title: string; status: string; severity: string; details: Record<string, unknown>; created_at: string }
  type DetectionRuleRecord = { id: string; name: string; rule_type: string; severity: string; is_active: boolean }
  type ThreatFeedRecord = { id: string; name: string; feed_type: string; is_active: boolean }
  type IOCRecord = { id: string; ioc_type: string; value: string; confidence: number; source: string }
  const [securityEvents, setSecurityEvents] = useState<SecurityEventRecord[]>([])
  const [endpointSecurityTab, setEndpointSecurityTab] = useState<'alerts' | 'timeline'>('alerts')
  const [securityAlerts, setSecurityAlerts] = useState<SecurityAlertRecord[]>([])
  const [securityAlertStatuses, setSecurityAlertStatuses] = useState<string[]>([])
  const [securityAlertSaving, setSecurityAlertSaving] = useState('')
  const [securityAlertMessage, setSecurityAlertMessage] = useState('')
  const [securityFeedRefreshing, setSecurityFeedRefreshing] = useState(false)
  const [detectionRules, setDetectionRules] = useState<DetectionRuleRecord[]>([])
  const [threatFeeds, setThreatFeeds] = useState<ThreatFeedRecord[]>([])
  const [iocs, setIOCs] = useState<IOCRecord[]>([])
  const [generatedReports, setGeneratedReports] = useState<GeneratedReportRecord[]>([])
  const [notifications, setNotifications] = useState<NotificationRecord[]>([])
  const [selectedFinding, setSelectedFinding] = useState<FindingRecord | null>(null)
  const [remoteMessage, setRemoteMessage] = useState('')
  const [activeSessionId, setActiveSessionId] = useState('')
  const [activeSessionToken, setActiveSessionToken] = useState('')
  const [frameUrl, setFrameUrl] = useState('')
  const [setupHelpOpen, setSetupHelpOpen] = useState(false)
  const eligibleWebAssets = assets.filter((asset) => asset.asset_type)

  useEffect(() => {
    function closeTopmostDialog(event: KeyboardEvent) {
      if (event.key !== 'Escape') return
      const dialogs = Array.from(document.querySelectorAll<HTMLElement>('[role="dialog"][aria-modal="true"]'))
        .filter((dialog) => dialog.getClientRects().length > 0)
        .reverse()
      const closeButton = dialogs
        .map((dialog) => dialog.querySelector<HTMLButtonElement>('[aria-label="Close dialog"]'))
        .find((button) => button && !button.disabled)
      const findingCloseButton = document.querySelector<HTMLButtonElement>('.finding-drawer-backdrop.is-open .finding-close')
      const assessmentCloseButton = document.querySelector<HTMLButtonElement>('.assessment-drawer-backdrop.is-open .assessment-close')
      const button = findingCloseButton || assessmentCloseButton || closeButton
      if (button) {
        event.preventDefault()
        button.click()
      }
    }

    window.addEventListener('keydown', closeTopmostDialog)
    return () => window.removeEventListener('keydown', closeTopmostDialog)
  }, [])

  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError('')

    try {
      const response = await fetch('http://127.0.0.1:8000/api/auth/login/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      })

      if (!response.ok) {
        throw new Error('Invalid email or password')
      }

      const data = await response.json()
      localStorage.setItem('access_token', data.access)
      localStorage.setItem('refresh_token', data.refresh)
      setAuthenticated(true)
      navigate('/dashboard', { replace: true })
    } catch (loginError) {
      setError(loginError instanceof Error ? loginError.message : 'Login failed')
    }
  }

  async function executeScanJob(jobId: string) {
    setScanError('')
    setScanExecutionId(jobId)
    try {
      const accessToken = localStorage.getItem('access_token')
      const headers = {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
        'X-Tenant-ID': tenantId,
      }
      const response = await fetch(`http://127.0.0.1:8000/api/v1/scan-jobs/${jobId}/execute/`, {
        method: 'POST',
        headers,
        body: '{}',
      })
      const result = await response.json()
      if (!response.ok) {
        throw new Error(result.detail || 'Scan execution failed.')
      }
      if (result.status === 'FAILED') {
        setScanError(typeof result.configuration?.error === 'string' ? result.configuration.error : 'The scanner reported a failure.')
      }

      const [jobResponse, findingResponse] = await Promise.all([
        fetch('http://127.0.0.1:8000/api/v1/scan-jobs/', { headers }),
        fetch('http://127.0.0.1:8000/api/v1/findings/', { headers }),
      ])
      if (jobResponse.ok) {
        const payload = await jobResponse.json()
        setScanJobs(payload.results || payload)
      }
      if (findingResponse.ok) {
        const payload = await findingResponse.json()
        const findings = payload.results || payload
        setNetworkFindings(findings)
        setAIAnalysisFindingId((current) => current || findings[0]?.id || '')
      }
    } catch (scanError) {
      setScanError(scanError instanceof Error ? scanError.message : 'Scan execution failed.')
      const headers = {
        Authorization: `Bearer ${localStorage.getItem('access_token')}`,
        'X-Tenant-ID': tenantId,
      }
      try {
        const jobResponse = await fetch('http://127.0.0.1:8000/api/v1/scan-jobs/', { headers })
        if (jobResponse.ok) {
          const payload = await jobResponse.json()
          setScanJobs(payload.results || payload)
        } else {
          setScanError((current) => `${current} Scan history refresh was rejected (${jobResponse.status}).`)
        }
      } catch (refreshError) {
        const detail = refreshError instanceof Error ? refreshError.message : 'network error'
        setScanError((current) => `${current} Scan history could not be refreshed: ${detail}`)
      }
    } finally {
      setScanExecutionId('')
    }
  }

  async function createScopedScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (scanSaving) return
    setScanFormError('')
    setScanSaving(true)
    try {
      const audit = audits.find((item) => item.id === scanForm.audit_id)
      const profile = scanProfiles.find((item) => item.id === scanForm.profile_id)
      if (!audit || audit.status !== 'IN_PROGRESS' || !audit.scope_items?.some((scope) => scope.included)) {
        throw new Error('Choose an in-progress audit with at least one included asset.')
      }
      if (!profile || !profile.code.toUpperCase().startsWith(scanForm.scan_type)) {
        throw new Error('Choose a scan profile that matches the selected scanner.')
      }
      const response = await fetch('http://127.0.0.1:8000/api/v1/scan-jobs/', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${localStorage.getItem('access_token')}`,
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          tenant: tenantId,
          audit: audit.id,
          profile: profile.id,
          scan_type: scanForm.scan_type,
          configuration: scanForm.scan_type === 'TRIVY' ? { target: scanForm.target } : {},
        }),
      })
      const created = await response.json()
      if (!response.ok) throw new Error(created.detail || 'Unable to create the scan.')
      setScanJobs((current) => [created, ...current])
      setScanFormOpen(false)
      await executeScanJob(created.id)
    } catch (error) {
      setScanFormError(error instanceof Error ? error.message : 'Unable to create the scan.')
    } finally {
      setScanSaving(false)
    }
  }

  async function startAIChat(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!aiChatInput.trim() || aiChatLoading) return

    setAIChatLoading(true)
    setAIChatError('')
    try {
      const accessToken = localStorage.getItem('access_token')
      const headers = {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
        'X-Tenant-ID': tenantId,
      }

      let conversationId = aiChatConversationId
      if (!conversationId) {
        const title = aiChatInput.trim().slice(0, 300)
        const createResponse = await fetch('http://127.0.0.1:8000/api/v1/ai-conversations/', {
          method: 'POST',
          headers,
          body: JSON.stringify({ title }),
        })
        if (!createResponse.ok) {
          const payload = await createResponse.json().catch(() => null)
          throw new Error(payload?.detail || `Could not start AI chat (HTTP ${createResponse.status}).`)
        }
        const conversation = await createResponse.json()
        conversationId = conversation.id
        setAIChatConversationId(conversationId)
        setAIConversations((items) => [conversation, ...items])
      }

      const chatResponse = await fetch(`http://127.0.0.1:8000/api/v1/ai-conversations/${conversationId}/chat/`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ message: aiChatInput.trim() }),
      })
      if (!chatResponse.ok) {
        const payload = await chatResponse.json().catch(() => null)
        throw new Error(payload?.detail || `AI chat request failed (HTTP ${chatResponse.status}).`)
      }

      setAIChatInput('')
      const conversationsResponse = await fetch(`http://127.0.0.1:8000/api/v1/ai-conversations/${conversationId}/`, { headers })
      if (conversationsResponse.ok) {
        const conversation = await conversationsResponse.json()
        setAIConversations((items) => items.map((item) => item.id === conversationId ? conversation : item))
      }
    } catch (chatError) {
      setAIChatError(chatError instanceof Error ? chatError.message : 'AI chat failed.')
    } finally {
      setAIChatLoading(false)
    }
  }

  async function runAIAnalysis(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (aiAnalysisLoading) return
    setAIAnalysisError('')
    setAIAnalysisLoading(true)
    try {
      const headers = {
        Authorization: `Bearer ${localStorage.getItem('access_token')}`,
        'X-Tenant-ID': tenantId,
        'Content-Type': 'application/json',
      }
      const prompt = aiPrompts.find((item) => item.purpose === 'FINDING_ANALYSIS')
      if (!aiAnalysisFindingId) throw new Error('Choose a finding to analyze.')
      if (!aiAnalysisModelId) throw new Error('No active local AI model is configured.')
      if (!prompt) throw new Error('The Finding Analyst prompt is missing. Run the AI catalog seed command.')

      const createResponse = await fetch('http://127.0.0.1:8000/api/v1/ai-analysis-jobs/', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          tenant: tenantId,
          finding: aiAnalysisFindingId,
          model: aiAnalysisModelId,
          prompt_template: prompt.id,
        }),
      })
      const created = await createResponse.json()
      if (!createResponse.ok) throw new Error(created.detail || 'Unable to create the analysis job.')

      const executeResponse = await fetch(`http://127.0.0.1:8000/api/v1/ai-analysis-jobs/${created.id}/execute/`, {
        method: 'POST',
        headers,
        body: '{}',
      })
      const executed = await executeResponse.json()
      if (!executeResponse.ok) {
        const [jobResponse, recommendationResponse] = await Promise.all([
          fetch('http://127.0.0.1:8000/api/v1/ai-analysis-jobs/', { headers }),
          fetch('http://127.0.0.1:8000/api/v1/ai-recommendations/', { headers }),
        ])
        if (jobResponse.ok) {
          const payload = await jobResponse.json()
          setAIJobs(payload.results || payload)
        }
        if (recommendationResponse.ok) {
          const payload = await recommendationResponse.json()
          setAIRecommendations(payload.results || payload)
        }
        throw new Error(executed.detail || 'AI analysis failed.')
      }

      const [jobResponse, recommendationResponse] = await Promise.all([
        fetch('http://127.0.0.1:8000/api/v1/ai-analysis-jobs/', { headers }),
        fetch('http://127.0.0.1:8000/api/v1/ai-recommendations/', { headers }),
      ])
      if (jobResponse.ok) {
        const payload = await jobResponse.json()
        setAIJobs(payload.results || payload)
      }
      if (recommendationResponse.ok) {
        const payload = await recommendationResponse.json()
        setAIRecommendations(payload.results || payload)
      }
      if (executed.status === 'FAILED') throw new Error(String(executed.output?.error || 'AI analysis failed.'))
    } catch (error) {
      setAIAnalysisError(error instanceof Error ? error.message : 'AI analysis failed.')
    } finally {
      setAIAnalysisLoading(false)
    }
  }

  async function decideAIRecommendation(recommendationId: string, approve: boolean) {
    setAIAnalysisError('')
    try {
      const response = await fetch(
        `http://127.0.0.1:8000/api/v1/ai-recommendations/${recommendationId}/${approve ? 'approve' : 'reject'}/`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${localStorage.getItem('access_token')}`,
            'X-Tenant-ID': tenantId,
            'Content-Type': 'application/json',
          },
          body: '{}',
        },
      )
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || 'Unable to record the recommendation decision.')
      setAIRecommendations((current) => current.map((item) => item.id === recommendationId ? result : item))
    } catch (error) {
      setAIAnalysisError(error instanceof Error ? error.message : 'Unable to record the recommendation decision.')
    }
  }

  useEffect(() => {
    if (!activeSessionId || !activeSessionToken) return

    const refreshFrame = () => {
      setFrameUrl(`http://127.0.0.1:8000/api/v1/remote-sessions/${activeSessionId}/latest-frame/?session_token=${encodeURIComponent(activeSessionToken)}&t=${Date.now()}`)
    }

    refreshFrame()
    const interval = window.setInterval(refreshFrame, 1000)
    return () => window.clearInterval(interval)
  }, [activeSessionId, activeSessionToken])

  useEffect(() => {
    if (!authenticated) return

    async function loadRemoteSystems() {
      try {
        const meResponse = await fetchWithFreshAccessToken('http://127.0.0.1:8000/api/auth/me/', {}, expireSession)
        if (!meResponse.ok) {
          if (meResponse.status === 401) {
            localStorage.removeItem('access_token')
            localStorage.removeItem('refresh_token')
            setError('Your session expired. Please sign in again.')
            setAuthenticated(false)
          } else {
            setRemoteMessage('Unable to verify your sign-in. Please refresh and try again.')
          }
          return
        }
        const me = await meResponse.json()
        const currentTenant = me.tenants?.[0]?.id || ''
        setTenantId(currentTenant)
        if (!currentTenant) return

        const headers = { Authorization: `Bearer ${localStorage.getItem('access_token')}` }
        const tenantHeaders = { ...headers, 'X-Tenant-ID': currentTenant }
        const [agentResponse, assetResponse, typeResponse, criticalityResponse, environmentResponse, auditResponse, auditTypeResponse, scannerResponse, scanJobResponse, scanCapabilityResponse, scanProfileResponse, findingResponse, webTargetResponse, apiEndpointResponse, webAssessmentResponse, riskResponse, riskLevelResponse, aiJobResponse, aiRecommendationResponse, aiConversationResponse, aiModelResponse, aiPromptResponse, frameworkResponse, reportResponse, reportTemplateResponse, generatedReportResponse, notificationResponse, incidentResponse, remediationResponse, eventResponse, alertResponse, ruleResponse, feedResponse, iocResponse] = await Promise.all([
          fetch('http://127.0.0.1:8000/api/v1/agents/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/assets/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/asset-types/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/asset-criticalities/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/environments/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/audits/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/audit-types/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/scanner-engines/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/scan-jobs/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/scan-jobs/capabilities/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/scan-profiles/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/findings/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/web-targets/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/api-endpoints/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/web-assessments/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/risks/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/risk-levels/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/ai-analysis-jobs/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/ai-recommendations/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/ai-conversations/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/ai-models/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/ai-prompt-templates/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/compliance-frameworks/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/compliance-reports/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/report-templates/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/generated-reports/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/notifications/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/incidents/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/remediation-tasks/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/security-events/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/security-alerts/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/detection-rules/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/threat-feeds/', { headers: tenantHeaders }),
          fetch('http://127.0.0.1:8000/api/v1/iocs/', { headers: tenantHeaders }),
        ])

        if (agentResponse.ok) {
          const payload = await agentResponse.json()
          setAgents(payload.results || payload)
        }
        if (assetResponse.ok) {
          const payload = await assetResponse.json()
          setAssets(payload.results || payload)
        }
        if (typeResponse.ok) {
          const payload = await typeResponse.json()
          setAssetTypes(payload.results || payload)
        }
        if (criticalityResponse.ok) {
          const payload = await criticalityResponse.json()
          setCriticalities(payload.results || payload)
        }
        if (environmentResponse.ok) {
          const payload = await environmentResponse.json()
          setEnvironments(payload.results || payload)
        }
        if (auditResponse.ok) {
          setAudits(await readPaginatedResults<AuditRecord>(
            auditResponse, 'http://127.0.0.1:8000/api/v1/audits/', tenantHeaders,
          ))
        }
        if (auditTypeResponse.ok) {
          const payload = await auditTypeResponse.json()
          setAuditTypes(payload.results || payload)
        }
        if (scannerResponse.ok) {
          const payload = await scannerResponse.json()
          setScannerEngines(payload.results || payload)
        }
        if (scanJobResponse.ok) {
          const payload = await scanJobResponse.json()
          setScanJobs(payload.results || payload)
        }
        if (scanCapabilityResponse.ok) {
          const payload = await scanCapabilityResponse.json()
          setAvailableScanTypes(payload.available_scan_types || [])
          setTrivyRootRequired(Boolean(payload.trivy_requires_configured_root))
        }
        if (scanProfileResponse.ok) {
          const payload = await scanProfileResponse.json()
          setScanProfiles(payload.results || payload)
        }
        if (findingResponse.ok) {
          const payload = await findingResponse.json()
          const findings = payload.results || payload
          setNetworkFindings(findings)
          setAIAnalysisFindingId((current) => current || findings[0]?.id || '')
        }
        if (webTargetResponse.ok) {
          setWebTargets(await readPaginatedResults<WebTargetRecord>(
            webTargetResponse,
            'http://127.0.0.1:8000/api/v1/web-targets/',
            tenantHeaders,
          ))
        }
        if (apiEndpointResponse.ok) {
          setAPIEndpoints(await readPaginatedResults<APIEndpointRecord>(
            apiEndpointResponse,
            'http://127.0.0.1:8000/api/v1/api-endpoints/',
            tenantHeaders,
          ))
        }
        if (webAssessmentResponse.ok) {
          setWebAssessments(await readPaginatedResults<WebAssessmentRecord>(
            webAssessmentResponse,
            'http://127.0.0.1:8000/api/v1/web-assessments/',
            tenantHeaders,
          ))
        }
        if (riskResponse.ok) {
          const payload = await riskResponse.json()
          setRisks(payload.results || payload)
        }
        if (riskLevelResponse.ok) {
          const payload = await riskLevelResponse.json()
          setRiskLevels(payload.results || payload)
        }
        if (aiJobResponse.ok) {
          const payload = await aiJobResponse.json()
          setAIJobs(payload.results || payload)
        }
        if (aiRecommendationResponse.ok) {
          const payload = await aiRecommendationResponse.json()
          setAIRecommendations(payload.results || payload)
        }
        if (aiConversationResponse.ok) {
          const payload = await aiConversationResponse.json()
          setAIConversations(payload.results || payload)
        }
        if (aiModelResponse.ok) {
          const payload = await aiModelResponse.json()
          const models = payload.results || payload
          setAIModels(models)
          setAIAnalysisModelId((current) => current || models.find((model: AIModelRecord) => model.is_active)?.id || '')
        }
        if (aiPromptResponse.ok) {
          const payload = await aiPromptResponse.json()
          setAIPrompts(payload.results || payload)
        }
        if (frameworkResponse.ok) {
          const payload = await frameworkResponse.json()
          setComplianceFrameworks(payload.results || payload)
        }
        if (reportResponse.ok) {
          const payload = await reportResponse.json()
          setComplianceReports(payload.results || payload)
        }
        if (reportTemplateResponse.ok) {
          const payload = await reportTemplateResponse.json()
          setReportTemplates(payload.results || payload)
        }
        if (generatedReportResponse.ok) {
          const payload = await generatedReportResponse.json()
          setGeneratedReports(payload.results || payload)
        }
        if (notificationResponse.ok) {
          const payload = await notificationResponse.json()
          setNotifications(payload.results || payload)
        }
        if (incidentResponse.ok) {
          const payload = await incidentResponse.json()
          setIncidents(payload.results || payload)
        }
        if (remediationResponse.ok) {
          const payload = await remediationResponse.json()
          setRemediationTasks(payload.results || payload)
        }
        if (eventResponse.ok) {
          const payload = await eventResponse.json()
          setSecurityEvents(payload.results || payload)
        }
        if (alertResponse.ok) {
          const payload = await alertResponse.json()
          setSecurityAlerts(payload.results || payload)
        }
        if (ruleResponse.ok) {
          const payload = await ruleResponse.json()
          setDetectionRules(payload.results || payload)
        }
        if (feedResponse.ok) {
          const payload = await feedResponse.json()
          setThreatFeeds(payload.results || payload)
        }
        if (iocResponse.ok) {
          const payload = await iocResponse.json()
          setIOCs(payload.results || payload)
        }
      } catch {
        setRemoteMessage('Unable to load application data. Check the backend connection and refresh.')
      }
    }

    loadRemoteSystems()
  }, [authenticated, expireSession])

  useEffect(() => {
    if (!authenticated || !tenantId || activeModule !== 'Remote Systems' || remoteTab !== 'managed') return
    const endpoint = 'http://127.0.0.1:8000/api/v1/agents/'
    const controller = new AbortController()
    let timer: number | undefined
    async function refreshProtection() {
      setProtectionClock(Date.now())
      const headers = { 'X-Tenant-ID': tenantId }
      try {
        const response = await fetchWithFreshAccessToken(endpoint, { headers, signal: controller.signal }, expireSession)
        const agents = await readPaginatedResults<AgentRecord>(response, endpoint, {
          ...headers,
          Authorization: `Bearer ${localStorage.getItem('access_token')}`,
        })
        if (controller.signal.aborted) return
        setAgents(agents)
        setProtectionLoadError('')
      } catch {
        if (controller.signal.aborted) return
        setProtectionLoadError('Unable to refresh device health. Retrying automatically.')
      }
      timer = window.setTimeout(refreshProtection, 30_000)
    }
    void refreshProtection()
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [authenticated, tenantId, activeModule, remoteTab, expireSession])

  async function loadLocalIPs() {
    if (!tenantId) {
      setLocalIPsError('Select an organization before loading local IPs.')
      return
    }

    setLocalIPsLoading(true)
    setLocalIPsError('')
    try {
      const response = await fetchWithFreshAccessToken(
        'http://127.0.0.1:8000/api/v1/local-network-ips/',
        { headers: { 'X-Tenant-ID': tenantId } },
        expireSession,
      )
      const payload = await response.json() as {
        results?: LocalIPRecord[]
        discovery_error?: string
        detail?: string
      }
      if (!response.ok) throw new Error(payload.detail || 'Unable to load local IPs.')
      if (!Array.isArray(payload.results)) throw new Error('The local IP list returned an unexpected response.')
      setLocalIPs(payload.results)
      setLocalIPsDiscoveryWarning(payload.discovery_error || '')
    } catch (localIPLoadError) {
      setLocalIPsError(localIPLoadError instanceof Error ? localIPLoadError.message : 'Unable to load local IPs.')
    } finally {
      setLocalIPsLoading(false)
    }
  }

  async function saveManualLocalIP(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setLocalIPSaving(true)
    setLocalIPsError('')
    try {
      const response = await fetchWithFreshAccessToken(
        'http://127.0.0.1:8000/api/v1/local-network-ips/',
        {
          method: 'POST',
          headers: { 'X-Tenant-ID': tenantId, 'Content-Type': 'application/json' },
          body: JSON.stringify({ ip_address: localIPForm.ip_address.trim(), name: localIPForm.name.trim() }),
        },
        expireSession,
      )
      const payload = await response.json() as { detail?: string; ip_address?: string[]; name?: string[] }
      if (!response.ok) {
        throw new Error(payload.detail || payload.ip_address?.[0] || payload.name?.[0] || 'Unable to add this IP.')
      }
      setLocalIPDialogOpen(false)
      setLocalIPForm({ ip_address: '', name: '' })
      await loadLocalIPs()
    } catch (localIPSaveError) {
      setLocalIPsError(localIPSaveError instanceof Error ? localIPSaveError.message : 'Unable to add this IP.')
    } finally {
      setLocalIPSaving(false)
    }
  }

  async function removeManualLocalIP(record: LocalIPRecord) {
    if (!record.manual_id || !window.confirm(`Remove ${record.ip_address} from the manually added list?`)) return

    setLocalIPsError('')
    try {
      const response = await fetchWithFreshAccessToken(
        `http://127.0.0.1:8000/api/v1/local-network-ips/${record.manual_id}/`,
        { method: 'DELETE', headers: { 'X-Tenant-ID': tenantId } },
        expireSession,
      )
      if (!response.ok) {
        const payload = await response.json() as { detail?: string }
        throw new Error(payload.detail || 'Unable to remove this manual IP.')
      }
      await loadLocalIPs()
    } catch (localIPDeleteError) {
      setLocalIPsError(localIPDeleteError instanceof Error ? localIPDeleteError.message : 'Unable to remove this manual IP.')
    }
  }

  async function createAgentEnrollment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    try {
      const serverUrl = new URL(agentServerUrl.trim()).href.replace(/\/$/, '')
      const response = await fetch('http://127.0.0.1:8000/api/v1/agents/', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${localStorage.getItem('access_token')}`,
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: agentEnrollName.trim(), metadata: {} }),
      })
      const created = await response.json()
      if (!response.ok) throw new Error(created.detail || 'Unable to enroll endpoint.')
      const { agent_token: token, ...agent } = created
      setAgents((current) => [agent, ...current])
      setAgentEnrollmentResult({
        id: created.id,
        name: created.name,
        agent_token: token,
        server_url: serverUrl,
      })
      setRemoteMessage('Endpoint enrollment token created. Copy it now; it is only shown once.')
    } catch (enrollError) {
      setRemoteMessage(enrollError instanceof Error ? enrollError.message : 'Unable to enroll endpoint.')
    }
  }

  async function createAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAssetFormError('')
    const enteredAddress = assetForm.address.trim()
    if (enteredAddress && !isValidIPv4Address(enteredAddress)) {
      setAssetFormError('Enter a valid IPv4 address, or leave this field blank. Put the domain in Hostname instead.')
      return
    }
    setAssetSaving(true)
    const accessToken = localStorage.getItem('access_token')
    const headers = {
      Authorization: `Bearer ${accessToken}`,
      'X-Tenant-ID': tenantId,
      'Content-Type': 'application/json',
    }

    try {
      const isEditing = Boolean(editingAssetId)
      const response = await fetch(`http://127.0.0.1:8000/api/v1/assets/${isEditing ? `${editingAssetId}/` : ''}`, {
        method: isEditing ? 'PATCH' : 'POST',
        headers,
        body: JSON.stringify({
          asset_type: assetForm.asset_type,
          criticality: assetForm.criticality,
          environment: assetForm.environment,
          name: assetForm.name,
          hostname: assetForm.hostname,
          description: assetForm.description,
          status: assetForm.status,
          tags: [],
          metadata: {},
          ...(!isEditing ? { tenant: tenantId } : {}),
        }),
      })
      const saved = await response.json()
      if (response.status === 401) {
        expireSession()
        return
      }
      if (!response.ok) {
        const detail = typeof saved.detail === 'string'
          ? saved.detail
          : Object.entries(saved).map(([field, value]) => `${field}: ${Array.isArray(value) ? value.join(', ') : String(value)}`).join(' · ')
        throw new Error(detail || `Unable to ${isEditing ? 'update' : 'create'} asset.`)
      }

      const currentAsset = assets.find((item) => item.id === (isEditing ? editingAssetId : saved.id))
      const existingAddress = currentAsset?.addresses?.find((address) => address.address_type === 'IPV4')
      let updatedAddress = existingAddress
      if (enteredAddress) {
        const addressResponse = await fetch(
          `http://127.0.0.1:8000/api/v1/asset-addresses/${existingAddress ? `${existingAddress.id}/` : ''}`,
          {
            method: existingAddress ? 'PATCH' : 'POST',
            headers,
            body: JSON.stringify({
              asset: saved.id,
              address_type: existingAddress?.address_type || 'IPV4',
              address: enteredAddress,
            }),
          },
        )
        if (!addressResponse.ok) {
          const error = await addressResponse.json()
          const partialAsset = { ...saved, addresses: saved.addresses || [] }
          setAssets((current) => current.some((item) => item.id === partialAsset.id)
            ? current.map((item) => item.id === partialAsset.id ? partialAsset : item)
            : [partialAsset, ...current])
          if (!isEditing) setEditingAssetId(saved.id)
          if (addressResponse.status === 401) {
            expireSession()
            return
          }
          const detail = typeof error.detail === 'string'
            ? error.detail
            : Object.entries(error).map(([field, value]) => `${field}: ${Array.isArray(value) ? value.join(', ') : String(value)}`).join(' · ')
          throw new Error(`Asset saved, but its IP address could not be saved: ${detail || 'Please retry the address.'}`)
        }
        updatedAddress = await addressResponse.json()
      } else if (existingAddress) {
        const addressResponse = await fetch(`http://127.0.0.1:8000/api/v1/asset-addresses/${existingAddress.id}/`, { method: 'DELETE', headers })
        if (!addressResponse.ok) {
          const error = await addressResponse.json()
          if (addressResponse.status === 401) {
            expireSession()
            return
          }
          const detail = typeof error.detail === 'string'
            ? error.detail
            : Object.entries(error).map(([field, value]) => `${field}: ${Array.isArray(value) ? value.join(', ') : String(value)}`).join(' · ')
          throw new Error(`Asset saved, but its IP address could not be removed: ${detail || 'Please retry.'}`)
        }
        updatedAddress = undefined
      }

      const preservedAddresses = (saved.addresses || [])
        .filter((address: AssetRecord['addresses'][number]) => address.id !== existingAddress?.id)
      const savedAsset = {
        ...saved,
        addresses: [...preservedAddresses, ...(updatedAddress ? [updatedAddress] : [])],
      }
      setAssets((current) => current.some((item) => item.id === savedAsset.id)
        ? current.map((item) => item.id === savedAsset.id ? savedAsset : item)
        : [savedAsset, ...current])
      setAssetForm({ name: '', hostname: '', description: '', asset_type: '', criticality: '', environment: '', address: '', status: 'ACTIVE' })
      setAssetFormError('')
      setAssetFormOpen(false)
      setEditingAssetId('')
      setRemoteMessage(`Asset ${isEditing ? 'updated' : 'created'} successfully.`)
    } catch (assetError) {
      const message = assetError instanceof Error ? assetError.message : 'Unable to save asset.'
      setAssetFormError(message)
      setRemoteMessage(message)
    } finally {
      setAssetSaving(false)
    }
  }

  function openAssetEdit(asset: AssetRecord) {
    setAssetFormError('')
    setEditingAssetId(asset.id)
    setAssetForm({
      name: asset.name,
      hostname: asset.hostname || '',
      description: asset.description || '',
      asset_type: asset.asset_type,
      criticality: asset.criticality,
      environment: asset.environment,
      address: asset.addresses?.find((address) => address.address_type === 'IPV4')?.address || '',
      status: asset.status,
    })
    setAssetFormOpen(true)
  }

  function getAssetDomainNames(asset: AssetRecord) {
    const candidates = [
      asset.hostname,
      ...(asset.addresses || [])
        .filter((address) => ['HOSTNAME', 'DOMAIN', 'URL'].includes(address.address_type))
        .map((address) => address.address),
      ...webTargets
        .filter((target) => target.asset === asset.id)
        .map((target) => target.base_url),
    ]
    return [...new Set(candidates.map((candidate) => {
      try {
        const hostname = new URL(candidate.includes('://') ? candidate : `https://${candidate}`).hostname
          .replace(/\.$/, '')
          .toLowerCase()
        return hostname.includes(':') || /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) ? '' : hostname
      } catch {
        return ''
      }
    }).filter((hostname) => hostname.includes('.')))]
  }

  function getAssetRootDomain(asset: AssetRecord) {
    return (getAssetDomainNames(asset)[0] || '').replace(/^www\./i, '')
  }

  function getAssetSubdomains(asset: AssetRecord) {
    const rootDomain = getAssetRootDomain(asset)
    if (!rootDomain) return []
    return assets.filter((candidate) => candidate.id !== asset.id
      && getAssetRootDomain(candidate) !== rootDomain
      && getAssetDomainNames(candidate).some((hostname) => hostname.endsWith(`.${rootDomain}`)))
  }

  function getSubdomainRootDomains() {
    const domains = assets
      .filter((asset) => getAssetSubdomains(asset).length > 0)
      .map(getAssetRootDomain)
      .filter(Boolean)
    for (const domain of subdomainFilterDomains) {
      if (!domains.includes(domain)) domains.push(domain)
    }
    return [...new Set(domains)].sort()
  }

  function getVisibleSubdomainAssets(selectedDomains = subdomainFilterDomains) {
    const domains = selectedDomains.map((domain) => domain.trim().toLowerCase().replace(/^www\./, ''))
    return assets.filter((asset) => {
      const rootDomain = getAssetRootDomain(asset)
      const hostnames = getAssetDomainNames(asset)
      if (domains.length > 0) {
        return domains.some((domain) => rootDomain !== domain
          && hostnames.some((hostname) => hostname !== domain && hostname.endsWith(`.${domain}`)))
      }
      return assets.some((parent) => {
        const parentDomain = getAssetRootDomain(parent)
        return parent.id !== asset.id && parentDomain && parentDomain !== rootDomain
          && hostnames.some((hostname) => hostname !== parentDomain && hostname.endsWith(`.${parentDomain}`))
      })
    })
  }

  function getMainAssets() {
    const subdomainIds = new Set(getVisibleSubdomainAssets([]).map((asset) => asset.id))
    return assets.filter((asset) => !subdomainIds.has(asset.id))
  }

  function prepareSubdomainInventory(asset: AssetRecord) {
    const assetDomain = getAssetRootDomain(asset)
    setSubdomainAsset(asset)
    setSubdomainGroups([])
    setSubdomainError('')
    setSubdomainFilterDomains(assetDomain ? [assetDomain] : [])
    setPassiveDiscoveryDomain(assetDomain.replace(/^www\./i, ''))
    setPassiveDiscoveryCandidates([])
    setSelectedPassiveCandidates([])
    setPassiveDiscoveryError('')
    setPassiveDiscoveryMessage('')
  }

  async function loadSubdomainInventory(asset: AssetRecord) {
    setSubdomainLoading(true)
    try {
      const response = await fetchWithFreshAccessToken(`http://127.0.0.1:8000/api/v1/assets/${asset.id}/subdomains/`, {
        headers: {
          'X-Tenant-ID': tenantId,
        },
      }, expireSession)
      const payload = await response.json()
      if (!response.ok) throw new Error(payload.detail || 'Unable to load registered subdomains.')
      setSubdomainGroups(payload)
    } catch (error) {
      setSubdomainError(error instanceof Error ? error.message : 'Unable to load registered subdomains.')
    } finally {
      setSubdomainLoading(false)
    }
  }

  async function openSubdomainInventory(asset: AssetRecord) {
    prepareSubdomainInventory(asset)
    setMasterTab('subdomains')
    navigate('/masters')
    await loadSubdomainInventory(asset)
  }

  async function openSubdomainDiscoveryDialog(asset: AssetRecord) {
    prepareSubdomainInventory(asset)
    setSubdomainDiscoveryDialogOpen(true)
    await loadSubdomainInventory(asset)
  }

  async function discoverPassiveSubdomains() {
    if (!subdomainAsset) return
    setPassiveDiscoveryError('')
    setPassiveDiscoveryMessage('')
    setPassiveDiscoveryCandidates([])
    setSelectedPassiveCandidates([])
    setPassiveDiscoveryBusy(true)
    try {
      const response = await fetchWithFreshAccessToken(`http://127.0.0.1:8000/api/v1/assets/${subdomainAsset.id}/discover-subdomains/`, {
        method: 'POST',
        headers: {
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ domain: passiveDiscoveryDomain.trim() }),
      }, expireSession)
      const payload = await response.json()
      if (!response.ok) throw new Error(payload.detail || 'Unable to load passive subdomain suggestions.')
      setPassiveDiscoveryCandidates(payload.candidates || [])
      setSelectedPassiveCandidates([])
      setPassiveDiscoveryMessage(payload.note || 'Passive suggestions loaded. Review them before importing.')
    } catch (error) {
      setPassiveDiscoveryError(error instanceof Error ? error.message : 'Unable to load passive subdomain suggestions.')
    } finally {
      setPassiveDiscoveryBusy(false)
    }
  }

  async function importPassiveSubdomains() {
    if (!subdomainAsset || !passiveDiscoveryDomain.trim() || selectedPassiveCandidates.length === 0) return
    setPassiveDiscoveryError('')
    setPassiveDiscoveryBusy(true)
    try {
      const response = await fetchWithFreshAccessToken(`http://127.0.0.1:8000/api/v1/assets/${subdomainAsset.id}/import-subdomains/`, {
        method: 'POST',
        headers: {
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          domain: passiveDiscoveryDomain.trim(),
          hostnames: selectedPassiveCandidates,
        }),
      }, expireSession)
      const payload = await response.json()
      if (!response.ok) throw new Error(payload.detail || 'Unable to import the selected subdomains.')
      const createdAssets = payload.imported.filter((item: { asset_created: boolean }) => item.asset_created).length
      const reusedAssets = payload.imported.length - createdAssets
      const createdTargets = payload.imported.filter((item: { target_created: boolean }) => item.target_created).length
      setPassiveDiscoveryMessage(
        `${createdAssets} new subdomain asset${createdAssets === 1 ? '' : 's'} added; ${reusedAssets} existing asset${reusedAssets === 1 ? '' : 's'} reused; ${createdTargets} website target${createdTargets === 1 ? '' : 's'} added. Existing records are preserved; imported targets remain inactive until reviewed.`,
      )
      setSelectedPassiveCandidates([])
      const assetsURL = 'http://127.0.0.1:8000/api/v1/assets/'
      const assetsResponse = await fetchWithFreshAccessToken(assetsURL, {
        headers: {
          'X-Tenant-ID': tenantId,
        },
      }, expireSession)
      setAssets(await readPaginatedResults<AssetRecord>(assetsResponse, assetsURL, {
        Authorization: `Bearer ${localStorage.getItem('access_token')}`,
        'X-Tenant-ID': tenantId,
      }))
      const inventoryResponse = await fetchWithFreshAccessToken(`http://127.0.0.1:8000/api/v1/assets/${subdomainAsset.id}/subdomains/`, {
        headers: {
          'X-Tenant-ID': tenantId,
        },
      }, expireSession)
      const inventory = await inventoryResponse.json()
      if (!inventoryResponse.ok) throw new Error(inventory.detail || 'Imported assets, but the subdomain list could not be refreshed.')
      setSubdomainGroups(inventory)
    } catch (error) {
      setPassiveDiscoveryError(error instanceof Error ? error.message : 'Unable to import the selected subdomains.')
    } finally {
      setPassiveDiscoveryBusy(false)
    }
  }

  function deleteAsset(asset: AssetRecord) {
    setDeleteError('')
    setPendingDelete({ kind: 'asset', record: asset })
  }

  function deleteWebTarget(target: WebTargetRecord) {
    setDeleteError('')
    setPendingDelete({ kind: 'web-target', record: target })
  }

  function deleteAPIEndpoint(endpoint: APIEndpointRecord) {
    setDeleteError('')
    setPendingDelete({ kind: 'api-endpoint', record: endpoint })
  }

  function openWebTargetEdit(target: WebTargetRecord) {
    setEditingWebTargetId(target.id)
    setWebTargetError('')
    setWebTargetForm({
      target_type: target.target_type,
      base_url: target.base_url,
      authentication_required: target.authentication_required,
      asset_id: target.asset,
      is_active: target.is_active,
    })
    setWebTargetFormOpen(true)
  }

  function openAPIEndpointForm(endpoint?: APIEndpointRecord) {
    setAPIEndpointError('')
    setEditingAPIEndpointId(endpoint?.id || '')
    setAPIEndpointForm(endpoint
      ? {
          target_id: endpoint.target,
          method: endpoint.method,
          path: endpoint.path,
          requires_authentication: endpoint.requires_authentication,
          description: endpoint.description,
        }
      : {
          target_id: webTargets[0]?.id || '',
          method: 'GET',
          path: '',
          requires_authentication: false,
          description: '',
        })
    setAPIEndpointFormOpen(true)
  }

  function openFindingDetail(finding: FindingRecord) {
    setFindingDrawerClosing(false)
    setSelectedFinding(finding)
    setFindingStatusDraft(finding.status)
    setFindingStatusError('')
    window.requestAnimationFrame(() => setFindingDrawerOpen(true))
  }

  async function saveFindingStatus() {
    if (!selectedFinding || findingStatusSaving || findingStatusDraft === selectedFinding.status) return
    setFindingStatusSaving(true)
    setFindingStatusError('')
    try {
      const response = await fetchWithFreshAccessToken(
        `http://127.0.0.1:8000/api/v1/findings/${selectedFinding.id}/`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json', 'X-Tenant-ID': tenantId },
          body: JSON.stringify({ status: findingStatusDraft }),
        },
        expireSession,
      )
      const payload = await response.json()
      if (!response.ok) throw new Error(typeof payload.detail === 'string' ? payload.detail : 'Unable to update the finding status.')
      const updatedFinding = { ...selectedFinding, status: payload.status || findingStatusDraft }
      setSelectedFinding(updatedFinding)
      setNetworkFindings((current) => current.map((finding) => finding.id === updatedFinding.id ? updatedFinding : finding))
      setWebAssessmentFindings((current) => current.map((finding) => finding.id === updatedFinding.id ? updatedFinding : finding))
    } catch (error) {
      setFindingStatusError(error instanceof Error ? error.message : 'Unable to update the finding status.')
    } finally {
      setFindingStatusSaving(false)
    }
  }

  function closeFindingDetail() {
    if (!selectedFinding || findingDrawerClosing) return
    setFindingDrawerOpen(false)
    setFindingDrawerClosing(true)
    window.setTimeout(() => {
      setSelectedFinding(null)
      setFindingDrawerClosing(false)
    }, 180)
  }

  async function openWebAssessmentDetail(assessment: WebAssessmentRecord) {
    setWebAssessmentDrawerClosing(false)
    setSelectedWebAssessment(assessment)
    window.requestAnimationFrame(() => setWebAssessmentDrawerOpen(true))
    setWebAssessmentFindings([])
    setWebAssessmentFindingsError('')
    setWebAssessmentFindingsLoading(true)
    try {
      const response = await fetchWithFreshAccessToken(
        `http://127.0.0.1:8000/api/v1/web-assessments/${assessment.id}/findings/`,
        { headers: { 'X-Tenant-ID': tenantId } },
        expireSession,
      )
      const payload = await response.json()
      if (!response.ok) throw new Error(payload.detail || 'Unable to load assessment findings.')
      setWebAssessmentFindings(payload.results || payload)
    } catch (error) {
      setWebAssessmentFindingsError(error instanceof Error ? error.message : 'Unable to load assessment findings.')
    } finally {
      setWebAssessmentFindingsLoading(false)
    }
  }

  function closeWebAssessmentDetail() {
    if (!selectedWebAssessment || webAssessmentDrawerClosing) return
    setWebAssessmentDrawerOpen(false)
    setWebAssessmentDrawerClosing(true)
    window.setTimeout(() => {
      setSelectedWebAssessment(null)
      setWebAssessmentDrawerClosing(false)
    }, 180)
  }

  async function confirmDelete() {
    if (!pendingDelete || deleteInProgress) return
    setDeleteInProgress(true)
    setDeleteError('')
    try {
      const pending = pendingDelete
      const endpoint = pending.kind === 'asset'
        ? `assets/${pending.record.id}/`
        : pending.kind === 'master'
          ? `${pending.masterKind === 'asset-type' ? 'asset-types' : pending.masterKind === 'criticality' ? 'asset-criticalities' : 'environments'}/${pending.record.id}/`
          : pending.kind === 'audit' || pending.kind === 'audit-type'
            ? `${pending.kind === 'audit' ? 'audits' : 'audit-types'}/${pending.record.id}/`
            : `${pending.kind === 'web-target' ? 'web-targets' : 'api-endpoints'}/${pending.record.id}/`
      const response = await fetchWithFreshAccessToken(
        `http://127.0.0.1:8000/api/v1/${endpoint}`,
        { method: 'DELETE', headers: { 'X-Tenant-ID': tenantId } },
        expireSession,
      )
      if (!response.ok) {
        const error = await response.json()
        throw new Error(error.detail || `Unable to delete ${pending.kind === 'asset' ? 'asset' : 'master record'}.`)
      }

      if (pending.kind === 'asset') {
        setAssets((current) => current.filter((item) => item.id !== pending.record.id))
        setRemoteMessage('Asset deleted successfully.')
      } else if (pending.kind === 'master') {
        const removeRecord = (current: CatalogRecord[]) => current.filter((item) => item.id !== pending.record.id)
        if (pending.masterKind === 'asset-type') setAssetTypes(removeRecord)
        if (pending.masterKind === 'criticality') setCriticalities(removeRecord)
        if (pending.masterKind === 'environment') setEnvironments(removeRecord)
        setRemoteMessage('Master value deleted successfully.')
      } else if (pending.kind === 'audit') {
        setAudits((current) => current.filter((item) => item.id !== pending.record.id))
      } else if (pending.kind === 'audit-type') {
        setAuditTypes((current) => current.filter((item) => item.id !== pending.record.id))
      } else if (pending.kind === 'web-target') {
        setWebTargets((current) => current.filter((item) => item.id !== pending.record.id))
        setAPIEndpoints((current) => current.filter((item) => item.target !== pending.record.id))
        setWebAssessments((current) => current.filter((item) => item.target !== pending.record.id))
        setWebTargetNotice('Target removed successfully.')
      } else {
        setAPIEndpoints((current) => current.filter((item) => item.id !== pending.record.id))
        setWebTargetNotice('API endpoint removed successfully.')
      }
      setPendingDelete(null)
    } catch (deleteFailure) {
      setDeleteError(deleteFailure instanceof Error ? deleteFailure.message : 'Unable to delete this record.')
    } finally {
      setDeleteInProgress(false)
    }
  }

  async function refreshSecurityFeed() {
    setSecurityFeedRefreshing(true)
    setSecurityAlertMessage('')
    try {
      const [eventResponse, alertResponse] = await Promise.all([
        tenantApiRequest('security-events/'),
        tenantApiRequest('security-alerts/'),
      ])
      if (!eventResponse.ok || !alertResponse.ok) throw new Error('Unable to refresh the security feed.')
      const [events, alerts] = await Promise.all([eventResponse.json(), alertResponse.json()])
      setSecurityEvents(events.results || events)
      setSecurityAlerts(alerts.results || alerts)
    } catch (error) {
      setSecurityAlertMessage(error instanceof Error ? error.message : 'Unable to refresh the security feed.')
    } finally {
      setSecurityFeedRefreshing(false)
    }
  }

  async function updateSecurityAlertStatus(alert: SecurityAlertRecord, status: string) {
    setSecurityAlertSaving(alert.id)
    setSecurityAlertMessage('')
    try {
      const response = await fetch(`http://127.0.0.1:8000/api/v1/security-alerts/${alert.id}/`, {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${localStorage.getItem('access_token')}`,
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ status }),
      })
      const updated = await response.json()
      if (!response.ok) throw new Error(updated.detail || 'Unable to update alert status.')
      setSecurityAlerts((current) => current.map((item) => item.id === updated.id ? updated : item))
      setSecurityAlertMessage(`Alert marked ${status.toLowerCase().replaceAll('_', ' ')}.`)
    } catch (alertError) {
      setSecurityAlertMessage(alertError instanceof Error ? alertError.message : 'Unable to update alert status.')
    } finally {
      setSecurityAlertSaving('')
    }
  }

  async function createAudit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAuditFormError('')
    const editing = Boolean(editingAuditId)

    try {
      const response = await fetch(`http://127.0.0.1:8000/api/v1/audits/${editing ? `${editingAuditId}/` : ''}`, {
        method: editing ? 'PATCH' : 'POST',
        headers: {
          Authorization: `Bearer ${localStorage.getItem('access_token')}`,
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          tenant: tenantId,
          audit_type: auditForm.audit_type,
          name: auditForm.name,
          description: auditForm.description,
          status: auditForm.status,
        }),
      })
      const created = await response.json()
      if (!response.ok) throw new Error(typeof created.detail === 'string' ? created.detail : JSON.stringify(created))
      setAudits((current) => editing
        ? current.map((item) => item.id === created.id ? created : item)
        : [created, ...current])
      setAuditForm({ name: '', description: '', audit_type: '', status: 'DRAFT' })
      setAuditFormOpen(false)
      setEditingAuditId('')
    } catch (auditError) {
      setAuditFormError(auditError instanceof Error ? auditError.message : 'Unable to save the audit.')
    }
  }

  function openAuditEdit(audit: AuditRecord) {
    setEditingAuditId(audit.id)
    setAuditFormError('')
    setAuditForm({
      name: audit.name,
      description: audit.description,
      audit_type: audit.audit_type,
      status: audit.status,
    })
    setAuditFormOpen(true)
  }

  function deleteAudit(audit: AuditRecord) {
    setDeleteError('')
    setPendingDelete({ kind: 'audit', record: audit })
  }

  function openAuditTypeCreate() {
    setEditingAuditTypeId('')
    setAuditTypeForm({ name: '', code: '' })
    setAuditTypeError('')
    setAuditTypeFormOpen(true)
  }

  function openAuditTypeEdit(auditType: AuditTypeRecord) {
    if (!auditType.tenant) return
    setEditingAuditTypeId(auditType.id)
    setAuditTypeForm({ name: auditType.name, code: auditType.code })
    setAuditTypeError('')
    setAuditTypeFormOpen(true)
  }

  function deleteAuditType(auditType: AuditTypeRecord) {
    setDeleteError('')
    setPendingDelete({ kind: 'audit-type', record: auditType })
  }

  async function saveAuditType(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAuditTypeError('')
    const editing = Boolean(editingAuditTypeId)
    try {
      const response = await fetch(`http://127.0.0.1:8000/api/v1/audit-types/${editing ? `${editingAuditTypeId}/` : ''}`, {
        method: editing ? 'PATCH' : 'POST',
        headers: {
          Authorization: `Bearer ${localStorage.getItem('access_token')}`,
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          tenant: tenantId,
          name: auditTypeForm.name.trim(),
          code: auditTypeForm.code.trim().toUpperCase().replaceAll(' ', '_'),
        }),
      })
      const saved = await response.json()
      if (!response.ok) throw new Error(typeof saved.detail === 'string' ? saved.detail : JSON.stringify(saved))
      setAuditTypes((current) => editing
        ? current.map((item) => item.id === saved.id ? saved : item)
        : [...current, saved])
      setAuditTypeFormOpen(false)
      setEditingAuditTypeId('')
      setAuditTypeForm({ name: '', code: '' })
    } catch (error) {
      setAuditTypeError(error instanceof Error ? error.message : 'Unable to save audit type.')
    }
  }

  function openAuditScope(audit: AuditRecord) {
    setScopeAudit(audit)
    setScopeError('')
    setScopeAssetIds((audit.scope_items || []).filter((item) => item.included).map((item) => item.asset))
  }

  async function saveAuditScope(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!scopeAudit) return
    setScopeError('')
    setScopeSaving(true)
    const headers = {
      Authorization: `Bearer ${localStorage.getItem('access_token')}`,
      'X-Tenant-ID': tenantId,
      'Content-Type': 'application/json',
    }

    try {
      for (const asset of assets.filter((item) => item.asset_type)) {
        const existing = (scopeAudit.scope_items || []).find((item) => item.asset === asset.id)
        const included = scopeAssetIds.includes(asset.id)
        if (existing && existing.included === included) continue
        if (!existing && !included) continue
        const response = await fetch(
          existing
            ? `http://127.0.0.1:8000/api/v1/audit-scopes/${existing.id}/`
            : 'http://127.0.0.1:8000/api/v1/audit-scopes/',
          {
            method: existing ? 'PATCH' : 'POST',
            headers,
            body: JSON.stringify({
              audit: scopeAudit.id,
              asset: asset.id,
              included,
            }),
          },
        )
        if (!response.ok) {
          const error = await response.json()
          throw new Error(typeof error.detail === 'string' ? error.detail : JSON.stringify(error))
        }
      }

      const response = await fetch('http://127.0.0.1:8000/api/v1/audits/', { headers })
      if (!response.ok) throw new Error('Scope saved, but the audit list could not be refreshed.')
      const payload = await response.json()
      setAudits(payload.results || payload)
      setScopeAudit(null)
    } catch (error) {
      setScopeError(error instanceof Error
        ? `${error.message} If earlier scope changes were applied, reload the page to refresh them.`
        : 'Unable to save the audit scope. Reload the page before trying again.')
    } finally {
      setScopeSaving(false)
    }
  }

  async function createAssetMaster(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const accessToken = localStorage.getItem('access_token')
    const endpoint = masterForm.kind === 'asset-type'
      ? 'asset-types'
      : masterForm.kind === 'criticality'
        ? 'asset-criticalities'
        : 'environments'

    const body = masterForm.kind === 'criticality'
      ? { tenant: tenantId || null, name: masterForm.name, code: masterForm.code, score: Number(masterForm.score) }
      : { tenant: tenantId || null, name: masterForm.name, code: masterForm.code }

    try {
      const response = await fetch(`http://127.0.0.1:8000/api/v1/${endpoint}/${editingMasterId ? `${editingMasterId}/` : ''}`, {
        method: editingMasterId ? 'PATCH' : 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
      })
      const created = await response.json()
      if (!response.ok) throw new Error(created.detail || `Unable to ${editingMasterId ? 'update' : 'create'} master record.`)

      const updateRecords = (current: CatalogRecord[]) => editingMasterId
        ? current.map((item) => item.id === created.id ? created : item)
        : [created, ...current]
      if (masterForm.kind === 'asset-type') setAssetTypes(updateRecords)
      if (masterForm.kind === 'criticality') setCriticalities(updateRecords)
      if (masterForm.kind === 'environment') setEnvironments(updateRecords)
      setMasterForm((current) => ({ ...current, name: '', code: '', score: '3' }))
      setMasterDialogOpen(false)
      setEditingMasterId('')
      setRemoteMessage(`${masterForm.kind === 'asset-type' ? 'Asset type' : masterForm.kind === 'criticality' ? 'Criticality' : 'Environment'} ${editingMasterId ? 'updated' : 'saved'} successfully.`)
    } catch (masterError) {
      setRemoteMessage(masterError instanceof Error ? masterError.message : 'Unable to create master record.')
    }
  }

  function openMasterCreate() {
    setEditingMasterId('')
    setMasterForm((current) => ({ ...current, name: '', code: '', score: '3' }))
    setMasterDialogOpen(true)
  }

  function openMasterEdit(item: CatalogRecord) {
    setEditingMasterId(item.id)
    setMasterForm((current) => ({
      ...current,
      name: item.name,
      code: item.code,
      score: String(item.score ?? 3),
    }))
    setMasterDialogOpen(true)
  }

  function deleteAssetMaster(item: CatalogRecord) {
    setDeleteError('')
    setPendingDelete({ kind: 'master', record: item, masterKind: masterForm.kind })
  }

  async function createWebTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const asset = eligibleWebAssets.find((item) => item.id === webTargetForm.asset_id) || eligibleWebAssets[0]
    if (!asset) {
      setWebTargetError('Add an active asset first, then associate this website or API with it.')
      return
    }

    setWebTargetError('')
    setWebTargetSaving(true)
    try {
      const response = await fetchWithFreshAccessToken(
        `http://127.0.0.1:8000/api/v1/web-targets/${editingWebTargetId ? `${editingWebTargetId}/` : ''}`,
        {
          method: editingWebTargetId ? 'PATCH' : 'POST',
          headers: {
            'X-Tenant-ID': tenantId,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            tenant: tenantId,
            asset: asset.id,
            target_type: webTargetForm.target_type,
            base_url: webTargetForm.base_url,
            authentication_required: webTargetForm.authentication_required,
            is_active: webTargetForm.is_active,
          }),
        },
        expireSession,
      )
      const created = await response.json()
      if (!response.ok) {
        const apiError = typeof created.detail === 'string'
          ? created.detail
          : Object.entries(created).map(([field, value]) => `${field}: ${Array.isArray(value) ? value.join(', ') : String(value)}`).join(' · ')
        throw new Error(apiError || `Unable to ${editingWebTargetId ? 'update' : 'create'} web target.`)
      }
      if (editingWebTargetId) {
        setWebTargets((current) => current.map((item) => item.id === created.id ? created : item))
      } else {
        setWebTargets((current) => [created, ...current])
      }
      setWebTargetForm({ target_type: 'WEBSITE', base_url: '', authentication_required: false, asset_id: '', is_active: true })
      setEditingWebTargetId('')
      setWebTargetNotice(editingWebTargetId
        ? 'Target updated successfully.'
        : 'Target added. After an authorized assessment, review its issues in Vulnerabilities.')
      setWebTargetFormOpen(false)
    } catch (targetError) {
      setWebTargetError(targetError instanceof Error ? targetError.message : `Unable to ${editingWebTargetId ? 'update' : 'create'} web target.`)
    } finally {
      setWebTargetSaving(false)
    }
  }

  async function saveAPIEndpoint(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!webTargets.some((target) => target.id === apiEndpointForm.target_id)) {
      setAPIEndpointError('Choose an available web or API target first.')
      return
    }

    setAPIEndpointError('')
    setAPIEndpointSaving(true)
    try {
      const response = await fetchWithFreshAccessToken(
        `http://127.0.0.1:8000/api/v1/api-endpoints/${editingAPIEndpointId ? `${editingAPIEndpointId}/` : ''}`,
        {
          method: editingAPIEndpointId ? 'PATCH' : 'POST',
          headers: { 'X-Tenant-ID': tenantId, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tenant: tenantId,
            target: apiEndpointForm.target_id,
            method: apiEndpointForm.method,
            path: apiEndpointForm.path,
            requires_authentication: apiEndpointForm.requires_authentication,
            description: apiEndpointForm.description,
          }),
        },
        expireSession,
      )
      const saved = await response.json()
      if (!response.ok) {
        const apiError = typeof saved.detail === 'string'
          ? saved.detail
          : Object.entries(saved).map(([field, value]) => `${field}: ${Array.isArray(value) ? value.join(', ') : String(value)}`).join(' Â· ')
        throw new Error(apiError || `Unable to ${editingAPIEndpointId ? 'update' : 'create'} API endpoint.`)
      }
      if (editingAPIEndpointId) {
        setAPIEndpoints((current) => current.map((item) => item.id === saved.id ? saved : item))
      } else {
        setAPIEndpoints((current) => [saved, ...current])
      }
      setAPIEndpointFormOpen(false)
      setEditingAPIEndpointId('')
      setWebTargetNotice(editingAPIEndpointId ? 'API endpoint updated successfully.' : 'API endpoint added successfully.')
    } catch (endpointError) {
      setAPIEndpointError(endpointError instanceof Error ? endpointError.message : `Unable to ${editingAPIEndpointId ? 'update' : 'create'} API endpoint.`)
    } finally {
      setAPIEndpointSaving(false)
    }
  }

  async function openPublicInfo(target: WebTargetRecord, endpoint?: APIEndpointRecord, subdomainHostname = '') {
    publicInfoRequestRef.current?.abort()
    const controller = new AbortController()
    publicInfoRequestRef.current = controller
    setPublicInfoTarget(target)
    setPublicInfoEndpoint(endpoint || null)
    setPublicInfoSubdomain(subdomainHostname)
    setPublicInfoData(null)
    setPublicInfoError('')
    setPublicInfoLoading(true)
    try {
      const query = new URLSearchParams()
      if (endpoint) query.set('endpoint_id', endpoint.id)
      if (subdomainHostname) query.set('subdomain_hostname', subdomainHostname)
      const queryString = query.size ? `?${query.toString()}` : ''
      const response = await tenantApiRequest(
        `web-targets/${encodeURIComponent(target.id)}/public-info/${queryString}`,
        { signal: controller.signal },
      )
      if (!(response.headers.get('content-type') || '').toLowerCase().includes('json')) {
        throw new Error(response.status === 404
          ? 'The running backend does not recognize the Info endpoint (HTTP 404). Restart Django, then try again.'
          : `The backend returned a non-JSON response (HTTP ${response.status}). Restart Django and check its logs if this continues.`)
      }
      const payload = await response.json() as PublicInfoRecord & { detail?: string }
      if (!response.ok) throw new Error(payload.detail || 'Unable to retrieve public target information.')
      if (!controller.signal.aborted) setPublicInfoData(payload)
      if (subdomainHostname) return
      const asset = assets.find((item) => item.id === target.asset)
      let domain = asset ? getAssetRootDomain(asset) : ''
      if (!domain) {
        try {
          domain = new URL(target.base_url).hostname.replace(/^www\./i, '').toLowerCase()
        } catch {
          domain = ''
        }
      }
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(domain) || domain.includes(':')) domain = ''
      if (domain) {
        try {
          const subdomainResponse = await tenantApiRequest(
            `assets/${encodeURIComponent(target.asset)}/discover-subdomains/`,
            {
              method: 'POST',
              body: JSON.stringify({ domain }),
              signal: controller.signal,
            },
          )
          if (!(subdomainResponse.headers.get('content-type') || '').toLowerCase().includes('json')) {
            throw new Error(`The passive subdomain lookup returned a non-JSON response (HTTP ${subdomainResponse.status}).`)
          }
          const subdomainPayload = await subdomainResponse.json() as {
            detail?: string
            candidates?: unknown
            cached?: boolean
            truncated?: boolean
            source?: string
            note?: string
            last_discovered_at?: string | null
          }
          if (!subdomainResponse.ok) throw new Error(subdomainPayload.detail || 'Passive subdomain suggestions are unavailable.')
          const hostnames = Array.isArray(subdomainPayload.candidates)
            ? subdomainPayload.candidates.filter((hostname): hostname is string => typeof hostname === 'string')
            : []
          if (!controller.signal.aborted) {
            setPublicInfoData((current) => current ? {
              ...current,
              subdomains: {
                domain,
                registered_count: current.subdomains?.registered_count || 0,
                registered_hostnames: current.subdomains?.registered_hostnames || [],
                registered_truncated: current.subdomains?.registered_truncated || false,
                certificate_transparency: {
                  available: true,
                  source: subdomainPayload.source || 'Certificate Transparency',
                  count: hostnames.length,
                  hostnames,
                  truncated: Boolean(subdomainPayload.truncated),
                  last_checked_at: subdomainPayload.last_discovered_at || null,
                  note: subdomainPayload.note || 'Passive certificate records are incomplete suggestions; no discovered hosts were contacted.',
                  cached: Boolean(subdomainPayload.cached),
                },
              },
            } : current)
          }
        } catch (error) {
          if (!controller.signal.aborted) {
            setPublicInfoData((current) => current ? {
              ...current,
              subdomains: {
                domain,
                registered_count: current.subdomains?.registered_count || 0,
                registered_hostnames: current.subdomains?.registered_hostnames || [],
                registered_truncated: current.subdomains?.registered_truncated || false,
                certificate_transparency: {
                  available: current.subdomains?.certificate_transparency.available || false,
                  source: current.subdomains?.certificate_transparency.source || 'Certificate Transparency',
                  count: current.subdomains?.certificate_transparency.count ?? null,
                  hostnames: current.subdomains?.certificate_transparency.hostnames || [],
                  truncated: current.subdomains?.certificate_transparency.truncated || false,
                  last_checked_at: current.subdomains?.certificate_transparency.last_checked_at || null,
                  note: current.subdomains?.certificate_transparency.note || 'A passive Certificate Transparency result could not be loaded.',
                  error: error instanceof Error ? error.message : 'Passive subdomain suggestions are unavailable.',
                },
              },
            } : current)
          }
        }
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        setPublicInfoError(error instanceof Error ? error.message : 'Unable to retrieve public target information.')
      }
    } finally {
      if (publicInfoRequestRef.current === controller) {
        publicInfoRequestRef.current = null
        setPublicInfoLoading(false)
      }
    }
  }

  function closePublicInfo() {
    publicInfoRequestRef.current?.abort()
    publicInfoRequestRef.current = null
    setPublicInfoTarget(null)
    setPublicInfoEndpoint(null)
    setPublicInfoSubdomain('')
    setPublicInfoData(null)
    setPublicInfoError('')
    setPublicInfoLoading(false)
  }

  async function openPublicSubdomainInfo(target: WebTargetRecord, hostname: string) {
    publicSubdomainInfoRequestRef.current?.abort()
    const controller = new AbortController()
    publicSubdomainInfoRequestRef.current = controller
    setPublicSubdomainInfoHostname(hostname)
    setPublicSubdomainInfoData(null)
    setPublicSubdomainInfoError('')
    setPublicSubdomainInfoLoading(true)
    try {
      const query = new URLSearchParams({ subdomain_hostname: hostname })
      const response = await tenantApiRequest(
        `web-targets/${encodeURIComponent(target.id)}/public-info/?${query.toString()}`,
        { signal: controller.signal },
      )
      if (!(response.headers.get('content-type') || '').toLowerCase().includes('json')) {
        throw new Error(`The backend returned a non-JSON response (HTTP ${response.status}).`)
      }
      const payload = await response.json() as PublicInfoRecord & { detail?: string }
      if (!response.ok) throw new Error(payload.detail || 'Unable to retrieve subdomain information.')
      if (!controller.signal.aborted) setPublicSubdomainInfoData(payload)
    } catch (error) {
      if (!controller.signal.aborted) {
        setPublicSubdomainInfoError(error instanceof Error ? error.message : 'Unable to retrieve subdomain information.')
      }
    } finally {
      if (publicSubdomainInfoRequestRef.current === controller) {
        publicSubdomainInfoRequestRef.current = null
        setPublicSubdomainInfoLoading(false)
      }
    }
  }

  function closePublicSubdomainInfo() {
    publicSubdomainInfoRequestRef.current?.abort()
    publicSubdomainInfoRequestRef.current = null
    setPublicSubdomainInfoHostname('')
    setPublicSubdomainInfoData(null)
    setPublicSubdomainInfoError('')
    setPublicSubdomainInfoLoading(false)
  }

  async function importOpenAPI(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setOpenAPIImportError('')
    if (!openAPIImportFile || !openAPIImportTargetId) {
      setOpenAPIImportError('Choose an API target and an OpenAPI JSON file.')
      return
    }
    setOpenAPIImportBusy(true)
    try {
      let specification: unknown
      try {
        specification = JSON.parse(await openAPIImportFile.text())
      } catch {
        throw new Error('The selected file is not valid JSON. Export the OpenAPI specification as JSON and try again.')
      }
      const headers = {
        'X-Tenant-ID': tenantId,
        'Content-Type': 'application/json',
      }
      const response = await fetchWithFreshAccessToken(
        'http://127.0.0.1:8000/api/v1/api-endpoints/import-openapi/',
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            tenant: tenantId,
            target: openAPIImportTargetId,
            spec: specification,
          }),
        },
        expireSession,
      )
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || 'Unable to import the API specification.')
      setOpenAPIImportOpen(false)
      setOpenAPIImportFile(null)
      setWebTargetNotice(`${result.imported.length} API route(s) imported; ${result.skipped_existing} existing route(s) skipped. No API requests were sent.`)
      const refreshedHeaders = { ...headers, Authorization: `Bearer ${localStorage.getItem('access_token')}` }
      const endpointResponse = await fetchWithFreshAccessToken(
        'http://127.0.0.1:8000/api/v1/api-endpoints/',
        { headers: refreshedHeaders },
        expireSession,
      )
      if (!endpointResponse.ok) {
        setWebTargetNotice('Routes were imported, but the API endpoint table could not refresh. Reload the page to see them.')
        return
      }
      setAPIEndpoints(await readPaginatedResults<APIEndpointRecord>(
        endpointResponse,
        'http://127.0.0.1:8000/api/v1/api-endpoints/',
        refreshedHeaders,
      ))
    } catch (error) {
      setOpenAPIImportError(error instanceof Error ? error.message : 'Unable to import the API specification.')
    } finally {
      setOpenAPIImportBusy(false)
    }
  }

  async function discoverAPIEndpoints(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAPIDiscoveryError('')
    if (!apiDiscoveryTargetId || !apiDiscoveryAuthorized) {
      setAPIDiscoveryError('Choose an active target and confirm that you are authorized to inspect it.')
      return
    }

    setAPIDiscoveryBusy(true)
    try {
      const response = await fetchWithFreshAccessToken(
        'http://127.0.0.1:8000/api/v1/api-endpoints/discover/',
        {
          method: 'POST',
          headers: { 'X-Tenant-ID': tenantId, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tenant: tenantId,
            target: apiDiscoveryTargetId,
            authorized: true,
          }),
        },
        expireSession,
      )
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || 'Unable to discover API references.')

      setAPIEndpoints((current) => [
        ...result.imported,
        ...current.filter((item) => !result.imported.some((imported: APIEndpointRecord) => imported.id === item.id)),
      ])
      setAPIDiscoveryDialogOpen(false)
      setAPIDiscoveryAuthorized(false)
      const warningDetails = Array.isArray(result.warnings) && result.warnings.length
        ? ` Note: ${result.warnings.slice(0, 2).join(' ')}`
        : ''
      setWebTargetNotice(result.discovered
        ? `Found ${result.discovered} published API route candidate(s); imported ${result.imported.length}, skipped ${result.skipped_existing} already registered. Discovered routes were not probed; methods and authentication remain unverified.${warningDetails}`
        : `No API routes were exposed by the target page, its same-origin scripts, linked OpenAPI documents, or requests triggered on initial page load. Hidden or authenticated routes cannot be inferred this way.${warningDetails}`)
    } catch (error) {
      setAPIDiscoveryError(error instanceof Error ? error.message : 'Unable to discover API references.')
    } finally {
      setAPIDiscoveryBusy(false)
    }
  }

  async function createAndExecuteWebAssessment(targetId: string, apiEndpointId?: string, checkHomepage = false) {
    setTrackedWebAssessmentId('')
    setWebTargetError('')
    setWebAssessmentSaving(targetId)
    try {
      const target = webTargets.find((item) => item.id === targetId)
      if (!target) throw new Error('The selected target is no longer available. Refresh and try again.')
      const headers = {
        'X-Tenant-ID': tenantId,
        'Content-Type': 'application/json',
      }
      const audit = audits.find((item) =>
        item.status === 'IN_PROGRESS'
        && item.scope_items?.some((scope) => scope.asset === target.asset && scope.included),
      )
      const profile = scanProfiles.find((item) => item.code.includes('ZAP') || item.name.toLowerCase().includes('web'))
      if (!audit) throw new Error("Create an in-progress audit and include this target's asset in its scope before assessing it.")
      if (!profile) throw new Error('No web assessment scan profile is configured.')
      setWebTargetNotice(checkHomepage ? 'Checking the website homepage response.' : apiEndpointId
        ? 'Running the safe API response check…'
        : 'Running the 47-rule safe page review. Checks that need authentication, source access, or active testing will be marked not tested.')

      const createdResponse = await fetchWithFreshAccessToken(
        'http://127.0.0.1:8000/api/v1/web-assessments/',
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            tenant: tenantId,
            audit: audit.id,
            target: targetId,
            profile: profile.id,
            configuration: checkHomepage
              ? { scanner: 'API_ENDPOINT_CHECK', homepage_method: homepageCheckMethod }
              : apiEndpointId
              ? { scanner: 'API_ENDPOINT_CHECK', api_endpoint: apiEndpointId }
              : { scanner: 'SAFE_WEB_CHECK', homepage_method: 'GET' },
          }),
        },
        expireSession,
      )
      const created = await createdResponse.json()
      if (!createdResponse.ok) throw new Error(created.detail || 'Unable to create web assessment.')
      setWebAssessments((current) => [created, ...current.filter((item) => item.id !== created.id)])

      await executeWebAssessment(created.id)
    } catch (assessmentError) {
      setWebTargetNotice('')
      setWebTargetError(assessmentError instanceof Error ? assessmentError.message : 'Unable to run web assessment.')
    } finally {
      setWebAssessmentSaving('')
    }
  }

  const hasActiveWebAssessments = webAssessments.some((assessment) =>
    assessment.status === 'QUEUED' || assessment.status === 'RUNNING',
  )

  useEffect(() => {
    if (!tenantId || !hasActiveWebAssessments) return
    const controller = new AbortController()
    const interval = window.setInterval(() => {
      void readTenantList<WebAssessmentRecord>('web-assessments/', controller.signal).then((records) => {
        if (!controller.signal.aborted) setWebAssessments(records)
      }).catch(() => { /* Manual refresh reports connection errors. */ })
    }, 3000)
    return () => {
      controller.abort()
      window.clearInterval(interval)
    }
  }, [hasActiveWebAssessments, readTenantList, tenantId])

  async function refreshWebAssessments() {
    setWebAssessmentsRefreshing(true)
    setWebTargetError('')
    try {
      setWebAssessments(await readTenantList<WebAssessmentRecord>('web-assessments/'))
    } catch {
      setWebTargetError('Unable to refresh assessment results.')
    } finally {
      setWebAssessmentsRefreshing(false)
    }
  }

  async function importAssessmentReport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    setReportImportBusy(true)
    setReportImportError('')
    try {
      const htmlReview = reportImportOpen === 'html'
      const route = htmlReview ? 'review-html' : 'import-report'
      const response = await tenantApiRequest(`web-assessments/${route}/`, { method: 'POST', body: form })
      if (!response.headers.get('content-type')?.includes('application/json')) {
        throw new Error(`The report could not be imported (HTTP ${response.status}).`)
      }
      const result = await response.json()
      if (!response.ok) {
        const message = Object.values(result as Record<string, unknown>).flat().find((value) => typeof value === 'string')
        throw new Error(typeof message === 'string' ? message : 'Unable to import the report.')
      }
      const assessment: WebAssessmentRecord = result.assessment
      setWebAssessments((records) => [assessment, ...records.filter((record) => record.id !== assessment.id)])
      const count = assessment.configuration.findings_created ?? 0
      setReportImportOpen(false)
      setWebTargetError('')
      setWebTargetNotice(result.created
        ? `${htmlReview ? 'HTML review completed' : 'Report imported'} with ${count} finding(s).`
        : 'This upload already has an assessment for the selected website and audit.')
      void openWebAssessmentDetail(assessment)
    } catch (error) {
      setReportImportError(error instanceof Error ? error.message : 'Unable to import the report.')
    } finally {
      setReportImportBusy(false)
    }
  }

  async function stopWebAssessment(assessmentId: string) {
    setWebTargetError('')
    try {
      const response = await tenantApiRequest(`web-assessments/${assessmentId}/stop/`, { method: 'POST', body: '{}' })
      if (!response.ok) {
        const json = response.headers.get('content-type')?.includes('application/json')
        const problem = json ? await response.json() : null
        throw new Error(problem?.detail || (response.status === 404 && !json
          ? 'The running Sarmat backend does not have the Stop endpoint. Restart the backend to load it.'
          : `Unable to stop the assessment (HTTP ${response.status}).`))
      }
      const assessment = await response.json()
      setWebAssessments((current) => current.map((item) => item.id === assessment.id ? assessment : item))
      setWebTargetNotice(assessment.configuration?.scanner === 'SAFE_WEB_CHECK'
        ? 'Safe homepage review cancelled. Any response already in flight will be discarded.'
        : assessment.configuration?.scanner === 'API_ENDPOINT_CHECK'
          ? 'API check cancelled. Any response already in flight will be discarded.'
          : 'Stop requested. The scanner will exit without importing incomplete results.')
    } catch (error) {
      setWebTargetError(error instanceof Error ? error.message : 'Unable to stop the assessment.')
    }
  }

  async function toggleWebTargetPause(target: { id: string; is_active: boolean }, assessmentId?: string) {
    setWebTargetError('')
    try {
      const response = await tenantApiRequest(`web-targets/${target.id}/`, {
        method: 'PATCH', body: JSON.stringify({ is_active: !target.is_active }),
      })
      const updated = await response.json()
      if (!response.ok) throw new Error(updated.detail || 'Unable to change the target status.')
      setWebTargets((current) => current.map((item) => item.id === updated.id ? updated : item))
      setWebTargetNotice(updated.is_active ? 'New assessments are enabled for this target.' : 'Target paused. Use Stop to end an assessment that is already running.')
      if (!updated.is_active && assessmentId) await stopWebAssessment(assessmentId)
    } catch (error) {
      setWebTargetError(error instanceof Error ? error.message : 'Unable to change the target status.')
    }
  }

  async function executeWebAssessment(assessmentId: string) {
    const headers = {
      'X-Tenant-ID': tenantId,
      'Content-Type': 'application/json',
    }
    const assessmentUrl = `http://127.0.0.1:8000/api/v1/web-assessments/${assessmentId}/`
    const response = await fetchWithFreshAccessToken(
      `${assessmentUrl}execute/`,
      { method: 'POST', headers, body: '{}' },
      expireSession,
    ).catch((error: unknown) => {
      if (error instanceof TypeError) return null
      throw error
    })
    if (!response || response.status === 502 || response.status === 503 || response.status === 504) {
      const statusResponse = await fetchWithFreshAccessToken(assessmentUrl, { headers }, expireSession)
        .catch((error: unknown) => {
          if (error instanceof TypeError) return null
          throw error
        })
      if (!statusResponse?.ok) {
        throw new Error('The assessment response was lost. Refresh Assessments to check its status before trying again.')
      }
      const assessment: WebAssessmentRecord = await statusResponse.json()
      setWebAssessments((current) => current.map((item) => item.id === assessment.id ? assessment : item))
      if (assessment.status === 'FAILED') {
        throw new Error(`Assessment failed: ${assessment.configuration?.error || 'The scanner did not produce results.'}`)
      }
      setWebTargetNotice(`The assessment response was lost. The last saved status is ${assessment.status.toLowerCase()}. Refresh Assessments for updates.`)
      return
    }
    const result = await response.json()
    if (!response.ok) throw new Error(result.detail || 'Assessment failed.')
    if (result.status === 'QUEUED' || result.status === 'RUNNING') {
      setWebTargetError('')
      setWebTargetNotice('')
      setTrackedWebAssessmentId(assessmentId)
      setWebAssessments((current) => current.map((item) => item.id === assessmentId ? { ...item, ...result } : item))
      return
    } else if (result.status === 'FAILED') {
      setWebTargetNotice('')
      setWebTargetError(`Assessment failed: ${result.configuration?.error || 'The scanner did not produce results.'}`)
    } else if (result.status === 'CANCELLED') {
      setWebTargetNotice('Assessment stopped.')
    } else if (result.configuration?.scanner === 'API_ENDPOINT_CHECK' || result.configuration?.scanner === 'SAFE_WEB_CHECK') {
      setWebTargetError('')
      const observationCount = Array.isArray(result.configuration.observations) ? result.configuration.observations.length : 0
      const findingCount = result.configuration.findings_created ?? result.findings_created ?? 0
      const checkName = result.configuration.scanner === 'SAFE_WEB_CHECK'
        ? '47-rule safe review'
        : result.configuration.homepage_method ? 'Homepage check' : 'API response check'
      setWebTargetNotice(`${checkName} completed. ${result.configuration.tested_method || result.configuration.requested_method || 'Request'} returned HTTP ${result.configuration.http_status ?? 'unknown'}. ${observationCount} observation(s), ${findingCount} finding(s). Open assessment details for every rule’s result and evidence.`)
    } else {
      setWebTargetError('')
      const findingCount = typeof result.findings_created === 'number' ? result.findings_created : 0
      setWebTargetNotice(findingCount === 0
        ? 'ZAP completed with no alerts for the configured base URL. This does not prove the target is vulnerability-free. ZAP does not automatically test registered API paths; run an API Endpoint Check for those paths (passive response-header checks only).'
        : `Assessment ${String(result.status).toLowerCase()}: ${findingCount} finding(s) created. Review them under Vulnerabilities.`)
    }

    const [assessments, findingResponse] = await Promise.all([
      readTenantList<WebAssessmentRecord>('web-assessments/'),
      fetchWithFreshAccessToken('http://127.0.0.1:8000/api/v1/findings/', { headers }, expireSession),
    ])
    setWebAssessments(assessments)
    if (findingResponse.ok) {
      const payload = await findingResponse.json()
      setNetworkFindings(payload.results || payload)
    }
  }

  async function createRisk(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    try {
      const response = await fetch('http://127.0.0.1:8000/api/v1/risks/', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${localStorage.getItem('access_token')}`,
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          tenant: tenantId,
          asset: riskForm.asset || null,
          finding: riskForm.finding || null,
          name: riskForm.name,
          description: riskForm.description,
          owner: null,
          status: riskForm.status,
        }),
      })
      const created = await response.json()
      if (!response.ok) throw new Error(created.detail || 'Unable to create risk.')
      setRisks((current) => [created, ...current])
      setRiskForm({ name: '', description: '', asset: '', finding: '', status: 'OPEN' })
      setRiskFormOpen(false)
      setRemoteMessage('Risk registered successfully.')
    } catch (riskError) {
      setRemoteMessage(riskError instanceof Error ? riskError.message : 'Unable to create risk.')
    }

  }

  async function generateReport() {
    try {
      const template = reportTemplates.find((item) => item.is_active)
      if (!template) throw new Error('No active report template is configured.')
      const headers = {
        Authorization: `Bearer ${localStorage.getItem('access_token')}`,
        'X-Tenant-ID': tenantId,
        'Content-Type': 'application/json',
      }
      const response = await fetch('http://127.0.0.1:8000/api/v1/generated-reports/generate/', {
        method: 'POST',
        headers,
        body: JSON.stringify({ template: template.id }),
      })
      const created = await response.json()
      if (!response.ok) throw new Error(created.detail || 'Unable to generate report.')
      setGeneratedReports((current) => [created, ...current])
      await downloadReport(created.id)
    } catch (reportError) {
      window.alert(reportError instanceof Error ? reportError.message : 'Unable to generate report.')
    }
  }

  async function downloadReport(reportId: string) {
    const response = await fetch(`http://127.0.0.1:8000/api/v1/generated-reports/${reportId}/download/`, {
      headers: {
        Authorization: `Bearer ${localStorage.getItem('access_token')}`,
        'X-Tenant-ID': tenantId,
      },
    })
    if (!response.ok) throw new Error('Unable to download report.')
    const blob = await response.blob()
    const disposition = response.headers.get('Content-Disposition') || ''
    const filenameMatch = disposition.match(/filename="?([^";]+)"?/)
    const url = window.URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = filenameMatch?.[1] || 'sarmat-report'
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    window.URL.revokeObjectURL(url)
  }

  async function startRemoteSession(agentId: string) {
    const accessToken = localStorage.getItem('access_token')
    const asset = assets[0]
    if (!asset) {
      setRemoteMessage('Register an asset before starting a remote session.')
      return
    }

    try {
      const response = await fetch('http://127.0.0.1:8000/api/v1/remote-sessions/', {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
          'X-Tenant-ID': tenantId,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ asset: asset.id, agent: agentId, mode: 'VIEW' }),
      })
      const payload = await response.json()
      if (!response.ok) {
        const detail = Object.entries(payload as Record<string, unknown>)
          .flatMap(([field, value]) => (Array.isArray(value) ? value : [value])
            .filter((message): message is string => typeof message === 'string')
            .map((message) => field === 'detail' ? message : `${field} · ${message}`))
          .join(' ')
        throw new Error(detail || 'Remote session could not be created.')
      }
      setRemoteMessage(`Session requested: ${payload.id}`)
      setActiveSessionId(payload.id)
      setActiveSessionToken(payload.session_token)
      setFrameUrl(`http://127.0.0.1:8000/api/v1/remote-sessions/${payload.id}/latest-frame/?session_token=${encodeURIComponent(payload.session_token)}`)
    } catch (sessionError) {
      setRemoteMessage(sessionError instanceof Error ? sessionError.message : 'Remote session failed.')
    }
  }

  function handleLogout() {
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
    setAuthenticated(false)
    navigate('/login', { replace: true })
  }

  if (!authenticated) {
    return (
      <main className="login-page">
        <div className="login-shell">
          <header className="login-brand-panel">
            <div className="brand login-brand"><span className="brand-mark"><FontAwesomeIcon icon={faShieldHalved} aria-hidden="true" /></span><span>Sarmat</span></div>
            <div className="login-emblem" aria-hidden="true">
              <FontAwesomeIcon icon={faShieldHalved} />
            </div>
            <p>Security workspace</p>
          </header>
          <form className="login-card" onSubmit={handleLogin}>
            <h1>Sign in</h1>
            <label>
              Email address
              <span className="login-input"><FontAwesomeIcon icon={faEnvelope} aria-hidden="true" /><input type="email" value={email} onChange={(event) => setEmail(event.target.value)} required autoComplete="email" /></span>
            </label>
            <label>
              Password
              <span className="login-input"><FontAwesomeIcon icon={faLock} aria-hidden="true" /><input type="password" value={password} onChange={(event) => setPassword(event.target.value)} required autoComplete="current-password" /></span>
            </label>
            <button className="login-button" type="submit">Sign in <i className="pi pi-arrow-right" aria-hidden="true" /></button>
            {error && <p className="login-error" role="alert">{error}</p>}
          </form>
        </div>
      </main>
    )
  }

  if (location.pathname === '/') {
    return <Navigate to="/dashboard" replace />
  }

  const filteredSecurityAlerts = securityAlerts.filter((alert) => {
    return securityAlertStatuses.length === 0 || securityAlertStatuses.includes(alert.status)
  })
  const selectedFindingTarget = new URLSearchParams(location.search).get('target')
  const findingsForSelectedTarget = networkFindings.filter((finding) => {
    if (!selectedFindingTarget) return true
    const target = finding.normalized_data.target
    if (typeof target !== 'string') return false
    const selected = selectedFindingTarget.replace(/\/+$/, '').toLowerCase()
    const normalizedTarget = target.replace(/\/+$/, '').toLowerCase()
    return normalizedTarget === selected || normalizedTarget.startsWith(`${selected}/`)
  })
  const resolvedFindingStatuses = ['REMEDIATED', 'FALSE_POSITIVE', 'ACCEPTED_RISK', 'CLOSED']
  const activeFindingsForSelectedTarget = findingsForSelectedTarget.filter((finding) => !resolvedFindingStatuses.includes(finding.status))
  const visibleFindings = activeFindingsForSelectedTarget
    .filter((finding) => findingSeverities.length === 0 || findingSeverities.includes(finding.severity))
  const selectedWebAssessmentFindings = webAssessmentFindings
  const selectedWebAssessmentTarget = selectedWebAssessment
    ? webTargets.find((target) => target.id === selectedWebAssessment.target)
    : undefined
  const findingDetailDrawer = selectedFinding && (
    <div className={`asset-drawer-backdrop finding-drawer-backdrop${findingDrawerOpen ? ' is-open' : ''}${findingDrawerClosing ? ' is-closing' : ''}`} role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) closeFindingDetail() }}>
      <section className="asset-drawer finding-drawer" style={{ width: `min(${findingDrawerWidth}px, calc(100vw - 20px))` }}>
        <div
          className="finding-drawer-resizer"
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize finding details panel"
          aria-valuemin={Math.min(360, window.innerWidth - 20)}
          aria-valuemax={Math.min(760, window.innerWidth - 20)}
          aria-valuenow={Math.min(findingDrawerWidth, window.innerWidth - 20)}
          tabIndex={0}
          onPointerDown={(event) => event.currentTarget.setPointerCapture(event.pointerId)}
          onPointerMove={(event) => {
            if (event.currentTarget.hasPointerCapture(event.pointerId)) {
              const minimum = Math.min(360, window.innerWidth - 20)
              const maximum = Math.min(760, window.innerWidth - 20)
              setFindingDrawerWidth(Math.max(minimum, Math.min(maximum, window.innerWidth - event.clientX)))
            }
          }}
          onKeyDown={(event) => {
            if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
              event.preventDefault()
              const maximum = Math.min(760, window.innerWidth - 20)
              const minimum = Math.min(360, maximum)
              setFindingDrawerWidth((width) => Math.max(minimum, Math.min(maximum, width + (event.key === 'ArrowLeft' ? 16 : -16))))
            }
          }}
        />
        <div className="asset-drawer-header finding-drawer-header"><div><h2>{selectedFinding.title}</h2></div><button type="button" className="modal-close finding-close" aria-label="Close finding details" title="Close" onClick={closeFindingDetail}><i className="pi pi-times" aria-hidden="true" /></button></div>
        <div className="finding-properties">
          <p><b>Severity</b><i className={`severity-badge finding-${selectedFinding.severity.toLowerCase()}`}>{formatSeverity(selectedFinding.severity)}</i></p>
          <p><b>Status</b><span className="finding-status-badge">{formatStatus(selectedFinding.status)}</span></p>
          <p className="finding-detail-id"><b>Finding ID</b><code>{selectedFinding.id}</code></p>
        </div>
        <div className="finding-status-controls">
          <label>Status
            <AppSelect value={findingStatusDraft} onChange={(event) => setFindingStatusDraft(event.target.value)} disabled={findingStatusSaving}>
              <option value="OPEN">Open</option>
              <option value="VALIDATED">Validated</option>
              <option value="FALSE_POSITIVE">False positive</option>
              <option value="ACCEPTED_RISK">Accepted risk</option>
              <option value="REMEDIATED">Remediated</option>
              <option value="CLOSED">Closed</option>
            </AppSelect>
          </label>
          <button type="button" className="login-button" disabled={findingStatusSaving || findingStatusDraft === selectedFinding.status} onClick={saveFindingStatus}>
            {findingStatusSaving ? 'Saving status…' : 'Save status'}
          </button>
          {findingStatusError && <p className="web-target-error" role="alert">{findingStatusError}</p>}
          <small>Remediated, false-positive, accepted-risk, and closed findings are hidden by default but retained in history.</small>
        </div>
        <section className="finding-detail-section">
          <h3>What this means</h3>
          <p>{selectedFinding.description?.trim() || getZapFindingGuidance(selectedFinding.title)?.meaning || 'The scanner reported this security observation. Review the affected response and confirm whether it applies to your application.'}</p>
        </section>
        <section className="finding-detail-section finding-remediation">
          <h3>Recommended solution</h3>
          <p>{typeof selectedFinding.normalized_data.solution === 'string' && selectedFinding.normalized_data.solution.trim()
            ? selectedFinding.normalized_data.solution
            : getZapFindingGuidance(selectedFinding.title)?.solution || 'Review the affected endpoint and apply your framework or server’s recommended security configuration. Re-test after changing it.'}</p>
        </section>
        <div className="finding-context">
          {typeof selectedFinding.normalized_data.target === 'string' && <p><b>Target:</b> {selectedFinding.normalized_data.target}</p>}
          {typeof selectedFinding.normalized_data.cwe === 'string' && selectedFinding.normalized_data.cwe !== '-1' && <p><b>CWE:</b> {selectedFinding.normalized_data.cwe}</p>}
        </div>
        <details className="finding-evidence">
          <summary>Raw scanner details</summary>
          <pre>{JSON.stringify(selectedFinding.normalized_data, null, 2)}</pre>
        </details>
        {tenantId && <FindingRemediation
          key={`${tenantId}:${selectedFinding.id}`}
          findingId={selectedFinding.id}
          findingTitle={selectedFinding.title}
          request={tenantApiRequest}
          readList={readTenantList}
          onSaved={(task) => setRemediationTasks((current) => [task, ...current.filter((item) => item.id !== task.id)])}
        />}
      </section>
    </div>
  )
  const webAssessmentDetailDrawer = selectedWebAssessment && (
    <div
      className={`asset-drawer-backdrop finding-drawer-backdrop assessment-drawer-backdrop${webAssessmentDrawerOpen ? ' is-open' : ''}${webAssessmentDrawerClosing ? ' is-closing' : ''}`}
      role="presentation"
      onMouseDown={(event) => { if (event.target === event.currentTarget) closeWebAssessmentDetail() }}
    >
      <section
        className="asset-drawer finding-drawer assessment-detail-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="web-assessment-detail-title"
        style={{ width: 'min(600px, calc(100vw - 20px))' }}
      >
        <div className="asset-drawer-header finding-drawer-header">
          <div>
            <p className="eyebrow">Assessment details</p>
            <h2 id="web-assessment-detail-title">{selectedWebAssessment.configuration.endpoint_url || selectedWebAssessmentTarget?.base_url || 'Web assessment'}</h2>
          </div>
          <button type="button" className="modal-close finding-close assessment-close" aria-label="Close assessment details" title="Close" onClick={closeWebAssessmentDetail}>
            <i className="pi pi-times" aria-hidden="true" />
          </button>
        </div>
        <div className="assessment-detail-properties">
          <p><b>Status</b><span className={`web-status-pill assessment-${selectedWebAssessment.status.toLowerCase()}`}>{selectedWebAssessment.status}</span></p>
          <p><b>Check</b><span>{selectedWebAssessment.configuration.tested_method || selectedWebAssessment.configuration.requested_method || selectedWebAssessment.configuration.scanner || 'Web scan'}{selectedWebAssessment.configuration.http_status !== undefined ? ` · HTTP ${selectedWebAssessment.configuration.http_status}` : ''}</span></p>
          <p><b>Created</b><span>{new Date(selectedWebAssessment.created_at).toLocaleString()}</span></p>
          {(selectedWebAssessment.status === 'COMPLETED' || typeof selectedWebAssessment.configuration.findings_created === 'number') && (
            <p><b>Findings recorded</b><span>{selectedWebAssessment.configuration.findings_created ?? selectedWebAssessmentFindings.length}</span></p>
          )}
          {selectedWebAssessment.configuration.endpoint_url && <p><b>Endpoint</b><span>{selectedWebAssessment.configuration.endpoint_url}</span></p>}
        </div>
        {selectedWebAssessment.configuration.error && <p className="web-target-error" role="alert">{selectedWebAssessment.configuration.error}</p>}
        <section className="assessment-detail-section">
          <h3>Observations</h3>
          {selectedWebAssessment.configuration.scanner === 'SAFE_WEB_CHECK'
            && selectedWebAssessment.configuration.coverage?.rule_results
            && (() => {
              const results = Object.entries(selectedWebAssessment.configuration.coverage.rule_results)
              const tested = results.filter(([, result]) => result.status === 'Finding recorded' || result.status === 'Passed')
              const notTested = results.filter(([, result]) => result.status === 'Not tested')
              return <>
                <p><b>Tested with evidence ({tested.length}):</b> {tested.map(([ruleId]) => ruleId).join(', ') || 'None'}</p>
                {notTested.length > 0 && (
                  <details>
                    <summary>Why {notTested.length} checklist items were not tested</summary>
                    <ul>{notTested.map(([ruleId, result]) => <li key={ruleId}><b>{ruleId}:</b> {result.evidence}</li>)}</ul>
                  </details>
                )}
              </>
            })()}
          {selectedWebAssessment.configuration.observations?.length
            ? <ul>{selectedWebAssessment.configuration.observations.map((observation) => <li key={observation}>{observation}</li>)}</ul>
            : <p>{selectedWebAssessment.configuration.scanner === 'ZAP' && selectedWebAssessment.configuration.findings_created === 0
              ? 'ZAP reported no alerts for the configured base URL. This does not prove the target is vulnerability-free, and registered API paths are not included automatically.'
              : 'No observations were recorded.'}</p>}
        </section>
        <section className="assessment-detail-section">
          <h3>Coverage</h3>
          {selectedWebAssessment.configuration.coverage
            ? <>
              <p>{selectedWebAssessment.configuration.coverage.mode || 'Assessment coverage'}</p>
              <dl className="assessment-detail-headers">
                {selectedWebAssessment.configuration.coverage.requested_url && (
                  <div><dt>Requested URL</dt><dd>{selectedWebAssessment.configuration.coverage.requested_url}</dd></div>
                )}
                {selectedWebAssessment.configuration.coverage.reported_sites && (
                  <div><dt>Sites in ZAP report</dt><dd>{selectedWebAssessment.configuration.coverage.reported_sites.map((site) => site.name || site.host).filter(Boolean).join(', ') || 'None'}</dd></div>
                )}
                {typeof selectedWebAssessment.configuration.coverage.alert_groups === 'number' && (
                  <div><dt>Alert groups</dt><dd>{selectedWebAssessment.configuration.coverage.alert_groups}</dd></div>
                )}
                {typeof selectedWebAssessment.configuration.coverage.alert_instances === 'number' && (
                  <div><dt>Alert instances</dt><dd>{selectedWebAssessment.configuration.coverage.alert_instances}</dd></div>
                )}
                {selectedWebAssessment.configuration.coverage.registered_api_paths_included === false && (
                  <div><dt>Registered API paths</dt><dd>Not included in this ZAP base-URL scan</dd></div>
                )}
                {selectedWebAssessment.configuration.coverage.response_body_inspected === false && (
                  <div><dt>Response body</dt><dd>Not inspected by this passive endpoint check</dd></div>
                )}
                {selectedWebAssessment.configuration.coverage.reviewed_files && (
                  <div><dt>Files reviewed</dt><dd>{selectedWebAssessment.configuration.coverage.reviewed_files.join(', ')}</dd></div>
                )}
              </dl>
              {selectedWebAssessment.configuration.coverage.checks && (
                <ul className="finding-task-list">
                  {selectedWebAssessment.configuration.coverage.checks.map((check) => (
                    <li key={check.area}><b>{check.area} · {check.outcome}</b><small>{check.detail}</small></li>
                  ))}
                </ul>
              )}
              {selectedWebAssessment.configuration.scanner === 'SAFE_WEB_CHECK' && (
                <div className="assessment-detail-section">
                  {(() => {
                    const coverage = selectedWebAssessment.configuration.coverage
                    const currentChecks = new Map<string, { status: string; evidence: string }>()
                    for (const check of coverage.supplemental_checks || []) {
                      currentChecks.set(check.name, check)
                    }
                    const responseChecks = [
                      'User Agent Fuzzer',
                      'Re-examine Cache-control Directives',
                      'Modern Web Application',
                      'Information Disclosure - Suspicious Comments',
                      'Timestamp Disclosure - Unix',
                      'Cross-Domain JavaScript Source File Inclusion',
                      'Sub Resource Integrity Attribute Missing',
                      'Multiple X-Frame-Options Header Entries',
                      'Content Security Policy (CSP) Header Not Set',
                      'Absence of Anti-CSRF Tokens',
                    ]
                    const checks = responseChecks.map((name) => {
                      const result = currentChecks.get(name)
                      return {
                        name,
                        status: result?.status || 'Not tested',
                        evidence: result?.evidence || 'This assessment did not save a result for this check. Run Play again to refresh coverage.',
                      }
                    })
                    const hsts = coverage.rule_results?.['HDR-02']
                    checks.splice(5, 0, {
                      name: 'Strict-Transport-Security Header Not Set',
                      status: hsts?.status || 'Not tested',
                      evidence: hsts?.evidence || 'HSTS was not evaluated by this assessment.',
                    })
                    return <>
                      <h3>Website response checks (11)</h3>
                      <p>These results describe the response reviewed for this URL. HTML checks require a readable page, and this review uses one User-Agent.</p>
                      <ul className="finding-task-list">
                        {checks.map((check) => (
                          <li key={check.name}><b>{check.name} · {check.status}</b><small>{check.evidence}</small></li>
                        ))}
                      </ul>
                    </>
                  })()}
                </div>
              )}
              {selectedWebAssessment.configuration.coverage.contact_form_review && (
                <div className="assessment-detail-section">
                  <h3>Contact-form abuse resistance</h3>
                  <p>{selectedWebAssessment.configuration.coverage.contact_form_review.disclaimer} This review does not submit the form or send repeated requests.</p>
                  <ul className="finding-task-list">
                    {selectedWebAssessment.configuration.coverage.contact_form_review.checks.map((check) => (
                      <li key={check.name}><b>{check.name} · {check.status}</b><small>{check.evidence}</small></li>
                    ))}
                  </ul>
                </div>
              )}
            </>
            : <p>Coverage details are not available for this assessment.</p>}
        </section>
        <section className="assessment-detail-section">
          <h3>Response headers</h3>
          {Object.keys(selectedWebAssessment.configuration.response_headers || {}).length > 0
            ? <dl className="assessment-detail-headers">
              {Object.entries(selectedWebAssessment.configuration.response_headers || {}).map(([name, value]) => (
                <div key={name}><dt>{name}</dt><dd>{value}</dd></div>
              ))}
            </dl>
            : <p>No API response headers were captured for this assessment.</p>}
        </section>
        {!webAssessmentFindingsLoading && (
          <VulnerabilityRules
            assessmentStatus={selectedWebAssessment.status}
            ruleResults={selectedWebAssessment.configuration.coverage?.rule_results}
            findingTitles={selectedWebAssessmentFindings.map((finding) => finding.title)}
            response={{
              url: selectedWebAssessment.configuration.endpoint_url,
              status: selectedWebAssessment.configuration.http_status,
              headers: selectedWebAssessment.configuration.response_headers,
              bodyInspected: selectedWebAssessment.configuration.coverage?.response_body_inspected,
            }}
          />
        )}
        <section className="assessment-detail-section">
          <h3>Vulnerability findings ({selectedWebAssessmentFindings.length})</h3>
          {webAssessmentFindingsLoading
            ? <p>Loading findings…</p>
            : webAssessmentFindingsError
              ? <p role="alert">{webAssessmentFindingsError}</p>
              : selectedWebAssessmentFindings.length > 0
            ? <div className="assessment-detail-findings">
              {selectedWebAssessmentFindings.map((finding) => (
                <button key={finding.id} type="button" className="assessment-detail-finding" onClick={() => openFindingDetail(finding)}>
                  <span><b>{finding.title}</b>
                    {typeof finding.normalized_data.source_file === 'string' && <small>{finding.normalized_data.source_file}</small>}
                    <small>{finding.description || 'Review the response evidence and recommended solution.'}</small>
                  </span>
                  <i className={`severity-badge finding-${finding.severity.toLowerCase()}`}>{formatSeverity(finding.severity)}</i>
                </button>
              ))}
            </div>
              : <p>No formal findings are linked to this assessment.</p>}
          {selectedWebAssessment.configuration.scanner === 'API_ENDPOINT_CHECK'
            && !selectedWebAssessmentFindings.length
            && !webAssessmentFindingsLoading
            && !webAssessmentFindingsError
            && selectedWebAssessment.configuration.observations?.some((observation) => observation.includes('did not include'))
            && <p className="assessment-rerun-note">This saved check has header observations but no linked findings. Run the endpoint check again to create findings for those observations.</p>}
        </section>
      </section>
    </div>
  )

  return (
    <div className="app-shell" style={{ '--sidebar-width': `${sidebarWidth}px` } as CSSProperties}>
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark"><FontAwesomeIcon icon={faShieldHalved} aria-hidden="true" /></span><span>Sarmat</span></div>
        <nav>
          {modules.filter((module) => module !== 'Assets' && module !== 'Audits').map((module) => {
            const path = module === 'Endpoint Security' ? '/endpoint-security' : `/${module.toLowerCase().replaceAll(' ', '-').replace('&', 'and')}`
            return (
              <NavLink className={({ isActive }) => isActive || (module === 'Masters' && (location.pathname === '/assets' || location.pathname === '/audits')) ? 'nav-item active' : 'nav-item'} key={module} to={path}>
                <FontAwesomeIcon icon={moduleIcons[module]} aria-hidden="true" />
                <span>{module}</span>
              </NavLink>
            )
          })}
        </nav>
        <div
          className="sidebar-resizer"
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize sidebar"
          aria-valuemin={260}
          aria-valuemax={380}
          aria-valuenow={sidebarWidth}
          tabIndex={0}
          onPointerDown={(event) => event.currentTarget.setPointerCapture(event.pointerId)}
          onPointerMove={(event) => {
            if (event.currentTarget.hasPointerCapture(event.pointerId)) {
              setSidebarWidth(Math.max(260, Math.min(380, event.clientX)))
            }
          }}
          onKeyDown={(event) => {
            if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
              event.preventDefault()
              setSidebarWidth((width) => Math.max(260, Math.min(380, width + (event.key === 'ArrowRight' ? 16 : -16))))
            }
          }}
        />
      </aside>

      <main className="main">
        <header className="topbar">
          <h1>{activeModule === 'Assets' || activeModule === 'Audits' ? 'Masters' : activeModule}</h1>
          <div className="topbar-actions">
            <button className="help-button topbar-action-button" type="button" onClick={() => setSetupHelpOpen(true)}><FontAwesomeIcon icon={faCircleQuestion} aria-hidden="true" />Setup Help</button>
            <button className="account logout-button topbar-action-button" type="button" onClick={handleLogout}><FontAwesomeIcon icon={faRightFromBracket} aria-hidden="true" />Sign out</button>
          </div>
        </header>

        {(activeModule === 'Masters' || activeModule === 'Assets' || activeModule === 'Audits') && (
          <div className="master-tabs" role="tablist" aria-label="Master data sections">
            <button type="button" role="tab" aria-selected={currentMasterTab === 'asset-type'} className={currentMasterTab === 'asset-type' ? 'master-tab active' : 'master-tab'} onClick={() => { setMasterTab('asset-type'); setMasterForm((current) => ({ ...current, kind: 'asset-type' })); navigate('/masters') }}><FontAwesomeIcon icon={faServer} aria-hidden="true" />Asset Types</button>
            <button type="button" role="tab" aria-selected={currentMasterTab === 'asset'} className={currentMasterTab === 'asset' ? 'master-tab active' : 'master-tab'} onClick={() => { setMasterTab('asset'); navigate('/assets') }}><FontAwesomeIcon icon={faDesktop} aria-hidden="true" />Assets</button>
            <button type="button" role="tab" aria-selected={currentMasterTab === 'subdomains'} className={currentMasterTab === 'subdomains' ? 'master-tab active' : 'master-tab'} onClick={() => { setMasterTab('subdomains'); setSubdomainAsset(null); setSubdomainFilterDomains([]); navigate('/masters') }}><FontAwesomeIcon icon={faGlobe} aria-hidden="true" />Subdomains</button>
            <button type="button" role="tab" aria-selected={currentMasterTab === 'audit-type'} className={currentMasterTab === 'audit-type' ? 'master-tab active' : 'master-tab'} onClick={() => { setMasterTab('audit-type'); navigate('/masters') }}><FontAwesomeIcon icon={faClipboardCheck} aria-hidden="true" />Audit Types</button>
            <button type="button" role="tab" aria-selected={currentMasterTab === 'audit'} className={currentMasterTab === 'audit' ? 'master-tab active' : 'master-tab'} onClick={() => { setMasterTab('audit'); navigate('/audits') }}><FontAwesomeIcon icon={faClipboardCheck} aria-hidden="true" />Audits</button>
            <button type="button" role="tab" aria-selected={currentMasterTab === 'criticality'} className={currentMasterTab === 'criticality' ? 'master-tab active' : 'master-tab'} onClick={() => { setMasterTab('criticality'); setMasterForm((current) => ({ ...current, kind: 'criticality' })); navigate('/masters') }}><FontAwesomeIcon icon={faTriangleExclamation} aria-hidden="true" />Criticality</button>
            <button type="button" role="tab" aria-selected={currentMasterTab === 'environment'} className={currentMasterTab === 'environment' ? 'master-tab active' : 'master-tab'} onClick={() => { setMasterTab('environment'); setMasterForm((current) => ({ ...current, kind: 'environment' })); navigate('/masters') }}><FontAwesomeIcon icon={faGlobe} aria-hidden="true" />Environments</button>
          </div>
        )}

        {activeModule === 'Remote Systems' ? (
          <section className="remote-page">
            <div className="remote-toolbar">
              <div className="remote-toolbar-actions">
                {remoteTab === 'managed' ? (
                  <button className="login-button remote-primary" type="button" onClick={() => {
                    setAgentEnrollName('')
                    setAgentEnrollmentResult(null)
                    setAgentServerUrl('http://127.0.0.1:8000')
                    setAgentEnrollOpen(true)
                  }}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Enroll system</button>
                ) : remoteTab === 'local-ips' ? (
                  <>
                    <button className="master-tab" type="button" disabled={localIPsLoading} onClick={() => void loadLocalIPs()}>Refresh</button>
                    <button className="login-button remote-primary" type="button" onClick={() => { setLocalIPForm({ ip_address: '', name: '' }); setLocalIPDialogOpen(true) }}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Add IP</button>
                  </>
                ) : null}
              </div>
            </div>
            <div className="master-tabs remote-tabs" role="tablist" aria-label="Remote system sections">
              <button type="button" role="tab" aria-selected={remoteTab === 'managed'} className={remoteTab === 'managed' ? 'master-tab active' : 'master-tab'} onClick={() => setRemoteTab('managed')}><FontAwesomeIcon icon={faDesktop} aria-hidden="true" />Managed systems</button>
              <button type="button" role="tab" aria-selected={remoteTab === 'local-ips'} className={remoteTab === 'local-ips' ? 'master-tab active' : 'master-tab'} onClick={() => { setRemoteTab('local-ips'); void loadLocalIPs() }}><FontAwesomeIcon icon={faNetworkWired} aria-hidden="true" />Local IPs</button>
              <button type="button" role="tab" aria-selected={remoteTab === 'policies'} className={remoteTab === 'policies' ? 'master-tab active' : 'master-tab'} onClick={() => setRemoteTab('policies')}><FontAwesomeIcon icon={faShieldHalved} aria-hidden="true" />Policies and response</button>
            </div>
            {remoteMessage && remoteTab === 'managed' && <p className="remote-message">{remoteMessage}</p>}
            {frameUrl && remoteTab === 'managed' && (
              <div className="remote-viewer">
                <div className="remote-viewer-heading"><h2>Live remote view</h2><span>Session {activeSessionId.slice(0, 8)}</span></div>
                <img src={frameUrl} alt="Remote system screen" />
              </div>
            )}
            <div className="remote-tab-panel animated-tab-panel" key={remoteTab}>
            {remoteTab === 'managed' ? (
              <>
              {protectionLoadError && <p className="remote-message" role="status">{protectionLoadError}</p>}
              <AppDataTable
                tableTitle="Managed systems"
                value={visibleSystems}
                searchText={({ agent, status }) => `${agent.name} ${status} ${agent.metadata.health?.hostname || ''} ${agent.metadata.health?.platform || agent.metadata.platform || ''} ${agent.metadata.health?.endpoint_protection?.provider || ''}`}
                searchPlaceholder="Search managed systems"
                emptyMessage={agents.length ? 'No managed systems match this view.' : 'No agents enrolled.'}
                toolbarControls={
                  <AppSelect aria-label="Filter managed systems by protection" className="remote-protection-select" value={protectionFilter} onChange={(event) => setProtectionFilter(event.target.value as ProtectionStatus | 'All')}>
                    {(['All', ...protectionStatuses] as const).map((status) => (
                      <option key={status} value={status}>{status} ({status === 'All' ? managedSystems.length : managedSystems.filter((system) => system.status === status).length})</option>
                    ))}
                  </AppSelect>
                }
                columns={[
                  { header: 'System', width: 17, body: ({ agent }) => <span className="web-table-primary" title={agent.name}>{agent.name}</span> },
                  { header: 'Platform', body: ({ agent }) => agent.metadata.health?.platform || agent.metadata.platform || 'Unknown' },
                  { header: 'Protection', body: ({ status }) => <span className="remote-protection-status" data-protection={status}>{status}</span> },
                  { header: 'Antivirus', body: ({ agent }) => agent.metadata.health?.endpoint_protection?.provider || 'Unknown' },
                  { header: 'Real-time protection', body: ({ agent }) => {
                    const enabled = agent.metadata.health?.endpoint_protection?.real_time_protection
                    return enabled === true ? 'Enabled' : enabled === false ? 'Disabled' : 'Unknown'
                  } },
                  { header: 'Last check-in', width: 17, body: ({ agent }) => agent.last_seen_at ? formatTableCreatedAt(agent.last_seen_at) : 'No check-in yet', sortValue: ({ agent }) => Date.parse(agent.last_seen_at || '') || 0 },
                  { header: 'Action', width: 8, align: 'center', body: ({ agent }) => <button className="table-action table-icon-action" type="button" title="View system details" aria-label={`View details for ${agent.name}`} onClick={() => setManagedSystemDetailId(agent.id)}><FontAwesomeIcon icon={faEye} aria-hidden="true" /></button> },
                ]}
              />
              <AnimatedPopup>
                {selectedManagedSystem && (() => {
                  const { agent, status, reason } = selectedManagedSystem
                  const health = agent.metadata.health
                  const platform = health?.platform || agent.metadata.platform
                  const protection = health?.endpoint_protection
                  const signatureDate = getSignatureUpdatedAt(protection?.signature_last_updated)
                  const lastSeen = agent.last_seen_at ? new Date(agent.last_seen_at) : null
                  const hasCheckedIn = lastSeen !== null && Number.isFinite(lastSeen.getTime())
                  const canConnect = agent.status === 'ACTIVE' && hasCheckedIn && status !== 'Offline'
                  const connectionLabel = !hasCheckedIn ? 'Awaiting first check-in' : status === 'Offline' ? 'Agent offline' : 'Connect'
                  const realTime = protection?.real_time_protection
                  const signatureAge = signatureDate && protectionClock >= signatureDate.getTime()
                    ? Math.floor((protectionClock - signatureDate.getTime()) / 86_400_000)
                    : null
                  return (
                  <div className="master-dialog-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setManagedSystemDetailId('') }}>
                  <section className="agent-enroll-dialog remote-system-detail" role="dialog" aria-modal="true" aria-labelledby="managed-system-detail-title">
                    <div className="panel-heading"><h2 id="managed-system-detail-title">System details</h2><button className="modal-close" type="button" aria-label="Close system details" onClick={() => setManagedSystemDetailId('')}><FontAwesomeIcon icon={faXmark} aria-hidden="true" /></button></div>
                    <div className="remote-system-heading"><span className="status-dot" data-protection={status} aria-hidden="true" /><div><h2>{agent.name}</h2><p>{hasCheckedIn ? `${agent.status} · ${platform || 'Platform unknown'}` : 'Enrolled · no check-in yet'}</p></div></div>
                    <div className="remote-health">
                      <b className="remote-protection-status" data-protection={status}>{status}</b>
                      <small>{reason}</small>
                      <dl>
                        <dt>Antivirus provider</dt><dd>{protection?.provider || 'Unknown'}</dd>
                        <dt>Real-time protection{status === 'Offline' ? ' (last reported)' : ''}</dt><dd>{realTime === true ? 'Enabled' : realTime === false ? 'Disabled' : 'Unknown'}</dd>
                        <dt>Signatures updated</dt><dd>{signatureDate ? <><time dateTime={signatureDate.toISOString()}>{signatureDate.toLocaleString()}</time>{signatureAge === null ? '' : signatureAge === 0 ? ' (less than a day ago)' : ` (${signatureAge} ${signatureAge === 1 ? 'day' : 'days'} ago)`}</> : 'Unknown'}</dd>
                        <dt>Last check-in</dt><dd>{lastSeen && Number.isFinite(lastSeen.getTime()) ? <time dateTime={lastSeen.toISOString()}>{lastSeen.toLocaleString()}</time> : 'No check-in yet'}</dd>
                      </dl>
                      {(health?.windows_posture || /^windows\b/i.test(platform ?? '')) && (
                        <WindowsPosture report={health?.windows_posture} offline={status === 'Offline'} />
                      )}
                      <EndpointTimeline agentId={agent.id} request={tenantApiRequest} />
                    </div>
                    <div className="remote-actions">
                      <button type="button" disabled={!canConnect} onClick={() => { setManagedSystemDetailId(''); void startRemoteSession(agent.id) }}><FontAwesomeIcon icon={faDesktop} aria-hidden="true" />{canConnect ? 'Connect' : connectionLabel === 'Connect' ? 'Agent inactive' : connectionLabel}</button>
                      <small>File transfer unavailable</small>
                    </div>
                  </section>
                  </div>
                  )
                })()}
              </AnimatedPopup>
              </>
            ) : remoteTab === 'policies' ? (
              tenantId ? <EndpointPolicies key={tenantId} request={tenantApiRequest} readList={readTenantList} /> : <p>Select an organization to review endpoint policies.</p>
            ) : (
              <>
                <p className="remote-local-ips-note">Shows private IPv4 devices already seen by this server. Refresh reads the server’s current neighbor table.</p>
                {localIPsError && <p className="remote-message remote-local-ips-error" role="alert">{localIPsError}</p>}
                {localIPsDiscoveryWarning && <p className="remote-message remote-local-ips-error" role="status">{localIPsDiscoveryWarning} Showing saved IPs only.</p>}
                <section className="panel master-records remote-local-ips">
                  <AppDataTable
                    value={localIPs}
                    searchText={(item) => `${item.name} ${item.ip_address} ${item.mac_address} ${item.interface} ${item.state} ${item.source}`}
                    searchPlaceholder="Search local IPs"
                    emptyMessage={localIPsLoading ? 'Loading local IPs…' : 'The server has no private IPv4 devices in its neighbor table.'}
                    columns={[
                      { header: 'Device name', body: (item) => item.name || '-', width: 22 },
                      { header: 'IP address', body: (item) => <span className="web-table-primary">{item.ip_address}</span>, width: 20 },
                      { header: 'MAC address', body: (item) => item.mac_address || '-', width: 19 },
                      { header: 'State', body: (item) => item.state || '-', width: 13 },
                      { header: 'Source', body: (item) => item.source, width: 12 },
                      { header: 'Actions', align: 'center', width: 8, body: (item) => item.manual_id
                        ? <button className="table-action danger-action table-icon-action" type="button" aria-label={`Remove ${item.ip_address}`} title="Remove manual IP" onClick={() => void removeManualLocalIP(item)}><FontAwesomeIcon icon={faTrashCan} aria-hidden="true" /></button>
                        : <span aria-hidden="true">-</span> },
                    ]}
                  />
                </section>
              </>
            )}
            </div>
            <AnimatedPopup>
            {agentEnrollOpen && remoteTab === 'managed' && (
              <div className="master-dialog-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) { setAgentEnrollOpen(false); setAgentEnrollmentResult(null) } }}>
                <section className="agent-enroll-dialog" role="dialog" aria-modal="true" aria-labelledby="agent-enroll-title">
                  <div className="asset-drawer-header">
                    <h2 id="agent-enroll-title">{agentEnrollmentResult ? 'Save this one-time token' : 'Enroll an endpoint'}</h2>
                    <button type="button" className="modal-close" aria-label="Close dialog" onClick={() => { setAgentEnrollOpen(false); setAgentEnrollmentResult(null) }}>Close</button>
                  </div>
                  {agentEnrollmentResult ? (
                    <div className="agent-enroll-result">
                      <p>Endpoint <b>{agentEnrollmentResult.name}</b> is registered. Copy its token now; Sarmat stores only a hash and will not show the token again.</p>
                      <label>Agent ID<input readOnly value={agentEnrollmentResult.id} onFocus={(event) => event.currentTarget.select()} /></label>
                      <label>Sarmat server URL<input readOnly value={agentEnrollmentResult.server_url} onFocus={(event) => event.currentTarget.select()} /></label>
                      <label>One-time agent token<textarea readOnly value={agentEnrollmentResult.agent_token} onFocus={(event) => event.currentTarget.select()} /></label>
                      <AgentInstallCommand agentId={agentEnrollmentResult.id} serverUrl={agentEnrollmentResult.server_url} />
                      <p className="agent-token-warning">Treat this like a password. Use HTTPS for connections outside localhost and store the token in a file accessible only to the agent account.</p>
                      <button className="login-button" type="button" onClick={() => { setAgentEnrollOpen(false); setAgentEnrollmentResult(null) }}><FontAwesomeIcon icon={faCircleCheck} aria-hidden="true" />Done</button>
                    </div>
                  ) : (
                    <form className="agent-enroll-form" onSubmit={createAgentEnrollment}>
                      <label>Endpoint name<input value={agentEnrollName} onChange={(event) => setAgentEnrollName(event.target.value)} placeholder="e.g. Finance laptop 01" required /></label>
                      <label>Sarmat server URL<input type="url" value={agentServerUrl} onChange={(event) => setAgentServerUrl(event.target.value)} required /></label>
                      <p>Use the Sarmat server’s reachable HTTPS address for another laptop. The local default works on this computer only.</p>
                      <p>The token is displayed once after enrollment. Enroll this endpoint only when you are ready to install its agent.</p>
                      <button className="login-button" type="submit"><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Create secure enrollment</button>
                    </form>
                  )}
                </section>
              </div>
            )}
            </AnimatedPopup>
            <AnimatedPopup>
            {localIPDialogOpen && (
              <div className="master-dialog-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget && !localIPSaving) setLocalIPDialogOpen(false) }}>
                <section className="agent-enroll-dialog" role="dialog" aria-modal="true" aria-labelledby="local-ip-dialog-title">
                  <div className="asset-drawer-header">
                    <h2 id="local-ip-dialog-title">Add local IP</h2>
                    <button type="button" className="modal-close" aria-label="Close dialog" onClick={() => setLocalIPDialogOpen(false)} disabled={localIPSaving}>Close</button>
                  </div>
                  <form className="agent-enroll-form" onSubmit={saveManualLocalIP}>
                    <label>IP address<input inputMode="decimal" value={localIPForm.ip_address} onChange={(event) => setLocalIPForm((current) => ({ ...current, ip_address: event.target.value }))} placeholder="192.168.1.25" required /></label>
                    <label>Device name<input value={localIPForm.name} onChange={(event) => setLocalIPForm((current) => ({ ...current, name: event.target.value }))} placeholder="e.g. Office printer" maxLength={255} required /></label>
                    <p>Only 192.168.x.x addresses are accepted. Adding an IP only saves it to this list; it does not connect to that device.</p>
                    {localIPsError && <p className="remote-local-ips-error" role="alert">{localIPsError}</p>}
                    <button className="login-button" type="submit" disabled={localIPSaving}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />{localIPSaving ? 'Saving…' : 'Save IP'}</button>
                  </form>
                </section>
              </div>
            )}
            </AnimatedPopup>
          </section>
        ) : activeModule === 'Dashboard' ? (
        <>
        <section className="metric-grid">
          <SummaryCard label="Registered assets" value={assets.length} icon={faDesktop}>{assets.filter((asset) => asset.status === 'ACTIVE').length} active</SummaryCard>
          <SummaryCard label="Open findings" value={networkFindings.filter((finding) => finding.status === 'OPEN').length} icon={faTriangleExclamation} tone="HIGH">{networkFindings.filter((finding) => finding.severity === 'CRITICAL').length} critical</SummaryCard>
          <SummaryCard label="Active audits" value={audits.filter((audit) => audit.status === 'IN_PROGRESS').length} icon={faClipboardCheck}>{audits.length} total audits</SummaryCard>
          <SummaryCard label="Registered risks" value={risks.length} icon={faShieldHalved}>{risks.filter((risk) => risk.status === 'OPEN').length} open</SummaryCard>
        </section>

        <section className="content-grid">
          <article className="panel risk-panel">
            <div className="panel-heading"><div><p className="eyebrow">RISK</p><h2>Risk distribution</h2></div><button>View details</button></div>
            <div className="bar-chart">
              <div><span>Critical</span><i style={{ width: '34%' }} /></div>
              <div><span>High</span><i style={{ width: '58%' }} /></div>
              <div><span>Medium</span><i style={{ width: '78%' }} /></div>
              <div><span>Low</span><i style={{ width: '42%' }} /></div>
            </div>
          </article>

          <article className="panel">
            <div className="panel-heading"><div><p className="eyebrow">AI INTELLIGENCE</p><h2>Recent insights</h2></div></div>
            <div className="insight"><b>Immediate attention</b><p>Database exposure was detected across 3 assets.</p></div>
            <div className="insight"><b>Remediation</b><p>Restrict external access and review firewall rules.</p></div>
            <div className="insight"><b>Posture trend</b><p>High-risk findings decreased by 8% this month.</p></div>
          </article>
        </section>
        </>
        ) : activeModule === 'Masters' ? (
          <section className="masters-page animated-tab-panel" key={currentMasterTab}>
            {remoteMessage && <p className="remote-message">{remoteMessage}</p>}
            {masterTab === 'subdomains' ? (
              <>
                <section className="panel master-records subdomains-page">
                  <div className="panel-heading">
                    <h2>Subdomains</h2>
                  </div>
                  {subdomainAsset && (
                    <section className="subdomain-discovery">
                      <div>
                        <h3>Passive subdomain suggestions for {getAssetRootDomain(subdomainAsset)}</h3>
                        <p>Checks public certificate records only. No DNS changes are needed, discovered hosts are not contacted, and results may be incomplete.</p>
                      </div>
                      <button className="login-button" type="button" disabled={passiveDiscoveryBusy || !passiveDiscoveryDomain.trim()} onClick={discoverPassiveSubdomains}>
                        {passiveDiscoveryBusy ? 'Searching public records…' : 'Find public subdomains'}
                      </button>
                      {passiveDiscoveryMessage && <p className="subdomain-feedback" role="status">{passiveDiscoveryMessage}</p>}
                      {passiveDiscoveryError && <p className="subdomain-feedback error" role="alert">{passiveDiscoveryError}</p>}
                      {passiveDiscoveryCandidates.length > 0 && (
                        <div className="subdomain-candidate-list">
                          <div className="subdomain-candidate-heading">
                            <span>{passiveDiscoveryCandidates.length} candidate(s) found — select only hosts you recognize</span>
                            <button type="button" className="help-button" onClick={() => setSelectedPassiveCandidates(
                              selectedPassiveCandidates.length === passiveDiscoveryCandidates.length ? [] : passiveDiscoveryCandidates,
                            )}>{selectedPassiveCandidates.length === passiveDiscoveryCandidates.length ? 'Clear selection' : 'Select all'}</button>
                          </div>
                          <div className="subdomain-candidate-scroll">
                            {passiveDiscoveryCandidates.map((hostname) => (
                              <label className="subdomain-candidate" key={hostname}>
                                <input
                                  type="checkbox"
                                  checked={selectedPassiveCandidates.includes(hostname)}
                                  onChange={(event) => setSelectedPassiveCandidates((current) => event.target.checked
                                    ? [...current, hostname]
                                    : current.filter((candidate) => candidate !== hostname))}
                                />
                                <span>{hostname}</span>
                              </label>
                            ))}
                          </div>
                          <div className="subdomain-candidate-actions">
                            <button className="login-button" type="button" disabled={passiveDiscoveryBusy || selectedPassiveCandidates.length === 0} onClick={importPassiveSubdomains}>
                              {passiveDiscoveryBusy ? 'Importing…' : `Import ${selectedPassiveCandidates.length} selected`}
                            </button>
                          </div>
                        </div>
                      )}
                    </section>
                  )}
                  {subdomainLoading && <p className="subdomain-feedback">Loading subdomains…</p>}
                  {subdomainError && <p className="subdomain-feedback error" role="alert">{subdomainError}</p>}
                  <AppDataTable
                    value={getVisibleSubdomainAssets()}
                    searchText={(asset) => `${asset.name} ${asset.hostname} ${asset.status} ${subdomainFilterDomains.join(' ')}`}
                    searchPlaceholder="Search"
                    emptyMessage={subdomainFilterDomains.length
                      ? `No registered subdomains found for ${subdomainFilterDomains.join(', ')}.`
                      : 'No registered subdomains found.'}
                    toolbarControls={(
                      <MultiSelect
                        value={subdomainFilterDomains}
                        options={getSubdomainRootDomains().map((domain) => ({ label: domain, value: domain }))}
                        optionLabel="label"
                        optionValue="value"
                        onChange={(event) => {
                          const domains = Array.isArray(event.value)
                            ? event.value.filter((value): value is string => typeof value === 'string')
                            : []
                          setSubdomainFilterDomains(domains)
                          const rootAsset = domains.length === 1
                            ? assets.find((asset) => getAssetRootDomain(asset) === domains[0])
                            : undefined
                          if (rootAsset) {
                            void openSubdomainInventory(rootAsset)
                          } else {
                            setSubdomainAsset(null)
                            setSubdomainGroups([])
                          }
                        }}
                        placeholder="All domains"
                        display="comma"
                        showSelectAll
                        maxSelectedLabels={1}
                        selectedItemsLabel="{0} domains selected"
                        aria-label="Filter subdomains by domain"
                        className="app-filter-multiselect subdomains-domain-filter"
                        panelClassName="subdomains-domain-panel"
                      />
                    )}
                    columns={[
                      { header: 'Hostname', body: (asset) => <span className="web-table-primary">{asset.hostname || '-'}</span> },
                      { header: 'Status', body: (asset) => <i className={`status-badge ${asset.status.toLowerCase()}`}>{formatSeverity(asset.status)}</i> },
                      { header: 'Findings', body: (asset) => subdomainGroups.flatMap((group) => group.subdomains).find((item) => item.asset_id === asset.id)?.findings.length ?? 0 },
                    ]}
                  />
                </section>
              </>
            ) : masterTab === 'audit-type' ? (
              <section className="panel master-records">
                <div className="panel-heading">
                  <h2>Audit types</h2>
                  <button className="login-button master-add-button" type="button" aria-label="Add audit type" title="Add audit type" onClick={openAuditTypeCreate}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Add</button>
                </div>
                <AppDataTable
                  value={auditTypes}
                  searchText={(item) => `${item.name} ${item.code} ${item.tenant ? 'Custom' : 'Default'}`}
                  searchPlaceholder="Search audit types"
                  emptyMessage="No audit types have been configured."
                  columns={[
                    { header: 'Name', body: (item) => item.name },
                    { header: 'Code', body: (item) => item.code },
                    { header: 'Scope', body: (item) => <i className="audit-status">{item.tenant ? 'Custom' : 'Default'}</i> },
                    { header: 'Actions', align: 'center', width: 14, body: (item) => {
                      const inUse = audits.some((audit) => audit.audit_type === item.id)
                      return item.tenant ? <div className="web-table-actions">
                        <button type="button" className="table-action table-icon-action" aria-label="Edit audit type" title="Edit audit type" onClick={() => openAuditTypeEdit(item)}><FontAwesomeIcon icon={faPenToSquare} aria-hidden="true" /></button>
                        <button type="button" className="table-action danger-action table-icon-action" aria-label="Delete audit type" title={inUse ? 'This type is used by an audit' : 'Delete audit type'} onClick={() => deleteAuditType(item)} disabled={inUse}><FontAwesomeIcon icon={faTrashCan} aria-hidden="true" /></button>
                      </div> : <span className="audit-status">Read-only</span>
                    } },
                  ]}
                />
                <AnimatedPopup>
                {auditTypeFormOpen && (
                  <div className="master-dialog-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) { setAuditTypeFormOpen(false); setEditingAuditTypeId(''); setAuditTypeError('') } }}>
                    <form className="master-dialog audit-type-dialog" role="dialog" aria-modal="true" aria-labelledby="audit-type-dialog-title" onSubmit={saveAuditType}>
                      <div className="asset-drawer-header">
                        <h2 id="audit-type-dialog-title">{editingAuditTypeId ? 'Edit audit type' : 'Add audit type'}</h2>
                        <button type="button" className="modal-close" aria-label="Close dialog" onClick={() => { setAuditTypeFormOpen(false); setEditingAuditTypeId(''); setAuditTypeError('') }}>Close</button>
                      </div>
                      <label>Name<input value={auditTypeForm.name} onChange={(event) => setAuditTypeForm({ ...auditTypeForm, name: event.target.value })} required /></label>
                      <label>Code<input value={auditTypeForm.code} onChange={(event) => setAuditTypeForm({ ...auditTypeForm, code: event.target.value })} required /></label>
                      {auditTypeError && <p className="web-target-error" role="alert">{auditTypeError}</p>}
                      <div className="audit-type-form-actions">
                        <button className="help-button" type="button" onClick={() => { setAuditTypeFormOpen(false); setEditingAuditTypeId(''); setAuditTypeError('') }}>Cancel</button>
                        <button className="login-button" type="submit"><FontAwesomeIcon icon={faCircleCheck} aria-hidden="true" />{editingAuditTypeId ? 'Save type' : 'Add type'}</button>
                      </div>
                    </form>
                  </div>
                )}
                </AnimatedPopup>
              </section>
            ) : (
              <>
                <section className="panel master-records">
                  <div className="panel-heading">
                    <div><h2>{masterForm.kind === 'asset-type' ? 'Asset types' : masterForm.kind === 'criticality' ? 'Criticality levels' : 'Environments'}</h2></div>
                    <button className="login-button master-add-button" type="button" onClick={openMasterCreate}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Add</button>
                  </div>
                  <AppDataTable
                    value={masterForm.kind === 'asset-type' ? assetTypes : masterForm.kind === 'criticality' ? criticalities : environments}
                    searchText={(item) => `${item.name} ${item.code} ${item.score ?? ''}`}
                    searchPlaceholder="Search master values"
                    emptyMessage="No values saved yet. Use Add to create one."
                    columns={[
                      { header: 'Name', body: (item) => item.name },
                      { header: 'Code', body: (item) => item.code },
                      ...(masterForm.kind === 'criticality' ? [{ header: 'Score', body: (item: CatalogRecord) => item.score ?? '-' }] : []),
                      { header: 'Actions', align: 'center', width: 14, body: (item) => <div className="web-table-actions">
                        <button type="button" className="master-icon-button edit-icon" aria-label={`Edit ${item.name}`} title="Edit" onClick={() => openMasterEdit(item)}><FontAwesomeIcon icon={faPenToSquare} aria-hidden="true" /></button>
                        <button type="button" className="master-icon-button delete-icon" aria-label={`Delete ${item.name}`} title="Delete" onClick={() => deleteAssetMaster(item)}><FontAwesomeIcon icon={faTrashCan} aria-hidden="true" /></button>
                      </div> },
                    ]}
                  />
                </section>
                <AnimatedPopup>
                {masterDialogOpen && (
                  <div className="master-dialog-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) { setMasterDialogOpen(false); setEditingMasterId('') } }}>
                    <form className="master-dialog" role="dialog" aria-modal="true" aria-labelledby="master-dialog-title" onSubmit={createAssetMaster}>
                      <div className="asset-drawer-header">
                        <h2 id="master-dialog-title">{editingMasterId ? 'Edit' : 'Add'} {masterForm.kind === 'asset-type' ? 'asset type' : masterForm.kind === 'criticality' ? 'criticality' : 'environment'}</h2>
                        <button type="button" className="modal-close" aria-label="Close dialog" onClick={() => { setMasterDialogOpen(false); setEditingMasterId('') }}>Close</button>
                      </div>
                      <label>Name<input value={masterForm.name} onChange={(event) => setMasterForm({ ...masterForm, name: event.target.value })} required /></label>
                      <label>Code<input value={masterForm.code} onChange={(event) => setMasterForm({ ...masterForm, code: event.target.value.toUpperCase().replace(/[^A-Z0-9_-]/g, '') })} required /></label>
                      {masterForm.kind === 'criticality' && <label>Score<AppSelect value={masterForm.score} onChange={(event) => setMasterForm({ ...masterForm, score: event.target.value })}><option value="1">1 - Informational</option><option value="2">2 - Low</option><option value="3">3 - Medium</option><option value="4">4 - High</option><option value="5">5 - Critical</option></AppSelect></label>}
                      <button className="login-button" type="submit"><FontAwesomeIcon icon={faCircleCheck} aria-hidden="true" />{editingMasterId ? 'Save changes' : 'Save'}</button>
                    </form>
                  </div>
                )}
                </AnimatedPopup>
              </>
            )}
          </section>
        ) : activeModule === 'Assets' ? (
          <section className="masters-page animated-tab-panel">
            <section className="panel master-records">
              <div className="panel-heading">
                <h2>Assets</h2>
                <button className="login-button master-add-button" type="button" onClick={() => {
                  setEditingAssetId('')
                  setAssetFormError('')
                  setAssetForm({ name: '', hostname: '', description: '', asset_type: '', criticality: '', environment: '', address: '', status: 'ACTIVE' })
                  setAssetFormOpen(true)
                }}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Register asset</button>
              </div>
              <AppDataTable
                value={getMainAssets()}
                searchText={(asset) => `${asset.name} ${asset.hostname} ${asset.description} ${asset.addresses?.[0]?.address || ''} ${assetTypes.find((item) => item.id === asset.asset_type)?.name || ''}`}
                searchPlaceholder="Search assets"
                emptyMessage="No assets match this view."
                columns={[
                  { header: 'Asset', body: (asset) => <span className="web-table-primary" title={asset.name}>{asset.name}</span> },
                  { header: 'Hostname', body: (asset) => asset.hostname || '-' },
                  { header: 'Status', body: (asset) => <i className={`status-badge ${asset.status.toLowerCase()}`}>{formatSeverity(asset.status)}</i> },
                  { header: 'Address', body: (asset) => asset.addresses?.[0]?.address || '-' },
                  { header: 'Type', body: (asset) => assetTypes.find((item) => item.id === asset.asset_type)?.name || asset.asset_type },
                  { header: 'Subdomains', body: (asset) => {
                    const count = getAssetSubdomains(asset).length
                    return getAssetRootDomain(asset)
                      ? <button type="button" className="asset-subdomain-button" aria-label={`View ${count} subdomains for ${asset.name}`} onClick={() => openSubdomainInventory(asset)}><FontAwesomeIcon icon={faGlobe} aria-hidden="true" />{count}</button>
                      : '-'
                  } },
                  { header: 'Actions', align: 'center', width: 14, body: (asset) => <div className="web-table-actions">
                    <button type="button" className="table-action table-icon-action" aria-label={`Discover subdomains for ${asset.name}`} title="Discover subdomains" onClick={() => void openSubdomainDiscoveryDialog(asset)}><FontAwesomeIcon icon={faMagnifyingGlass} aria-hidden="true" /></button>
                    <button type="button" className="table-action table-icon-action" aria-label="Edit asset" title="Edit asset" onClick={() => openAssetEdit(asset)}><FontAwesomeIcon icon={faPenToSquare} aria-hidden="true" /></button>
                    <button type="button" className="table-action danger-action table-icon-action" aria-label="Delete asset" title="Delete asset" onClick={() => deleteAsset(asset)}><FontAwesomeIcon icon={faTrashCan} aria-hidden="true" /></button>
                  </div> },
                ]}
              />
            </section>
            <AnimatedPopup>
            {subdomainDiscoveryDialogOpen && subdomainAsset && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => {
                if (event.target === event.currentTarget) setSubdomainDiscoveryDialogOpen(false)
              }}>
                <section className="asset-drawer subdomain-dialog" role="dialog" aria-modal="true" aria-labelledby="subdomain-dialog-title">
                  <div className="asset-drawer-header">
                    <h2 id="subdomain-dialog-title">Discover subdomains</h2>
                    <button type="button" className="modal-close" aria-label="Close dialog" onClick={() => setSubdomainDiscoveryDialogOpen(false)}>Close</button>
                  </div>
                  <section className="subdomain-discovery">
                    <div>
                      <h3>Passive subdomain suggestions</h3>
                      <p>Checks public certificate records only. Results may be incomplete; discovered hosts are not contacted.</p>
                    </div>
                    <label className="subdomain-domain-input">
                      Root domain
                      <input value={passiveDiscoveryDomain} onChange={(event) => setPassiveDiscoveryDomain(event.target.value)} placeholder="example.com" />
                      <small>Enter the domain only, without https:// or www.</small>
                    </label>
                    <button className="login-button" type="button" disabled={passiveDiscoveryBusy || !passiveDiscoveryDomain.trim()} onClick={discoverPassiveSubdomains}>
                      {passiveDiscoveryBusy ? 'Searching public records…' : 'Find public subdomains'}
                    </button>
                    {passiveDiscoveryMessage && <p className="subdomain-feedback" role="status">{passiveDiscoveryMessage}</p>}
                    {passiveDiscoveryError && <p className="subdomain-feedback error" role="alert">{passiveDiscoveryError}</p>}
                    {passiveDiscoveryCandidates.length > 0 && (
                      <div className="subdomain-candidate-list">
                        <div className="subdomain-candidate-heading">
                          <span>{passiveDiscoveryCandidates.length} candidate(s) found — select hosts to import</span>
                          <button type="button" className="help-button" onClick={() => setSelectedPassiveCandidates(
                            selectedPassiveCandidates.length === passiveDiscoveryCandidates.length ? [] : passiveDiscoveryCandidates,
                          )}>{selectedPassiveCandidates.length === passiveDiscoveryCandidates.length ? 'Clear selection' : 'Select all'}</button>
                        </div>
                        <div className="subdomain-candidate-scroll">
                          {passiveDiscoveryCandidates.map((hostname) => (
                            <label className="subdomain-candidate" key={hostname}>
                              <input
                                type="checkbox"
                                checked={selectedPassiveCandidates.includes(hostname)}
                                onChange={(event) => setSelectedPassiveCandidates((current) => event.target.checked
                                  ? [...current, hostname]
                                  : current.filter((candidate) => candidate !== hostname))}
                              />
                              <span>{hostname}</span>
                            </label>
                          ))}
                        </div>
                        <div className="subdomain-candidate-actions">
                          <button className="login-button" type="button" disabled={passiveDiscoveryBusy || selectedPassiveCandidates.length === 0} onClick={importPassiveSubdomains}>
                            {passiveDiscoveryBusy ? 'Importing…' : `Import ${selectedPassiveCandidates.length} selected`}
                          </button>
                        </div>
                      </div>
                    )}
                  </section>
                  <section className="subdomain-group">
                    <div className="subdomain-group-heading">
                      <div>
                        <h3>{getAssetRootDomain(subdomainAsset)}</h3>
                        <p>Main asset: {subdomainAsset.name}</p>
                      </div>
                      <span>{subdomainGroups.reduce((count, group) => count + group.subdomains.length, 0)} registered subdomains</span>
                    </div>
                    {subdomainLoading && <p className="subdomain-feedback">Loading registered subdomains…</p>}
                    {subdomainError && <p className="subdomain-feedback error" role="alert">{subdomainError}</p>}
                    {!subdomainLoading && !subdomainError && subdomainGroups.map((group) => (
                      <div className="subdomain-table-wrap" key={group.domain}>
                        <table className="subdomain-table">
                          <thead><tr><th>Hostname</th><th>Status</th><th>Findings</th></tr></thead>
                          <tbody>
                            {group.subdomains.map((item) => (
                              <tr key={item.asset_id}>
                                <td>{item.hostname}</td>
                                <td>{formatSeverity(item.asset_status)}</td>
                                <td>{item.findings.length}</td>
                              </tr>
                            ))}
                            {group.subdomains.length === 0 && <tr><td colSpan={3}>No registered subdomains for this domain yet.</td></tr>}
                          </tbody>
                        </table>
                      </div>
                    ))}
                  </section>
                </section>
              </div>
            )}
            </AnimatedPopup>
            <AnimatedPopup>
            {assetFormOpen && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) { setAssetFormOpen(false); setEditingAssetId(''); setAssetFormError('') } }}>
                <form className="asset-drawer" role="dialog" aria-modal="true" aria-labelledby="asset-form-title" onSubmit={createAsset}>
                  <div className="asset-drawer-header"><h2 id="asset-form-title">{editingAssetId ? 'Edit asset' : 'Register asset'}</h2><button type="button" className="modal-close" aria-label="Close dialog" onClick={() => { setAssetFormOpen(false); setEditingAssetId(''); setAssetFormError('') }}>Close</button></div>
                  <label>Name<input value={assetForm.name} onChange={(event) => setAssetForm({ ...assetForm, name: event.target.value })} required /></label>
                  <label>Hostname<input value={assetForm.hostname} onChange={(event) => setAssetForm({ ...assetForm, hostname: event.target.value })} /></label>
                  <label>IP address<input inputMode="decimal" placeholder="Optional, e.g. 192.0.2.10" value={assetForm.address} onChange={(event) => setAssetForm({ ...assetForm, address: event.target.value })} /><small>Leave blank if you only have a hostname or domain.</small></label>
                  <label>Asset type<AppSelect value={assetForm.asset_type} onChange={(event) => setAssetForm({ ...assetForm, asset_type: event.target.value })} required disabled={assetTypes.length === 0}><option value="">{assetTypes.length ? 'Select type' : 'No types — add in Masters'}</option>{assetTypes.map((item) => <option value={item.id} key={item.id}>{item.name}</option>)}</AppSelect></label>
                  <label>Criticality<AppSelect value={assetForm.criticality} onChange={(event) => setAssetForm({ ...assetForm, criticality: event.target.value })} required disabled={criticalities.length === 0}><option value="">{criticalities.length ? 'Select criticality' : 'No levels — add in Masters'}</option>{criticalities.map((item) => <option value={item.id} key={item.id}>{item.name}</option>)}</AppSelect></label>
                  <label>Environment<AppSelect value={assetForm.environment} onChange={(event) => setAssetForm({ ...assetForm, environment: event.target.value })} required disabled={environments.length === 0}><option value="">{environments.length ? 'Select environment' : 'No environments — add in Masters'}</option>{environments.map((item) => <option value={item.id} key={item.id}>{item.name}</option>)}</AppSelect></label>
                  <label>Status<AppSelect value={assetForm.status} onChange={(event) => setAssetForm({ ...assetForm, status: event.target.value })}><option value="ACTIVE">Active</option><option value="INACTIVE">Inactive</option><option value="RETIRED">Retired</option></AppSelect></label>
                  <label>Description<textarea value={assetForm.description} onChange={(event) => setAssetForm({ ...assetForm, description: event.target.value })} /></label>
                  {assetFormError && <p className="web-target-error" role="alert">{assetFormError}</p>}
                  <button className="login-button" type="submit" disabled={assetSaving}><FontAwesomeIcon icon={editingAssetId ? faCircleCheck : faPlus} aria-hidden="true" />{assetSaving ? 'Saving asset…' : editingAssetId ? 'Save changes' : 'Register asset'}</button>
                </form>
              </div>
            )}
            </AnimatedPopup>
          </section>
        ) : activeModule === 'Audits' ? (
          <section className="masters-page animated-tab-panel">
            <section className="panel master-records">
              <div className="panel-heading">
                <h2>Audits</h2>
                <button className="login-button master-add-button" type="button" onClick={() => {
                  setEditingAuditId('')
                  setAuditFormError('')
                  setAuditForm({
                    name: '',
                    description: '',
                    audit_type: auditTypes.find((item) => item.code === 'WEB_APPLICATION')?.id || auditTypes[0]?.id || '',
                    status: 'DRAFT',
                  })
                  setAuditFormOpen(true)
                }}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Create audit</button>
              </div>
              <AppDataTable
                value={audits}
                searchText={(audit) => `${audit.name} ${audit.description} ${audit.status} ${auditTypes.find((item) => item.id === audit.audit_type)?.name || ''}`}
                searchPlaceholder="Search audits"
                emptyMessage="No audits match this view."
                columns={[
                  { header: 'Audit', body: (audit) => <span className="web-table-primary" title={audit.name}>{audit.name}</span> },
                  { header: 'Type', body: (audit) => auditTypes.find((item) => item.id === audit.audit_type)?.name || audit.audit_type },
                  { header: 'Status', body: (audit) => <i className={`audit-status ${audit.status.toLowerCase()}`}>{audit.status.split('_').map(formatSeverity).join(' ')}</i> },
                  { header: 'Created', body: (audit) => new Date(audit.created_at).toLocaleDateString() },
                  { header: 'Actions', align: 'center', width: 14, body: (audit) => <div className="web-table-actions">
                    <button type="button" className="table-action table-icon-action" aria-label="Edit audit scope" title="Edit scope" onClick={() => openAuditScope(audit)}><FontAwesomeIcon icon={faSliders} aria-hidden="true" /></button>
                    <button type="button" className="table-action table-icon-action" aria-label="Edit audit" title="Edit audit" onClick={() => openAuditEdit(audit)}><FontAwesomeIcon icon={faPenToSquare} aria-hidden="true" /></button>
                    <button type="button" className="table-action danger-action table-icon-action" aria-label="Delete audit" title="Delete audit" onClick={() => deleteAudit(audit)}><FontAwesomeIcon icon={faTrashCan} aria-hidden="true" /></button>
                  </div> },
                ]}
              />
            </section>
            <AnimatedPopup>
            {auditFormOpen && (
              <div className="audit-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setAuditFormOpen(false) }}>
                <form className="audit-drawer" role="dialog" aria-modal="true" aria-labelledby="audit-form-title" onSubmit={createAudit}>
                  <div className="audit-drawer-header"><h2 id="audit-form-title">{editingAuditId ? 'Edit audit project' : 'Create audit project'}</h2><button type="button" className="modal-close" aria-label="Close dialog" onClick={() => { setAuditFormOpen(false); setEditingAuditId('') }}>Close</button></div>
                  <label>Audit name<input value={auditForm.name} onChange={(event) => setAuditForm({ ...auditForm, name: event.target.value })} required /></label>
                  <label>Audit type<AppSelect value={auditForm.audit_type} onChange={(event) => setAuditForm({ ...auditForm, audit_type: event.target.value })} required><option value="">{auditTypes.length ? 'Select type' : 'No types — add one in Audit types'}</option>{auditTypes.map((item) => <option value={item.id} key={item.id}>{item.name}</option>)}</AppSelect></label>
                  <label>Status<AppSelect value={auditForm.status} onChange={(event) => setAuditForm({ ...auditForm, status: event.target.value })}><option value="DRAFT">Draft</option><option value="SCHEDULED">Scheduled</option><option value="IN_PROGRESS">In progress</option></AppSelect></label>
                  <label>Description<textarea value={auditForm.description} onChange={(event) => setAuditForm({ ...auditForm, description: event.target.value })} /></label>
                  {auditFormError && <p className="web-target-error" role="alert">{auditFormError}</p>}
                  <button className="login-button" type="submit"><FontAwesomeIcon icon={editingAuditId ? faCircleCheck : faPlus} aria-hidden="true" />{editingAuditId ? 'Save changes' : 'Create audit'}</button>
                </form>
              </div>
            )}
            </AnimatedPopup>
            <AnimatedPopup>
            {scopeAudit && (
              <div className="audit-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setScopeAudit(null) }}>
                <form className="audit-drawer" onSubmit={saveAuditScope} aria-busy={scopeSaving} aria-modal="true" role="dialog" aria-labelledby="audit-scope-title">
                  <div className="audit-drawer-header">
                    <h2 id="audit-scope-title">{scopeAudit.name}</h2>
                    <button type="button" className="modal-close" aria-label="Close dialog" onClick={() => setScopeAudit(null)}>Close</button>
                  </div>
                  <p className="audit-scope-guidance">Include only assets you own or have explicit permission to assess. A target's linked asset must be included here before a web assessment can run.</p>
                  {eligibleWebAssets.length > 0 ? (
                    <div className="audit-scope-list">
                      {eligibleWebAssets.map((asset) => (
                        <label className="audit-scope-option" key={asset.id}>
                          <input
                            type="checkbox"
                            checked={scopeAssetIds.includes(asset.id)}
                            onChange={(event) => setScopeAssetIds((current) => event.target.checked
                              ? [...current, asset.id]
                              : current.filter((id) => id !== asset.id))}
                          />
                          <span><b>{asset.name}</b><small>{asset.hostname || 'No hostname set'}</small></span>
                        </label>
                      ))}
                    </div>
                  ) : (
                    <div className="web-target-no-assets">
                      <p>Create an asset before adding it to this audit scope.</p>
                      <button className="help-button" type="button" onClick={() => { setScopeAudit(null); navigate('/assets') }}>Go to Assets</button>
                    </div>
                  )}
                  {scopeError && <p className="web-target-error" role="alert">{scopeError}</p>}
                  <button className="login-button" type="submit" disabled={scopeSaving || eligibleWebAssets.length === 0}><FontAwesomeIcon icon={faCircleCheck} aria-hidden="true" />{scopeSaving ? 'Saving scope…' : 'Save scope'}</button>
                </form>
              </div>
            )}
            </AnimatedPopup>
          </section>
        ) : activeModule === 'Network Security' ? (
          <section className="network-page">
            <div className="web-tabs network-tabs" role="tablist" aria-label="Network security sections">
              <button type="button" role="tab" aria-selected={networkSecurityTab === 'engines'} className={networkSecurityTab === 'engines' ? 'web-tab active' : 'web-tab'} onClick={() => setNetworkSecurityTab('engines')}><FontAwesomeIcon icon={faNetworkWired} aria-hidden="true" />Scanner engines <span>{scannerEngines.length}</span></button>
              <button type="button" role="tab" aria-selected={networkSecurityTab === 'scans'} className={networkSecurityTab === 'scans' ? 'web-tab active' : 'web-tab'} onClick={() => setNetworkSecurityTab('scans')}><FontAwesomeIcon icon={faPlay} aria-hidden="true" />Recent scans <span>{scanJobs.length}</span></button>
              <button type="button" role="tab" aria-selected={networkSecurityTab === 'findings'} className={networkSecurityTab === 'findings' ? 'web-tab active' : 'web-tab'} onClick={() => setNetworkSecurityTab('findings')}><FontAwesomeIcon icon={faTriangleExclamation} aria-hidden="true" />Findings <span>{networkFindings.length}</span></button>
            </div>
            <div className="network-grid network-tab-content">
              {networkSecurityTab === 'engines' && <article className="panel network-panel">
                <div className="panel-heading scanner-engine-heading">
                  <h2>Scanner engines</h2>
                  <VulnerabilityRulesCatalog />
                </div>
                <div className="finding-detail-section scanner-response-profile">
                  <h3>HTTP response profile</h3>
                  <span className="scanner-profile-dash" aria-hidden="true">–</span>
                  <label htmlFor="homepage-method">Default homepage method</label>
                  <div className="scanner-profile-info">
                    <button className="table-action" type="button" aria-label="About the HTTP response profile" aria-describedby="scanner-profile-help"><FontAwesomeIcon icon={faCircleInfo} aria-hidden="true" /></button>
                    <div id="scanner-profile-help" className="scanner-profile-tooltip" role="tooltip">
                      <p>Check homepage reviews security headers on one response. GET also reviews small HTML pages for insecure resource links and external script integrity.</p>
                      <p>AI analysis in Sarmat can explain recorded findings and suggest fixes.</p>
                    </div>
                  </div>
                  <AppSelect id="homepage-method" value={homepageCheckMethod} onChange={(event) => {
                    const method = event.target.value === 'HEAD' ? 'HEAD' : 'GET'
                    setHomepageCheckMethod(method)
                    localStorage.setItem('sarmat-homepage-check-method', method)
                  }}>
                    <option value="GET">GET · Standard response headers</option>
                    <option value="HEAD">HEAD · Header-only request</option>
                  </AppSelect>
                </div>
                <AppDataTable
              value={scannerEngines}
              searchText={(engine) => `${engine.name} ${engine.code} ${engine.version} ${engine.is_active ? 'Active' : 'Paused'}`}
              searchPlaceholder="Search scanner engines"
              emptyMessage="No scanner engines configured."
              columns={[
                { header: 'Scanner engine', body: (engine) => <span className="web-table-primary" title={engine.name}>{engine.name}</span> },
                { header: 'Short name', width: 18, body: (engine) => engine.code },
                { header: 'Version', width: 18, body: (engine) => engine.version || '-' },
                { header: 'Coverage', body: (engine) => ({
                  ZAP: 'Web application assessment',
                  NMAP: 'Network services',
                  TRIVY: 'Local dependencies and configuration',
                } as Record<string, string>)[engine.code] || 'See engine documentation' },
                { header: 'Status', width: 18, align: 'center', body: (engine) => <i className={engine.is_active ? 'engine-active' : 'engine-inactive'}>{engine.is_active ? 'Active' : 'Paused'}</i> },
              ]}
                />
              </article>}
              {networkSecurityTab === 'scans' && <article className="panel network-panel">
                <div className="panel-heading">
                  <div><p className="eyebrow">EXECUTION</p><h2>Recent scans</h2></div>
                  <button className="scanner-primary-action" type="button" disabled={!availableScanTypes.length} onClick={() => {
                    const audit = audits.find((item) => item.status === 'IN_PROGRESS' && item.scope_items?.some((scope) => scope.included))
                    const scanType = availableScanTypes[0] || ''
                    const profile = scanProfiles.find((item) => item.code.toUpperCase().startsWith(scanType))
                    setScanForm({ audit_id: audit?.id || '', scan_type: scanType, profile_id: profile?.id || '', target: '.' })
                    setScanFormError('')
                    setScanError('')
                    setScanFormOpen(true)
                  }}><FontAwesomeIcon icon={faPlay} aria-hidden="true" />Run scoped scan</button>
                </div>
                {scanError && <p className="web-target-error" role="alert">{scanError}</p>}
                {trivyRootRequired && <p className="web-assessment-guidance">Trivy is installed but unavailable for selection until an administrator configures TRIVY_SCAN_ROOT.</p>}
                <div className="network-list">
                  {scanJobs.map((job) => (
                    <div className="network-list-row" key={job.id}>
                      <span><b>{job.scan_type}</b><small>{new Date(job.created_at).toLocaleString()}</small>{typeof job.configuration.error === 'string' && <small className="network-error">{job.configuration.error}</small>}</span>
                      <span>
                        <i className={job.status === 'FAILED' ? 'engine-inactive' : 'engine-active'}>{job.status}</i>
                        {(job.status === 'QUEUED' || job.status === 'FAILED') && (
                          <button className="login-button network-action" type="button" disabled={scanExecutionId === job.id} onClick={() => executeScanJob(job.id)}><FontAwesomeIcon icon={faPlay} aria-hidden="true" />{scanExecutionId === job.id ? 'Running…' : 'Execute'}</button>
                        )}
                      </span>
                    </div>
                  ))}
                  {scanJobs.length === 0 && <p className="network-empty">No network scans have been queued.</p>}
                </div>
              </article>}
              {networkSecurityTab === 'findings' && <article className="panel network-panel network-findings">
                <div className="panel-heading"><div><p className="eyebrow">FINDINGS</p><h2>Network findings</h2></div></div>
                <AppDataTable
                  value={networkFindings}
                  searchText={(finding) => `${finding.title} ${finding.status} ${finding.severity} ${finding.id} ${typeof finding.normalized_data.target === 'string' ? finding.normalized_data.target : ''}`}
                  searchPlaceholder="Search network findings"
                  emptyMessage="No network findings have been recorded."
                  columns={[
                    { header: 'Finding', body: (finding) => <span className="web-table-primary" title={finding.title}>{finding.title}</span> },
                    { header: 'ID', width: 10, body: (finding) => finding.id.slice(0, 8) },
                    { header: 'Target URL', width: 24, body: (finding) => {
                      const target = finding.normalized_data.target
                      return <span className="finding-target-cell" title={typeof target === 'string' ? target : 'Target URL unavailable'}>{typeof target === 'string' && target ? target : '-'}</span>
                    } },
                    { header: 'Severity', width: 12, align: 'center', body: (finding) => <i className={`severity-badge finding-${finding.severity.toLowerCase()}`}>{formatSeverity(finding.severity)}</i> },
                    { header: 'Status', body: (finding) => formatStatus(finding.status) },
                    { header: 'View', width: 10, align: 'center', body: (finding) => <button type="button" className="table-action table-icon-action" aria-label={`View details for ${finding.title}`} title="View details" onClick={() => openFindingDetail(finding)}><FontAwesomeIcon icon={faEye} aria-hidden="true" /></button> },
                  ]}
                />
              </article>}
            </div>
            <AnimatedPopup>
            {scanFormOpen && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setScanFormOpen(false) }}>
                <form className="asset-drawer" role="dialog" aria-modal="true" aria-labelledby="scan-form-title" onSubmit={createScopedScan} aria-busy={scanSaving}>
                  <div className="asset-drawer-header"><h2 id="scan-form-title">Run a scoped scan</h2><button type="button" className="modal-close" aria-label="Close dialog" onClick={() => setScanFormOpen(false)}>Close</button></div>
                  <p className="page-subtitle">Scans run only against assets included in an in-progress audit.</p>
                  <label>Audit<AppSelect value={scanForm.audit_id} onChange={(event) => setScanForm({ ...scanForm, audit_id: event.target.value })} required>
                    <option value="">Select an in-progress audit</option>
                    {audits.filter((audit) => audit.status === 'IN_PROGRESS' && audit.scope_items?.some((scope) => scope.included)).map((audit) => <option value={audit.id} key={audit.id}>{audit.name}</option>)}
                  </AppSelect></label>
                  <label>Scanner engine<AppSelect value={scanForm.scan_type} onChange={(event) => {
                    const scanType = event.target.value
                    const profile = scanProfiles.find((item) => item.code.toUpperCase().startsWith(scanType))
                    setScanForm({ ...scanForm, scan_type: scanType, profile_id: profile?.id || '' })
                  }} required>
                    <option value="">Select an available scanner</option>
                    {scannerEngines.filter((engine) => engine.is_active && availableScanTypes.includes(engine.code)).map((engine) => <option value={engine.code} key={engine.id}>{engine.name}</option>)}
                  </AppSelect></label>
                  <label>Scan profile<AppSelect value={scanForm.profile_id} onChange={(event) => setScanForm({ ...scanForm, profile_id: event.target.value })} required>
                    <option value="">Select a scan profile</option>
                    {scanProfiles.filter((profile) => profile.code.toUpperCase().startsWith(scanForm.scan_type)).map((profile) => <option value={profile.id} key={profile.id}>{profile.name}</option>)}
                  </AppSelect></label>
                  {scanForm.scan_type === 'TRIVY' && <label>Project directory inside the configured scan root<input value={scanForm.target} onChange={(event) => setScanForm({ ...scanForm, target: event.target.value })} placeholder="." required /><small>Trivy is restricted to the administrator-configured TRIVY_SCAN_ROOT.</small></label>}
                  {scanFormError && <p className="web-target-error" role="alert">{scanFormError}</p>}
                  <button className="login-button" type="submit" disabled={scanSaving || !scanForm.audit_id || !scanForm.profile_id}>{scanSaving ? 'Starting scan…' : 'Run scan'}</button>
                </form>
              </div>
            )}
            </AnimatedPopup>
          </section>
        ) : activeModule === 'Vulnerabilities' ? (
          <section className="vulnerabilities-page">
            <div className="vulnerability-summary">
              {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((severity) => (
                <SummaryCard key={severity} label={formatSeverity(severity)} value={activeFindingsForSelectedTarget.filter((finding) => finding.severity === severity).length} icon={severityCardIcon(severity)} tone={severity} />
              ))}
            </div>
            {selectedFindingTarget && <div className="finding-target-filter"><span title={selectedFindingTarget}>Target: {selectedFindingTarget}</span><button type="button" aria-label="Clear target filter" title="Clear target filter" onClick={() => navigate('/vulnerabilities')}><i className="pi pi-times" aria-hidden="true" /></button></div>}
            <AppDataTable
              value={visibleFindings}
              tableTitle="Vulnerabilities"
              searchText={(finding) => `${finding.title} ${finding.status} ${finding.severity} ${finding.id} ${typeof finding.normalized_data.target === 'string' ? finding.normalized_data.target : ''}`}
              searchPlaceholder="Search findings"
              emptyMessage="No vulnerabilities match this view."
              toolbarControls={
                <div className="vulnerability-table-controls">
                  <MultiSelect
                    value={findingSeverities}
                    options={[{ label: 'Critical', value: 'CRITICAL' }, { label: 'High', value: 'HIGH' }, { label: 'Medium', value: 'MEDIUM' }, { label: 'Low', value: 'LOW' }]}
                    optionLabel="label"
                    optionValue="value"
                    onChange={(event) => setFindingSeverities(Array.isArray(event.value) ? event.value.filter((value): value is string => typeof value === 'string') : [])}
                    placeholder="All severities"
                    display="chip"
                    showSelectAll
                    maxSelectedLabels={2}
                    selectedItemsLabel="{0} selected"
                    aria-label="Filter findings by severity"
                    className="app-filter-multiselect vulnerability-severity-filter"
                    panelClassName="vulnerability-severity-panel"
                  />
                </div>
              }
              columns={[
                { header: 'Finding', filterValue: (finding) => finding.title, body: (finding) => <span className="finding-title-cell"><b title={finding.title}>{finding.title}</b></span> },
                { header: 'ID', width: 10, filterValue: (finding) => finding.id.slice(0, 8), body: (finding) => finding.id.slice(0, 8) },
                { header: 'Target URL', width: 24, filterValue: (finding) => typeof finding.normalized_data.target === 'string' ? finding.normalized_data.target : '', body: (finding) => {
                  const target = finding.normalized_data.target
                  return <span className="finding-target-cell" title={typeof target === 'string' ? target : 'Target URL unavailable'}>{typeof target === 'string' && target ? target : '-'}</span>
                } },
                { header: 'Severity', align: 'center', filterValue: (finding) => formatSeverity(finding.severity), sortValue: (finding) => ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].indexOf(finding.severity), body: (finding) => <i className={`severity-badge finding-${finding.severity.toLowerCase()}`}>{formatSeverity(finding.severity)}</i> },
                { header: 'Status', filterValue: (finding) => formatStatus(finding.status), body: (finding) => formatStatus(finding.status) },
                { header: 'Action', align: 'center', width: 10, body: (finding) => <button type="button" className="table-action table-icon-action" aria-label={`View details for ${finding.title}`} title="View details" onClick={() => openFindingDetail(finding)}><FontAwesomeIcon icon={faEye} aria-hidden="true" /></button> },
              ]}
            />
          </section>
        ) : activeModule === 'Web & API Security' ? (
          <section className="web-page">
            <div className="web-toolbar">
              <div />
              <div className="web-toolbar-actions">
                {webSecurityTab === 'assessments' && (
                  <>
                  <button className="master-tab" type="button" disabled={webAssessmentsRefreshing} onClick={() => void refreshWebAssessments()}>
                    {webAssessmentsRefreshing ? 'Refreshing…' : 'Refresh assessments'}
                  </button>
                  <button className="login-button web-action" type="button" onClick={() => {
                    setReportImportTargetId('')
                    setReportImportError('')
                    setReportImportOpen('zap')
                  }}>Import assessment report</button>
                  <button className="login-button web-action" type="button" onClick={() => {
                    setReportImportTargetId('')
                    setReportImportError('')
                    setReportImportOpen('html')
                  }}>Review HTML pages</button>
                  </>
                )}
                {webSecurityTab === 'endpoints' && (
                  <>
                    <button className="login-button web-action" type="button" disabled={!webTargets.some((target) => target.is_active)} title="Find route references in this target's public page, linked scripts, and API specifications." onClick={() => {
                      setAPIDiscoveryTargetId('')
                      setAPIDiscoveryAuthorized(false)
                      setAPIDiscoveryError('')
                      setAPIDiscoveryDialogOpen(true)
                    }}>
                      <FontAwesomeIcon icon={faMagnifyingGlass} aria-hidden="true" />Discover API routes
                    </button>
                    <button className="login-button web-action" type="button" disabled={webTargets.length === 0} title={webTargets.length ? 'Add API endpoint' : 'Add a target before registering an API endpoint'} onClick={() => openAPIEndpointForm()}>
                      <FontAwesomeIcon icon={faPlus} aria-hidden="true" />Add API endpoint
                    </button>
                    <button className="login-button web-action" type="button" disabled={webTargets.length === 0} title="Import API routes from an OpenAPI JSON file. This does not send requests." onClick={() => {
                      setOpenAPIImportTargetId(webTargets[0]?.id || '')
                      setOpenAPIImportFile(null)
                      setOpenAPIImportError('')
                      setOpenAPIImportOpen(true)
                    }}><FontAwesomeIcon icon={faFileLines} aria-hidden="true" />Import OpenAPI JSON</button>
                  </>
                )}
                {webSecurityTab === 'targets' && <button className="login-button web-action" type="button" onClick={() => {
                  setWebTargetError('')
                  setWebTargetNotice('')
                  setEditingWebTargetId('')
                  setWebTargetForm({ target_type: 'WEBSITE', base_url: '', authentication_required: false, asset_id: eligibleWebAssets[0]?.id || '', is_active: true })
                  setWebTargetFormOpen(true)
                }}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Add website</button>}
              </div>
            </div>
            {webTargetNotice && <p className="web-target-notice" role="status">{webTargetNotice}</p>}
            {!webTargetNotice && !webTargetError && webAssessments.filter((item) => item.id === trackedWebAssessmentId).map((item) => (
              <p key={item.id} className={item.status === 'FAILED' ? 'web-target-error' : 'web-target-notice'} role="status">
                {item.status === 'FAILED'
                  ? `Assessment failed: ${item.configuration?.error || 'No finished report was received.'}`
                  : item.status === 'COMPLETED'
                    ? `Assessment completed. ${item.configuration?.findings_created ?? 0} finding(s) recorded.`
                    : `Assessment ${formatStatus(item.status).toLowerCase()}.`}
              </p>
            ))}
            {webTargetError && !webTargetFormOpen && <p className="web-target-error" role="alert">{webTargetError}</p>}
            <div className="web-tabs" role="tablist" aria-label="Web and API security sections">
              <button id="web-targets-tab" type="button" role="tab" aria-selected={webSecurityTab === 'targets'} className={webSecurityTab === 'targets' ? 'web-tab active' : 'web-tab'} onClick={() => setWebSecurityTab('targets')}><FontAwesomeIcon icon={faGlobe} aria-hidden="true" />Websites &amp; APIs <span>{webTargets.length}</span></button>
              <button id="api-endpoints-tab" type="button" role="tab" aria-selected={webSecurityTab === 'endpoints'} className={webSecurityTab === 'endpoints' ? 'web-tab active' : 'web-tab'} onClick={() => setWebSecurityTab('endpoints')}><FontAwesomeIcon icon={faCode} aria-hidden="true" />API endpoints <span>{apiEndpoints.length}</span></button>
              <button id="web-assessments-tab" type="button" role="tab" aria-selected={webSecurityTab === 'assessments'} className={webSecurityTab === 'assessments' ? 'web-tab active' : 'web-tab'} onClick={() => setWebSecurityTab('assessments')}><FontAwesomeIcon icon={faClipboardCheck} aria-hidden="true" />Assessments <span>{webAssessments.length}</span></button>
            </div>
            {webSecurityTab === 'targets' && (
              <section className="panel animated-tab-panel web-tab-panel web-targets-panel" role="tabpanel" aria-labelledby="web-targets-tab">
                <AppDataTable
                  value={webTargets}
                  searchText={(target) => `${target.base_url} ${target.target_type} ${assets.find((asset) => asset.id === target.asset)?.name || ''}`}
                  searchPlaceholder="Search websites and APIs"
                  emptyMessage="No websites or APIs have been registered."
                  columns={[
                    { header: 'Website / API', body: (target) => <span className="web-table-primary" title={target.base_url}>{target.base_url}</span> },
                    { header: 'Asset', body: (target) => assets.find((asset) => asset.id === target.asset)?.name || 'Unknown asset' },
                    { header: 'Status', body: (target) => <span className={`web-status-pill ${target.is_active ? 'is-active' : 'is-paused'}`}>{target.is_active ? 'Active' : 'Paused'}</span> },
                    { header: 'Actions', align: 'center', width: 30, body: (target) => {
                      const running = webAssessments.some((assessment) => assessment.target === target.id && (assessment.status === 'QUEUED' || assessment.status === 'RUNNING'))
                      const runningZap = webAssessments.find((assessment) => assessment.target === target.id && (assessment.status === 'QUEUED' || assessment.status === 'RUNNING') && (assessment.configuration?.scanner !== 'API_ENDPOINT_CHECK' || assessment.configuration?.homepage_method))
                      const showPause = target.is_active && Boolean(runningZap)
                      const runLabel = showPause ? 'Pause target and stop this assessment' : target.is_active ? 'Run 47-rule safe review' : 'Resume assessments for this target'
                      return <div className="web-table-actions">
                        <button className="table-action table-icon-action" type="button" aria-label="View target vulnerabilities" title="View vulnerabilities for this target" onClick={() => navigate(`/vulnerabilities?target=${encodeURIComponent(target.base_url)}`)}><FontAwesomeIcon icon={faEye} aria-hidden="true" /></button>
                        <button className="table-action table-icon-action" type="button" aria-label="View public website information" title={target.is_active ? 'Fetch passive TLS, headers, and visible legal links for the registered homepage' : 'Resume this target to fetch public information'} disabled={!target.is_active} onClick={() => void openPublicInfo(target)}><FontAwesomeIcon icon={faCircleInfo} aria-hidden="true" /></button>
                        <button className="table-action table-icon-action" type="button" aria-label="Check homepage" title={`Check homepage with ${homepageCheckMethod}`} disabled={!target.is_active || running || webAssessmentSaving === target.id} onClick={() => void createAndExecuteWebAssessment(target.id, undefined, true)}><FontAwesomeIcon icon={faClipboardCheck} aria-hidden="true" /></button>
                        <button className="table-action scan-action table-icon-action" type="button" aria-label={runLabel} title={runLabel} disabled={!showPause && (running || webAssessmentSaving === target.id)} onClick={() => showPause || !target.is_active ? void toggleWebTargetPause(target, runningZap?.id) : void createAndExecuteWebAssessment(target.id)}>{showPause ? <i className="pi pi-pause" aria-hidden="true" /> : <FontAwesomeIcon icon={faPlay} aria-hidden="true" />}</button>
                        {runningZap && <button className="table-action danger-action table-icon-action" type="button" aria-label="Stop scanning" title="Stop the running assessment" onClick={() => void stopWebAssessment(runningZap.id)}><FontAwesomeIcon icon={faStop} aria-hidden="true" /></button>}
                        <button className="table-action table-icon-action" type="button" aria-label="Edit target" disabled={running} title={running ? 'Cannot edit a target while its assessment is running' : 'Edit target'} onClick={() => openWebTargetEdit(target)}><FontAwesomeIcon icon={faPenToSquare} aria-hidden="true" /></button>
                        <button className="table-action danger-action table-icon-action" type="button" aria-label="Remove target" disabled={running} title={running ? 'Cannot remove a target while its assessment is running' : 'Remove target'} onClick={() => deleteWebTarget(target)}><FontAwesomeIcon icon={faTrashCan} aria-hidden="true" /></button>
                      </div>
                    } },
                  ]}
                />
              </section>
            )}
            {webSecurityTab === 'endpoints' && (
              <section className="panel animated-tab-panel web-tab-panel web-targets-panel" role="tabpanel" aria-labelledby="api-endpoints-tab">
                <AppDataTable
                  value={apiEndpoints}
                  searchText={(endpoint) => `${endpoint.method} ${endpoint.path} ${endpoint.description} ${webTargets.find((target) => target.id === endpoint.target)?.base_url || ''}`}
                  searchPlaceholder="Search API endpoints"
                  emptyMessage="No API endpoints have been discovered."
                  columns={[
                    { header: 'Endpoint', body: (endpoint) => <span className="web-table-primary" title={`${endpoint.method} ${endpoint.path}`}>{endpoint.method === 'UNKNOWN' ? 'Unknown' : endpoint.method} {endpoint.path}</span> },
                    { header: 'Target', body: (endpoint) => webTargets.find((target) => target.id === endpoint.target)?.base_url || 'Target unavailable' },
                    { header: 'Status', body: (endpoint) => {
                      const isUnverified = endpoint.description.startsWith('Discovery candidate;')
                      return <span className={`web-status-pill ${isUnverified ? 'is-unverified' : endpoint.requires_authentication ? 'is-protected' : 'is-public'}`}>{isUnverified ? 'Unverified' : endpoint.requires_authentication ? 'Auth required' : 'Public'}</span>
                    } },
                    { header: 'Actions', align: 'center', width: 30, body: (endpoint) => {
                      const target = webTargets.find((item) => item.id === endpoint.target)
                      const running = target ? webAssessments.some((assessment) => assessment.target === target.id && (assessment.status === 'QUEUED' || assessment.status === 'RUNNING')) : false
                      const runningCheck = webAssessments.find((assessment) => assessment.target === endpoint.target
                        && (assessment.status === 'QUEUED' || assessment.status === 'RUNNING')
                        && assessment.configuration?.scanner === 'API_ENDPOINT_CHECK'
                        && assessment.configuration.api_endpoint === endpoint.id)
                      const showPause = Boolean(target?.is_active && runningCheck)
                      const runLabel = showPause ? 'Pause target and cancel this API check' : target?.is_active ? 'Check API endpoint' : 'Resume checks for this target'
                      return <div className="web-table-actions">
                        <button className="table-action table-icon-action" type="button" aria-label="View public API information" title={target?.is_active ? 'Send OPTIONS to this registered API path for passive public metadata' : 'Resume the parent target to fetch public information'} disabled={!target?.is_active} onClick={() => {
                          if (target) void openPublicInfo(target, endpoint)
                        }}><FontAwesomeIcon icon={faCircleInfo} aria-hidden="true" /></button>
                        <button className="table-action scan-action table-icon-action" type="button" aria-label={runLabel} title={target ? runLabel : 'The parent target is unavailable'} disabled={!target || (!showPause && (running || webAssessmentSaving === target.id))} onClick={() => {
                          if (!target) return
                          if (showPause || !target.is_active) void toggleWebTargetPause(target, runningCheck?.id)
                          else void createAndExecuteWebAssessment(target.id, endpoint.id)
                        }}>{showPause ? <i className="pi pi-pause" aria-hidden="true" /> : <FontAwesomeIcon icon={faPlay} aria-hidden="true" />}</button>
                        <button className="table-action table-icon-action" type="button" aria-label="Edit API endpoint" title="Edit API endpoint" onClick={() => openAPIEndpointForm(endpoint)}><FontAwesomeIcon icon={faPenToSquare} aria-hidden="true" /></button>
                        {runningCheck && <button className="table-action danger-action table-icon-action" type="button" aria-label="Stop API check" title="Cancel this API check and discard its result" onClick={() => void stopWebAssessment(runningCheck.id)}><FontAwesomeIcon icon={faStop} aria-hidden="true" /></button>}
                        <button className="table-action danger-action table-icon-action" type="button" aria-label="Remove API endpoint" title="Remove API endpoint" onClick={() => deleteAPIEndpoint(endpoint)}><FontAwesomeIcon icon={faTrashCan} aria-hidden="true" /></button>
                      </div>
                    } },
                  ]}
                />
              </section>
            )}
            {webSecurityTab === 'assessments' && (
              <section className="panel animated-tab-panel web-tab-panel web-assessment-panel" role="tabpanel" aria-labelledby="web-assessments-tab">
                <AppDataTable
                  value={[...webAssessments].sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at))}
                  searchText={(assessment) => `${webTargets.find((target) => target.id === assessment.target)?.base_url || ''} ${assessment.configuration?.endpoint_url || ''} ${assessment.status} ${assessment.id} ${assessment.configuration?.error || ''} ${assessment.configuration?.observations?.join(' ') || ''}`}
                  searchPlaceholder="Search assessments"
                  emptyMessage="No web assessments have been queued."
                  columns={[
                    { header: 'Target / endpoint', body: (assessment) => {
                      const endpointURL = assessment.configuration?.endpoint_url
                      const targetURL = webTargets.find((target) => target.id === assessment.target)?.base_url
                      return <span className="web-table-primary" title={endpointURL || targetURL || 'Target unavailable'}>{endpointURL || targetURL || 'Target unavailable'}</span>
                    } },
                    { header: 'Check', body: (assessment) => assessment.configuration?.scanner === 'PASSIVE_SECURITY_REVIEW'
                      ? 'Passive security review'
                      : assessment.configuration?.scanner === 'SOURCE_SECURITY_REVIEW'
                      ? 'Source security review'
                      : assessment.configuration?.scanner === 'OFFLINE_HTML_REVIEW'
                      ? 'Offline HTML review'
                      : assessment.configuration?.scanner === 'ZAP_REPORT_IMPORT'
                      ? 'Imported ZAP report'
                      : assessment.configuration?.scanner === 'SAFE_WEB_CHECK'
                      ? '47-rule safe page review'
                      : assessment.configuration?.homepage_method
                      ? `Homepage · ${assessment.configuration.tested_method || assessment.configuration.homepage_method} · HTTP ${assessment.configuration.http_status ?? '—'}`
                      : assessment.configuration?.scanner === 'API_ENDPOINT_CHECK'
                      ? `${assessment.configuration.tested_method || assessment.configuration.requested_method || 'API'} · HTTP ${assessment.configuration.http_status ?? '—'}`
                      : 'ZAP web assessment' },
                    { header: 'Observations', body: (assessment) => {
                      const count = assessment.configuration?.observations?.length || 0
                      if (assessment.configuration?.scanner === 'SAFE_WEB_CHECK') {
                        const ruleResults = Object.values(assessment.configuration.coverage?.rule_results || {})
                        const evaluated = ruleResults.filter((result) => result.status === 'Finding recorded' || result.status === 'Passed').length
                        const notTested = ruleResults.filter((result) => result.status === 'Not tested').length
                        return ruleResults.length
                          ? `${evaluated}/47 evaluated · ${notTested} not tested · ${count} note(s)`
                          : `${assessment.status === 'FAILED' ? '0/47 evaluated · no results saved' : '0/47 evaluated · no results yet'} · ${count} note(s)`
                      }
                      return count ? `${count} note(s)` : assessment.configuration?.scanner === 'API_ENDPOINT_CHECK' ? 'None' : '—'
                    } },
                    { header: 'Date', body: (assessment) => new Date(assessment.created_at).toLocaleString() },
                    { header: 'Findings', body: (assessment) => typeof assessment.configuration?.findings_created === 'number' ? assessment.configuration.findings_created : assessment.status === 'COMPLETED' ? 0 : '—' },
                    { header: 'Status', body: (assessment) => (
                      <div className="web-assessment-status">
                        <span className={`web-status-pill assessment-${assessment.status.toLowerCase()}`}>{formatStatus(assessment.status)}</span>
                      {(assessment.status === 'QUEUED' || assessment.status === 'RUNNING') && assessment.configuration?.progress?.message && (
                        <small className="assessment-progress" title={assessment.configuration.progress.message}>{assessment.configuration.progress.message}</small>
                      )}
                      {assessment.status === 'FAILED' && assessment.configuration?.error && (
                        <small className="assessment-error" title={assessment.configuration.error}>{assessment.configuration.error.split('\n')[0].slice(0, 120)}</small>
                        )}
                      </div>
                    ) },
                    { header: 'Details', align: 'center', width: 8, body: (assessment) => (
                      <button className="table-action table-icon-action" type="button" aria-label="View assessment details" title="View assessment details" onClick={() => openWebAssessmentDetail(assessment)}>
                        <FontAwesomeIcon icon={faEye} aria-hidden="true" />
                      </button>
                    ) },
                  ]}
                />
              </section>
            )}
            <AnimatedPopup>
            {reportImportOpen && (
              <div className="master-dialog-backdrop" role="presentation" onMouseDown={(event) => {
                if (event.target === event.currentTarget && !reportImportBusy) setReportImportOpen(false)
              }}>
                <section className="agent-enroll-dialog" role="dialog" aria-modal="true" aria-labelledby="assessment-import-title">
                  <div className="asset-drawer-header">
                    <h2 id="assessment-import-title">{reportImportOpen === 'html' ? 'Review HTML pages' : 'Import assessment report'}</h2>
                    <button className="modal-close" type="button" disabled={reportImportBusy} onClick={() => setReportImportOpen(false)}>Close</button>
                  </div>
                  <form className="agent-enroll-form" onSubmit={importAssessmentReport}>
                    <label>Website<select name="target" value={reportImportTargetId} onChange={(event) => setReportImportTargetId(event.target.value)} required>
                      <option value="">Select a website</option>
                      {webTargets.map((target) => <option key={target.id} value={target.id}>{target.base_url}</option>)}
                    </select></label>
                    <label>Audit<select key={reportImportTargetId} name="audit" defaultValue="" required>
                      <option value="">Select an audit</option>
                      {audits.filter((audit) => audit.scope_items?.some((scope) => scope.included && scope.asset === webTargets.find((target) => target.id === reportImportTargetId)?.asset))
                        .map((audit) => <option key={audit.id} value={audit.id}>{audit.name}</option>)}
                    </select></label>
                    {reportImportOpen === 'html' ? <>
                      <label>Saved HTML pages<input name="pages" type="file" accept=".html,.htm,text/html" multiple required /></label>
                      <p>Select up to 20 UTF-8 HTML files, 1 MB each and 5 MB total. Sarmat reads the files locally on its server.</p>
                    </> : <>
                      <label>ZAP Traditional XML report<input name="report" type="file" accept=".xml,application/xml,text/xml" required /></label>
                      <p>Use a UTF-8 report for this website, up to 5 MB.</p>
                    </>}
                    {reportImportError && <p className="web-target-error" role="alert">{reportImportError}</p>}
                    <button className="login-button" type="submit" disabled={reportImportBusy}>{reportImportBusy ? 'Processing…' : reportImportOpen === 'html' ? 'Review pages' : 'Import report'}</button>
                  </form>
                </section>
              </div>
            )}
            </AnimatedPopup>
            <AnimatedPopup>
            {publicInfoTarget && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => {
                if (event.target === event.currentTarget) closePublicInfo()
              }}>
                <section className="asset-drawer target-form-dialog public-info-dialog" role="dialog" aria-modal="true" aria-labelledby="public-info-title" aria-busy={publicInfoLoading}>
                  <div className="asset-drawer-header">
                    <h2 id="public-info-title">{publicInfoEndpoint ? 'API endpoint information' : publicInfoSubdomain ? 'Subdomain information' : 'Website information'}</h2>
                    <button type="button" className="modal-close" aria-label="Close dialog" onClick={closePublicInfo}>Close</button>
                  </div>
                  <p className="subdomain-dialog-summary">
                    Passive public information only. No login, exploit payloads, crawl, or state-changing API method is used.
                    {publicInfoEndpoint ? ' The endpoint is checked with OPTIONS only.' : ' The homepage request follows up to five in-domain redirects to inspect the final response.'}
                    {' '}Subdomain suggestions use crt.sh Certificate Transparency records (the domain name is sent to that public service). Listed hosts are not contacted unless you click one to view details.
                  </p>
                  {publicInfoLoading && <p className="public-info-state" role="status">Fetching public information…</p>}
                  {publicInfoError && <p className="web-target-error" role="alert">{publicInfoError}</p>}
                  {publicInfoData && (
                    <>
                      <dl className="public-info-properties">
                        <div><dt>{publicInfoSubdomain ? 'Subdomain checked' : 'Registered target'}</dt><dd>{publicInfoData.target_url}</dd></div>
                        {publicInfoData.subdomain_lookup && <div><dt>Exposure label</dt><dd>{publicInfoData.subdomain_lookup.source === 'certificate_transparency' ? 'CT-listed · unverified' : 'In tenant inventory · reachability checked now'}<span>{publicInfoData.subdomain_lookup.scope_note}</span></dd></div>}
                        <div><dt>Request</dt><dd>{publicInfoData.request_method} {publicInfoData.request_url}</dd></div>
                        {publicInfoData.final_url !== publicInfoData.request_url && <div><dt>Final page</dt><dd>{publicInfoData.final_url}</dd></div>}
                        <div><dt>HTTP response</dt><dd>{publicInfoData.http_status} {publicInfoData.http_reason}</dd></div>
                        <div><dt>Content type</dt><dd>{publicInfoData.content_type || 'Not provided'}</dd></div>
                        {publicInfoData.redirect_location && <div><dt>Redirect</dt><dd>{publicInfoData.redirect_location} <span>{publicInfoData.redirect_chain[publicInfoData.redirect_chain.length - 1]?.followed ? '(followed)' : '(not followed)'}</span></dd></div>}
                        <div><dt>TLS certificate</dt><dd>{publicInfoData.tls
                          ? publicInfoData.tls.verified
                            ? `Verified · expires ${publicInfoData.tls.valid_until || 'date unavailable'}${publicInfoData.tls.days_until_expiry === undefined ? '' : ` · ${publicInfoData.tls.days_until_expiry} day(s) remaining`}`
                            : publicInfoData.tls.error || 'Certificate could not be verified'
                          : 'Not applicable; this target uses HTTP'}</dd></div>
                        {publicInfoData.tls?.issuer && <div><dt>Certificate issuer</dt><dd>{publicInfoData.tls.issuer}</dd></div>}
                        {publicInfoData.tls?.subject && <div><dt>Certificate subject</dt><dd>{publicInfoData.tls.subject}</dd></div>}
                        <div><dt>Public DNS answers</dt><dd>{publicInfoData.dns_addresses.length ? publicInfoData.dns_addresses.join(', ') : 'Not available'}</dd></div>
                        {publicInfoData.authentication_required && <div><dt>Authentication</dt><dd>Marked as required; this request sent no credentials.</dd></div>}
                        {publicInfoData.page && <>
                          <div><dt>Page title</dt><dd>{publicInfoData.page.title || 'Not provided'}</dd></div>
                          <div><dt>Generator</dt><dd>{publicInfoData.page.generator || 'Not disclosed'}</dd></div>
                          <div><dt>Page language</dt><dd>{publicInfoData.page.language || 'Not declared'}</dd></div>
                          <div><dt>Description</dt><dd>{publicInfoData.page.description || 'Not provided'}</dd></div>
                          <div><dt>Canonical URL</dt><dd>{publicInfoData.page.canonical_url || 'Not provided'}</dd></div>
                          {publicInfoData.page.keywords && <div><dt>Page keywords</dt><dd>{publicInfoData.page.keywords}</dd></div>}
                          {publicInfoData.page.robots && <div><dt>Robots directive</dt><dd>{publicInfoData.page.robots}</dd></div>}
                          {publicInfoData.page.viewport && <div><dt>Viewport</dt><dd>{publicInfoData.page.viewport}</dd></div>}
                          <div><dt>HTML indicators</dt><dd>{publicInfoData.page.form_count} form(s), {publicInfoData.page.script_count} script(s), {publicInfoData.page.stylesheet_count} stylesheet(s){publicInfoData.page.html_truncated ? ' · HTML parsing was limited' : ''}</dd></div>
                        </>}
                        <div><dt>Checked at</dt><dd>{new Date(publicInfoData.checked_at).toLocaleString()}</dd></div>
                      </dl>
                      <section className="public-info-section">
                        <h3>Redirects</h3>
                        {publicInfoData.redirect_chain.length
                          ? <ul>{publicInfoData.redirect_chain.map((redirect, index) => <li key={`${redirect.source_url}-${index}`}>
                              HTTP {redirect.status}: {redirect.source_url} → {redirect.destination_url}
                              <span>{redirect.followed ? 'Followed' : 'Not followed'}</span>
                            </li>)}</ul>
                          : <p>No redirects detected.</p>}
                      </section>
                      <section className="public-info-section">
                        <h3>Technology and language clues</h3>
                        {publicInfoData.page?.language_hints.length
                          ? <ul>{publicInfoData.page.language_hints.map((hint) => <li key={hint.name}>{hint.name}: {hint.evidence}<span>{hint.confidence} confidence</span></li>)}</ul>
                          : <p>No page-language or programming-language clue was exposed.</p>}
                        {publicInfoData.page?.technology_hints.length
                          ? <ul>{publicInfoData.page.technology_hints.map((hint) => <li key={hint.name}>{hint.name}: {hint.evidence}<span>{hint.confidence} confidence; inferred from public headers/markup only</span></li>)}</ul>
                          : <p>No recognizable framework/CMS marker was found in the returned HTML or headers.</p>}
                        {publicInfoData.page?.external_resource_hosts.length
                          ? <p>Script/stylesheet references include {publicInfoData.page.external_resource_host_count} external host(s): {publicInfoData.page.external_resource_hosts.join(', ')}{publicInfoData.page.external_resource_host_count > publicInfoData.page.external_resource_hosts.length ? ' (first 20 listed)' : ''}. These resources were not fetched.</p>
                          : <p>No external script/stylesheet hosts were detected in the returned HTML.</p>}
                        <p>Server-side source language cannot be confirmed unless the server discloses a hint. Linked scripts and stylesheets were counted but not downloaded.</p>
                      </section>
                      <section className="public-info-section">
                        <h3>Subdomains</h3>
                        {publicInfoData.subdomains
                          ? <>
                              <p><strong>{publicInfoData.subdomains.registered_count}</strong> unique subdomain(s) are already represented in this tenant’s asset/target inventory for {publicInfoData.subdomains.domain}.</p>
                              {publicInfoData.subdomains.registered_hostnames.length > 0 && <ul className="public-subdomain-list">{publicInfoData.subdomains.registered_hostnames.map((hostname) => <li key={hostname}>
                                <button className="public-subdomain-link" type="button" disabled={publicSubdomainInfoLoading} onClick={() => void openPublicSubdomainInfo(publicInfoTarget, hostname)}>{hostname}</button>
                                <span className="public-subdomain-tag">Registered</span>
                              </li>)}</ul>}
                              {publicInfoData.subdomains.registered_truncated && <p>Only the first 50 registered hostnames are listed.</p>}
                              <p>
                                {publicInfoData.subdomains.certificate_transparency.count === null
                                  ? publicInfoLoading
                                    ? 'Fetching passive Certificate Transparency suggestions…'
                                    : 'Certificate Transparency count is not available.'
                                  : `${publicInfoData.subdomains.certificate_transparency.count} name(s) were found in passive Certificate Transparency records.`}
                                {publicInfoData.subdomains.certificate_transparency.cached ? ' Cached result.' : ''}
                              </p>
                              {publicInfoData.subdomains.certificate_transparency.last_checked_at && <p>CT data checked at {new Date(publicInfoData.subdomains.certificate_transparency.last_checked_at).toLocaleString()}.</p>}
                              {publicInfoData.subdomains.certificate_transparency.hostnames.length > 0 && <ul className="public-subdomain-list">{publicInfoData.subdomains.certificate_transparency.hostnames.map((hostname) => {
                                const isRegistered = publicInfoData.subdomains?.registered_hostnames.includes(hostname) ?? false
                                return <li key={hostname}>
                                  <button className="public-subdomain-link" type="button" disabled={publicSubdomainInfoLoading} onClick={() => void openPublicSubdomainInfo(publicInfoTarget, hostname)}>{hostname}</button>
                                  <span className="public-subdomain-tag">{isRegistered ? 'Registered + CT-listed' : 'CT-listed · unverified'}</span>
                                </li>
                              })}</ul>}
                              {publicInfoData.subdomains.certificate_transparency.truncated && <p>The passive result was truncated; the count may be incomplete.</p>}
                              {publicInfoData.subdomains.certificate_transparency.error && <p role="alert">{publicInfoData.subdomains.certificate_transparency.error}</p>}
                              <p>{publicInfoData.subdomains.certificate_transparency.note}</p>
                            </>
                          : <p>Subdomain counts are unavailable for this target (for example, if it is registered by IP address).</p>}
                      </section>
                      <section className="public-info-section">
                        <h3>Observed security indicator coverage</h3>
                        <p><strong>{publicInfoData.security_indicators.present_count} of {publicInfoData.security_indicators.evaluated_count} applicable indicators present{publicInfoData.security_indicators.percentage_present === null ? '' : ` (${publicInfoData.security_indicators.percentage_present}%)`}.</strong></p>
                        <p>{publicInfoData.security_indicators.disclaimer}</p>
                        <ul>{publicInfoData.security_indicators.checks.map((check) => <li key={check.name}>{check.name}: {check.status} — {check.evidence}</li>)}</ul>
                      </section>
                      <section className="public-info-section">
                        <h3>Response headers</h3>
                        {Object.keys(publicInfoData.headers).length
                          ? <dl className="public-info-properties">{Object.entries(publicInfoData.headers).map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl>
                          : <p>No selected security or metadata headers were provided.</p>}
                      </section>
                      <section className="public-info-section">
                        <h3>Cookie attributes</h3>
                        {publicInfoData.cookies.length
                          ? <ul>{publicInfoData.cookies.map((cookie, index) => <li key={index}>Cookie #{index + 1}: Secure {cookie.secure ? 'yes' : 'no'} · HttpOnly {cookie.http_only ? 'yes' : 'no'} · SameSite {cookie.same_site || 'not set'}</li>)}</ul>
                          : <p>No Set-Cookie headers were received. Cookie values are never displayed.</p>}
                      </section>
                      <section className="public-info-section">
                        <h3>License and legal links</h3>
                        <p>{publicInfoData.license_note}</p>
                        {publicInfoData.license_links.length > 0 && <ul>{publicInfoData.license_links.map((link, index) => <li key={`${link.url}-${index}`}>
                          <a href={link.url} target="_blank" rel="noopener noreferrer">{link.label || link.url}</a>
                          <span>{link.same_origin ? 'Same site' : 'External link'} · detected only; terms were not verified</span>
                        </li>)}</ul>}
                      </section>
                      <section className="public-info-section">
                        <h3>Passive observations</h3>
                        <ul>{publicInfoData.observations.map((observation, index) => <li key={index}>{observation}</li>)}</ul>
                      </section>
                    </>
                  )}
                  {!publicInfoLoading && !publicInfoError && !publicInfoData && <p className="public-info-state" role="status">No information was returned.</p>}
                </section>
              </div>
            )}
            </AnimatedPopup>
            <AnimatedPopup>
            {publicSubdomainInfoHostname && (
              <div className="asset-drawer-backdrop crud-modal-backdrop subdomain-detail-backdrop" role="presentation" onMouseDown={(event) => {
                if (event.target === event.currentTarget) closePublicSubdomainInfo()
              }}>
                <section className="asset-drawer target-form-dialog public-info-dialog subdomain-detail-dialog" role="dialog" aria-modal="true" aria-labelledby="subdomain-detail-title" aria-busy={publicSubdomainInfoLoading}>
                  <div className="asset-drawer-header">
                    <h2 id="subdomain-detail-title">{publicSubdomainInfoHostname}</h2>
                    <button type="button" className="modal-close" aria-label="Close subdomain details" onClick={closePublicSubdomainInfo}>Close</button>
                  </div>
                  <p className="subdomain-dialog-summary">
                    This details panel is layered above the domain Info window. It makes one unauthenticated homepage GET for this selected, allow-listed hostname. It does not run vulnerability tests or exploit payloads.
                  </p>
                  {publicSubdomainInfoLoading && <p className="public-info-state" role="status">Fetching passive subdomain details; slow hosts may take longer to respond…</p>}
                  {publicSubdomainInfoError && <p className="web-target-error" role="alert">{publicSubdomainInfoError}</p>}
                  {publicSubdomainInfoData && (
                    <>
                      <dl className="public-info-properties">
                        <div><dt>Inventory label</dt><dd>{publicSubdomainInfoData.subdomain_lookup?.source === 'certificate_transparency' ? 'CT-listed · unverified' : 'Registered in this tenant inventory'}<span>{publicSubdomainInfoData.subdomain_lookup?.label || 'Candidate source could not be determined.'}</span></dd></div>
                        <div><dt>Request</dt><dd>{publicSubdomainInfoData.request_method} {publicSubdomainInfoData.request_url}</dd></div>
                        <div><dt>Final page</dt><dd>{publicSubdomainInfoData.final_url}</dd></div>
                        <div><dt>HTTP response</dt><dd>{publicSubdomainInfoData.http_status} {publicSubdomainInfoData.http_reason}</dd></div>
                        <div><dt>Content type</dt><dd>{publicSubdomainInfoData.content_type || 'Not provided'}</dd></div>
                        <div><dt>Public DNS answers</dt><dd>{publicSubdomainInfoData.dns_addresses.length ? publicSubdomainInfoData.dns_addresses.join(', ') : 'Not available'}</dd></div>
                        <div><dt>TLS certificate</dt><dd>{publicSubdomainInfoData.tls
                          ? publicSubdomainInfoData.tls.verified
                            ? `Verified · expires ${publicSubdomainInfoData.tls.valid_until || 'date unavailable'}${publicSubdomainInfoData.tls.days_until_expiry === undefined ? '' : ` · ${publicSubdomainInfoData.tls.days_until_expiry} day(s) remaining`}`
                            : publicSubdomainInfoData.tls.error || 'Could not be verified'
                          : 'HTTPS/TLS not used'}</dd></div>
                        {publicSubdomainInfoData.tls?.issuer && <div><dt>Certificate issuer</dt><dd>{publicSubdomainInfoData.tls.issuer}</dd></div>}
                        {publicSubdomainInfoData.page && <>
                          <div><dt>Page title</dt><dd>{publicSubdomainInfoData.page.title || 'Not provided'}</dd></div>
                          <div><dt>Declared language</dt><dd>{publicSubdomainInfoData.page.language || 'Not declared'}</dd></div>
                          <div><dt>Generator</dt><dd>{publicSubdomainInfoData.page.generator || 'Not disclosed'}</dd></div>
                        </>}
                        <div><dt>Checked at</dt><dd>{new Date(publicSubdomainInfoData.checked_at).toLocaleString()}</dd></div>
                      </dl>
                      <section className="public-info-section">
                        <h3>Passive security indicators</h3>
                        <p>{publicSubdomainInfoData.security_indicators.present_count} of {publicSubdomainInfoData.security_indicators.evaluated_count} applicable indicators present{publicSubdomainInfoData.security_indicators.percentage_present === null ? '' : ` (${publicSubdomainInfoData.security_indicators.percentage_present}%)`}.</p>
                        <p>{publicSubdomainInfoData.security_indicators.disclaimer}</p>
                        <ul>{publicSubdomainInfoData.security_indicators.checks.map((check) => <li key={check.name}>{check.name}: {check.status} — {check.evidence}</li>)}</ul>
                      </section>
                      <section className="public-info-section">
                        <h3>Technology clues</h3>
                        {publicSubdomainInfoData.page?.technology_hints.length
                          ? <ul>{publicSubdomainInfoData.page.technology_hints.map((hint) => <li key={hint.name}>{hint.name}: {hint.evidence}<span>{hint.confidence} confidence; inferred from public metadata only</span></li>)}</ul>
                          : <p>No recognizable framework/CMS marker was disclosed.</p>}
                        {publicSubdomainInfoData.page?.language_hints.length
                          ? <ul>{publicSubdomainInfoData.page.language_hints.map((hint) => <li key={hint.name}>{hint.name}: {hint.evidence}<span>{hint.confidence} confidence</span></li>)}</ul>
                          : <p>No language clue was disclosed.</p>}
                      </section>
                      <section className="public-info-section">
                        <h3>Response headers</h3>
                        {Object.keys(publicSubdomainInfoData.headers).length
                          ? <dl className="public-info-properties">{Object.entries(publicSubdomainInfoData.headers).map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl>
                          : <p>No selected response headers were provided.</p>}
                      </section>
                      <section className="public-info-section">
                        <h3>Observations</h3>
                        <ul>{publicSubdomainInfoData.observations.map((observation, index) => <li key={index}>{observation}</li>)}</ul>
                      </section>
                    </>
                  )}
                  {!publicSubdomainInfoLoading && !publicSubdomainInfoError && !publicSubdomainInfoData && <p className="public-info-state" role="status">No details returned.</p>}
                </section>
              </div>
            )}
            </AnimatedPopup>
            <AnimatedPopup>
            {webTargetFormOpen && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) { setWebTargetFormOpen(false); setEditingWebTargetId('') } }}>
                <form className="asset-drawer target-form-dialog" role="dialog" aria-modal="true" aria-labelledby="web-target-form-title" onSubmit={createWebTarget} aria-busy={webTargetSaving}>
                  <div className="asset-drawer-header"><h2 id="web-target-form-title">{editingWebTargetId ? 'Edit target' : 'Add website'}</h2><button type="button" className="modal-close" aria-label="Close dialog" onClick={() => { setWebTargetFormOpen(false); setEditingWebTargetId('') }}>Close</button></div>
                  <label>Base URL<input type="url" value={webTargetForm.base_url} onChange={(event) => setWebTargetForm({ ...webTargetForm, base_url: event.target.value })} placeholder="https://example.com" required /></label>
                  {eligibleWebAssets.length > 0 ? (
                    <label>Associated asset
                      <AppSelect value={webTargetForm.asset_id || eligibleWebAssets[0].id} onChange={(event) => setWebTargetForm({ ...webTargetForm, asset_id: event.target.value })} required>
                        {eligibleWebAssets.map((asset) => <option key={asset.id} value={asset.id}>{asset.name}{asset.hostname ? ` · ${asset.hostname}` : ''}</option>)}
                      </AppSelect>
                    </label>
                  ) : (
                    <div className="web-target-no-assets" role="status">
                      <p>Add an asset before registering a target. The target must be linked to an asset so findings can be tracked.</p>
                      <button className="help-button" type="button" onClick={() => { setWebTargetFormOpen(false); navigate('/assets') }}>Go to Assets</button>
                    </div>
                  )}
                  <div className="target-toggle-row">
                    <label className="checkbox-label"><input type="checkbox" checked={webTargetForm.authentication_required} onChange={(event) => setWebTargetForm({ ...webTargetForm, authentication_required: event.target.checked })} />Authentication required</label>
                    <label className="checkbox-label"><input type="checkbox" checked={webTargetForm.is_active} onChange={(event) => setWebTargetForm({ ...webTargetForm, is_active: event.target.checked })} />Target active</label>
                  </div>
                  {webTargetError && <p className="web-target-error" role="alert">{webTargetError}</p>}
                  <button className="login-button" type="submit" disabled={webTargetSaving || eligibleWebAssets.length === 0}><FontAwesomeIcon icon={editingWebTargetId ? faPenToSquare : faPlus} aria-hidden="true" />{webTargetSaving ? 'Saving…' : editingWebTargetId ? 'Save changes' : `Add ${webTargetForm.target_type === 'WEBSITE' ? 'website' : 'API'} target`}</button>
                </form>
              </div>
            )}
            </AnimatedPopup>
            <AnimatedPopup>
            {apiEndpointFormOpen && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => {
                if (event.target === event.currentTarget) {
                  setAPIEndpointFormOpen(false)
                  setEditingAPIEndpointId('')
                }
              }}>
                <form className="asset-drawer target-form-dialog" role="dialog" aria-modal="true" aria-labelledby="api-endpoint-form-title" onSubmit={saveAPIEndpoint} aria-busy={apiEndpointSaving}>
                  <div className="asset-drawer-header">
                    <h2 id="api-endpoint-form-title">{editingAPIEndpointId ? 'Edit API endpoint' : 'Add API endpoint'}</h2>
                    <button type="button" className="modal-close" aria-label="Close dialog" onClick={() => { setAPIEndpointFormOpen(false); setEditingAPIEndpointId('') }}>Close</button>
                  </div>
                  <label>Target<AppSelect value={apiEndpointForm.target_id} onChange={(event) => setAPIEndpointForm({ ...apiEndpointForm, target_id: event.target.value })} required>
                    <option value="">Select a target</option>
                    {webTargets.map((target) => <option key={target.id} value={target.id}>{target.base_url}</option>)}
                  </AppSelect></label>
                  <label>HTTP method<AppSelect value={apiEndpointForm.method} onChange={(event) => setAPIEndpointForm({ ...apiEndpointForm, method: event.target.value })}>
                    {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD', 'UNKNOWN'].map((method) => <option key={method} value={method}>{method === 'UNKNOWN' ? 'Unknown (discovered)' : method}</option>)}
                  </AppSelect></label>
                  <label>Path<input value={apiEndpointForm.path} onChange={(event) => setAPIEndpointForm({ ...apiEndpointForm, path: event.target.value })} placeholder="/api/resource" required /></label>
                  <label>Description<textarea value={apiEndpointForm.description} onChange={(event) => setAPIEndpointForm({ ...apiEndpointForm, description: event.target.value })} /></label>
                  <label className="checkbox-label"><input type="checkbox" checked={apiEndpointForm.requires_authentication} onChange={(event) => setAPIEndpointForm({ ...apiEndpointForm, requires_authentication: event.target.checked })} />Authentication required</label>
                  {apiEndpointError && <p className="web-target-error" role="alert">{apiEndpointError}</p>}
                  <button className="login-button" type="submit" disabled={apiEndpointSaving || webTargets.length === 0}><FontAwesomeIcon icon={editingAPIEndpointId ? faCircleCheck : faPlus} aria-hidden="true" />{apiEndpointSaving ? 'Saving…' : editingAPIEndpointId ? 'Save changes' : 'Add API endpoint'}</button>
                </form>
              </div>
            )}
            </AnimatedPopup>
            <AnimatedPopup>
            {apiDiscoveryDialogOpen && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => {
                if (event.target === event.currentTarget && !apiDiscoveryBusy) setAPIDiscoveryDialogOpen(false)
              }}>
                <form className="asset-drawer target-form-dialog" role="dialog" aria-modal="true" aria-labelledby="api-discovery-title" onSubmit={discoverAPIEndpoints} aria-busy={apiDiscoveryBusy}>
                  <div className="asset-drawer-header">
                    <h2 id="api-discovery-title">Discover API routes</h2>
                    <button type="button" className="modal-close" aria-label="Close dialog" disabled={apiDiscoveryBusy} onClick={() => setAPIDiscoveryDialogOpen(false)}>Close</button>
                  </div>
                  <p className="subdomain-dialog-summary">Reads route links and code examples, up to 8 same-origin scripts and 4 linked OpenAPI/Swagger documents, then loads the public page once in an isolated browser (up to 100 requests) to observe same-origin fetch/XHR calls. Cross-origin requests are blocked. It does not log in or click; POST/PUT/PATCH/DELETE are recorded as candidates and blocked before sending. Discovered routes are never probed, and results may be incomplete.</p>
                  <label>Active target<AppSelect value={apiDiscoveryTargetId} onChange={(event) => setAPIDiscoveryTargetId(event.target.value)} required>
                    <option value="">Select a target</option>
                    {webTargets.filter((target) => target.is_active).map((target) => <option key={target.id} value={target.id}>{target.base_url}</option>)}
                  </AppSelect></label>
                  <label className="checkbox-label"><input type="checkbox" checked={apiDiscoveryAuthorized} onChange={(event) => setAPIDiscoveryAuthorized(event.target.checked)} required />I authorize one unauthenticated page load and inspection of this target's same-origin public assets and API references.</label>
                  <p className="subdomain-dialog-summary">The target must also be included in an in-progress audit scope. Hidden or authenticated routes may not be discoverable.</p>
                  {apiDiscoveryError && <p className="web-target-error" role="alert">{apiDiscoveryError}</p>}
                  <button className="login-button" type="submit" disabled={apiDiscoveryBusy || !apiDiscoveryTargetId || !apiDiscoveryAuthorized}>
                    {apiDiscoveryBusy ? 'Discovering…' : 'Discover candidates'}
                  </button>
                </form>
              </div>
            )}
            </AnimatedPopup>
            <AnimatedPopup>
            {openAPIImportOpen && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => {
                if (event.target === event.currentTarget) {
                  setOpenAPIImportOpen(false)
                  setOpenAPIImportFile(null)
                }
              }}>
                <form className="asset-drawer target-form-dialog" role="dialog" aria-modal="true" aria-labelledby="openapi-import-title" onSubmit={importOpenAPI} aria-busy={openAPIImportBusy}>
                  <div className="asset-drawer-header">
                    <h2 id="openapi-import-title">Import API routes</h2>
                    <button type="button" className="modal-close" aria-label="Close dialog" onClick={() => {
                      setOpenAPIImportOpen(false)
                      setOpenAPIImportFile(null)
                    }}>Close</button>
                  </div>
                  <p className="subdomain-dialog-summary">Imports documented routes from a local OpenAPI/Swagger JSON file. It does not contact or test any endpoint.</p>
                  <label>API target<AppSelect value={openAPIImportTargetId} onChange={(event) => setOpenAPIImportTargetId(event.target.value)} required>
                    <option value="">Select a target</option>
                    {webTargets.map((target) => <option key={target.id} value={target.id}>{target.base_url}</option>)}
                  </AppSelect></label>
                  <label>OpenAPI JSON file<input type="file" accept=".json,application/json" onChange={(event) => setOpenAPIImportFile(event.target.files?.[0] || null)} required /></label>
                  {openAPIImportError && <p className="web-target-error" role="alert">{openAPIImportError}</p>}
                  <button className="login-button" type="submit" disabled={openAPIImportBusy || !openAPIImportFile || !openAPIImportTargetId}>
                    {openAPIImportBusy ? 'Importing…' : 'Import routes'}
                  </button>
                </form>
              </div>
            )}
            </AnimatedPopup>
          </section>
        ) : activeModule === 'Risk Management' ? (
          <section className="risks-page">
            <div className="risks-toolbar">
              <button className="login-button risk-action" type="button" onClick={() => setRiskFormOpen(true)}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Register risk</button>
            </div>
            <div className="risk-summary">
              {riskLevels.map((level) => (
                <SummaryCard key={level.id} label={level.name} value={`${level.minimum_score}–${level.maximum_score}`} icon={severityCardIcon(level.name.toUpperCase())} tone={level.name.toUpperCase()} />
              ))}
              {riskLevels.length === 0 && ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((level) => <SummaryCard key={level} label={formatSeverity(level)} value="—" icon={severityCardIcon(level)} tone={level} />)}
            </div>
            <AppDataTable
              value={risks}
              searchText={(risk) => `${risk.name} ${risk.description} ${risk.status} ${risk.asset || ''} ${risk.finding || ''}`}
              searchPlaceholder="Search registered risks"
              emptyMessage="No risks match this view."
              columns={[
                { header: 'Risk', body: (risk) => <span className="web-table-primary" title={risk.name}>{risk.name}</span> },
                { header: 'Asset', body: (risk) => risk.asset ? risk.asset.slice(0, 8) : '-' },
                { header: 'Status', body: (risk) => <i className={`risk-status ${risk.status.toLowerCase()}`}>{risk.status.replaceAll('_', ' ').toLowerCase().replace(/\b\w/g, (letter) => letter.toUpperCase())}</i> },
                { header: 'Finding', body: (risk) => risk.finding ? risk.finding.slice(0, 8) : '-' },
              ]}
            />
            <AnimatedPopup>
            {riskFormOpen && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setRiskFormOpen(false) }}>
                <form className="asset-drawer" role="dialog" aria-modal="true" aria-labelledby="risk-form-title" onSubmit={createRisk}>
                  <div className="asset-drawer-header"><h2 id="risk-form-title">Register risk</h2><button type="button" className="modal-close" aria-label="Close dialog" onClick={() => setRiskFormOpen(false)}>Close</button></div>
                  <label>Risk name<input value={riskForm.name} onChange={(event) => setRiskForm({ ...riskForm, name: event.target.value })} required /></label>
                  <label>Related asset<AppSelect value={riskForm.asset} onChange={(event) => setRiskForm({ ...riskForm, asset: event.target.value })}><option value="">None</option>{assets.map((asset) => <option value={asset.id} key={asset.id}>{asset.name}</option>)}</AppSelect></label>
                  <label>Status<AppSelect value={riskForm.status} onChange={(event) => setRiskForm({ ...riskForm, status: event.target.value })}><option value="OPEN">Open</option><option value="TREATMENT">Treatment</option><option value="ACCEPTED">Accepted</option><option value="CLOSED">Closed</option></AppSelect></label>
                  <label>Description<textarea value={riskForm.description} onChange={(event) => setRiskForm({ ...riskForm, description: event.target.value })} /></label>
                  <button className="login-button" type="submit"><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Register risk</button>
                </form>
              </div>
            )}
            </AnimatedPopup>
          </section>
        ) : activeModule === 'AI Security' ? (
          <section className="ai-page">
            <div className="ai-toolbar">
              <button className="login-button ai-action" type="button" disabled={aiChatLoading} onClick={() => { setAIChatConversationId(''); setAIChatError(''); setAIChatInput('') }}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />New chat</button>
            </div>
            <div className="ai-grid">
              <article className="panel ai-panel ai-conversations">
                <div className="panel-heading"><div><p className="eyebrow">CHAT HISTORY</p><h2>Conversations</h2></div></div>
                <div className="ai-list">
                  {aiConversations.slice(0, 20).map((conversation) => (
                    <div className="ai-history-row" key={conversation.id}>
                      <b>{conversation.title || 'Untitled conversation'}</b>
                      <span className="ai-history-count" aria-label={`${conversation.messages.length} messages`}>{conversation.messages.length}</span>
                      <button className="ai-open-chat" type="button" title="Open chat" aria-label={`Open chat: ${conversation.title || 'Untitled conversation'}`} disabled={aiChatLoading} aria-pressed={aiChatConversationId === conversation.id} onClick={() => { setAIChatConversationId(conversation.id); setAIChatError(''); setAIChatInput('') }}><FontAwesomeIcon icon={faEye} aria-hidden="true" /></button>
                    </div>
                  ))}
                  {aiConversations.length === 0 && <p className="network-empty">No conversations yet.</p>}
                </div>
              </article>
              <article className="panel ai-panel ai-live-chat">
                <div className="panel-heading"><div><p className="eyebrow">LOCAL AI CHAT</p><h2>Ollama · configured local model</h2></div></div>
                <div className="ai-chat-messages">
                  {aiConversations.find((conversation) => conversation.id === aiChatConversationId)?.messages.map((message) => (
                    <p key={message.id} className={message.role === 'USER' ? 'ai-chat-user' : 'ai-chat-assistant'}><small>{message.role === 'USER' ? 'You' : 'Ollama'}</small>{message.content}</p>
                  ))}
                  {!aiChatConversationId && <p className="network-empty">Start a conversation with the local model.</p>}
                </div>
                {aiChatError && <p className="web-target-error" role="alert">{aiChatError}</p>}
                <form className="ai-chat-form" onSubmit={startAIChat}>
                  <input aria-label="Message for Ollama" value={aiChatInput} onChange={(event) => setAIChatInput(event.target.value)} placeholder="Ask about security findings…" disabled={aiChatLoading} />
                  <button className="ai-send" type="submit" aria-label="Send message" title="Send message" disabled={aiChatLoading || !aiChatInput.trim()}><FontAwesomeIcon icon={faPaperPlane} aria-hidden="true" /></button>
                </form>
                {aiChatLoading && <small className="ai-chat-status" role="status">Ollama is thinking…</small>}
              </article>
              <article className="panel ai-panel">
                <div className="panel-heading"><div><p className="eyebrow">ANALYSIS</p><h2>Finding analysis</h2></div></div>
                <form className="ai-analysis-form" onSubmit={runAIAnalysis}>
                  <label>Finding<AppSelect value={aiAnalysisFindingId} onChange={(event) => setAIAnalysisFindingId(event.target.value)} required>
                    <option value="">Select a finding</option>
                    {networkFindings.map((finding) => <option value={finding.id} key={finding.id}>{finding.title} · {finding.severity}</option>)}
                  </AppSelect></label>
                  <label>Local model<AppSelect value={aiAnalysisModelId} onChange={(event) => setAIAnalysisModelId(event.target.value)} required>
                    <option value="">Select a model</option>
                    {aiModels.filter((model) => model.is_active).map((model) => <option value={model.id} key={model.id}>{model.name}</option>)}
                  </AppSelect></label>
                  <button className="login-button" type="submit" disabled={aiAnalysisLoading || !networkFindings.length || !aiModels.length}><FontAwesomeIcon icon={faMagnifyingGlass} aria-hidden="true" />{aiAnalysisLoading ? 'Analyzing…' : 'Analyze finding'}</button>
                </form>
                {aiAnalysisError && <p className="web-target-error" role="alert">{aiAnalysisError}</p>}
                <div className="panel-heading ai-recent-heading"><h2>Recent jobs</h2></div>
                <div className="ai-list">
                  {aiJobs.map((job) => (
                    <div className="ai-list-row" key={job.id}>
                      <div className="ai-job-heading">
                        <b>Finding {job.finding.slice(0, 8)}</b>
                        <time dateTime={job.created_at}>{new Date(job.created_at).toLocaleString()}</time>
                      </div>
                      {typeof job.output.summary === 'string' && <small>{job.output.summary}</small>}
                      {typeof job.output.error === 'string' && <small className="network-error">{job.output.error}</small>}
                      <span className={`ai-status ${job.status.toLowerCase()}`}><FontAwesomeIcon icon={job.status === 'COMPLETED' ? faCircleCheck : job.status === 'FAILED' ? faTriangleExclamation : faClock} aria-hidden="true" />{job.status}</span>
                    </div>
                  ))}
                  {aiJobs.length === 0 && <p className="network-empty">No AI analysis jobs have been created.</p>}
                </div>
              </article>
              <article className="panel ai-panel ai-recommendations">
                <div className="panel-heading"><h2>AI drafts</h2></div>
                <div className="ai-list">
                  {aiRecommendations.map((recommendation) => (
                    <div className="ai-recommendation" key={recommendation.id}>
                      <b>{recommendation.recommendation}</b>
                      <p>{recommendation.rationale || 'No rationale supplied.'}</p>
                      <div className="ai-recommendation-actions">
                        <span className={`ai-status ${recommendation.approved === true ? 'completed' : recommendation.approved === false ? 'failed' : 'pending'}`}>{recommendation.approved === true ? 'Approved' : recommendation.approved === false ? 'Rejected' : 'Pending review'}</span>
                        {recommendation.approved === null && <div className="ai-review-buttons">
                          <button className="ai-review-button ai-approve" type="button" onClick={() => decideAIRecommendation(recommendation.id, true)}><FontAwesomeIcon icon={faCircleCheck} aria-hidden="true" />Approve</button>
                          <button className="ai-review-button ai-reject" type="button" onClick={() => decideAIRecommendation(recommendation.id, false)}><FontAwesomeIcon icon={faXmark} aria-hidden="true" />Reject</button>
                        </div>}
                      </div>
                    </div>
                  ))}
                  {aiRecommendations.length === 0 && <p className="network-empty">No AI recommendations have been generated.</p>}
                </div>
              </article>
            </div>
          </section>
        ) : activeModule === 'Compliance' ? (
          <section className="compliance-page">
            <ComplianceWorkspace
              key={tenantId}
              audits={audits.filter((audit) => audit.tenant === tenantId)}
              frameworks={complianceFrameworks.filter((framework) => framework.is_active)}
              reports={complianceReports}
              request={tenantApiRequest}
              onReport={(report) => setComplianceReports((current) => [report, ...current])}
            />
          </section>
        ) : activeModule === 'Reports' ? (
          <section className="reports-page">
            <div className="reports-toolbar">
              <button className="login-button reports-action" type="button" onClick={generateReport}><FontAwesomeIcon icon={faFileLines} aria-hidden="true" />Generate report</button>
            </div>
            <div className="reports-summary">
              <SummaryCard label="Templates" value={reportTemplates.length} icon={faClipboardCheck} />
              <SummaryCard label="Generated" value={generatedReports.length} icon={faFileLines} />
              <SummaryCard label="Notifications" value={notifications.length} icon={faBell} />
              <SummaryCard label="Ready reports" value={generatedReports.filter((report) => report.status === 'READY').length} icon={faCircleCheck} />
            </div>
            <div className="master-tabs" role="tablist" aria-label="Reports sections">
              {([
                ['templates', 'Report templates', faClipboardCheck],
                ['generated', 'Generated reports', faFileLines],
                ['notifications', 'Notifications', faBell],
              ] as const).map(([tab, label, icon]) => (
                <button key={tab} id={`reports-${tab}-tab`} type="button" role="tab" aria-selected={reportsTab === tab} aria-controls="reports-tab-panel" className={reportsTab === tab ? 'master-tab active' : 'master-tab'} onClick={() => setReportsTab(tab)}>
                  <FontAwesomeIcon icon={icon} aria-hidden="true" />{label}
                </button>
              ))}
            </div>
            <section key={reportsTab} id="reports-tab-panel" className="panel reports-table-panel animated-tab-panel" role="tabpanel" aria-labelledby={`reports-${reportsTab}-tab`}>
              {reportsTab === 'templates' && (
                <AppDataTable
                  value={reportTemplates}
                  searchText={(template) => `${template.name} ${template.report_type} ${template.format} ${template.is_active ? 'Active' : 'Paused'}`}
                  searchPlaceholder="Search report templates"
                  emptyMessage="No report templates configured."
                  columns={[
                    { header: 'Template', body: (template) => <span className="web-table-primary">{template.name}</span> },
                    { header: 'Type', body: (template) => template.report_type },
                    { header: 'Format', body: (template) => template.format },
                    { header: 'Status', align: 'center', body: (template) => <span className={`report-status ${template.is_active ? 'active' : 'paused'}`}>{template.is_active ? 'Active' : 'Paused'}</span> },
                  ]}
                />
              )}
              {reportsTab === 'generated' && (
                <AppDataTable
                  value={generatedReports}
                  searchText={(report) => `${report.report_type} ${report.status} ${new Date(report.created_at).toLocaleString()}`}
                  searchPlaceholder="Search generated reports"
                  emptyMessage="No reports have been generated."
                  columns={[
                    { header: 'Report type', body: (report) => <span className="web-table-primary">{report.report_type}</span> },
                    { header: 'Created', body: (report) => new Date(report.created_at).toLocaleString() },
                    { header: 'Status', align: 'center', body: (report) => <span className={`report-status ${report.status.toLowerCase()}`}>{report.status}</span> },
                    { header: 'Actions', align: 'center', body: (report) => report.status === 'READY' && (
                      <button type="button" className="table-action table-icon-action" aria-label="Download report" title="Download report" onClick={() => downloadReport(report.id)}><FontAwesomeIcon icon={faDownload} aria-hidden="true" /></button>
                    ) },
                  ]}
                />
              )}
              {reportsTab === 'notifications' && (
                <AppDataTable
                  value={notifications}
                  searchText={(notification) => `${notification.event_type} ${notification.message} ${notification.status}`}
                  searchPlaceholder="Search notifications"
                  emptyMessage="No notifications recorded."
                  columns={[
                    { header: 'Event', body: (notification) => <span className="web-table-primary">{notification.event_type}</span> },
                    { header: 'Message', body: (notification) => notification.message },
                    { header: 'Status', align: 'center', body: (notification) => <span className={`report-status ${notification.status.toLowerCase()}`}>{notification.status}</span> },
                  ]}
                />
              )}
            </section>
          </section>
        ) : activeModule === 'Incidents' ? (
          <section className="incidents-page">
            <div className="incidents-toolbar">
              <button className="login-button incidents-action" type="button" onClick={() => setIncidentFormOpen(true)}><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Register incident</button>
            </div>
            <div className="incidents-summary">
              <SummaryCard label="Incidents" value={incidents.length} icon={faTriangleExclamation} />
              <SummaryCard label="Remediation tasks" value={remediationTasks.length} icon={faClipboardCheck} />
              <SummaryCard label="Investigating" value={incidents.filter((incident) => incident.status === 'INVESTIGATING').length} icon={faMagnifyingGlass} />
              <SummaryCard label="Resolved" value={incidents.filter((incident) => incident.status === 'RESOLVED').length} icon={faCircleCheck} />
            </div>
            <div className="incidents-grid">
              <article className="panel incidents-panel">
                <div className="panel-heading"><div><p className="eyebrow">INCIDENTS</p><h2>Security incidents</h2></div></div>
                <div className="incidents-list">
                  {incidents.filter((incident) => `${incident.title} ${incident.description}`.toLowerCase().includes(incidentSearch.toLowerCase())).map((incident) => (
                    <div className="incidents-list-row" key={incident.id}><span><b>{incident.title}</b><small>{incident.category} · {new Date(incident.detected_at).toLocaleString()}</small></span><i className={`incident-${incident.severity.toLowerCase()}`}>{incident.severity}</i></div>
                  ))}
                  {incidents.length === 0 && <p className="network-empty">No incidents have been registered.</p>}
                </div>
              </article>
              <article className="panel incidents-panel">
                <div className="panel-heading"><div><p className="eyebrow">REMEDIATION</p><h2>Remediation tasks</h2></div></div>
                <div className="incidents-list">
                  {remediationTasks.map((task) => (
                    <div className="incidents-list-row" key={task.id}><span><b>{task.title}</b><small>{task.description || 'No description'}</small></span><i className="engine-active">{task.status}</i></div>
                  ))}
                  {remediationTasks.length === 0 && <p className="network-empty">No remediation tasks have been created.</p>}
                </div>
              </article>
            </div>
            <AnimatedPopup>
            {incidentFormOpen && (
              <div className="asset-drawer-backdrop crud-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setIncidentFormOpen(false) }}>
                <form className="asset-drawer" role="dialog" aria-modal="true" aria-labelledby="incident-form-title" onSubmit={(event) => { event.preventDefault(); setIncidentFormOpen(false); setRemoteMessage('Incident registration will be connected to the API.') }}>
                  <div className="asset-drawer-header"><h2 id="incident-form-title">Register incident</h2><button type="button" className="modal-close" aria-label="Close dialog" onClick={() => setIncidentFormOpen(false)}>Close</button></div>
                  <label>Incident title<input value={incidentForm.title} onChange={(event) => setIncidentForm({ ...incidentForm, title: event.target.value })} required /></label>
                  <label>Category<AppSelect value={incidentForm.category} onChange={(event) => setIncidentForm({ ...incidentForm, category: event.target.value })}><option value="SECURITY">Security</option><option value="MALWARE">Malware</option><option value="NETWORK">Network</option><option value="DATA">Data</option></AppSelect></label>
                  <label>Severity<AppSelect value={incidentForm.severity} onChange={(event) => setIncidentForm({ ...incidentForm, severity: event.target.value })}><option value="LOW">Low</option><option value="MEDIUM">Medium</option><option value="HIGH">High</option><option value="CRITICAL">Critical</option></AppSelect></label>
                  <label>Status<AppSelect value={incidentForm.status} onChange={(event) => setIncidentForm({ ...incidentForm, status: event.target.value })}><option value="NEW">New</option><option value="TRIAGED">Triaged</option><option value="INVESTIGATING">Investigating</option><option value="CONTAINED">Contained</option><option value="RESOLVED">Resolved</option></AppSelect></label>
                  <label>Description<textarea value={incidentForm.description} onChange={(event) => setIncidentForm({ ...incidentForm, description: event.target.value })} /></label>
                  <button className="login-button" type="submit"><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Register incident</button>
                </form>
              </div>
            )}
            </AnimatedPopup>
          </section>
        ) : activeModule === 'Endpoint Security' ? (
          <section className="siem-page">
            <div className="siem-summary">
              <SummaryCard label="Security events" value={securityEvents.length} icon={faClock} />
              <SummaryCard label="Alerts" value={securityAlerts.length} icon={faBell} />
              <SummaryCard label="Detection rules" value={detectionRules.length} icon={faSliders} />
              <SummaryCard label="IOCs" value={iocs.length} icon={faShieldHalved} />
            </div>
            <div className="master-tabs" role="tablist" aria-label="Endpoint security sections">
              <button id="endpoint-alerts-tab" type="button" role="tab" aria-selected={endpointSecurityTab === 'alerts'} aria-controls="endpoint-security-panel" className={endpointSecurityTab === 'alerts' ? 'master-tab active' : 'master-tab'} onClick={() => setEndpointSecurityTab('alerts')}><FontAwesomeIcon icon={faTriangleExclamation} aria-hidden="true" />Detection triage</button>
              <button id="endpoint-timeline-tab" type="button" role="tab" aria-selected={endpointSecurityTab === 'timeline'} aria-controls="endpoint-security-panel" className={endpointSecurityTab === 'timeline' ? 'master-tab active' : 'master-tab'} onClick={() => setEndpointSecurityTab('timeline')}><FontAwesomeIcon icon={faClock} aria-hidden="true" />Security timeline</button>
            </div>
            <div id="endpoint-security-panel" key={endpointSecurityTab} className="endpoint-security-panel animated-tab-panel" role="tabpanel" aria-labelledby={`endpoint-${endpointSecurityTab}-tab`}>
              {endpointSecurityTab === 'alerts' ? <article className="panel siem-panel siem-alert-panel">
                <div className="panel-heading"><div><p className="eyebrow">XDR ALERT QUEUE</p><h2>Detection triage</h2></div><span className="siem-alert-count">{filteredSecurityAlerts.length} alerts</span></div>
                {securityAlertMessage && <p className="siem-alert-message" role="status">{securityAlertMessage}</p>}
                <AppDataTable
                  toolbarControls={
                  <MultiSelect
                    value={securityAlertStatuses}
                    options={[{ label: 'New', value: 'NEW' }, { label: 'Investigating', value: 'INVESTIGATING' }, { label: 'Resolved', value: 'RESOLVED' }, { label: 'False positive', value: 'FALSE_POSITIVE' }]}
                    optionLabel="label"
                    optionValue="value"
                    onChange={(event) => setSecurityAlertStatuses(Array.isArray(event.value) ? event.value.filter((value): value is string => typeof value === 'string') : [])}
                    placeholder="All statuses"
                    display="chip"
                    showSelectAll
                    maxSelectedLabels={2}
                    selectedItemsLabel="{0} selected"
                    aria-label="Filter security alerts by status"
                    className="app-filter-multiselect endpoint-status-filter"
                  />
                  }
                  value={filteredSecurityAlerts}
                  searchText={(alert) => {
                    const event = securityEvents.find((item) => item.id === alert.event)
                    const host = typeof alert.details?.agent_name === 'string' ? alert.details.agent_name : assets.find((item) => item.id === event?.asset)?.name || 'Unmapped endpoint'
                    return `${alert.title} ${alert.severity} ${alert.status} ${event?.source || ''} ${event?.event_type || ''} ${host} ${alert.created_at}`
                  }}
                  searchPlaceholder="Search alerts, hosts, and sources"
                  emptyMessage={securityAlerts.length ? 'No alerts match this filter.' : 'No alerts ingested yet.'}
                  columns={[
                    { header: 'Detection', body: (alert) => <span className="web-table-primary" title={alert.title}>{alert.title}</span> },
                    { header: 'Host', body: (alert) => {
                      if (typeof alert.details?.agent_name === 'string') return alert.details.agent_name
                      const event = securityEvents.find((item) => item.id === alert.event)
                      return assets.find((item) => item.id === event?.asset)?.name || 'Unmapped endpoint'
                    } },
                    { header: 'Source', body: (alert) => securityEvents.find((item) => item.id === alert.event)?.source || (typeof alert.details?.agent_id === 'string' ? 'SARMAT_ENDPOINT' : 'Unknown source') },
                    { header: 'Severity', align: 'center', body: (alert) => <i className={`severity-badge finding-${alert.severity.toLowerCase()}`}>{formatSeverity(alert.severity)}</i> },
                    { header: 'Status', body: (alert) => <AppSelect value={alert.status} onChange={(change) => updateSecurityAlertStatus(alert, change.target.value)} disabled={securityFeedRefreshing || securityAlertSaving === alert.id} aria-label={`Set status for ${alert.title}`}>
                      <option value="NEW">New</option><option value="INVESTIGATING">Investigating</option><option value="RESOLVED">Resolved</option><option value="FALSE_POSITIVE">False positive</option>
                    </AppSelect> },
                    { header: 'Time', body: (alert) => new Date(alert.created_at).toLocaleString() },
                  ]}
                />
              </article> : <>
              <article className="panel siem-panel">
                <div className="panel-heading"><h2>Security timeline</h2><button type="button" className="scanner-primary-action" disabled={securityFeedRefreshing || Boolean(securityAlertSaving)} onClick={refreshSecurityFeed}>{securityFeedRefreshing ? 'Refreshing…' : 'Refresh'}</button></div>
                <AppDataTable
                  value={securityEvents}
                  searchText={(event) => `${event.normalized_payload?.title || event.event_type} ${event.normalized_payload?.agent_name || ''} ${event.source} ${event.severity} ${new Date(event.occurred_at).toLocaleString()}`}
                  searchPlaceholder="Search security events"
                  emptyMessage="No security events ingested."
                  columns={[
                    { header: 'Occurred at', width: 19, body: (event) => formatTableCreatedAt(event.occurred_at) },
                    { header: 'Event', body: (event) => <span className="web-table-primary">{event.normalized_payload?.title || event.event_type}</span> },
                    { header: 'Host', body: (event) => event.normalized_payload?.agent_name || assets.find((asset) => asset.id === event.asset)?.name || '—' },
                    { header: 'Source', body: (event) => event.source },
                    { header: 'Severity', align: 'center', body: (event) => <i className={`severity-badge finding-${event.severity.toLowerCase()}`}>{formatSeverity(event.severity)}</i> },
                  ]}
                />
              </article>
              <details className="panel">
                <summary>Threat feeds and IOCs</summary>
                <div className="siem-list">
                  {threatFeeds.map((feed) => (
                    <div className="siem-list-row" key={feed.id}><span><b>{feed.name}</b><small>{feed.feed_type}</small></span><i className="engine-active">{feed.is_active ? 'Active' : 'Paused'}</i></div>
                  ))}
                  {iocs.map((ioc) => (
                    <div className="siem-list-row" key={ioc.id}><span><b>{ioc.value}</b><small>{ioc.ioc_type} · Confidence {ioc.confidence}%</small></span><i className="finding-high">IOC</i></div>
                  ))}
                  {threatFeeds.length === 0 && iocs.length === 0 && <p className="network-empty">No threat feeds or IOCs configured.</p>}
                </div>
              </details>
              </>}
            </div>
          </section>
        ) : (
          <section className="module-page">
            <div className="module-page-header">
              <div><p className="eyebrow">SARMAT MODULE</p><h2>{activeModule}</h2></div>
              <button className="login-button module-action" type="button"><FontAwesomeIcon icon={faPlus} aria-hidden="true" />Create new</button>
            </div>
            <div className="module-empty panel">
              <h2>{activeModule} workspace</h2>
              <p>This module is prepared for implementation. Current route: <code>{location.pathname}</code></p>
            </div>
          </section>
        )}
      </main>
      {webAssessmentDetailDrawer}
      {findingDetailDrawer}
      <AnimatedPopup>
      {setupHelpOpen && (
        <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setSetupHelpOpen(false) }}>
          <section className="setup-modal" role="dialog" aria-modal="true" aria-labelledby="setup-help-title">
            <div className="setup-modal-header">
              <div><p className="eyebrow">REMOTE SYSTEMS</p><h2 id="setup-help-title">Enrollment setup</h2></div>
              <button type="button" className="modal-close" onClick={() => setSetupHelpOpen(false)}>Close</button>
            </div>
            <ol className="setup-steps">
              <li><b>Prepare the network</b><p>Put the Sarmat server and target on a routable network. Test port 8000 from the target.</p></li>
              <li><b>Allow Sarmat</b><p>Keep Django listening on port 8000 and permit it through the server firewall.</p></li>
              <li><b>Install the target agent</b><p>Open Administrator PowerShell on the target and run the SarmatAgent EXE with <code>--install</code>, tenant ID and server URL.</p></li>
              <li><b>Start and verify</b><p>Start <code>SarmatTargetAgent</code>. Read <code>C:\ProgramData\SarmatAgent\status.log</code> for registration errors.</p></li>
              <li><b>Enroll and connect</b><p>Refresh Remote Systems. The target appears after registration and heartbeat.</p></li>
            </ol>
            <div className="setup-command"><span>Target connection test</span><code>Test-NetConnection 192.168.137.31 -Port 8000</code></div>
          </section>
        </div>
      )}
      </AnimatedPopup>
      <AnimatedPopup>
      {pendingDelete && (
        <div className="delete-confirm-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget && !deleteInProgress) setPendingDelete(null) }}>
          <section className="delete-confirm-dialog" role="alertdialog" aria-modal="true" aria-labelledby="delete-confirm-title" aria-describedby="delete-confirm-description">
            <div className="delete-confirm-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z" /></svg>
            </div>
            <p className="eyebrow">CONFIRM DELETE</p>
            <h2 id="delete-confirm-title">Delete {pendingDelete.kind === 'asset'
              ? 'asset'
              : pendingDelete.kind === 'master'
                ? pendingDelete.masterKind === 'asset-type' ? 'asset type' : pendingDelete.masterKind === 'criticality' ? 'criticality' : 'environment'
                : pendingDelete.kind === 'audit' ? 'audit'
                  : pendingDelete.kind === 'audit-type' ? 'audit type'
                    : pendingDelete.kind === 'web-target' ? 'website or API target' : 'API endpoint'}?</h2>
            <p id="delete-confirm-description">
              <strong>{pendingDelete.kind === 'web-target'
                ? pendingDelete.record.base_url
                : pendingDelete.kind === 'api-endpoint'
                  ? `${pendingDelete.record.method} ${pendingDelete.record.path}`
                  : pendingDelete.record.name}</strong> will be permanently deleted.
              {pendingDelete.kind === 'audit' && ' Its scope and assessments will also be removed.'}
              {pendingDelete.kind === 'web-target' && ' Its API endpoints and assessment history will also be removed.'}
            </p>
            {deleteError && <p className="delete-confirm-error" role="alert">{deleteError}</p>}
            <div className="delete-confirm-actions">
              <button type="button" className="help-button" onClick={() => { setPendingDelete(null); setDeleteError('') }} disabled={deleteInProgress}><FontAwesomeIcon icon={faXmark} aria-hidden="true" />Cancel</button>
              <button type="button" className="delete-confirm-button" onClick={confirmDelete} disabled={deleteInProgress}>
                <FontAwesomeIcon icon={faTrashCan} aria-hidden="true" />{deleteInProgress ? 'Deleting…' : 'Delete'}
              </button>
            </div>
          </section>
        </div>
      )}
      </AnimatedPopup>
    </div>
  )
}

export default App
