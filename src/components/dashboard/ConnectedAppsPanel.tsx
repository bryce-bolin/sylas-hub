import { type FormEvent, useMemo, useState } from 'react'
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  LoaderCircle,
  LockKeyhole,
  RefreshCw,
  RotateCcw,
  Settings2,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react'
import { useIntegrations } from '../../hooks/useIntegrations'
import type {
  ConnectedIntegrationAccount,
  GmailPermittedCategory,
  GmailPrivacyMode,
  GmailPrivacySettings,
  GmailPrivacySettingsUpdate,
  IntegrationContentPermission,
  IntegrationDefinition,
} from '../../types/integrations'
import type {
  AppActivity,
  ConnectionCreateInput,
  DashboardConnection,
} from '../../types/dashboard'
import { formatRelativeTime, safeExternalUrl } from '../../utils/dashboardFormat'
import { AppIcon } from './AppIcon'

interface ConnectedAppsPanelProps {
  connections: DashboardConnection[]
  activities: AppActivity[]
  pendingConnectionIds: ReadonlySet<number>
  creatingConnection: boolean
  onAddConnection: (input: ConnectionCreateInput) => Promise<void>
  onSyncConnection: (id: number) => Promise<void>
  onDeleteConnection: (id: number) => Promise<void>
}

const integrationOrder = new Map([
  ['gmail', 0],
  ['google_calendar', 1],
  ['canvas', 2],
  ['slack', 3],
  ['github', 4],
])

const scopeNames: Record<string, string> = {
  'https://www.googleapis.com/auth/gmail.metadata': 'Email metadata',
  'https://www.googleapis.com/auth/gmail.readonly': 'Read Gmail messages',
  'https://www.googleapis.com/auth/calendar.readonly': 'Read calendar events',
  'openid': 'Account identity',
  'email': 'Email address',
  'https://www.googleapis.com/auth/userinfo.email': 'Email address',
  'profile': 'Basic profile',
  'url:GET|/api/v1/users/self/profile': 'Student profile',
  'url:GET|/api/v1/courses': 'Active courses',
  'url:GET|/api/v1/courses/:course_id/assignments': 'Course assignments',
  'url:GET|/api/v1/announcements': 'Course announcements',
  'url:GET|/api/v1/users/self/upcoming_events': 'Upcoming Canvas events',
  'users:read': 'Workspace identity',
  'notifications': 'GitHub notifications',
  'read:user': 'GitHub profile',
}

function normalizeStatus(value: string) {
  return value.trim().toLowerCase().replace(/[\s-]+/g, '_')
}

function humanize(value: string) {
  return value
    .replace(/^https?:\/\/[^/]+\/auth\//, '')
    .replace(/[._:/|\-]+/g, ' ')
    .replace(/\b\w/g, (letter) => letter.toUpperCase())
}

function scopeLabel(scope: string) {
  return scopeNames[scope] ?? humanize(scope)
}

function accountIdentity(connection: ConnectedIntegrationAccount) {
  return connection.externalAccountEmail
    || connection.externalAccountName
    || connection.workspaceOrInstanceName
    || 'Connected account'
}

function accountContext(connection: ConnectedIntegrationAccount) {
  const identity = accountIdentity(connection)
  const context = [connection.workspaceOrInstanceName, connection.externalAccountName]
    .find((value) => value && value !== identity)
  return context ?? null
}

function statusPresentation(
  integration: IntegrationDefinition,
  connection: ConnectedIntegrationAccount | null,
  connecting: boolean,
  syncing: boolean,
  disconnecting: boolean,
  completed: boolean,
) {
  if (!integration.configured) return { key: 'not-configured', label: 'Not configured' }
  const availability = normalizeStatus(integration.availability)
  if (availability === 'not_configured') return { key: 'not-configured', label: 'Not configured' }
  if (availability === 'disabled' || availability === 'unavailable') {
    return { key: 'disabled', label: 'Disabled' }
  }
  if (connecting) return { key: 'connecting', label: 'Connecting' }
  if (!connection) return { key: 'not-connected', label: 'Not connected' }
  if (disconnecting) return { key: 'disconnecting', label: 'Disconnecting' }
  if (completed) return { key: 'sync-completed', label: 'Sync complete' }
  const normalized = normalizeStatus(connection.connectionStatus)
  const labels: Record<string, string> = {
    connected: 'Connected',
    sync_pending: 'Sync queued',
    syncing: 'Syncing',
    action_required: 'Action required',
    expired: 'Authorization expired',
    error: 'Failed',
    disconnected: 'Disconnected',
  }
  if (normalized !== 'connected') {
    return { key: normalized.replace(/_/g, '-'), label: labels[normalized] ?? humanize(normalized) }
  }
  if (syncing) return { key: 'syncing', label: 'Syncing' }
  return { key: normalized.replace(/_/g, '-'), label: labels[normalized] ?? humanize(normalized) }
}

function canRequestSync(connection: ConnectedIntegrationAccount) {
  const status = normalizeStatus(connection.connectionStatus)
  return status === 'connected'
    || status === 'sync_pending'
    || status === 'queued'
    || status === 'pending'
    || status === 'error'
}

function hasActiveSync(connection: ConnectedIntegrationAccount) {
  const status = normalizeStatus(connection.connectionStatus)
  return status === 'syncing' || status === 'running'
}

function needsReconnect(connection: ConnectedIntegrationAccount) {
  const status = normalizeStatus(connection.connectionStatus)
  return status === 'action_required'
    || status === 'expired'
    || status === 'disconnected'
}

function syncActionLabel(connection: ConnectedIntegrationAccount, syncing: boolean) {
  if (syncing) return 'Syncing…'
  const status = normalizeStatus(connection.connectionStatus)
  if (status === 'sync_pending' || status === 'queued' || status === 'pending') {
    return 'Resume sync'
  }
  if (status === 'error') return 'Retry sync'
  return 'Sync now'
}

function isIntegrationDisabled(integration: IntegrationDefinition) {
  const availability = normalizeStatus(integration.availability)
  return !integration.configured
    || availability === 'disabled'
    || availability === 'unavailable'
    || availability === 'not_configured'
}

const gmailPrivacyModes: Array<{
  value: GmailPrivacyMode
  label: string
  description: string
}> = [
  {
    value: 'metadata_only',
    label: 'Metadata only',
    description: 'Use sender, subject, time, and labels. Never request message bodies.',
  },
  {
    value: 'ask_before_reading',
    label: 'Ask before reading',
    description: 'Ask for flagged bodies, except senders you already chose to always allow.',
  },
  {
    value: 'automatically_read_permitted_categories',
    label: 'Permitted only',
    description: 'Read only explicitly allowed senders or categories for this account.',
  },
]

const gmailCategoryLabels: Record<GmailPermittedCategory, string> = {
  CATEGORY_PERSONAL: 'Personal',
  CATEGORY_UPDATES: 'Updates',
  CATEGORY_PROMOTIONS: 'Promotions',
  CATEGORY_SOCIAL: 'Social',
  CATEGORY_FORUMS: 'Forums',
  IMPORTANT: 'Marked important',
  STARRED: 'Starred',
}

function GmailPrivacyControls({
  settings,
  accounts,
  busy,
  pendingPermissionCount,
  onUpdate,
  onManagePermissions,
}: {
  settings: GmailPrivacySettings
  accounts: ConnectedIntegrationAccount[]
  busy: boolean
  pendingPermissionCount: number
  onUpdate: (update: GmailPrivacySettingsUpdate) => void
  onManagePermissions: () => void
}) {
  const currentMode = gmailPrivacyModes.find(
    (mode) => mode.value === settings.contentAccessMode,
  ) ?? gmailPrivacyModes[1]
  const activeAccounts = accounts.filter(
    (account) => normalizeStatus(account.connectionStatus) !== 'disconnected',
  )

  return (
    <section className="gmail-privacy" aria-labelledby="gmail-privacy-heading" aria-busy={busy}>
      <div className="gmail-privacy-heading">
        <span className="gmail-privacy-icon"><ShieldCheck size={14} aria-hidden="true" /></span>
        <span>
          <small>Content privacy</small>
          <strong id="gmail-privacy-heading">How Sylas may read Gmail</strong>
        </span>
        <em>{currentMode.label}</em>
      </div>
      <div className="gmail-privacy-modes" role="radiogroup" aria-label="Gmail content access mode">
        {gmailPrivacyModes.map((mode) => (
          <button
            type="button"
            role="radio"
            aria-checked={settings.contentAccessMode === mode.value}
            className={settings.contentAccessMode === mode.value ? 'is-selected' : ''}
            disabled={busy}
            key={mode.value}
            onClick={() => onUpdate({ contentAccessMode: mode.value })}
          >
            <span>{mode.label}</span>
            <small>{mode.description}</small>
          </button>
        ))}
      </div>

      {activeAccounts.length > 0 && (
        <div className="gmail-account-grants">
          {activeAccounts.map((account) => {
            const grant = settings.accountGrants.find(
              (item) => item.connectedAccountId === account.id,
            )
            const selectedCategories = grant?.allowedCategories ?? []
            const allowedSenders = grant?.allowedSenders ?? []
            return (
              <div className="gmail-account-grant" key={account.id}>
                <div>
                  <strong>{accountIdentity(account)}</strong>
                  <small>Automatic access applies only to this mailbox.</small>
                </div>
                {settings.contentAccessMode === 'automatically_read_permitted_categories' && (
                  <fieldset disabled={busy}>
                    <legend>Permitted categories</legend>
                    <div>
                      {settings.availableCategories.map((category) => (
                        <label key={category}>
                          <input
                            type="checkbox"
                            checked={selectedCategories.includes(category)}
                            onChange={() => onUpdate({
                              connectedAccountId: account.id,
                              allowedCategories: selectedCategories.includes(category)
                                ? selectedCategories.filter((item) => item !== category)
                                : [...selectedCategories, category],
                            })}
                          />
                          <span>{gmailCategoryLabels[category]}</span>
                        </label>
                      ))}
                    </div>
                  </fieldset>
                )}
                <div className="gmail-allowed-senders">
                  <span>Always-allowed senders</span>
                  {settings.contentAccessMode === 'metadata_only' && (
                    <small>Paused while Metadata only is selected.</small>
                  )}
                  {allowedSenders.length ? (
                    <div>
                      {allowedSenders.map((sender) => (
                        <span key={sender}>
                          {sender}
                          <button
                            type="button"
                            disabled={busy}
                            aria-label={`Stop automatically reading messages from ${sender}`}
                            onClick={() => onUpdate({
                              connectedAccountId: account.id,
                              allowedSenders: allowedSenders.filter((item) => item !== sender),
                            })}
                          >
                            <X size={10} aria-hidden="true" />
                          </button>
                        </span>
                      ))}
                    </div>
                  ) : (
                    <small>Use “Always allow sender” on a review request to add one.</small>
                  )}
                </div>
              </div>
            )
          })}
        </div>
      )}

      <div className="gmail-privacy-footer">
        <p><LockKeyhole size={11} aria-hidden="true" /> Full bodies and attachments are not stored by this integration.</p>
        <button type="button" disabled={busy} onClick={onManagePermissions}>
          {busy ? <LoaderCircle className="spinner" size={12} /> : <Settings2 size={12} />}
          Manage permissions{pendingPermissionCount ? ` (${pendingPermissionCount})` : ''}
        </button>
      </div>
    </section>
  )
}

function IntegrationAccount({
  integration,
  connection,
  connecting,
  syncing,
  disconnecting,
  completed,
  pendingPermissionCount,
  onConnect,
  onSync,
  onDisconnect,
  onRemove,
  onManagePermissions,
}: {
  integration: IntegrationDefinition
  connection: ConnectedIntegrationAccount
  connecting: boolean
  syncing: boolean
  disconnecting: boolean
  completed: boolean
  pendingPermissionCount: number
  onConnect: () => void
  onSync: () => void
  onDisconnect: () => void
  onRemove: () => void
  onManagePermissions: () => void
}) {
  const effectiveSyncing = syncing || hasActiveSync(connection)
  const syncLabel = syncActionLabel(connection, effectiveSyncing)
  const status = statusPresentation(
    integration,
    connection,
    connecting,
    effectiveSyncing,
    disconnecting,
    completed,
  )
  const contextUrl = safeExternalUrl(connection.workspaceOrInstanceUrl)
  const busy = connecting || effectiveSyncing || disconnecting
  const unavailable = isIntegrationDisabled(integration)
  const context = accountContext(connection)

  return (
    <div className="integration-account" id={`integration-connection-${connection.id}`} aria-busy={busy}>
      <div className="integration-account-heading">
        <div className="integration-identity">
          <strong>{accountIdentity(connection)}</strong>
          {context && <small>{context}</small>}
        </div>
        <span className={`integration-status integration-status--${status.key}`}>
          {(connecting || effectiveSyncing || disconnecting) && <LoaderCircle className="spinner" size={11} aria-hidden="true" />}
          {completed && <CheckCircle2 size={11} aria-hidden="true" />}
          {status.label}
        </span>
      </div>

      {contextUrl && (
        <a className="integration-instance-link" href={contextUrl} target="_blank" rel="noreferrer">
          Open connected workspace <ExternalLink size={12} aria-hidden="true" />
        </a>
      )}

      <div className="integration-sync-copy">
        <span>
          <strong>Last sync</strong>
          {connection.lastSuccessfulSyncAt
            ? formatRelativeTime(connection.lastSuccessfulSyncAt)
            : 'No successful sync yet'}
        </span>
        {connection.lastAttemptedSyncAt && (
          <span>
            <strong>Last attempt</strong>
            {formatRelativeTime(connection.lastAttemptedSyncAt)}
          </span>
        )}
      </div>

      <div className="integration-scopes" aria-label="Granted permissions">
        <span>Granted access</span>
        <div>
          {connection.grantedScopes.length
            ? connection.grantedScopes.slice(0, 4).map((scope) => <small key={scope}>{scopeLabel(scope)}</small>)
            : <small>No scopes reported</small>}
          {connection.grantedScopes.length > 4 && <small>+{connection.grantedScopes.length - 4} more</small>}
        </div>
      </div>

      {connection.isMock && <span className="mock-account-label">Development mock account</span>}
      {connection.lastErrorMessageSafe && (
        <p className="integration-account-error" role="status">
          <AlertTriangle size={12} aria-hidden="true" /> {connection.lastErrorMessageSafe}
        </p>
      )}

      <div className="integration-actions">
        {needsReconnect(connection) ? (
          <button type="button" className="integration-action integration-action--primary" disabled={busy || unavailable} onClick={onConnect}>
            {connecting ? <LoaderCircle className="spinner" size={13} aria-hidden="true" /> : <RotateCcw size={13} aria-hidden="true" />}
            {connecting ? 'Redirecting…' : 'Reconnect'}
          </button>
        ) : !integration.supportsBackgroundSync ? (
          <button type="button" className="integration-action" disabled>
            Activity sync unavailable in beta
          </button>
        ) : (
          <button
            type="button"
            className="integration-action integration-action--primary"
            disabled={busy || unavailable || !canRequestSync(connection)}
            onClick={onSync}
          >
            {effectiveSyncing ? <LoaderCircle className="spinner" size={13} aria-hidden="true" /> : <RefreshCw size={13} aria-hidden="true" />}
            {syncLabel}
          </button>
        )}
        {integration.id === 'gmail' && integration.canReadContent && (
          <button type="button" className="integration-action" disabled={disconnecting || unavailable} onClick={onManagePermissions}>
            <ShieldCheck size={13} aria-hidden="true" />
            Manage permissions{pendingPermissionCount ? ` (${pendingPermissionCount})` : ''}
          </button>
        )}
        {normalizeStatus(connection.connectionStatus) === 'disconnected' ? (
          <button type="button" className="integration-action integration-action--danger" disabled={busy} onClick={onRemove}>
            <Trash2 size={13} aria-hidden="true" /> Remove local record
          </button>
        ) : (
          <button type="button" className="integration-action integration-action--danger" disabled={busy} onClick={onDisconnect}>
            <Trash2 size={13} aria-hidden="true" /> Disconnect
          </button>
        )}
      </div>
    </div>
  )
}

function PermissionReview({
  permission,
  integration,
  busy,
  onDecide,
}: {
  permission: IntegrationContentPermission
  integration?: IntegrationDefinition
  busy: boolean
  onDecide: (decision: 'allow-once' | 'always-allow' | 'deny') => void
}) {
  const sourceUrl = safeExternalUrl(permission.sourceUrl)
  const sender = permission.senderName || permission.senderAddress || 'Unknown sender'
  const sourceLabel = integration?.displayName ?? humanize(permission.provider)

  return (
    <article className="permission-card" aria-busy={busy}>
      <div className="permission-card-heading">
        <AppIcon name={integration?.icon ?? permission.provider} size="small" />
        <div>
          <span>{sourceLabel}{permission.receivedAt ? ` · ${formatRelativeTime(permission.receivedAt)}` : ''}</span>
          <strong>{permission.subjectOrTitle}</strong>
          <small>{sender}</small>
        </div>
      </div>
      <p><LockKeyhole size={12} aria-hidden="true" /> {permission.sensitivityReason}</p>
      <div className="permission-actions">
        <button type="button" disabled={busy} onClick={() => onDecide('allow-once')}>Allow once</button>
        <button type="button" disabled={busy} onClick={() => onDecide('always-allow')}>Always allow sender</button>
        <button type="button" className="permission-deny" disabled={busy} onClick={() => onDecide('deny')}>Do not allow</button>
        {sourceUrl && (
          <a href={sourceUrl} target="_blank" rel="noreferrer">
            Open in {sourceLabel} <ExternalLink size={11} aria-hidden="true" />
          </a>
        )}
      </div>
      {busy && <span className="permission-pending"><LoaderCircle className="spinner" size={12} /> Saving decision…</span>}
    </article>
  )
}

export function ConnectedAppsPanel({
  connections,
  activities,
  pendingConnectionIds,
  creatingConnection,
  onAddConnection,
  onSyncConnection,
  onDeleteConnection,
}: ConnectedAppsPanelProps) {
  const integrationState = useIntegrations()
  const [canvasPromptOpen, setCanvasPromptOpen] = useState(false)
  const [canvasInstanceUrl, setCanvasInstanceUrl] = useState('')
  const [canvasError, setCanvasError] = useState<string | null>(null)
  const [permissionFilter, setPermissionFilter] = useState<string | null>(null)
  const [permissionsOpen, setPermissionsOpen] = useState(true)
  const [legacyProvider, setLegacyProvider] = useState<'github' | 'icalendar'>('github')
  const [legacyValue, setLegacyValue] = useState('')
  const [legacyLabel, setLegacyLabel] = useState('')
  const [legacyError, setLegacyError] = useState<string | null>(null)

  const orderedIntegrations = useMemo(() => [...integrationState.integrations].sort((left, right) => {
    const leftOrder = integrationOrder.get(left.id) ?? Number.MAX_SAFE_INTEGER
    const rightOrder = integrationOrder.get(right.id) ?? Number.MAX_SAFE_INTEGER
    return leftOrder - rightOrder || left.displayName.localeCompare(right.displayName)
  }), [integrationState.integrations])

  const visiblePermissions = permissionFilter
    ? integrationState.permissions.filter((permission) => {
      const connection = integrationState.connections.find((item) => item.id === permission.connectedAccountId)
      return connection?.integrationType === permissionFilter
    })
    : integrationState.permissions

  function connectIntegration(integration: IntegrationDefinition) {
    if (integration.requiresInstanceOrigin) {
      setCanvasPromptOpen(true)
      setCanvasError(null)
      return
    }
    void integrationState.connect(integration.id).catch(() => undefined)
  }

  function connectCanvas(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    try {
      const url = new URL(canvasInstanceUrl.trim())
      if (url.protocol !== 'https:' || url.username || url.password || !url.hostname) {
        throw new Error('Enter your school’s HTTPS Canvas address, such as https://school.instructure.com.')
      }
      setCanvasError(null)
      void integrationState.connect('canvas', { instanceUrl: url.origin }).catch(() => undefined)
    } catch (error) {
      setCanvasError(error instanceof Error ? error.message : 'Enter a valid Canvas address.')
    }
  }

  function managePermissions(integrationId: string) {
    setPermissionFilter(integrationId)
    setPermissionsOpen(true)
    window.setTimeout(() => {
      document.getElementById('integration-permissions')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    }, 20)
  }

  async function addLegacyConnection(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const value = legacyValue.trim()
    if (!value) return
    setLegacyError(null)
    try {
      const input: ConnectionCreateInput = legacyProvider === 'github'
        ? {
            provider: 'github',
            accountLabel: legacyLabel.trim() || undefined,
            config: { username: value },
          }
        : {
            provider: 'icalendar',
            accountLabel: legacyLabel.trim() || undefined,
            config: { url: value },
          }
      await onAddConnection(input)
      setLegacyValue('')
      setLegacyLabel('')
    } catch (error) {
      setLegacyError(error instanceof Error ? error.message : 'Could not add this legacy feed.')
    }
  }

  return (
    <section className="connected-panel connected-panel--registry" aria-labelledby="connected-apps-heading" id="connections">
      <div className="connected-header">
        <div className="connected-title-row">
          <div>
            <span className="section-kicker">Workspace integrations</span>
            <h2 id="connected-apps-heading">Connected apps</h2>
            <p>Bring your accounts into Sylas with explicit, read-focused access.</p>
          </div>
          <button
            type="button"
            className="connection-refresh-button"
            disabled={integrationState.loading || integrationState.refreshing}
            onClick={() => void integrationState.refresh()}
            aria-label="Refresh connected apps"
          >
            <RefreshCw className={integrationState.refreshing ? 'spinner' : ''} size={15} aria-hidden="true" />
          </button>
        </div>
        {integrationState.mockMode && (
          <div className="integration-mock-banner" role="status">
            <AlertTriangle size={13} aria-hidden="true" /> Development mock mode · no production accounts
          </div>
        )}
      </div>

      {(integrationState.error || integrationState.actionError) && (
        <div className="connection-action-error" role="alert">
          <AlertCircle size={14} aria-hidden="true" />
          <span>{integrationState.actionError ?? integrationState.error}</span>
          {integrationState.actionError
            ? <button type="button" onClick={integrationState.clearActionError}>Dismiss</button>
            : <button type="button" onClick={() => void integrationState.refresh()}>Retry</button>}
        </div>
      )}

      {canvasPromptOpen && (
        <form className="canvas-connect-form" onSubmit={connectCanvas}>
          <div>
            <AppIcon name="canvas" size="small" />
            <span>
              <strong>Connect Canvas</strong>
              <small>Enter your school’s Canvas origin before continuing to authorization.</small>
            </span>
          </div>
          <label>
            <span>Canvas institution URL</span>
            <input
              autoFocus
              type="url"
              value={canvasInstanceUrl}
              onChange={(event) => setCanvasInstanceUrl(event.target.value)}
              placeholder="https://school.instructure.com"
              maxLength={2048}
              spellCheck="false"
              required
            />
          </label>
          {canvasError && <p className="form-error" role="alert">{canvasError}</p>}
          <div className="canvas-connect-actions">
            <button type="button" onClick={() => setCanvasPromptOpen(false)}>Cancel</button>
            <button type="submit" disabled={integrationState.connectingIntegrationIds.has('canvas')}>
              {integrationState.connectingIntegrationIds.has('canvas') && <LoaderCircle className="spinner" size={13} />}
              Continue securely
            </button>
          </div>
        </form>
      )}

      <div className="integration-list" aria-label="Available integrations">
        {integrationState.loading && !orderedIntegrations.length && (
          <div className="integration-loading" role="status">
            <LoaderCircle className="spinner" size={18} aria-hidden="true" />
            <span><strong>Loading connected apps</strong><small>Checking availability and account status…</small></span>
          </div>
        )}

        {orderedIntegrations.map((integration) => {
          const integrationConnections = integrationState.connections.filter((connection) => (
            connection.integrationType === integration.id
          ))
          const connecting = integrationState.connectingIntegrationIds.has(integration.id)
          const disabled = isIntegrationDisabled(integration)
          const firstConnection = integrationConnections[0] ?? null
          const cardStatus = statusPresentation(
            integration,
            firstConnection,
            connecting,
            firstConnection ? integrationState.syncingConnectionIds.has(firstConnection.id) : false,
            firstConnection ? integrationState.disconnectingConnectionIds.has(firstConnection.id) : false,
            firstConnection ? integrationState.completedSyncConnectionIds.has(firstConnection.id) : false,
          )
          return (
            <article className={`integration-card integration-card--${cardStatus.key}`} key={integration.id} id={`integration-${integration.id}`}>
              <div className="integration-card-heading">
                <AppIcon name={integration.icon} />
                <div>
                  <div className="integration-name-row">
                    <h3>{integration.displayName}</h3>
                    {(integration.beta || normalizeStatus(integration.availability) === 'beta') && <span className="integration-beta">Beta</span>}
                  </div>
                  <p>{integration.description}</p>
                </div>
              </div>

              {!integrationConnections.length && (
                <div className="integration-empty-account">
                  <span className={`integration-status integration-status--${cardStatus.key}`}>
                    {connecting && <LoaderCircle className="spinner" size={11} aria-hidden="true" />}
                    {cardStatus.label}
                  </span>
                  {disabled ? (
                    <p>{integration.configurationMessage || 'This integration is not available in this Sylas environment.'}</p>
                  ) : (
                    <button
                      type="button"
                      className="integration-connect-button"
                      disabled={connecting}
                      onClick={() => connectIntegration(integration)}
                    >
                      {connecting && <LoaderCircle className="spinner" size={13} aria-hidden="true" />}
                      {connecting ? 'Redirecting…' : `Connect ${integration.displayName}`}
                    </button>
                  )}
                </div>
              )}

              {integrationConnections.map((connection) => {
                const permissionCount = integrationState.permissions.filter((permission) => (
                  permission.connectedAccountId === connection.id
                )).length
                return (
                  <IntegrationAccount
                    key={connection.id}
                    integration={integration}
                    connection={connection}
                    connecting={connecting}
                    syncing={integrationState.syncingConnectionIds.has(connection.id)}
                    disconnecting={integrationState.disconnectingConnectionIds.has(connection.id)}
                    completed={integrationState.completedSyncConnectionIds.has(connection.id)}
                    pendingPermissionCount={permissionCount}
                    onConnect={() => connectIntegration(integration)}
                    onSync={() => void integrationState.sync(connection.id).catch(() => undefined)}
                    onManagePermissions={() => managePermissions(integration.id)}
                    onDisconnect={() => {
                      if (window.confirm(`Disconnect ${accountIdentity(connection)}? Cached activity from this account may be removed.`)) {
                        void integrationState.disconnect(connection.id).catch(() => undefined)
                      }
                    }}
                    onRemove={() => {
                      if (window.confirm(`Permanently remove the local ${accountIdentity(connection)} connection record?`)) {
                        void integrationState.remove(connection.id).catch(() => undefined)
                      }
                    }}
                  />
                )
              })}

              {integration.id === 'gmail'
                && integrationConnections.length > 0
                && integrationState.gmailPrivacySettings && (
                <GmailPrivacyControls
                  settings={integrationState.gmailPrivacySettings}
                  accounts={integrationConnections}
                  busy={integrationState.updatingGmailPrivacy}
                  pendingPermissionCount={integrationState.permissions.filter((permission) => (
                    integrationConnections.some((account) => account.id === permission.connectedAccountId)
                  )).length}
                  onUpdate={(update) => {
                    void integrationState.updateGmailPrivacy(update).catch(() => undefined)
                  }}
                  onManagePermissions={() => managePermissions('gmail')}
                />
              )}

              {integration.id === 'slack' && integrationConnections.length > 0 && (
                <div className="integration-beta-setting" aria-disabled="true">
                  <span>
                    <strong>Channels Sylas may process</strong>
                    <small>Unavailable until message scopes and channel selection are enabled.</small>
                  </span>
                  <button type="button" disabled>Not available in beta</button>
                </div>
              )}

              <details className="integration-access-details">
                <summary>Access details</summary>
                <div>
                  <span>{integration.canModifyContent ? 'May modify content' : 'Read-only integration'}</span>
                  <span>{integration.supportsBackgroundSync ? 'Background sync supported' : 'Activity sync unavailable in beta'}</span>
                </div>
                {integration.capabilities.length > 0 && (
                  <p>{integration.capabilities.slice(0, 4).map(humanize).join(' · ')}</p>
                )}
                {!integrationConnections.length && integration.requestedScopes.length > 0 && (
                  <p>Requests: {integration.requestedScopes.map(scopeLabel).join(', ')}</p>
                )}
              </details>
            </article>
          )
        })}

        {!integrationState.loading && !orderedIntegrations.length && !integrationState.error && (
          <div className="empty-state empty-state--compact">
            <AlertCircle size={20} aria-hidden="true" />
            <strong>No integrations are available</strong>
            <p>The Sylas integration registry did not return any apps.</p>
          </div>
        )}
      </div>

      <details className="legacy-feeds">
        <summary>
          <span>
            <small>Manual public sources</small>
            <strong>Legacy feeds</strong>
          </span>
          <em>{connections.length}</em>
        </summary>
        <div className="legacy-feeds-body">
          <p>Public GitHub activity and HTTPS iCalendar feeds remain available as manual connections.</p>
          <form className="connection-form legacy-connection-form" onSubmit={(event) => void addLegacyConnection(event)}>
            <div className="provider-picker" aria-label="Legacy connection provider">
              <button
                type="button"
                className={legacyProvider === 'github' ? 'is-active' : ''}
                onClick={() => { setLegacyProvider('github'); setLegacyError(null) }}
              >
                <AppIcon name="github" size="small" /> GitHub
              </button>
              <button
                type="button"
                className={legacyProvider === 'icalendar' ? 'is-active' : ''}
                onClick={() => { setLegacyProvider('icalendar'); setLegacyError(null) }}
              >
                <AppIcon name="calendar" size="small" /> iCalendar
              </button>
            </div>
            <label>
              <span>{legacyProvider === 'github' ? 'Public GitHub username' : 'HTTPS calendar feed URL'}</span>
              <input
                type={legacyProvider === 'github' ? 'text' : 'url'}
                value={legacyValue}
                onChange={(event) => setLegacyValue(event.target.value)}
                placeholder={legacyProvider === 'github' ? 'octocat' : 'https://calendar.example/feed.ics'}
                maxLength={legacyProvider === 'github' ? 39 : 2048}
                autoComplete="off"
                spellCheck="false"
                required
              />
            </label>
            <label>
              <span>Label <small>Optional</small></span>
              <input
                type="text"
                value={legacyLabel}
                onChange={(event) => setLegacyLabel(event.target.value)}
                placeholder={legacyProvider === 'github' ? 'Open-source activity' : 'School calendar'}
                maxLength={200}
              />
            </label>
            {legacyError && <p className="form-error" role="alert">{legacyError}</p>}
            <button type="submit" className="integration-connect-button" disabled={creatingConnection || !legacyValue.trim()}>
              {creatingConnection && <LoaderCircle className="spinner" size={12} />}
              Add {legacyProvider === 'github' ? 'GitHub source' : 'calendar feed'}
            </button>
          </form>

          <div className="connection-list">
            {connections.map((connection) => {
              const pending = pendingConnectionIds.has(connection.id)
              return (
                <article
                  className={`connection-card${connection.state === 'error' ? ' connection-card--error' : ''}`}
                  id={`connection-${connection.id}`}
                  key={connection.id}
                  aria-busy={pending}
                >
                  <AppIcon name={connection.provider === 'icalendar' ? 'calendar' : 'github'} />
                  <div className="connection-copy">
                    <div>
                      <strong>{connection.accountLabel}</strong>
                      <span className={`connection-state connection-state--${connection.state}`}>
                        {humanize(connection.state)}
                      </span>
                    </div>
                    <p>{connection.provider === 'github' ? 'Public GitHub activity' : 'Read-only iCalendar feed'}</p>
                    <small>{connection.lastSyncedAt ? `Synced ${formatRelativeTime(connection.lastSyncedAt)}` : 'Not synced yet'}</small>
                    {connection.error && <span className="connection-error"><AlertTriangle size={11} /> {connection.error}</span>}
                  </div>
                  <div className="connection-actions">
                    <button
                      type="button"
                      className="row-icon-button"
                      title="Sync now"
                      aria-label={`Sync ${connection.accountLabel}`}
                      disabled={pending || !connection.canSync}
                      onClick={() => void onSyncConnection(connection.id).catch(() => undefined)}
                    >
                      <RefreshCw className={pending ? 'spinner' : ''} size={13} />
                    </button>
                    <button
                      type="button"
                      className="row-icon-button row-icon-button--danger"
                      title="Remove"
                      aria-label={`Remove ${connection.accountLabel}`}
                      disabled={pending}
                      onClick={() => {
                        if (window.confirm(`Remove ${connection.accountLabel}?`)) {
                          void onDeleteConnection(connection.id).catch(() => undefined)
                        }
                      }}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </article>
              )
            })}
            {!connections.length && (
              <div className="permission-empty">
                <CheckCircle2 size={16} aria-hidden="true" />
                <span><strong>No legacy feeds</strong><small>Add one only if you still use the manual public connectors.</small></span>
              </div>
            )}
          </div>
        </div>
      </details>

      {(integrationState.permissions.length > 0 || permissionsOpen) && (
        <section className="permission-review" id="integration-permissions" aria-labelledby="permission-review-heading">
          <button
            type="button"
            className="permission-review-heading"
            aria-expanded={permissionsOpen}
            onClick={() => setPermissionsOpen((current) => !current)}
          >
            <span>
              <ShieldCheck size={15} aria-hidden="true" />
              <span><small>Privacy review</small><strong id="permission-review-heading">Content permissions</strong></span>
            </span>
            <em>{visiblePermissions.length}</em>
          </button>
          {permissionsOpen && (
            <div className="permission-review-body">
              <p>Sylas found content that may matter, but will not read it without your approval.</p>
              {permissionFilter && (
                <button type="button" className="permission-filter" onClick={() => setPermissionFilter(null)}>
                  Showing {orderedIntegrations.find((item) => item.id === permissionFilter)?.displayName ?? humanize(permissionFilter)} · Show all
                </button>
              )}
              {visiblePermissions.map((permission) => {
                const connection = integrationState.connections.find((item) => item.id === permission.connectedAccountId)
                const integration = orderedIntegrations.find((item) => item.id === connection?.integrationType)
                return (
                  <PermissionReview
                    key={permission.id}
                    permission={permission}
                    integration={integration}
                    busy={integrationState.pendingPermissionIds.has(permission.id)}
                    onDecide={(decision) => void integrationState.decidePermission(permission.id, decision).catch(() => undefined)}
                  />
                )
              })}
              {!visiblePermissions.length && (
                <div className="permission-empty">
                  <CheckCircle2 size={17} aria-hidden="true" />
                  <span><strong>No content waiting for review</strong><small>New permission requests will appear here.</small></span>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      <div className="activity-section-heading">
        <div>
          <span className="section-kicker">Imported updates</span>
          <strong>Workspace activity</strong>
        </div>
        <span>{activities.length}</span>
      </div>

      <div className="activity-feed">
        {activities.map((activity) => {
          const externalUrl = safeExternalUrl(activity.externalUrl)
          const content = (
            <>
              <AppIcon name={activity.icon} />
              <div className="activity-content">
                <div className="activity-meta">
                  <strong>{activity.app}</strong>
                  <span>{formatRelativeTime(activity.occurredAt)}</span>
                </div>
                <h3>{activity.title}</h3>
                <p>{activity.description}</p>
              </div>
              {externalUrl && <ExternalLink className="activity-chevron" size={15} aria-hidden="true" />}
            </>
          )
          return externalUrl ? (
            <a
              className="activity-card activity-card--link"
              href={externalUrl}
              target="_blank"
              rel="noreferrer"
              key={activity.id}
              id={`activity-${activity.id}`}
            >
              {content}
            </a>
          ) : (
            <article className="activity-card" key={activity.id} id={`activity-${activity.id}`}>
              {content}
            </article>
          )
        })}
        {!activities.length && (
          <div className="empty-state empty-state--compact">
            <RefreshCw size={20} aria-hidden="true" />
            <strong>No imported activity</strong>
            <p>Connect and sync an app to load its latest updates.</p>
          </div>
        )}
      </div>
    </section>
  )
}
