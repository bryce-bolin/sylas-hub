import type {
  ConnectedIntegrationAccount,
  GmailPermittedCategory,
  GmailPrivacyMode,
  GmailPrivacySettings,
  GmailPrivacySettingsUpdate,
  IntegrationConnectInput,
  IntegrationConnectResponse,
  IntegrationConnectionsResponse,
  IntegrationContentPermission,
  IntegrationDefinition,
  IntegrationPermissionsResponse,
  IntegrationRegistryResponse,
  IntegrationSync,
  PermissionDecision,
} from '../types/integrations'
import { currentCsrfToken, notifyAuthenticationRequired } from './authSession'

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '')
const REQUEST_TIMEOUT_MS = 15_000

type JsonObject = Record<string, unknown>

export class IntegrationsApiError extends Error {
  readonly status: number | null
  readonly code: string | null
  readonly details: unknown

  constructor(
    message: string,
    status: number | null = null,
    code: string | null = null,
    details?: unknown,
  ) {
    super(message)
    this.name = 'IntegrationsApiError'
    this.status = status
    this.code = code
    this.details = details
  }
}

function objectValue(value: unknown, context: string): JsonObject {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new IntegrationsApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value as JsonObject
}

function pick(value: JsonObject, ...keys: string[]) {
  for (const key of keys) {
    if (value[key] !== undefined) return value[key]
  }
  return undefined
}

function requiredString(value: unknown, context: string) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new IntegrationsApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value.trim()
}

function nullableString(value: unknown, context: string) {
  if (value == null) return null
  if (typeof value !== 'string') {
    throw new IntegrationsApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value.trim() || null
}

function booleanValue(value: unknown, context: string) {
  if (typeof value !== 'boolean') {
    throw new IntegrationsApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value
}

function entityId(value: unknown, context: string) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
    throw new IntegrationsApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value
}

function stringArray(value: unknown, context: string) {
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    throw new IntegrationsApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value.map((item) => item.trim()).filter(Boolean)
}

function arrayValue(value: unknown, context: string) {
  if (!Array.isArray(value)) {
    throw new IntegrationsApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value
}

function parseIntegration(value: unknown): IntegrationDefinition {
  const item = objectValue(value, 'integration definition')
  return {
    id: requiredString(item.id, 'integration id'),
    displayName: requiredString(pick(item, 'displayName', 'display_name'), 'integration name'),
    description: requiredString(item.description, 'integration description'),
    icon: requiredString(item.icon, 'integration icon'),
    provider: requiredString(item.provider, 'integration provider'),
    availability: requiredString(item.availability, 'integration availability'),
    configured: booleanValue(item.configured, 'integration configuration state'),
    configurationMessage: nullableString(
      pick(item, 'configurationMessage', 'configuration_message'),
      'integration configuration message',
    ),
    requestedScopes: stringArray(
      pick(item, 'requestedScopes', 'requested_scopes'),
      'integration requested scopes',
    ),
    capabilities: stringArray(item.capabilities, 'integration capabilities'),
    canReadContent: booleanValue(
      pick(item, 'canReadContent', 'can_read_content'),
      'integration content-read capability',
    ),
    canModifyContent: booleanValue(
      pick(item, 'canModifyContent', 'can_modify_content'),
      'integration content-modify capability',
    ),
    supportsBackgroundSync: booleanValue(
      pick(item, 'supportsBackgroundSync', 'supports_background_sync'),
      'integration background-sync capability',
    ),
    requiresInstanceOrigin: booleanValue(
      pick(item, 'requiresInstanceOrigin', 'requires_instance_origin'),
      'integration instance-origin requirement',
    ),
    beta: booleanValue(item.beta, 'integration beta state'),
  }
}

function parseConnection(value: unknown): ConnectedIntegrationAccount {
  const item = objectValue(value, 'connected account')
  return {
    id: entityId(item.id, 'connected account id'),
    integrationType: requiredString(
      pick(item, 'integrationType', 'integration_type'),
      'connected account integration type',
    ),
    externalAccountEmail: nullableString(
      pick(item, 'externalAccountEmail', 'external_account_email'),
      'external account email',
    ),
    externalAccountName: nullableString(
      pick(item, 'externalAccountName', 'external_account_name'),
      'external account name',
    ),
    workspaceOrInstanceName: nullableString(
      pick(item, 'workspaceOrInstanceName', 'workspace_or_instance_name'),
      'connected workspace name',
    ),
    workspaceOrInstanceUrl: nullableString(
      pick(item, 'workspaceOrInstanceUrl', 'workspace_or_instance_url'),
      'connected workspace URL',
    ),
    grantedScopes: stringArray(
      pick(item, 'grantedScopes', 'granted_scopes'),
      'connected account scopes',
    ),
    connectionStatus: requiredString(
      pick(item, 'connectionStatus', 'connection_status'),
      'connection status',
    ),
    lastSuccessfulSyncAt: nullableString(
      pick(item, 'lastSuccessfulSyncAt', 'last_successful_sync_at'),
      'last successful sync time',
    ),
    lastAttemptedSyncAt: nullableString(
      pick(item, 'lastAttemptedSyncAt', 'last_attempted_sync_at'),
      'last attempted sync time',
    ),
    lastErrorMessageSafe: nullableString(
      pick(item, 'lastErrorMessageSafe', 'last_error_message_safe'),
      'connection error message',
    ),
    connectedAt: nullableString(
      pick(item, 'connectedAt', 'connected_at'),
      'connection time',
    ),
    isMock: booleanValue(pick(item, 'isMock', 'is_mock'), 'connection mock state'),
  }
}

function parsePermission(value: unknown): IntegrationContentPermission {
  const item = objectValue(value, 'content permission')
  return {
    id: entityId(item.id, 'content permission id'),
    connectedAccountId: entityId(
      pick(item, 'connectedAccountId', 'connected_account_id'),
      'content permission account id',
    ),
    provider: requiredString(item.provider, 'content permission provider'),
    externalContentId: nullableString(
      pick(item, 'externalContentId', 'external_content_id'),
      'external content id',
    ),
    contentType: requiredString(
      pick(item, 'contentType', 'content_type'),
      'content type',
    ),
    senderName: nullableString(
      pick(item, 'senderName', 'sender_name'),
      'content sender name',
    ),
    senderAddress: nullableString(
      pick(item, 'senderAddress', 'sender_address'),
      'content sender address',
    ),
    subjectOrTitle: requiredString(
      pick(item, 'subjectOrTitle', 'subject_or_title'),
      'content subject',
    ),
    receivedAt: nullableString(
      pick(item, 'receivedAt', 'received_at'),
      'content received time',
    ),
    sensitivityReason: requiredString(
      pick(item, 'sensitivityReason', 'sensitivity_reason'),
      'content review reason',
    ),
    permissionStatus: requiredString(
      pick(item, 'permissionStatus', 'permission_status'),
      'content permission status',
    ),
    permissionScope: nullableString(
      pick(item, 'permissionScope', 'permission_scope'),
      'content permission scope',
    ),
    expiresAt: nullableString(pick(item, 'expiresAt', 'expires_at'), 'permission expiry'),
    decidedAt: nullableString(pick(item, 'decidedAt', 'decided_at'), 'permission decision time'),
    sourceUrl: nullableString(
      pick(item, 'sourceUrl', 'source_url', 'openUrl', 'open_url', 'externalUrl', 'external_url'),
      'content source URL',
    ),
  }
}

function parseRegistry(value: unknown): IntegrationRegistryResponse {
  const payload = objectValue(value, 'integration registry')
  return {
    integrations: arrayValue(payload.integrations, 'integration list').map(parseIntegration),
    mockMode: booleanValue(pick(payload, 'mockMode', 'mock_mode'), 'integration mock mode'),
  }
}

function parseConnections(value: unknown): IntegrationConnectionsResponse {
  const payload = objectValue(value, 'integration connections response')
  return {
    connections: arrayValue(payload.connections, 'connected account list').map(parseConnection),
  }
}

function parsePermissions(value: unknown): IntegrationPermissionsResponse {
  const payload = objectValue(value, 'integration permissions response')
  return {
    permissions: arrayValue(payload.permissions, 'content permission list').map(parsePermission),
  }
}

const gmailPrivacyModes = new Set<GmailPrivacyMode>([
  'metadata_only',
  'ask_before_reading',
  'automatically_read_permitted_categories',
])

const gmailPermittedCategories = new Set<GmailPermittedCategory>([
  'CATEGORY_PERSONAL',
  'CATEGORY_UPDATES',
  'CATEGORY_PROMOTIONS',
  'CATEGORY_SOCIAL',
  'CATEGORY_FORUMS',
  'IMPORTANT',
  'STARRED',
])

function parseGmailPrivacySettings(value: unknown): GmailPrivacySettings {
  const payload = objectValue(value, 'Gmail privacy settings')
  const rawMode = requiredString(
    pick(payload, 'contentAccessMode', 'content_access_mode'),
    'Gmail privacy mode',
  )
  if (!gmailPrivacyModes.has(rawMode as GmailPrivacyMode)) {
    throw new IntegrationsApiError('The Sylas API returned an unsupported Gmail privacy mode.')
  }
  const availableCategories = stringArray(
    pick(payload, 'availableCategories', 'available_categories'),
    'available Gmail categories',
  )
  if (availableCategories.some(
    (category) => !gmailPermittedCategories.has(category as GmailPermittedCategory),
  )) {
    throw new IntegrationsApiError('The Sylas API returned an unsupported Gmail category.')
  }
  const accountGrants = arrayValue(
    pick(payload, 'accountGrants', 'account_grants'),
    'Gmail account grant list',
  ).map((rawGrant) => {
    const grant = objectValue(rawGrant, 'Gmail account grant')
    const allowedCategories = stringArray(
      pick(grant, 'allowedCategories', 'allowed_categories'),
      'allowed Gmail categories',
    )
    if (allowedCategories.some(
      (category) => !gmailPermittedCategories.has(category as GmailPermittedCategory),
    )) {
      throw new IntegrationsApiError('The Sylas API returned an unsupported Gmail category.')
    }
    return {
      connectedAccountId: entityId(
        pick(grant, 'connectedAccountId', 'connected_account_id'),
        'Gmail grant account id',
      ),
      allowedSenders: stringArray(
        pick(grant, 'allowedSenders', 'allowed_senders'),
        'allowed Gmail senders',
      ),
      allowedCategories: allowedCategories as GmailPermittedCategory[],
    }
  })
  return {
    contentAccessMode: rawMode as GmailPrivacyMode,
    accountGrants,
    availableCategories: availableCategories as GmailPermittedCategory[],
    updatedAt: nullableString(
      pick(payload, 'updatedAt', 'updated_at'),
      'Gmail privacy update time',
    ),
  }
}

function apiError(body: unknown, status: number) {
  const fallback = status === 401
    ? 'Your Sylas session is unavailable or has expired. Refresh the page and sign in again if required.'
    : `Request failed with status ${status}.`
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return new IntegrationsApiError(fallback, status, null, body)
  }

  const payload = body as JsonObject
  const nested = payload.error && typeof payload.error === 'object' && !Array.isArray(payload.error)
    ? payload.error as JsonObject
    : null
  const code = typeof nested?.code === 'string'
    ? nested.code
    : typeof payload.code === 'string'
      ? payload.code
      : null
  const detail = payload.detail
  const detailMessage = typeof detail === 'string'
    ? detail
    : Array.isArray(detail)
      ? detail
        .flatMap((item) => {
          if (!item || typeof item !== 'object' || Array.isArray(item)) return []
          const message = (item as JsonObject).msg
          return typeof message === 'string' ? [message] : []
        })
        .join('. ')
      : ''
  const message = typeof nested?.message === 'string'
    ? nested.message
    : detailMessage
      || (typeof payload.message === 'string' ? payload.message : '')
      || (typeof payload.error === 'string' ? payload.error : '')
      || fallback
  return new IntegrationsApiError(message, status, code, body)
}

function isAbortError(error: unknown) {
  return error instanceof DOMException && error.name === 'AbortError'
}

async function request(path: string, init: RequestInit = {}): Promise<unknown> {
  const method = (init.method ?? 'GET').toUpperCase()
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  if (init.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  if (method !== 'GET' && method !== 'HEAD') {
    const csrfToken = currentCsrfToken()
    if (csrfToken) headers.set('X-CSRF-Token', csrfToken)
  }

  const controller = new AbortController()
  let timedOut = false
  const abortFromCaller = () => controller.abort()
  if (init.signal?.aborted) controller.abort()
  else init.signal?.addEventListener('abort', abortFromCaller, { once: true })
  const timeout = window.setTimeout(() => {
    timedOut = true
    controller.abort()
  }, REQUEST_TIMEOUT_MS)

  let response: Response
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers,
      credentials: 'include',
      signal: controller.signal,
    })
  } catch (error) {
    if (timedOut) {
      throw new IntegrationsApiError('The integration request timed out. Try again.')
    }
    if (isAbortError(error)) throw error
    throw new IntegrationsApiError(
      'Unable to reach the Sylas integrations API. Check the server connection and try again.',
      null,
      null,
      error,
    )
  } finally {
    window.clearTimeout(timeout)
    init.signal?.removeEventListener('abort', abortFromCaller)
  }

  const text = await response.text()
  let body: unknown = null
  if (text) {
    try {
      body = JSON.parse(text) as unknown
    } catch (error) {
      if (response.ok) {
        throw new IntegrationsApiError('The Sylas API returned invalid JSON.', response.status, null, error)
      }
    }
  }

  if (!response.ok) {
    const error = apiError(body, response.status)
    if (response.status === 401 || error.code === 'recent_auth_required') {
      notifyAuthenticationRequired()
    }
    throw error
  }
  return body
}

function jsonBody(body: unknown): Pick<RequestInit, 'body' | 'headers'> {
  return { body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } }
}

export async function getIntegrations(signal?: AbortSignal) {
  return parseRegistry(await request('/api/integrations', { signal }))
}

export async function getIntegrationConnections(signal?: AbortSignal) {
  return parseConnections(await request('/api/integrations/connections', { signal }))
}

export async function getPendingIntegrationPermissions(signal?: AbortSignal) {
  const query = new URLSearchParams({ status: 'pending' })
  return parsePermissions(await request(`/api/integrations/permissions?${query}`, { signal }))
}

export async function getGmailPrivacySettings(signal?: AbortSignal) {
  return parseGmailPrivacySettings(await request('/api/integrations/gmail/settings', { signal }))
}

export async function updateGmailPrivacySettings(
  update: GmailPrivacySettingsUpdate,
  signal?: AbortSignal,
) {
  return parseGmailPrivacySettings(await request('/api/integrations/gmail/settings', {
    method: 'PATCH',
    ...jsonBody(update),
    signal,
  }))
}

export async function startIntegrationConnection(
  integrationId: string,
  input: IntegrationConnectInput = {},
  signal?: AbortSignal,
): Promise<IntegrationConnectResponse> {
  const payload = objectValue(await request(
    `/api/integrations/${encodeURIComponent(integrationId)}/connect`,
    { method: 'POST', ...jsonBody(input), signal },
  ), 'integration authorization response')
  return {
    authorizationUrl: requiredString(
      pick(payload, 'authorizationUrl', 'authorization_url'),
      'integration authorization URL',
    ),
    expiresAt: nullableString(
      pick(payload, 'expiresAt', 'expires_at'),
      'integration authorization expiry',
    ),
  }
}

export async function requestIntegrationSync(connectionId: number, signal?: AbortSignal) {
  const payload = objectValue(await request(
    `/api/integrations/connections/${encodeURIComponent(String(connectionId))}/sync`,
    { method: 'POST', signal },
  ), 'integration sync response')
  const rawSync = objectValue(payload.sync, 'integration sync')
  return {
    id: pick(rawSync, 'id') as IntegrationSync['id'],
    connectedAccountId: typeof pick(rawSync, 'connectedAccountId', 'connected_account_id') === 'number'
      ? pick(rawSync, 'connectedAccountId', 'connected_account_id') as number
      : null,
    provider: nullableString(rawSync.provider, 'integration sync provider'),
    status: requiredString(rawSync.status, 'integration sync status'),
    startedAt: nullableString(pick(rawSync, 'startedAt', 'started_at'), 'integration sync start time'),
    completedAt: nullableString(pick(rawSync, 'completedAt', 'completed_at'), 'integration sync completion time'),
  } satisfies IntegrationSync
}

export async function disconnectIntegration(connectionId: number, signal?: AbortSignal) {
  const payload = await request(
    `/api/integrations/connections/${encodeURIComponent(String(connectionId))}/disconnect`,
    { method: 'POST', signal },
  )
  if (payload == null) return null
  const item = objectValue(payload, 'disconnect response')
  return parseConnection(item.connection ?? item)
}

export async function deleteIntegrationConnection(
  connectionId: number,
  signal?: AbortSignal,
) {
  await request(
    `/api/integrations/connections/${encodeURIComponent(String(connectionId))}`,
    { method: 'DELETE', signal },
  )
}

export async function decideIntegrationPermission(
  permissionId: number,
  decision: PermissionDecision,
  signal?: AbortSignal,
) {
  const payload = await request(
    `/api/integrations/permissions/${encodeURIComponent(String(permissionId))}/${decision}`,
    { method: 'POST', signal },
  )
  if (payload == null) return null
  const item = objectValue(payload, 'content permission response')
  return parsePermission(item.permission ?? item)
}
