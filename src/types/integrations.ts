export type IntegrationId = string

export type IntegrationAvailability =
  | 'available'
  | 'beta'
  | 'disabled'
  | 'not_configured'
  | 'unavailable'
  | string

export type IntegrationConnectionStatus =
  | 'connected'
  | 'sync_pending'
  | 'syncing'
  | 'action_required'
  | 'expired'
  | 'error'
  | 'disconnected'
  | string

export type IntegrationIconName =
  | 'gmail'
  | 'google_calendar'
  | 'calendar'
  | 'canvas'
  | 'slack'
  | 'github'
  | string

export interface IntegrationDefinition {
  id: IntegrationId
  displayName: string
  description: string
  icon: IntegrationIconName
  provider: string
  availability: IntegrationAvailability
  configured: boolean
  configurationMessage?: string | null
  requestedScopes: string[]
  capabilities: string[]
  canReadContent: boolean
  canModifyContent: boolean
  supportsBackgroundSync: boolean
  requiresInstanceOrigin: boolean
  beta: boolean
}

export interface ConnectedIntegrationAccount {
  id: number
  integrationType: IntegrationId
  externalAccountEmail?: string | null
  externalAccountName?: string | null
  workspaceOrInstanceName?: string | null
  workspaceOrInstanceUrl?: string | null
  grantedScopes: string[]
  connectionStatus: IntegrationConnectionStatus
  lastSuccessfulSyncAt?: string | null
  lastAttemptedSyncAt?: string | null
  lastErrorMessageSafe?: string | null
  connectedAt?: string | null
  isMock: boolean
}

export type ContentPermissionStatus =
  | 'pending'
  | 'allowed_once'
  | 'always_allowed'
  | 'denied'
  | 'expired'
  | string

export type ContentPermissionScope =
  | 'this_item'
  | 'this_thread'
  | 'this_sender'
  | 'this_domain'
  | 'this_category'
  | 'this_connected_account'
  | string

export interface IntegrationContentPermission {
  id: number
  connectedAccountId: number
  provider: string
  externalContentId?: string | null
  contentType: string
  senderName?: string | null
  senderAddress?: string | null
  subjectOrTitle: string
  receivedAt?: string | null
  sensitivityReason: string
  permissionStatus: ContentPermissionStatus
  permissionScope?: ContentPermissionScope | null
  expiresAt?: string | null
  decidedAt?: string | null
  sourceUrl?: string | null
}

export type IntegrationSyncStatus =
  | 'queued'
  | 'pending'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | string

export interface IntegrationSync {
  id?: number | string | null
  connectedAccountId?: number | null
  provider?: string | null
  status: IntegrationSyncStatus
  startedAt?: string | null
  completedAt?: string | null
}

export interface IntegrationRegistryResponse {
  integrations: IntegrationDefinition[]
  mockMode: boolean
}

export interface IntegrationConnectionsResponse {
  connections: ConnectedIntegrationAccount[]
}

export interface IntegrationPermissionsResponse {
  permissions: IntegrationContentPermission[]
}

export interface IntegrationConnectInput {
  instanceUrl?: string
}

export interface IntegrationConnectResponse {
  authorizationUrl: string
  expiresAt?: string | null
}

export type PermissionDecision = 'allow-once' | 'always-allow' | 'deny'

export type GmailPrivacyMode =
  | 'metadata_only'
  | 'ask_before_reading'
  | 'automatically_read_permitted_categories'

export type GmailPermittedCategory =
  | 'CATEGORY_PERSONAL'
  | 'CATEGORY_UPDATES'
  | 'CATEGORY_PROMOTIONS'
  | 'CATEGORY_SOCIAL'
  | 'CATEGORY_FORUMS'
  | 'IMPORTANT'
  | 'STARRED'

export interface GmailPrivacyAccountGrant {
  connectedAccountId: number
  allowedSenders: string[]
  allowedCategories: GmailPermittedCategory[]
}

export interface GmailPrivacySettings {
  contentAccessMode: GmailPrivacyMode
  accountGrants: GmailPrivacyAccountGrant[]
  availableCategories: GmailPermittedCategory[]
  updatedAt?: string | null
}

export interface GmailPrivacySettingsUpdate {
  contentAccessMode?: GmailPrivacyMode
  connectedAccountId?: number
  allowedSenders?: string[]
  allowedCategories?: GmailPermittedCategory[]
}
