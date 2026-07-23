import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  decideIntegrationPermission,
  deleteIntegrationConnection,
  disconnectIntegration,
  getGmailPrivacySettings,
  getIntegrationConnections,
  getIntegrations,
  getPendingIntegrationPermissions,
  requestIntegrationSync,
  startIntegrationConnection,
  updateGmailPrivacySettings,
} from '../services/integrationsApi'
import type {
  ConnectedIntegrationAccount,
  GmailPrivacySettings,
  GmailPrivacySettingsUpdate,
  IntegrationConnectInput,
  IntegrationContentPermission,
  IntegrationDefinition,
  PermissionDecision,
} from '../types/integrations'

const SYNC_POLL_INTERVAL_MS = 2_500
const SYNC_WATCH_TIMEOUT_MS = 120_000
const DASHBOARD_REFRESH_EVENT = 'sylas:dashboard-refresh'

interface SyncWatch {
  baselineAttempt: string | null
  baselineSuccess: string | null
  deadline: number
  sawActive: boolean
}

function isAbortError(error: unknown) {
  return error instanceof DOMException && error.name === 'AbortError'
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'The integration action could not be completed.'
}

function normalizedStatus(status: string) {
  return status.trim().toLowerCase().replace(/[\s-]+/g, '_')
}

function isActiveSyncStatus(status: string) {
  const normalized = normalizedStatus(status)
  return normalized === 'sync_pending' || normalized === 'syncing' || normalized === 'queued' || normalized === 'running'
}

function isRunningSyncStatus(status: string) {
  const normalized = normalizedStatus(status)
  return normalized === 'syncing' || normalized === 'running'
}

function requestDashboardRefresh() {
  window.dispatchEvent(new Event(DASHBOARD_REFRESH_EVENT))
}

function initialAuthorizationNotice() {
  const parameters = new URLSearchParams(window.location.search)
  return parameters.get('status') === 'error'
    ? 'The provider did not complete authorization. Review the app status and try connecting again.'
    : null
}

function updateIdSet(
  setter: React.Dispatch<React.SetStateAction<Set<number>>>,
  id: number,
  present: boolean,
) {
  setter((current) => {
    const next = new Set(current)
    if (present) next.add(id)
    else next.delete(id)
    return next
  })
}

function updateStringSet(
  setter: React.Dispatch<React.SetStateAction<Set<string>>>,
  id: string,
  present: boolean,
) {
  setter((current) => {
    const next = new Set(current)
    if (present) next.add(id)
    else next.delete(id)
    return next
  })
}

export interface UseIntegrationsResult {
  integrations: IntegrationDefinition[]
  connections: ConnectedIntegrationAccount[]
  permissions: IntegrationContentPermission[]
  gmailPrivacySettings: GmailPrivacySettings | null
  mockMode: boolean
  loading: boolean
  refreshing: boolean
  error: string | null
  actionError: string | null
  connectingIntegrationIds: ReadonlySet<string>
  syncingConnectionIds: ReadonlySet<number>
  disconnectingConnectionIds: ReadonlySet<number>
  completedSyncConnectionIds: ReadonlySet<number>
  pendingPermissionIds: ReadonlySet<number>
  updatingGmailPrivacy: boolean
  refresh: () => Promise<void>
  clearActionError: () => void
  connect: (integrationId: string, input?: IntegrationConnectInput) => Promise<void>
  sync: (connectionId: number) => Promise<void>
  disconnect: (connectionId: number) => Promise<void>
  remove: (connectionId: number) => Promise<void>
  decidePermission: (permissionId: number, decision: PermissionDecision) => Promise<void>
  updateGmailPrivacy: (update: GmailPrivacySettingsUpdate) => Promise<void>
}

export function useIntegrations(): UseIntegrationsResult {
  const [integrations, setIntegrations] = useState<IntegrationDefinition[]>([])
  const [connections, setConnections] = useState<ConnectedIntegrationAccount[]>([])
  const [permissions, setPermissions] = useState<IntegrationContentPermission[]>([])
  const [gmailPrivacySettings, setGmailPrivacySettings] = useState<GmailPrivacySettings | null>(null)
  const [mockMode, setMockMode] = useState(false)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(initialAuthorizationNotice)
  const [connectingIntegrationIds, setConnectingIntegrationIds] = useState<Set<string>>(() => new Set())
  const [syncRequestIds, setSyncRequestIds] = useState<Set<number>>(() => new Set())
  const [syncWatchIds, setSyncWatchIds] = useState<Set<number>>(() => new Set())
  const [disconnectingConnectionIds, setDisconnectingConnectionIds] = useState<Set<number>>(() => new Set())
  const [completedSyncConnectionIds, setCompletedSyncConnectionIds] = useState<Set<number>>(() => new Set())
  const [pendingPermissionIds, setPendingPermissionIds] = useState<Set<number>>(() => new Set())
  const [updatingGmailPrivacy, setUpdatingGmailPrivacy] = useState(false)

  const loadedOnce = useRef(false)
  const refreshController = useRef<AbortController | null>(null)
  const actionControllers = useRef(new Set<AbortController>())
  const syncWatches = useRef(new Map<number, SyncWatch>())
  const connectingIdsRef = useRef(new Set<string>())
  const syncRequestIdsRef = useRef(new Set<number>())
  const disconnectingIdsRef = useRef(new Set<number>())
  const permissionIdsRef = useRef(new Set<number>())
  const gmailPrivacyUpdateRef = useRef(false)

  const reconcileSyncWatches = useCallback((nextConnections: ConnectedIntegrationAccount[]) => {
    const completed = new Set<number>()
    const now = Date.now()
    for (const [connectionId, watch] of syncWatches.current) {
      const connection = nextConnections.find((item) => item.id === connectionId)
      if (!connection) {
        syncWatches.current.delete(connectionId)
        continue
      }
      const active = isActiveSyncStatus(connection.connectionStatus)
      if (active) watch.sawActive = true
      const attemptChanged = (connection.lastAttemptedSyncAt ?? null) !== watch.baselineAttempt
      const successChanged = (connection.lastSuccessfulSyncAt ?? null) !== watch.baselineSuccess
      const normalizedConnectionStatus = normalizedStatus(connection.connectionStatus)
      const terminalFailure = normalizedConnectionStatus === 'error'
        || normalizedConnectionStatus === 'action_required'
        || normalizedConnectionStatus === 'expired'
        || normalizedConnectionStatus === 'disconnected'
      // Stop owning the watch at the deadline even if a process restart left
      // the durable job queued. The connection then exposes a Resume action
      // that can POST the existing job and start it in the current process.
      const finished = now >= watch.deadline || (!active && (
        terminalFailure
        || watch.sawActive
        || attemptChanged
        || successChanged
      ))
      if (finished) {
        syncWatches.current.delete(connectionId)
        if (successChanged || (watch.sawActive && normalizedConnectionStatus === 'connected')) {
          completed.add(connectionId)
        }
      }
    }
    setSyncWatchIds(new Set(syncWatches.current.keys()))
    if (completed.size) {
      setCompletedSyncConnectionIds((current) => new Set([...current, ...completed]))
      requestDashboardRefresh()
    }
  }, [])

  const refresh = useCallback(async () => {
    refreshController.current?.abort()
    const controller = new AbortController()
    refreshController.current = controller
    if (loadedOnce.current) setRefreshing(true)
    else setLoading(true)
    setError(null)
    try {
      // The registry request bootstraps the development-only local session. Wait
      // for its Set-Cookie response before issuing authenticated account reads.
      const registry = await getIntegrations(controller.signal)
      if (refreshController.current !== controller) return
      setIntegrations(registry.integrations)
      setMockMode(registry.mockMode)
      const [connectionResponse, permissionResponse, privacySettings] = await Promise.all([
        getIntegrationConnections(controller.signal),
        getPendingIntegrationPermissions(controller.signal),
        getGmailPrivacySettings(controller.signal),
      ])
      if (refreshController.current !== controller) return
      setConnections(connectionResponse.connections)
      setPermissions(permissionResponse.permissions)
      setGmailPrivacySettings(privacySettings)
      reconcileSyncWatches(connectionResponse.connections)
      loadedOnce.current = true
    } catch (requestError) {
      if (!isAbortError(requestError) && refreshController.current === controller) {
        setError(errorMessage(requestError))
      }
    } finally {
      if (refreshController.current === controller) {
        refreshController.current = null
        setLoading(false)
        setRefreshing(false)
      }
    }
  }, [reconcileSyncWatches])

  useEffect(() => {
    const parameters = new URLSearchParams(window.location.search)
    if (parameters.has('status') || parameters.has('reason') || parameters.has('integration')) {
      parameters.delete('status')
      parameters.delete('reason')
      parameters.delete('integration')
      const search = parameters.toString()
      window.history.replaceState(
        null,
        '',
        `${window.location.pathname}${search ? `?${search}` : ''}${window.location.hash}`,
      )
    }
    void refresh()
    const refreshWhenVisible = () => {
      if (document.visibilityState === 'visible') void refresh()
    }
    const refreshAfterPageShow = () => void refresh()
    document.addEventListener('visibilitychange', refreshWhenVisible)
    window.addEventListener('pageshow', refreshAfterPageShow)
    return () => {
      document.removeEventListener('visibilitychange', refreshWhenVisible)
      window.removeEventListener('pageshow', refreshAfterPageShow)
      refreshController.current?.abort()
      refreshController.current = null
      actionControllers.current.forEach((controller) => controller.abort())
      actionControllers.current.clear()
    }
  }, [refresh])

  const hasServerSyncInProgress = connections.some((connection) => (
    isRunningSyncStatus(connection.connectionStatus)
  ))

  useEffect(() => {
    if (!hasServerSyncInProgress && syncWatchIds.size === 0) return
    let cancelled = false
    let timer = window.setTimeout(async function poll() {
      await refresh()
      if (!cancelled) timer = window.setTimeout(poll, SYNC_POLL_INTERVAL_MS)
    }, SYNC_POLL_INTERVAL_MS)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [hasServerSyncInProgress, refresh, syncWatchIds])

  useEffect(() => {
    if (!completedSyncConnectionIds.size) return
    const timer = window.setTimeout(() => setCompletedSyncConnectionIds(new Set()), 6_000)
    return () => window.clearTimeout(timer)
  }, [completedSyncConnectionIds])

  const withActionController = useCallback(async <T,>(
    operation: (signal: AbortSignal) => Promise<T>,
  ) => {
    const controller = new AbortController()
    actionControllers.current.add(controller)
    setActionError(null)
    try {
      return await operation(controller.signal)
    } catch (requestError) {
      if (!isAbortError(requestError)) setActionError(errorMessage(requestError))
      throw requestError
    } finally {
      actionControllers.current.delete(controller)
    }
  }, [])

  const connect = useCallback(async (
    integrationId: string,
    input: IntegrationConnectInput = {},
  ) => {
    if (connectingIdsRef.current.has(integrationId)) return
    connectingIdsRef.current.add(integrationId)
    updateStringSet(setConnectingIntegrationIds, integrationId, true)
    try {
      const authorizationUrl = await withActionController(async (signal) => {
        const response = await startIntegrationConnection(integrationId, input, signal)
        const url = new URL(response.authorizationUrl, window.location.origin)
        const safeProtocol = url.protocol === 'https:'
          || (url.protocol === 'http:' && url.origin === window.location.origin)
        if (!safeProtocol || url.username || url.password) {
          throw new Error('The authorization server returned an unsafe redirect URL.')
        }
        return url
      })
      window.location.assign(authorizationUrl.toString())
    } finally {
      connectingIdsRef.current.delete(integrationId)
      updateStringSet(setConnectingIntegrationIds, integrationId, false)
    }
  }, [withActionController])

  const sync = useCallback(async (connectionId: number) => {
    if (syncRequestIdsRef.current.has(connectionId) || syncWatches.current.has(connectionId)) return
    const connection = connections.find((item) => item.id === connectionId)
    syncRequestIdsRef.current.add(connectionId)
    updateIdSet(setSyncRequestIds, connectionId, true)
    try {
      await withActionController((signal) => requestIntegrationSync(connectionId, signal))
      syncWatches.current.set(connectionId, {
        baselineAttempt: connection?.lastAttemptedSyncAt ?? null,
        baselineSuccess: connection?.lastSuccessfulSyncAt ?? null,
        deadline: Date.now() + SYNC_WATCH_TIMEOUT_MS,
        sawActive: false,
      })
      setSyncWatchIds(new Set(syncWatches.current.keys()))
      await refresh()
    } finally {
      syncRequestIdsRef.current.delete(connectionId)
      updateIdSet(setSyncRequestIds, connectionId, false)
    }
  }, [connections, refresh, withActionController])

  const disconnect = useCallback(async (connectionId: number) => {
    if (disconnectingIdsRef.current.has(connectionId)) return
    disconnectingIdsRef.current.add(connectionId)
    updateIdSet(setDisconnectingConnectionIds, connectionId, true)
    try {
      await withActionController((signal) => disconnectIntegration(connectionId, signal))
      syncWatches.current.delete(connectionId)
      setSyncWatchIds(new Set(syncWatches.current.keys()))
      requestDashboardRefresh()
      await refresh()
    } finally {
      disconnectingIdsRef.current.delete(connectionId)
      updateIdSet(setDisconnectingConnectionIds, connectionId, false)
    }
  }, [refresh, withActionController])

  const remove = useCallback(async (connectionId: number) => {
    if (disconnectingIdsRef.current.has(connectionId)) return
    disconnectingIdsRef.current.add(connectionId)
    updateIdSet(setDisconnectingConnectionIds, connectionId, true)
    try {
      await withActionController((signal) => deleteIntegrationConnection(connectionId, signal))
      syncWatches.current.delete(connectionId)
      setSyncWatchIds(new Set(syncWatches.current.keys()))
      requestDashboardRefresh()
      await refresh()
    } finally {
      disconnectingIdsRef.current.delete(connectionId)
      updateIdSet(setDisconnectingConnectionIds, connectionId, false)
    }
  }, [refresh, withActionController])

  const decidePermission = useCallback(async (
    permissionId: number,
    decision: PermissionDecision,
  ) => {
    if (permissionIdsRef.current.has(permissionId)) return
    permissionIdsRef.current.add(permissionId)
    updateIdSet(setPendingPermissionIds, permissionId, true)
    try {
      await withActionController((signal) => (
        decideIntegrationPermission(permissionId, decision, signal)
      ))
      setPermissions((current) => current.filter((item) => item.id !== permissionId))
      requestDashboardRefresh()
      await refresh()
    } finally {
      permissionIdsRef.current.delete(permissionId)
      updateIdSet(setPendingPermissionIds, permissionId, false)
    }
  }, [refresh, withActionController])

  const updateGmailPrivacy = useCallback(async (update: GmailPrivacySettingsUpdate) => {
    if (gmailPrivacyUpdateRef.current) return
    gmailPrivacyUpdateRef.current = true
    setUpdatingGmailPrivacy(true)
    try {
      const settings = await withActionController((signal) => (
        updateGmailPrivacySettings(update, signal)
      ))
      setGmailPrivacySettings(settings)
      requestDashboardRefresh()
      await refresh()
    } finally {
      gmailPrivacyUpdateRef.current = false
      setUpdatingGmailPrivacy(false)
    }
  }, [refresh, withActionController])

  const syncingConnectionIds = useMemo(() => (
    new Set([...syncRequestIds, ...syncWatchIds])
  ), [syncRequestIds, syncWatchIds])

  return {
    integrations,
    connections,
    permissions,
    gmailPrivacySettings,
    mockMode,
    loading,
    refreshing,
    error,
    actionError,
    connectingIntegrationIds,
    syncingConnectionIds,
    disconnectingConnectionIds,
    completedSyncConnectionIds,
    pendingPermissionIds,
    updatingGmailPrivacy,
    refresh,
    clearActionError: () => setActionError(null),
    connect,
    sync,
    disconnect,
    remove,
    decidePermission,
    updateGmailPrivacy,
  }
}
