import { useCallback, useEffect, useRef, useState } from 'react'
import {
  DashboardApiError,
  askAssistant,
  createConnection as createConnectionRequest,
  createEvent as createEventRequest,
  createTask as createTaskRequest,
  deleteConnection as deleteConnectionRequest,
  deleteEvent as deleteEventRequest,
  deleteTask as deleteTaskRequest,
  ensureAuthSession,
  getDashboard,
  getScheduleEvents,
  login as loginRequest,
  logout as logoutRequest,
  syncConnection as syncConnectionRequest,
  updateEvent as updateEventRequest,
  updateProfile as updateProfileRequest,
  updateTask as updateTaskRequest,
} from '../services/dashboardApi'
import type {
  AssistantAnswer,
  ConnectionCreateInput,
  DashboardPayload,
  EventCreateInput,
  EventUpdateInput,
  ProfileUpdate,
  TaskCreateInput,
  TaskUpdateInput,
} from '../types/dashboard'
import { AUTHENTICATION_REQUIRED_EVENT, forgetAuthSession } from '../services/authSession'

function isAbortError(error: unknown) {
  return error instanceof DOMException && error.name === 'AbortError'
}

function getErrorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'Something went wrong. Please try again.'
}

function isAuthenticationError(error: unknown) {
  return error instanceof DashboardApiError && error.status === 401
}

function updatePendingSet(
  setter: React.Dispatch<React.SetStateAction<Set<number>>>,
  id: number,
  pending: boolean,
) {
  setter((current) => {
    const next = new Set(current)
    if (pending) next.add(id)
    else next.delete(id)
    return next
  })
}

export interface UseDashboardResult {
  dashboard: DashboardPayload | null
  authenticationRequired: boolean
  authenticating: boolean
  loading: boolean
  refreshing: boolean
  queryError: string | null
  operationError: string | null
  pendingTaskIds: ReadonlySet<number>
  pendingEventIds: ReadonlySet<number>
  pendingConnectionIds: ReadonlySet<number>
  creatingTask: boolean
  creatingEvent: boolean
  creatingConnection: boolean
  savingProfile: boolean
  signingOut: boolean
  loadingMoreEvents: boolean
  clearOperationError: () => void
  signIn: (password: string) => Promise<void>
  signOut: () => Promise<void>
  refetch: () => Promise<void>
  loadMoreEvents: () => Promise<void>
  saveProfile: (input: ProfileUpdate) => Promise<void>
  addTask: (input: TaskCreateInput) => Promise<void>
  editTask: (id: number, input: TaskUpdateInput) => Promise<void>
  removeTask: (id: number) => Promise<void>
  addEvent: (input: EventCreateInput) => Promise<void>
  editEvent: (id: number, input: EventUpdateInput) => Promise<void>
  removeEvent: (id: number) => Promise<void>
  addConnection: (input: ConnectionCreateInput) => Promise<void>
  syncConnection: (id: number) => Promise<void>
  removeConnection: (id: number) => Promise<void>
  askSylas: (prompt: string, signal?: AbortSignal) => Promise<AssistantAnswer>
}

export function useDashboard(): UseDashboardResult {
  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null)
  const [authenticationRequired, setAuthenticationRequired] = useState(false)
  const [authenticating, setAuthenticating] = useState(false)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [queryError, setQueryError] = useState<string | null>(null)
  const [operationError, setOperationError] = useState<string | null>(null)
  const [pendingTaskIds, setPendingTaskIds] = useState<Set<number>>(() => new Set())
  const [pendingEventIds, setPendingEventIds] = useState<Set<number>>(() => new Set())
  const [pendingConnectionIds, setPendingConnectionIds] = useState<Set<number>>(() => new Set())
  const [creatingTask, setCreatingTask] = useState(false)
  const [creatingEvent, setCreatingEvent] = useState(false)
  const [creatingConnection, setCreatingConnection] = useState(false)
  const [savingProfile, setSavingProfile] = useState(false)
  const [signingOut, setSigningOut] = useState(false)
  const [loadingMoreEvents, setLoadingMoreEvents] = useState(false)

  const dashboardRef = useRef<DashboardPayload | null>(null)
  const dashboardRequest = useRef<AbortController | null>(null)
  const eventPageRequest = useRef<AbortController | null>(null)
  const eventPagePromise = useRef<Promise<void> | null>(null)
  const mutationControllers = useRef(new Set<AbortController>())
  const authenticationPromise = useRef<Promise<void> | null>(null)
  const logoutPromise = useRef<Promise<void> | null>(null)
  const profileMutation = useRef<Promise<void> | null>(null)
  const taskCreation = useRef<Promise<void> | null>(null)
  const eventCreation = useRef<Promise<void> | null>(null)
  const connectionCreation = useRef<Promise<void> | null>(null)
  const pendingTaskRef = useRef(new Set<number>())
  const pendingEventRef = useRef(new Set<number>())
  const pendingConnectionRef = useRef(new Set<number>())

  const requireAuthentication = useCallback(() => {
    dashboardRef.current = null
    setDashboard(null)
    setAuthenticationRequired(true)
    setQueryError(null)
  }, [])

  const refetch = useCallback(async () => {
    dashboardRequest.current?.abort()
    eventPageRequest.current?.abort()
    const controller = new AbortController()
    dashboardRequest.current = controller
    const initial = dashboardRef.current === null
    if (initial) setLoading(true)
    else setRefreshing(true)
    setQueryError(null)

    try {
      await ensureAuthSession(controller.signal)
      const payload = await getDashboard(controller.signal)
      if (dashboardRequest.current === controller) {
        dashboardRef.current = payload
        setDashboard(payload)
        setAuthenticationRequired(false)
      }
    } catch (error) {
      if (!isAbortError(error) && dashboardRequest.current === controller) {
        if (isAuthenticationError(error)) requireAuthentication()
        else setQueryError(getErrorMessage(error))
      }
    } finally {
      if (dashboardRequest.current === controller) {
        dashboardRequest.current = null
        setLoading(false)
        setRefreshing(false)
      }
    }
  }, [requireAuthentication])

  useEffect(() => {
    void refetch()
    const refreshTimer = window.setInterval(() => void refetch(), 60_000)
    const refreshWhenVisible = () => {
      if (document.visibilityState === 'visible') void refetch()
    }
    const refreshAfterIntegrationChange = () => void refetch()
    const requireAuthenticationAfterIntegrationAction = () => requireAuthentication()
    document.addEventListener('visibilitychange', refreshWhenVisible)
    window.addEventListener('sylas:dashboard-refresh', refreshAfterIntegrationChange)
    window.addEventListener(
      AUTHENTICATION_REQUIRED_EVENT,
      requireAuthenticationAfterIntegrationAction,
    )
    return () => {
      window.clearInterval(refreshTimer)
      document.removeEventListener('visibilitychange', refreshWhenVisible)
      window.removeEventListener('sylas:dashboard-refresh', refreshAfterIntegrationChange)
      window.removeEventListener(
        AUTHENTICATION_REQUIRED_EVENT,
        requireAuthenticationAfterIntegrationAction,
      )
      dashboardRequest.current?.abort()
      dashboardRequest.current = null
      eventPageRequest.current?.abort()
      eventPageRequest.current = null
      mutationControllers.current.forEach((controller) => controller.abort())
      mutationControllers.current.clear()
    }
  }, [refetch])

  const runMutation = useCallback(async (
    operation: (signal: AbortSignal) => Promise<void>,
    refreshOnFailure = false,
  ) => {
    const controller = new AbortController()
    mutationControllers.current.add(controller)
    setOperationError(null)
    try {
      await operation(controller.signal)
      await refetch()
    } catch (error) {
      if (!isAbortError(error)) {
        if (isAuthenticationError(error)) requireAuthentication()
        else {
          setOperationError(getErrorMessage(error))
          if (refreshOnFailure) await refetch()
        }
      }
      throw error
    } finally {
      mutationControllers.current.delete(controller)
    }
  }, [refetch, requireAuthentication])

  const signIn = useCallback(async (password: string) => {
    if (authenticationPromise.current) return authenticationPromise.current
    const controller = new AbortController()
    mutationControllers.current.add(controller)
    setAuthenticating(true)
    setOperationError(null)
    let operation!: Promise<void>
    operation = (async () => {
      try {
        await loginRequest(password, controller.signal)
        setAuthenticationRequired(false)
        await refetch()
      } catch (error) {
        if (!isAbortError(error)) setOperationError(getErrorMessage(error))
        throw error
      } finally {
        mutationControllers.current.delete(controller)
        if (authenticationPromise.current === operation) authenticationPromise.current = null
        setAuthenticating(false)
      }
    })()
    authenticationPromise.current = operation
    return operation
  }, [refetch])

  const signOut = useCallback(async () => {
    if (logoutPromise.current) return logoutPromise.current
    const controller = new AbortController()
    mutationControllers.current.add(controller)
    setSigningOut(true)
    setOperationError(null)
    let operation!: Promise<void>
    operation = (async () => {
      try {
        await logoutRequest(controller.signal)
      } catch (error) {
        if (!isAuthenticationError(error)) {
          if (!isAbortError(error)) setOperationError(getErrorMessage(error))
          throw error
        }
      } finally {
        mutationControllers.current.delete(controller)
        if (logoutPromise.current === operation) logoutPromise.current = null
        setSigningOut(false)
      }
      forgetAuthSession()
      requireAuthentication()
    })()
    logoutPromise.current = operation
    return operation
  }, [requireAuthentication])

  const saveProfile = useCallback(async (input: ProfileUpdate) => {
    if (profileMutation.current) return profileMutation.current
    setSavingProfile(true)
    const operation = runMutation((signal) => updateProfileRequest(input, signal)).finally(() => {
      if (profileMutation.current === operation) profileMutation.current = null
      setSavingProfile(false)
    })
    profileMutation.current = operation
    return operation
  }, [runMutation])

  const addTask = useCallback(async (input: TaskCreateInput) => {
    if (taskCreation.current) return taskCreation.current
    setCreatingTask(true)
    const operation = runMutation((signal) => createTaskRequest(input, signal)).finally(() => {
      if (taskCreation.current === operation) taskCreation.current = null
      setCreatingTask(false)
    })
    taskCreation.current = operation
    return operation
  }, [runMutation])

  const withPendingTask = useCallback(async (id: number, operation: (signal: AbortSignal) => Promise<void>) => {
    if (pendingTaskRef.current.has(id)) return
    pendingTaskRef.current.add(id)
    updatePendingSet(setPendingTaskIds, id, true)
    try {
      await runMutation(operation)
    } finally {
      pendingTaskRef.current.delete(id)
      updatePendingSet(setPendingTaskIds, id, false)
    }
  }, [runMutation])

  const editTask = useCallback((id: number, input: TaskUpdateInput) => (
    withPendingTask(id, (signal) => updateTaskRequest(id, input, signal))
  ), [withPendingTask])

  const removeTask = useCallback((id: number) => (
    withPendingTask(id, (signal) => deleteTaskRequest(id, signal))
  ), [withPendingTask])

  const addEvent = useCallback(async (input: EventCreateInput) => {
    if (eventCreation.current) return eventCreation.current
    setCreatingEvent(true)
    const operation = runMutation((signal) => createEventRequest(input, signal)).finally(() => {
      if (eventCreation.current === operation) eventCreation.current = null
      setCreatingEvent(false)
    })
    eventCreation.current = operation
    return operation
  }, [runMutation])

  const withPendingEvent = useCallback(async (id: number, operation: (signal: AbortSignal) => Promise<void>) => {
    if (pendingEventRef.current.has(id)) return
    pendingEventRef.current.add(id)
    updatePendingSet(setPendingEventIds, id, true)
    try {
      await runMutation(operation)
    } finally {
      pendingEventRef.current.delete(id)
      updatePendingSet(setPendingEventIds, id, false)
    }
  }, [runMutation])

  const editEvent = useCallback((id: number, input: EventUpdateInput) => (
    withPendingEvent(id, (signal) => updateEventRequest(id, input, signal))
  ), [withPendingEvent])

  const removeEvent = useCallback((id: number) => (
    withPendingEvent(id, (signal) => deleteEventRequest(id, signal))
  ), [withPendingEvent])

  const addConnection = useCallback(async (input: ConnectionCreateInput) => {
    if (connectionCreation.current) return connectionCreation.current
    setCreatingConnection(true)
    const operation = runMutation((signal) => createConnectionRequest(input, signal)).finally(() => {
      if (connectionCreation.current === operation) connectionCreation.current = null
      setCreatingConnection(false)
    })
    connectionCreation.current = operation
    return operation
  }, [runMutation])

  const withPendingConnection = useCallback(async (
    id: number,
    operation: (signal: AbortSignal) => Promise<void>,
    refreshOnFailure = false,
  ) => {
    if (pendingConnectionRef.current.has(id)) return
    pendingConnectionRef.current.add(id)
    updatePendingSet(setPendingConnectionIds, id, true)
    try {
      await runMutation(operation, refreshOnFailure)
    } finally {
      pendingConnectionRef.current.delete(id)
      updatePendingSet(setPendingConnectionIds, id, false)
    }
  }, [runMutation])

  const syncConnection = useCallback((id: number) => (
    withPendingConnection(
      id,
      (signal) => syncConnectionRequest(id, signal),
      true,
    )
  ), [withPendingConnection])

  const removeConnection = useCallback((id: number) => (
    withPendingConnection(id, (signal) => deleteConnectionRequest(id, signal))
  ), [withPendingConnection])

  const askSylas = useCallback(async (prompt: string, signal?: AbortSignal) => {
    const normalized = prompt.trim()
    if (!normalized) throw new Error('Enter a question for Sylas.')
    try {
      return await askAssistant(normalized, signal)
    } catch (error) {
      if (isAuthenticationError(error)) requireAuthentication()
      throw error
    }
  }, [requireAuthentication])

  const loadMoreEvents = useCallback(async () => {
    if (eventPagePromise.current) return eventPagePromise.current
    const snapshot = dashboardRef.current
    if (!snapshot?.scheduleEventsTruncated) return

    const controller = new AbortController()
    eventPageRequest.current = controller
    setLoadingMoreEvents(true)
    setOperationError(null)
    const offset = snapshot.scheduleEvents.length
    let operation!: Promise<void>
    operation = (async () => {
      try {
        const page = await getScheduleEvents(offset, controller.signal)
        if (eventPageRequest.current !== controller) return
        const current = dashboardRef.current
        if (!current) return
        const byId = new Map(current.scheduleEvents.map((event) => [event.id, event]))
        page.events.forEach((event) => byId.set(event.id, event))
        const next: DashboardPayload = {
          ...current,
          scheduleEvents: [...byId.values()].sort((left, right) => (
            Date.parse(left.startAt) - Date.parse(right.startAt) || left.id - right.id
          )),
          scheduleEventTotal: page.total,
          scheduleEventsTruncated: page.hasMore,
        }
        dashboardRef.current = next
        setDashboard(next)
      } catch (error) {
        if (!isAbortError(error)) {
          if (isAuthenticationError(error)) requireAuthentication()
          else setOperationError(getErrorMessage(error))
        }
        throw error
      } finally {
        if (eventPageRequest.current === controller) eventPageRequest.current = null
        if (eventPagePromise.current === operation) eventPagePromise.current = null
        setLoadingMoreEvents(false)
      }
    })()
    eventPagePromise.current = operation
    return operation
  }, [requireAuthentication])

  return {
    dashboard,
    authenticationRequired,
    authenticating,
    loading,
    refreshing,
    queryError,
    operationError,
    pendingTaskIds,
    pendingEventIds,
    pendingConnectionIds,
    creatingTask,
    creatingEvent,
    creatingConnection,
    savingProfile,
    signingOut,
    loadingMoreEvents,
    clearOperationError: () => setOperationError(null),
    signIn,
    signOut,
    refetch,
    loadMoreEvents,
    saveProfile,
    addTask,
    editTask,
    removeTask,
    addEvent,
    editEvent,
    removeEvent,
    addConnection,
    syncConnection,
    removeConnection,
    askSylas,
  }
}
