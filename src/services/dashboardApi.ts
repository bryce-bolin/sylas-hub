import type {
  AppActivity,
  AssistantAnswer,
  AssistantSource,
  AssistantSuggestedAction,
  ConnectionCreateInput,
  DashboardConnection,
  DashboardPayload,
  DashboardRecommendation,
  DashboardTask,
  EventCreateInput,
  EventUpdateInput,
  ProfileUpdate,
  ScheduleEventPage,
  ScheduleEvent,
  TaskCreateInput,
  TaskUpdateInput,
  WeeklyProgressPoint,
} from '../types/dashboard'
import {
  currentCsrfToken,
  forgetAuthSession,
  hasCsrfToken,
  rememberCsrfToken,
} from './authSession'

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '')
const REQUEST_TIMEOUT_MS = 12_000
const CONNECTOR_REQUEST_TIMEOUT_MS = 65_000

export class DashboardApiError extends Error {
  readonly status: number | null
  readonly details: unknown

  constructor(message: string, status: number | null = null, details?: unknown) {
    super(message)
    this.name = 'DashboardApiError'
    this.status = status
    this.details = details
  }
}

function isAbortError(error: unknown) {
  return error instanceof DOMException && error.name === 'AbortError'
}

function errorMessageFromBody(body: unknown, fallback: string) {
  if (!body || typeof body !== 'object') return fallback

  const payload = body as Record<string, unknown>
  const nestedError = payload.error && typeof payload.error === 'object' && !Array.isArray(payload.error)
    ? payload.error as Record<string, unknown>
    : null
  if (typeof nestedError?.message === 'string' && nestedError.message.trim()) {
    return nestedError.message
  }
  const detail = payload.detail
  if (typeof detail === 'string' && detail.trim()) return detail
  if (Array.isArray(detail)) {
    const messages = detail.flatMap((item) => {
      if (!item || typeof item !== 'object') return []
      const message = (item as Record<string, unknown>).msg
      return typeof message === 'string' ? [message] : []
    })
    if (messages.length) return messages.join('. ')
  }

  for (const key of ['message', 'error']) {
    const message = payload[key]
    if (typeof message === 'string' && message.trim()) return message
  }
  return fallback
}

async function request(
  path: string,
  init: RequestInit = {},
  timeoutMs = REQUEST_TIMEOUT_MS,
): Promise<unknown> {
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
  }, timeoutMs)

  let response: Response
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers,
      signal: controller.signal,
      credentials: 'include',
    })
  } catch (error) {
    if (timedOut) {
      throw new DashboardApiError('The request timed out. Check the connection and try again.')
    }
    if (isAbortError(error)) throw error
    throw new DashboardApiError(
      'Unable to reach the Sylas API. Check the server connection and try again.',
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
        throw new DashboardApiError('The Sylas API returned invalid JSON.', response.status, error)
      }
    }
  }

  if (!response.ok) {
    throw new DashboardApiError(
      errorMessageFromBody(body, `Request failed with status ${response.status}.`),
      response.status,
      body,
    )
  }
  return body
}

function objectValue(value: unknown, context: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new DashboardApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value as Record<string, unknown>
}

function pick(record: Record<string, unknown>, ...keys: string[]) {
  for (const key of keys) {
    if (record[key] !== undefined) return record[key]
  }
  return undefined
}

function requiredString(value: unknown, context: string) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new DashboardApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value.trim()
}

function stringValue(value: unknown, context: string) {
  if (typeof value !== 'string') {
    throw new DashboardApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value
}

function nullableString(value: unknown, context: string) {
  if (value === null) return null
  return stringValue(value, context)
}

function booleanValue(value: unknown, context: string) {
  if (typeof value !== 'boolean') {
    throw new DashboardApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value
}

function integerValue(value: unknown, context: string, minimum = 0) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum) {
    throw new DashboardApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value
}

function entityId(value: unknown, context: string) {
  return integerValue(value, context, 1)
}

function timestamp(value: unknown, context: string) {
  const text = requiredString(value, context)
  if (!Number.isFinite(Date.parse(text))) {
    throw new DashboardApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return text
}

function arrayValue(value: unknown, context: string) {
  if (!Array.isArray(value)) {
    throw new DashboardApiError(`The Sylas API returned an invalid ${context}.`)
  }
  return value
}

function parseActivity(value: unknown): AppActivity {
  const item = objectValue(value, 'activity')
  const app = requiredString(item.app, 'activity app')
  const rawIcon = requiredString(item.icon, 'activity icon')
  return {
    id: entityId(item.id, 'activity id'),
    app,
    icon: rawIcon as AppActivity['icon'],
    title: requiredString(item.title, 'activity title'),
    description: stringValue(item.description, 'activity description'),
    occurredAt: timestamp(pick(item, 'occurredAt', 'occurred_at'), 'activity timestamp'),
    externalUrl: nullableString(pick(item, 'externalUrl', 'external_url'), 'activity external URL'),
  }
}

function parseEvent(value: unknown): ScheduleEvent {
  const item = objectValue(value, 'event')
  return {
    id: entityId(item.id, 'event id'),
    title: requiredString(item.title, 'event title'),
    detail: stringValue(item.detail, 'event detail'),
    startAt: timestamp(pick(item, 'startAt', 'start_at'), 'event start time'),
    endAt: timestamp(pick(item, 'endAt', 'end_at'), 'event end time'),
    source: requiredString(item.source, 'event source'),
    externalUrl: nullableString(pick(item, 'externalUrl', 'external_url'), 'event external URL'),
    connectionId: pick(item, 'connectionId', 'connection_id') == null
      ? null
      : entityId(pick(item, 'connectionId', 'connection_id'), 'event connection id'),
  }
}

const taskStatuses = new Set(['todo', 'in_progress'])
const taskPriorities = new Set(['low', 'normal', 'high'])

function parseTask(value: unknown): DashboardTask {
  const item = objectValue(value, 'task')
  const status = item.status
  const priority = item.priority
  if (typeof item.completed !== 'boolean') {
    throw new DashboardApiError('The Sylas API returned an invalid task completion state.')
  }
  if (typeof status !== 'string' || !taskStatuses.has(status)) {
    throw new DashboardApiError('The Sylas API returned an invalid task status.')
  }
  if (typeof priority !== 'string' || !taskPriorities.has(priority)) {
    throw new DashboardApiError('The Sylas API returned an invalid task priority.')
  }
  return {
    id: entityId(item.id, 'task id'),
    title: requiredString(item.title, 'task title'),
    description: stringValue(item.description, 'task description'),
    source: requiredString(item.source, 'task source'),
    completed: item.completed,
    status: status as DashboardTask['status'],
    priority: priority as DashboardTask['priority'],
    dueAt: pick(item, 'dueAt', 'due_at') == null
      ? null
      : timestamp(pick(item, 'dueAt', 'due_at'), 'task due date'),
  }
}

function parseWeeklyPoint(value: unknown): WeeklyProgressPoint {
  const item = objectValue(value, 'weekly progress point')
  const parsedValue = integerValue(item.value, 'weekly progress value')
  const parsedCount = integerValue(item.count, 'weekly completion count')
  if (parsedValue > 100) {
    throw new DashboardApiError('The Sylas API returned invalid weekly progress.')
  }
  return {
    day: requiredString(item.day, 'weekly progress day'),
    date: timestamp(item.date, 'weekly progress date'),
    value: parsedValue,
    count: parsedCount,
  }
}

function parseSuggestedAction(value: unknown): AssistantSuggestedAction | null {
  if (value == null) return null
  const item = objectValue(value, 'suggested action')
  const rawTargetId = pick(item, 'targetId', 'target_id')
  const kind = item.kind
  if (kind !== 'open_task' && kind !== 'open_event' && kind !== 'sync_connection') {
    throw new DashboardApiError('The Sylas API returned an invalid suggested action kind.')
  }
  return {
    kind,
    label: requiredString(item.label, 'suggested action label'),
    targetId: rawTargetId == null ? null : entityId(rawTargetId, 'suggested action target'),
  }
}

function parseRecommendation(value: unknown): DashboardRecommendation | null {
  if (value == null) return null
  const item = objectValue(value, 'recommendation')
  const suggestedAction = parseSuggestedAction(
    pick(item, 'suggestedAction', 'suggested_action'),
  )
  if (!suggestedAction) {
    throw new DashboardApiError('The Sylas API returned a recommendation without an action.')
  }
  return {
    title: requiredString(item.title, 'recommendation title'),
    detail: stringValue(item.detail, 'recommendation detail'),
    suggestedAction,
  }
}

const connectionProviders = new Set(['github', 'icalendar'])
const connectionStates = new Set(['never_synced', 'connected', 'error'])

function parseConnection(value: unknown): DashboardConnection {
  const item = objectValue(value, 'connection')
  const provider = item.provider
  const state = item.state
  if (typeof provider !== 'string' || !connectionProviders.has(provider)) {
    throw new DashboardApiError('The Sylas API returned an unsupported connection provider.')
  }
  if (typeof state !== 'string' || !connectionStates.has(state)) {
    throw new DashboardApiError('The Sylas API returned an invalid connection state.')
  }
  const lastSyncedAt = pick(item, 'lastSyncedAt', 'last_synced_at')
  return {
    id: entityId(item.id, 'connection id'),
    provider: provider as DashboardConnection['provider'],
    state: state as DashboardConnection['state'],
    lastSyncedAt: lastSyncedAt == null ? null : timestamp(lastSyncedAt, 'last sync time'),
    error: nullableString(item.error, 'connection error'),
    accountLabel: requiredString(
      pick(item, 'accountLabel', 'account_label'),
      'connection account label',
    ),
    canSync: booleanValue(pick(item, 'canSync', 'can_sync'), 'connection sync capability'),
  }
}

function parseDashboard(value: unknown): DashboardPayload {
  const payload = objectValue(value, 'dashboard')
  const user = objectValue(payload.user, 'dashboard user')
  const briefing = objectValue(payload.briefing, 'dashboard briefing')
  return {
    user: {
      name: requiredString(user.name, 'user name'),
      workspaceName: requiredString(
        pick(user, 'workspaceName', 'workspace_name'),
        'workspace name',
      ),
      timezone: requiredString(user.timezone, 'workspace timezone'),
    },
    dateLabel: requiredString(pick(payload, 'dateLabel', 'date_label'), 'date label'),
    greeting: requiredString(payload.greeting, 'greeting'),
    nextEvent: requiredString(pick(payload, 'nextEvent', 'next_event'), 'next event summary'),
    briefing: {
      summary: requiredString(briefing.summary, 'briefing summary'),
      note: stringValue(briefing.note, 'briefing note'),
    },
    recommendation: parseRecommendation(payload.recommendation),
    appActivities: arrayValue(
      pick(payload, 'appActivities', 'app_activities'),
      'activity list',
    ).map(parseActivity),
    scheduleEvents: arrayValue(
      pick(payload, 'scheduleEvents', 'schedule_events'),
      'event list',
    ).map(parseEvent),
    scheduleEventTotal: integerValue(
      pick(payload, 'scheduleEventTotal', 'schedule_event_total'),
      'schedule event total',
    ),
    scheduleEventsTruncated: booleanValue(
      pick(payload, 'scheduleEventsTruncated', 'schedule_events_truncated'),
      'schedule truncation state',
    ),
    tasks: arrayValue(payload.tasks, 'task list').map(parseTask),
    weeklyProgress: arrayValue(
      pick(payload, 'weeklyProgress', 'weekly_progress'),
      'weekly progress',
    ).map(parseWeeklyPoint),
    connections: arrayValue(payload.connections, 'connection list').map(parseConnection),
  }
}

function parseSource(value: unknown): AssistantSource {
  const item = objectValue(value, 'assistant source')
  const kind = item.kind
  if (kind !== 'task' && kind !== 'event' && kind !== 'connection') {
    throw new DashboardApiError('The Sylas API returned an invalid assistant source.')
  }
  return {
    kind,
    id: entityId(item.id, 'assistant source id'),
    label: requiredString(item.label, 'assistant source label'),
  }
}

function parseAssistantAnswer(value: unknown): AssistantAnswer {
  const payload = objectValue(value, 'assistant answer')
  return {
    answer: requiredString(payload.answer, 'assistant answer'),
    sources: arrayValue(payload.sources, 'assistant sources').map(parseSource),
    suggestedAction: parseSuggestedAction(
      pick(payload, 'suggestedAction', 'suggested_action'),
    ),
  }
}

function parseScheduleEventPage(value: unknown): ScheduleEventPage {
  const payload = objectValue(value, 'schedule event page')
  return {
    events: arrayValue(payload.events, 'schedule event page items').map(parseEvent),
    offset: integerValue(payload.offset, 'schedule event page offset'),
    limit: integerValue(payload.limit, 'schedule event page limit', 1),
    total: integerValue(payload.total, 'schedule event page total'),
    hasMore: booleanValue(pick(payload, 'hasMore', 'has_more'), 'schedule event page state'),
  }
}

function jsonBody(body: unknown): Pick<RequestInit, 'body' | 'headers'> {
  return { body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } }
}

export async function getDashboard(signal?: AbortSignal) {
  return parseDashboard(await request('/api/dashboard', { signal }))
}

function rememberAuthentication(value: unknown) {
  const payload = objectValue(value, 'authentication response')
  if (payload.authenticated !== true) {
    throw new DashboardApiError('Sylas could not establish an authenticated session.')
  }
  const csrfToken = requiredString(
    pick(payload, 'csrfToken', 'csrf_token'),
    'authentication CSRF token',
  )
  rememberCsrfToken(csrfToken)
}

export async function ensureAuthSession(signal?: AbortSignal) {
  if (hasCsrfToken()) return
  rememberAuthentication(await request('/api/auth/session', { signal }))
}

export async function login(password: string, signal?: AbortSignal) {
  if (!password || password.length > 1024) {
    throw new DashboardApiError('Enter your Sylas password.')
  }
  const payload = await request('/api/auth/login', {
    method: 'POST',
    ...jsonBody({ password }),
    signal,
  })
  rememberAuthentication(payload)
}

export async function logout(signal?: AbortSignal) {
  await request('/api/auth/logout', { method: 'POST', signal })
  forgetAuthSession()
}

export async function getScheduleEvents(offset: number, signal?: AbortSignal) {
  const query = new URLSearchParams({ offset: String(offset), limit: '500' })
  return parseScheduleEventPage(await request(`/api/events?${query.toString()}`, { signal }))
}

export async function updateProfile(update: ProfileUpdate, signal?: AbortSignal) {
  await request('/api/profile', { method: 'PATCH', ...jsonBody(update), signal })
}

export async function createTask(input: TaskCreateInput, signal?: AbortSignal) {
  await request('/api/tasks', { method: 'POST', ...jsonBody(input), signal })
}

export async function updateTask(id: number, update: TaskUpdateInput, signal?: AbortSignal) {
  await request(`/api/tasks/${encodeURIComponent(String(id))}`, {
    method: 'PATCH', ...jsonBody(update), signal,
  })
}

export async function deleteTask(id: number, signal?: AbortSignal) {
  await request(`/api/tasks/${encodeURIComponent(String(id))}`, { method: 'DELETE', signal })
}

export async function createEvent(input: EventCreateInput, signal?: AbortSignal) {
  await request('/api/events', { method: 'POST', ...jsonBody(input), signal })
}

export async function updateEvent(id: number, update: EventUpdateInput, signal?: AbortSignal) {
  await request(`/api/events/${encodeURIComponent(String(id))}`, {
    method: 'PATCH', ...jsonBody(update), signal,
  })
}

export async function deleteEvent(id: number, signal?: AbortSignal) {
  await request(`/api/events/${encodeURIComponent(String(id))}`, { method: 'DELETE', signal })
}

export async function createConnection(input: ConnectionCreateInput, signal?: AbortSignal) {
  await request('/api/connections', { method: 'POST', ...jsonBody(input), signal })
}

export async function syncConnection(id: number, signal?: AbortSignal) {
  await request(`/api/connections/${encodeURIComponent(String(id))}/sync`, {
    method: 'POST', signal,
  }, CONNECTOR_REQUEST_TIMEOUT_MS)
}

export async function deleteConnection(id: number, signal?: AbortSignal) {
  await request(`/api/connections/${encodeURIComponent(String(id))}`, {
    method: 'DELETE', signal,
  })
}

export async function askAssistant(prompt: string, signal?: AbortSignal) {
  return parseAssistantAnswer(await request('/api/assistant/ask', {
    method: 'POST', ...jsonBody({ prompt }), signal,
  }))
}
