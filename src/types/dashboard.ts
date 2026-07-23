export type EntityId = number

export type AppIconName =
  | 'calendar'
  | 'gmail'
  | 'google_calendar'
  | 'canvas'
  | 'slack'
  | 'github'
  | (string & {})

export interface AppActivity {
  id: EntityId
  app: string
  icon: AppIconName
  title: string
  description: string
  occurredAt: string
  externalUrl?: string | null
}

export interface ScheduleEvent {
  id: EntityId
  title: string
  detail: string
  startAt: string
  endAt: string
  source: string
  externalUrl?: string | null
  connectionId?: EntityId | null
}

export type TaskStatus = 'todo' | 'in_progress'
export type TaskPriority = 'low' | 'normal' | 'high'

export interface DashboardTask {
  id: EntityId
  title: string
  description: string
  source: string
  completed: boolean
  status: TaskStatus
  priority: TaskPriority
  dueAt?: string | null
}

export interface DashboardUser {
  name: string
  workspaceName: string
  timezone?: string | null
}

export interface DashboardBriefing {
  summary: string
  note: string
}

export type AssistantSuggestedActionKind = 'open_task' | 'open_event' | 'sync_connection'

export interface AssistantSuggestedAction {
  kind: AssistantSuggestedActionKind
  label: string
  targetId?: EntityId | null
}

export interface DashboardRecommendation {
  title: string
  detail: string
  suggestedAction?: AssistantSuggestedAction | null
}

export interface WeeklyProgressPoint {
  day: string
  date: string
  value: number
  count: number
}

export type ConnectionProvider = 'github' | 'icalendar'
export type ConnectionState = 'never_synced' | 'connected' | 'error'

export interface DashboardConnection {
  id: EntityId
  provider: ConnectionProvider
  state: ConnectionState
  lastSyncedAt?: string | null
  error?: string | null
  accountLabel: string
  canSync: boolean
}

export interface DashboardPayload {
  user: DashboardUser
  dateLabel: string
  greeting: string
  nextEvent: string
  briefing: DashboardBriefing
  recommendation: DashboardRecommendation | null
  appActivities: AppActivity[]
  scheduleEvents: ScheduleEvent[]
  scheduleEventTotal: number
  scheduleEventsTruncated: boolean
  tasks: DashboardTask[]
  weeklyProgress: WeeklyProgressPoint[]
  connections: DashboardConnection[]
}

export interface ScheduleEventPage {
  events: ScheduleEvent[]
  offset: number
  limit: number
  total: number
  hasMore: boolean
}

export interface ProfileUpdate {
  name: string
  workspaceName: string
  timezone?: string
}

export interface TaskCreateInput {
  title: string
  description?: string
  source?: string
  status: TaskStatus
  priority: TaskPriority
  dueAt?: string | null
}

export type TaskUpdateInput = Partial<TaskCreateInput> & { completed?: boolean }

export interface EventCreateInput {
  title: string
  detail: string
  startAt: string
  endAt: string
  source: string
  externalUrl?: string | null
}

export type EventUpdateInput = Partial<EventCreateInput>

export type ConnectionCreateInput =
  | { provider: 'github'; accountLabel?: string; config: { username: string } }
  | { provider: 'icalendar'; accountLabel?: string; config: { url: string } }

export interface AssistantSource {
  kind: 'task' | 'event' | 'connection'
  id: EntityId
  label: string
}

export interface AssistantAnswer {
  answer: string
  sources: AssistantSource[]
  suggestedAction?: AssistantSuggestedAction | null
}

export interface SearchResult {
  id: string
  type: 'task' | 'event' | 'activity'
  title: string
  detail: string
  targetId: EntityId
  externalUrl?: string | null
}
