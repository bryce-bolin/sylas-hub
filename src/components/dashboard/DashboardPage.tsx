import { useCallback, useState } from 'react'
import {
  AlertCircle,
  ArrowRight,
  CalendarClock,
  LoaderCircle,
  RefreshCw,
  Sparkles,
  SunMedium,
  X,
} from 'lucide-react'
import type { DashboardSection } from '../AppShell'
import type { UseDashboardResult } from '../../hooks/useDashboard'
import type {
  AssistantSource,
  AssistantSuggestedAction,
  DashboardTask,
  EventCreateInput,
  ScheduleEvent,
  TaskCreateInput,
} from '../../types/dashboard'
import { AssistantPanel } from './AssistantPanel'
import { ConnectedAppsPanel } from './ConnectedAppsPanel'
import { DashboardWidgets } from './DashboardWidgets'
import { EventDialog } from './EventDialog'
import { ScheduleCard } from './ScheduleCard'
import { TaskDialog } from './TaskDialog'
import { TasksCard } from './TasksCard'

interface DashboardPageProps {
  state: UseDashboardResult
  assistantOpen: boolean
  onAssistantOpenChange: (open: boolean) => void
  onNavigate: (section: DashboardSection, targetId?: number) => void
}

export function DashboardPage({
  state,
  assistantOpen,
  onAssistantOpenChange,
  onNavigate,
}: DashboardPageProps) {
  const {
    dashboard,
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
    loadingMoreEvents,
    clearOperationError,
    refetch,
    loadMoreEvents,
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
  } = state
  const [taskDialogOpen, setTaskDialogOpen] = useState(false)
  const [editingTask, setEditingTask] = useState<DashboardTask | null>(null)
  const [eventDialogOpen, setEventDialogOpen] = useState(false)
  const [editingEvent, setEditingEvent] = useState<ScheduleEvent | null>(null)

  const canExecuteAction = useCallback((action: AssistantSuggestedAction) => {
    if (action.targetId == null || !dashboard) return false
    if (action.kind === 'open_task') return dashboard.tasks.some((task) => task.id === action.targetId)
    if (action.kind === 'open_event') return dashboard.scheduleEvents.some((event) => event.id === action.targetId)
    if (action.kind === 'sync_connection') {
      return dashboard.connections.some((connection) => connection.id === action.targetId && connection.canSync)
    }
    return false
  }, [dashboard])

  const executeAction = useCallback((action: AssistantSuggestedAction) => {
    if (!canExecuteAction(action)) return
    if (action.kind === 'open_task' && action.targetId != null) {
      onNavigate('tasks', action.targetId)
    } else if (action.kind === 'open_event' && action.targetId != null) {
      onNavigate('calendar', action.targetId)
    } else if (action.kind === 'sync_connection' && action.targetId != null) {
      onNavigate('connections', action.targetId)
      void syncConnection(action.targetId).catch(() => undefined)
    }
  }, [canExecuteAction, onNavigate, syncConnection])

  function openSource(source: AssistantSource) {
    if (source.kind === 'task') onNavigate('tasks', source.id)
    else if (source.kind === 'event') onNavigate('calendar', source.id)
    else onNavigate('connections', source.id)
  }

  if (loading && !dashboard) {
    return (
      <div className="dashboard-state-card" role="status">
        <span className="dashboard-state-icon"><LoaderCircle className="spinner" size={21} aria-hidden="true" /></span>
        <div>
          <h1>Preparing your dashboard</h1>
          <p>Loading your workspace profile, tasks, events, and connections.</p>
        </div>
      </div>
    )
  }

  if (!dashboard) {
    return (
      <div className="dashboard-state-card dashboard-state-card--error" role="alert">
        <span className="dashboard-state-icon"><AlertCircle size={21} aria-hidden="true" /></span>
        <div>
          <h1>We couldn’t load your dashboard</h1>
          <p>{queryError ?? 'The Sylas API did not return dashboard data.'}</p>
          <button type="button" onClick={() => void refetch()}>
            <RefreshCw size={14} aria-hidden="true" /> Try again
          </button>
        </div>
      </div>
    )
  }

  const firstName = dashboard.user.name.trim().split(/\s+/)[0] || dashboard.user.name
  const visibleError = operationError ?? queryError

  return (
    <div className="dashboard-grid" id="home">
      <section className="your-day" aria-labelledby="your-day-heading">
        {visibleError && (
          <div className="dashboard-inline-error" role="alert">
            <AlertCircle size={16} aria-hidden="true" />
            <span>{visibleError}</span>
            {queryError && <button type="button" onClick={() => void refetch()}>Retry refresh</button>}
            {operationError && (
              <button type="button" className="dismiss-error" onClick={clearOperationError} aria-label="Dismiss error">
                <X size={14} aria-hidden="true" />
              </button>
            )}
          </div>
        )}
        {refreshing && (
          <div className="refresh-indicator" role="status">
            <LoaderCircle className="spinner" size={14} aria-hidden="true" /> Refreshing workspace…
          </div>
        )}

        <header className="welcome-header">
          <div>
            <div className="welcome-kicker">
              <SunMedium size={15} aria-hidden="true" />
              <span>{dashboard.dateLabel}</span>
            </div>
            <h1 id="your-day-heading">{dashboard.greeting}, {firstName}</h1>
            <p>Your workspace reflects the latest data returned by Sylas.</p>
          </div>
          <div className="day-chip">
            <CalendarClock size={16} aria-hidden="true" />
            <span>
              <small>Next event</small>
              {dashboard.nextEvent}
            </span>
          </div>
        </header>

        <article className="daily-briefing">
          <div className="briefing-orb" aria-hidden="true"><Sparkles size={22} /></div>
          <div className="briefing-copy">
            <span className="briefing-label">Workspace briefing</span>
            <h2>{dashboard.briefing.summary}</h2>
            {dashboard.briefing.note && <p>{dashboard.briefing.note}</p>}
          </div>
          <button
            className="ask-sylas-button"
            type="button"
            aria-expanded={assistantOpen}
            aria-controls="assistant"
            onClick={() => onAssistantOpenChange(!assistantOpen)}
          >
            Ask Sylas <ArrowRight size={15} aria-hidden="true" />
          </button>
        </article>

        {assistantOpen && (
          <AssistantPanel
            onAsk={askSylas}
            onClose={() => onAssistantOpenChange(false)}
            canExecuteAction={canExecuteAction}
            onExecuteAction={executeAction}
            onOpenSource={openSource}
          />
        )}

        <div className="day-workspace">
          <ScheduleCard
            dateLabel={dashboard.dateLabel}
            events={dashboard.scheduleEvents}
            timezone={dashboard.user.timezone}
            pendingEventIds={pendingEventIds}
            totalEvents={dashboard.scheduleEventTotal}
            hasMoreEvents={dashboard.scheduleEventsTruncated}
            loadingMoreEvents={loadingMoreEvents}
            onLoadMore={loadMoreEvents}
            onAddEvent={() => { setEditingEvent(null); setEventDialogOpen(true) }}
            onEditEvent={(event) => { setEditingEvent(event); setEventDialogOpen(true) }}
            onDeleteEvent={removeEvent}
          />
          <TasksCard
            tasks={dashboard.tasks}
            pendingTaskIds={pendingTaskIds}
            timezone={dashboard.user.timezone}
            onToggleTask={(taskId, completed) => editTask(taskId, { completed })}
            onAddTask={() => { setEditingTask(null); setTaskDialogOpen(true) }}
            onEditTask={(task) => { setEditingTask(task); setTaskDialogOpen(true) }}
            onDeleteTask={removeTask}
          />
        </div>

        <DashboardWidgets
          weeklyProgress={dashboard.weeklyProgress}
          recommendation={dashboard.recommendation}
          canExecuteAction={canExecuteAction}
          onExecuteAction={executeAction}
        />
      </section>

      <ConnectedAppsPanel
        connections={dashboard.connections}
        activities={dashboard.appActivities}
        pendingConnectionIds={pendingConnectionIds}
        creatingConnection={creatingConnection}
        onAddConnection={addConnection}
        onSyncConnection={syncConnection}
        onDeleteConnection={removeConnection}
      />

      <TaskDialog
        open={taskDialogOpen}
        task={editingTask}
        busy={editingTask ? pendingTaskIds.has(editingTask.id) : creatingTask}
        timezone={dashboard.user.timezone}
        onClose={() => setTaskDialogOpen(false)}
        onSave={(input: TaskCreateInput) => editingTask ? editTask(editingTask.id, input) : addTask(input)}
      />
      <EventDialog
        open={eventDialogOpen}
        event={editingEvent}
        busy={editingEvent ? pendingEventIds.has(editingEvent.id) : creatingEvent}
        timezone={dashboard.user.timezone}
        onClose={() => setEventDialogOpen(false)}
        onSave={(input: EventCreateInput) => editingEvent ? editEvent(editingEvent.id, input) : addEvent(input)}
      />
    </div>
  )
}
