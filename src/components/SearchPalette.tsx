import { useEffect, useMemo, useState } from 'react'
import { CalendarDays, CircleCheckBig, Search, Waypoints } from 'lucide-react'
import type { DashboardPayload, SearchResult } from '../types/dashboard'
import { formatDateTime } from '../utils/dashboardFormat'
import { Modal } from './Modal'

interface SearchPaletteProps {
  open: boolean
  dashboard: DashboardPayload | null
  onClose: () => void
  onSelect: (result: SearchResult) => void
}

function searchableResults(dashboard: DashboardPayload | null): SearchResult[] {
  if (!dashboard) return []
  return [
    ...dashboard.tasks.map((task) => ({
      id: `task-${task.id}`,
      type: 'task' as const,
      title: task.title,
      detail: task.completed
        ? 'Completed task'
        : `${task.priority === 'normal' ? 'Normal' : task.priority} priority${task.dueAt ? ` · ${formatDateTime(task.dueAt, dashboard.user.timezone)}` : ''}`,
      targetId: task.id,
    })),
    ...dashboard.scheduleEvents.map((event) => ({
      id: `event-${event.id}`,
      type: 'event' as const,
      title: event.title,
      detail: `${formatDateTime(event.startAt, dashboard.user.timezone)} · ${event.source}`,
      targetId: event.id,
      externalUrl: event.externalUrl,
    })),
    ...dashboard.appActivities.map((activity) => ({
      id: `activity-${activity.id}`,
      type: 'activity' as const,
      title: activity.title,
      detail: `${activity.app} · ${activity.description}`,
      targetId: activity.id,
      externalUrl: activity.externalUrl,
    })),
  ]
}

export function SearchPalette({ open, dashboard, onClose, onSelect }: SearchPaletteProps) {
  const [query, setQuery] = useState('')
  useEffect(() => {
    if (open) setQuery('')
  }, [open])

  const results = useMemo(() => {
    const allResults = searchableResults(dashboard)
    const normalized = query.trim().toLowerCase()
    if (!normalized) return allResults.slice(0, 8)
    return allResults
      .filter((result) => `${result.title} ${result.detail} ${result.type}`.toLowerCase().includes(normalized))
      .slice(0, 20)
  }, [dashboard, query])

  return (
    <Modal
      open={open}
      title="Search workspace"
      description="Find a loaded task, event, or connected-app update."
      size="large"
      onClose={onClose}
    >
      <label className="palette-search">
        <Search size={18} aria-hidden="true" />
        <span className="sr-only">Search tasks, events, and activity</span>
        <input
          autoFocus
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Type to search…"
        />
        <kbd>Esc</kbd>
      </label>
      <div className="palette-results" role="listbox" aria-label="Workspace search results">
        {results.map((result) => {
          const Icon = result.type === 'task'
            ? CircleCheckBig
            : result.type === 'event'
              ? CalendarDays
              : Waypoints
          return (
            <button
              type="button"
              role="option"
              aria-selected="false"
              className="palette-result"
              key={result.id}
              onClick={() => onSelect(result)}
            >
              <span className={`palette-result-icon palette-result-icon--${result.type}`}>
                <Icon size={17} aria-hidden="true" />
              </span>
              <span>
                <strong>{result.title}</strong>
                <small>{result.detail}</small>
              </span>
              <em>{result.type}</em>
            </button>
          )
        })}
        {!results.length && (
          <div className="empty-state empty-state--compact">
            <Search size={20} aria-hidden="true" />
            <strong>No matching workspace items</strong>
            <p>Try a task title, event name, app, or activity keyword.</p>
          </div>
        )}
      </div>
    </Modal>
  )
}
