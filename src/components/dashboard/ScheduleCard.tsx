import { Fragment } from 'react'
import {
  CalendarDays,
  Clock3,
  Edit3,
  ExternalLink,
  LoaderCircle,
  LockKeyhole,
  Plus,
  Trash2,
} from 'lucide-react'
import type { ScheduleEvent } from '../../types/dashboard'
import { formatDayLabel, formatDuration, formatTime, safeExternalUrl } from '../../utils/dashboardFormat'

interface ScheduleCardProps {
  dateLabel: string
  events: ScheduleEvent[]
  timezone?: string | null
  pendingEventIds: ReadonlySet<number>
  totalEvents: number
  hasMoreEvents: boolean
  loadingMoreEvents: boolean
  onLoadMore: () => Promise<void>
  onAddEvent: () => void
  onEditEvent: (event: ScheduleEvent) => void
  onDeleteEvent: (eventId: number) => Promise<void>
}

export function ScheduleCard({
  dateLabel,
  events,
  timezone,
  pendingEventIds,
  totalEvents,
  hasMoreEvents,
  loadingMoreEvents,
  onLoadMore,
  onAddEvent,
  onEditEvent,
  onDeleteEvent,
}: ScheduleCardProps) {
  const orderedEvents = [...events].sort((a, b) => Date.parse(a.startAt) - Date.parse(b.startAt))
  const totalMinutes = orderedEvents.reduce((total, event) => (
    total + Math.max(0, Math.round((Date.parse(event.endAt) - Date.parse(event.startAt)) / 60_000))
  ), 0)
  const totalDuration = `${Math.floor(totalMinutes / 60)}h${totalMinutes % 60 ? ` ${totalMinutes % 60}m` : ''}`

  return (
    <section className="dashboard-card schedule-card" aria-labelledby="schedule-heading" id="calendar">
      <div className="card-heading-row">
        <div>
          <span className="section-kicker">Starting {dateLabel}</span>
          <h2 id="schedule-heading">Schedule</h2>
        </div>
        <button className="compact-action-button" type="button" onClick={onAddEvent}>
          <Plus size={15} aria-hidden="true" /> Add event
        </button>
      </div>

      {orderedEvents.length > 0 && (
        <div className="schedule-summary">
          <span><CalendarDays size={15} aria-hidden="true" /> {totalEvents} {totalEvents === 1 ? 'event' : 'events'}</span>
          <span><Clock3 size={15} aria-hidden="true" /> {totalDuration} loaded</span>
        </div>
      )}

      <div className="timeline">
        {orderedEvents.map((event, index) => {
          const busy = pendingEventIds.has(event.id)
          const externalUrl = safeExternalUrl(event.externalUrl)
          const imported = event.connectionId != null
          const dayLabel = formatDayLabel(event.startAt, timezone)
          const previousDay = index > 0 ? formatDayLabel(orderedEvents[index - 1].startAt, timezone) : null
          return (
            <Fragment key={event.id}>
              {dayLabel !== previousDay && <h3 className="schedule-day-divider">{dayLabel}</h3>}
              <article className="timeline-row" id={`event-${event.id}`} aria-busy={busy}>
              <div className="timeline-time">
                <strong>{formatTime(event.startAt, timezone)}</strong>
                <span>{formatDuration(event.startAt, event.endAt)}</span>
              </div>
              <div className="timeline-track" aria-hidden="true">
                <span className={`timeline-dot timeline-dot--${imported ? 'primary' : 'neutral'}`} />
              </div>
              <div className={`event-card event-card--${imported ? 'primary' : 'neutral'}`}>
                <div className="event-copy">
                  <h3>{event.title}</h3>
                  <p>{event.detail || event.source}</p>
                  <span className="event-source">
                    {imported && <LockKeyhole size={12} aria-hidden="true" />}
                    {event.source} · until {formatTime(event.endAt, timezone)}
                  </span>
                </div>
                <div className="event-actions">
                  {busy && <LoaderCircle className="spinner" size={15} aria-label="Updating event" />}
                  {externalUrl && (
                    <a className="row-icon-button" href={externalUrl} target="_blank" rel="noreferrer" aria-label={`Open ${event.title} at source`}>
                      <ExternalLink size={14} aria-hidden="true" />
                    </a>
                  )}
                  {!imported && (
                    <>
                      <button type="button" className="row-icon-button" disabled={busy} aria-label={`Edit ${event.title}`} onClick={() => onEditEvent(event)}>
                        <Edit3 size={14} aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        className="row-icon-button row-icon-button--danger"
                        disabled={busy}
                        aria-label={`Delete ${event.title}`}
                        onClick={() => {
                          if (window.confirm(`Delete “${event.title}”? This cannot be undone.`)) {
                            void onDeleteEvent(event.id).catch(() => undefined)
                          }
                        }}
                      >
                        <Trash2 size={14} aria-hidden="true" />
                      </button>
                    </>
                  )}
                </div>
              </div>
              </article>
            </Fragment>
          )
        })}
        {!orderedEvents.length && (
          <div className="empty-state">
            <CalendarDays size={22} aria-hidden="true" />
            <strong>No upcoming events</strong>
            <p>Add an event or connect an iCalendar feed to build your schedule.</p>
            <button type="button" className="secondary-button" onClick={onAddEvent}>
              <Plus size={15} aria-hidden="true" /> Add your first event
            </button>
          </div>
        )}
        {hasMoreEvents && (
          <button
            type="button"
            className="secondary-button schedule-load-more"
            disabled={loadingMoreEvents}
            onClick={() => void onLoadMore().catch(() => undefined)}
          >
            {loadingMoreEvents && <LoaderCircle className="spinner" size={14} aria-hidden="true" />}
            {loadingMoreEvents
              ? 'Loading more…'
              : `Load more events (${orderedEvents.length} of ${totalEvents})`}
          </button>
        )}
      </div>
    </section>
  )
}
