import { type FormEvent, useEffect, useState } from 'react'
import { LoaderCircle } from 'lucide-react'
import type { EventCreateInput, ScheduleEvent } from '../../types/dashboard'
import { fromDateTimeLocal, toDateTimeLocal } from '../../utils/dashboardFormat'
import { Modal } from '../Modal'

interface EventDialogProps {
  open: boolean
  event: ScheduleEvent | null
  busy: boolean
  timezone?: string | null
  onClose: () => void
  onSave: (input: EventCreateInput) => Promise<void>
}

function defaultEventTimes(timezone?: string | null) {
  const localNow = toDateTimeLocal(new Date().toISOString(), timezone)
  const wallClock = new Date(`${localNow}:00Z`)
  wallClock.setUTCSeconds(0, 0)
  wallClock.setUTCMinutes(wallClock.getUTCMinutes() < 30 ? 30 : 60)
  const start = wallClock.toISOString().slice(0, 16)
  const end = new Date(wallClock.getTime() + 60 * 60_000).toISOString().slice(0, 16)
  return { start, end }
}

export function EventDialog({ open, event, busy, timezone, onClose, onSave }: EventDialogProps) {
  const [title, setTitle] = useState('')
  const [detail, setDetail] = useState('')
  const [startAt, setStartAt] = useState('')
  const [endAt, setEndAt] = useState('')
  const [source, setSource] = useState('local')
  const [externalUrl, setExternalUrl] = useState('')
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    const defaults = defaultEventTimes(timezone)
    setTitle(event?.title ?? '')
    setDetail(event?.detail ?? '')
    setStartAt(toDateTimeLocal(event?.startAt, timezone) || defaults.start)
    setEndAt(toDateTimeLocal(event?.endAt, timezone) || defaults.end)
    setSource(event?.source ?? 'local')
    setExternalUrl(event?.externalUrl ?? '')
    setError(null)
  }, [event, open, timezone])

  async function submit(formEvent: FormEvent<HTMLFormElement>) {
    formEvent.preventDefault()
    try {
      if (!title.trim()) throw new Error('Enter an event title.')
      const normalizedStart = fromDateTimeLocal(startAt, timezone)
      const normalizedEnd = fromDateTimeLocal(endAt, timezone)
      if (Date.parse(normalizedEnd) <= Date.parse(normalizedStart)) {
        throw new Error('The event must end after it starts.')
      }
      let normalizedUrl: string | null = null
      if (externalUrl.trim()) {
        const url = new URL(externalUrl.trim())
        if (url.protocol !== 'https:') throw new Error('External event links must use HTTPS.')
        normalizedUrl = url.toString()
      }
      setError(null)
      await onSave({
        title: title.trim(),
        detail: detail.trim(),
        startAt: normalizedStart,
        endAt: normalizedEnd,
        source: source.trim() || 'local',
        externalUrl: normalizedUrl,
      })
      onClose()
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'The event could not be saved.')
    }
  }

  return (
    <Modal
      open={open}
      title={event ? 'Edit event' : 'Add event'}
      description={event ? 'Update this calendar event.' : 'Create an event in the Sylas workspace calendar.'}
      onClose={onClose}
    >
      <form className="entity-form" onSubmit={(formEvent) => void submit(formEvent)}>
        <label>
          <span>Title</span>
          <input autoFocus value={title} onChange={(inputEvent) => setTitle(inputEvent.target.value)} maxLength={200} required />
        </label>
        <label>
          <span>Details <em>optional</em></span>
          <textarea value={detail} onChange={(inputEvent) => setDetail(inputEvent.target.value)} rows={3} maxLength={4000} />
        </label>
        <div className="form-grid">
          <label>
            <span>Starts</span>
            <input type="datetime-local" value={startAt} onChange={(inputEvent) => setStartAt(inputEvent.target.value)} required />
          </label>
          <label>
            <span>Ends</span>
            <input type="datetime-local" value={endAt} onChange={(inputEvent) => setEndAt(inputEvent.target.value)} required />
          </label>
        </div>
        <label>
          <span>Source</span>
          <input value={source} onChange={(inputEvent) => setSource(inputEvent.target.value)} maxLength={100} />
        </label>
        <label>
          <span>External link <em>optional, HTTPS</em></span>
          <input type="url" value={externalUrl} onChange={(inputEvent) => setExternalUrl(inputEvent.target.value)} maxLength={2048} placeholder="https://…" />
        </label>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="form-actions">
          <button type="button" className="secondary-button" onClick={onClose}>Cancel</button>
          <button type="submit" className="primary-button" disabled={busy}>
            {busy && <LoaderCircle className="spinner" size={15} aria-hidden="true" />}
            {busy ? 'Saving…' : event ? 'Save event' : 'Add event'}
          </button>
        </div>
      </form>
    </Modal>
  )
}
