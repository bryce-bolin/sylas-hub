export function safeExternalUrl(value?: string | null) {
  if (!value) return null
  try {
    const url = new URL(value)
    const supportedProtocol = url.protocol === 'https:' || url.protocol === 'http:'
    return supportedProtocol && !url.username && !url.password ? url.toString() : null
  } catch {
    return null
  }
}

export function formatRelativeTime(value?: string | null, now = Date.now()) {
  if (!value) return 'Never synced'
  const timestamp = Date.parse(value)
  if (!Number.isFinite(timestamp)) return 'Unknown time'
  const seconds = Math.round((timestamp - now) / 1000)
  const formatter = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
  if (Math.abs(seconds) < 60) return formatter.format(seconds, 'second')
  const minutes = Math.round(seconds / 60)
  if (Math.abs(minutes) < 60) return formatter.format(minutes, 'minute')
  const hours = Math.round(minutes / 60)
  if (Math.abs(hours) < 24) return formatter.format(hours, 'hour')
  const days = Math.round(hours / 24)
  if (Math.abs(days) < 30) return formatter.format(days, 'day')
  return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' }).format(timestamp)
}

export function formatDateTime(value: string, timeZone?: string | null) {
  const timestamp = Date.parse(value)
  if (!Number.isFinite(timestamp)) return 'Invalid date'
  return new Intl.DateTimeFormat(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    timeZone: timeZone || undefined,
  }).format(timestamp)
}

export function formatTime(value: string, timeZone?: string | null) {
  const timestamp = Date.parse(value)
  if (!Number.isFinite(timestamp)) return 'Invalid time'
  return new Intl.DateTimeFormat(undefined, {
    hour: 'numeric',
    minute: '2-digit',
    timeZone: timeZone || undefined,
  }).format(timestamp)
}

export function formatDayLabel(value: string, timeZone?: string | null) {
  const timestamp = Date.parse(value)
  if (!Number.isFinite(timestamp)) return 'Unknown date'
  return new Intl.DateTimeFormat(undefined, {
    weekday: 'long',
    month: 'short',
    day: 'numeric',
    timeZone: timeZone || undefined,
  }).format(timestamp)
}

export function formatDuration(startAt: string, endAt: string) {
  const durationMinutes = Math.max(0, Math.round((Date.parse(endAt) - Date.parse(startAt)) / 60_000))
  const hours = Math.floor(durationMinutes / 60)
  const minutes = durationMinutes % 60
  if (!hours) return `${minutes}m`
  if (!minutes) return `${hours}h`
  return `${hours}h ${minutes}m`
}

function zonedParts(value: number | string, timeZone: string) {
  const formatter = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  })
  const parts = Object.fromEntries(
    formatter.formatToParts(new Date(value)).map((part) => [part.type, part.value]),
  )
  return {
    year: Number(parts.year),
    month: Number(parts.month),
    day: Number(parts.day),
    hour: Number(parts.hour),
    minute: Number(parts.minute),
    second: Number(parts.second),
  }
}

export function toDateTimeLocal(value?: string | null, timeZone?: string | null) {
  if (!value) return ''
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) return ''
  if (timeZone) {
    const parts = zonedParts(date.getTime(), timeZone)
    return `${parts.year.toString().padStart(4, '0')}-${parts.month.toString().padStart(2, '0')}-${parts.day.toString().padStart(2, '0')}T${parts.hour.toString().padStart(2, '0')}:${parts.minute.toString().padStart(2, '0')}`
  }
  const offset = date.getTimezoneOffset() * 60_000
  return new Date(date.getTime() - offset).toISOString().slice(0, 16)
}

export function fromDateTimeLocal(value: string, timeZone?: string | null) {
  if (timeZone) {
    const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(value)
    if (!match) throw new Error('Enter a valid date and time.')
    const desired = Date.UTC(
      Number(match[1]),
      Number(match[2]) - 1,
      Number(match[3]),
      Number(match[4]),
      Number(match[5]),
    )
    let candidate = desired
    for (let index = 0; index < 4; index += 1) {
      const parts = zonedParts(candidate, timeZone)
      const represented = Date.UTC(
        parts.year,
        parts.month - 1,
        parts.day,
        parts.hour,
        parts.minute,
      )
      candidate += desired - represented
    }
    if (toDateTimeLocal(new Date(candidate).toISOString(), timeZone) !== value) {
      throw new Error(`That local time does not exist in ${timeZone} because of a clock change.`)
    }
    return new Date(candidate).toISOString()
  }
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) throw new Error('Enter a valid date and time.')
  return date.toISOString()
}

export function initials(name?: string) {
  if (!name?.trim()) return 'SH'
  return name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase())
    .join('')
}
