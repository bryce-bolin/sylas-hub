import { useCallback, useEffect, useState } from 'react'
import { ArrowUpRight, Brain, Check, Pause, Play, Sparkles, TrendingUp } from 'lucide-react'
import type {
  AssistantSuggestedAction,
  DashboardRecommendation,
  WeeklyProgressPoint,
} from '../../types/dashboard'

const FOCUS_DURATION_SECONDS = 45 * 60
const FOCUS_STORAGE_KEY = 'sylas-focus-session-v1'

interface FocusState {
  targetAt: number | null
  remaining: number
}

function initialFocusState(): FocusState {
  try {
    const stored = window.localStorage.getItem(FOCUS_STORAGE_KEY)
    if (!stored) return { targetAt: null, remaining: FOCUS_DURATION_SECONDS }
    const parsed = JSON.parse(stored) as Partial<FocusState>
    if (typeof parsed.targetAt === 'number') {
      if (parsed.targetAt > Date.now()) {
        return { targetAt: parsed.targetAt, remaining: Math.ceil((parsed.targetAt - Date.now()) / 1000) }
      }
      return { targetAt: null, remaining: 0 }
    }
    if (typeof parsed.remaining === 'number' && parsed.remaining >= 0) {
      return { targetAt: null, remaining: Math.min(parsed.remaining, FOCUS_DURATION_SECONDS) }
    }
  } catch {
    // Invalid or unavailable storage falls back to a new session.
  }
  return { targetAt: null, remaining: FOCUS_DURATION_SECONDS }
}

function formatCountdown(seconds: number) {
  const minutes = Math.floor(seconds / 60)
  const remainder = seconds % 60
  return `${minutes}:${remainder.toString().padStart(2, '0')}`
}

interface DashboardWidgetsProps {
  weeklyProgress: WeeklyProgressPoint[]
  recommendation: DashboardRecommendation | null
  canExecuteAction: (action: AssistantSuggestedAction) => boolean
  onExecuteAction: (action: AssistantSuggestedAction) => void
}

export function DashboardWidgets({
  weeklyProgress,
  recommendation,
  canExecuteAction,
  onExecuteAction,
}: DashboardWidgetsProps) {
  const [focus, setFocus] = useState<FocusState>(initialFocusState)
  const [now, setNow] = useState(Date.now())
  const [focusAnnouncement, setFocusAnnouncement] = useState('')

  const startFocus = useCallback(() => {
    setFocus((current) => {
      const seconds = current.remaining > 0 ? current.remaining : FOCUS_DURATION_SECONDS
      return { targetAt: Date.now() + seconds * 1000, remaining: seconds }
    })
    setNow(Date.now())
    setFocusAnnouncement('Focus session started.')
  }, [])

  useEffect(() => {
    try {
      window.localStorage.setItem(FOCUS_STORAGE_KEY, JSON.stringify(focus))
    } catch {
      // The timer still works when storage is unavailable.
    }
  }, [focus])

  useEffect(() => {
    if (focus.targetAt === null) return
    const tick = () => {
      const currentTime = Date.now()
      setNow(currentTime)
      if (focus.targetAt !== null && focus.targetAt <= currentTime) {
        setFocus({ targetAt: null, remaining: 0 })
        setFocusAnnouncement('Focus session complete.')
      }
    }
    tick()
    const timer = window.setInterval(tick, 1000)
    return () => window.clearInterval(timer)
  }, [focus.targetAt])

  const running = focus.targetAt !== null
  const remaining = running && focus.targetAt !== null
    ? Math.max(0, Math.ceil((focus.targetAt - now) / 1000))
    : focus.remaining
  const totalCompleted = weeklyProgress.reduce((total, point) => total + point.count, 0)

  function toggleFocus() {
    if (!running) {
      startFocus()
      return
    }
    const pausedAt = Math.max(0, Math.ceil(((focus.targetAt ?? Date.now()) - Date.now()) / 1000))
    setFocus({ targetAt: null, remaining: pausedAt })
    setFocusAnnouncement('Focus session paused.')
  }

  return (
    <div className="widget-grid">
      <article className={`widget-card next-action-card${recommendation ? '' : ' next-action-card--empty'}`}>
        <div className="widget-icon widget-icon--brand" aria-hidden="true">
          <Sparkles size={17} />
        </div>
        <div className="widget-heading">
          <span>Sylas recommendation</span>
          <strong>{recommendation?.title ?? 'No recommendation yet'}</strong>
        </div>
        <p>{recommendation?.detail ?? 'Add tasks or sync a connection to give Sylas current workspace context.'}</p>
        {recommendation?.suggestedAction && canExecuteAction(recommendation.suggestedAction) && (
          <button type="button" className="widget-action" onClick={() => onExecuteAction(recommendation.suggestedAction!)}>
            {recommendation.suggestedAction.label} <ArrowUpRight size={15} aria-hidden="true" />
          </button>
        )}
      </article>

      <article className="widget-card focus-card" id="focus-session">
        <div className="widget-topline">
          <div className="widget-icon widget-icon--blue" aria-hidden="true">
            <Brain size={17} />
          </div>
          <span className="quiet-badge">Stored on this device</span>
        </div>
        <div className="widget-heading">
          <span>Focus session</span>
          <strong>{remaining === FOCUS_DURATION_SECONDS && !running ? '45 minutes' : formatCountdown(remaining)}</strong>
        </div>
        <p>{running ? 'Focus mode is active.' : remaining === 0 ? 'Session complete. Start again when ready.' : 'Pause and resume without losing your place.'}</p>
        <button type="button" className="focus-button" onClick={toggleFocus}>
          {running ? <Pause size={14} fill="currentColor" aria-hidden="true" /> : <Play size={14} fill="currentColor" aria-hidden="true" />}
          {running ? 'Pause focus' : remaining < FOCUS_DURATION_SECONDS && remaining > 0 ? 'Resume focus' : 'Start focus'}
        </button>
        <span className="sr-only" role="status">{focusAnnouncement}</span>
      </article>

      <article className="widget-card progress-widget">
        <div className="widget-topline">
          <div className="widget-heading">
            <span>Weekly momentum</span>
            <strong>{totalCompleted} completed</strong>
          </div>
          <span className="positive-stat"><TrendingUp size={12} /> {weeklyProgress.length} days</span>
        </div>
        {weeklyProgress.length ? (
          <>
            <div className="mini-chart" role="img" aria-label={`Weekly completion chart. ${weeklyProgress.map((point) => `${point.day}: ${point.count} completed`).join(', ')}`}>
              {weeklyProgress.map((point) => (
                <div className="chart-column" key={point.date}>
                  <div className="chart-track" aria-hidden="true">
                    <span style={{ height: `${Math.max(0, Math.min(100, point.value))}%` }} />
                  </div>
                  <small>{point.day}</small>
                </div>
              ))}
            </div>
            <div className="progress-widget-footer">
              <Check size={13} aria-hidden="true" /> Values reflect completed tasks returned by the API
            </div>
          </>
        ) : (
          <div className="empty-state empty-state--widget">
            <TrendingUp size={19} aria-hidden="true" />
            <p>Complete tasks to build weekly momentum.</p>
          </div>
        )}
      </article>
    </div>
  )
}
