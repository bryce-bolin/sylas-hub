import { type FormEvent, useEffect, useRef, useState } from 'react'
import { ArrowRight, LoaderCircle, Send, Sparkles, X } from 'lucide-react'
import type { AssistantAnswer, AssistantSource, AssistantSuggestedAction } from '../../types/dashboard'

const suggestedPrompts = [
  'What should I do next?',
  'Summarize my schedule',
  'Which task is most urgent?',
]

interface AssistantPanelProps {
  onAsk: (prompt: string, signal?: AbortSignal) => Promise<AssistantAnswer>
  onClose: () => void
  canExecuteAction: (action: AssistantSuggestedAction) => boolean
  onExecuteAction: (action: AssistantSuggestedAction) => void
  onOpenSource: (source: AssistantSource) => void
}

export function AssistantPanel({
  onAsk,
  onClose,
  canExecuteAction,
  onExecuteAction,
  onOpenSource,
}: AssistantPanelProps) {
  const [prompt, setPrompt] = useState('')
  const [answer, setAnswer] = useState<AssistantAnswer | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const activeRequest = useRef<AbortController | null>(null)

  useEffect(() => () => activeRequest.current?.abort(), [])

  async function submitQuestion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const nextPrompt = prompt.trim()
    if (!nextPrompt || isSubmitting) return

    const controller = new AbortController()
    activeRequest.current?.abort()
    activeRequest.current = controller
    setIsSubmitting(true)
    setError(null)

    try {
      const response = await onAsk(nextPrompt, controller.signal)
      if (activeRequest.current !== controller) return
      setAnswer(response)
      setPrompt((current) => current.trim() === nextPrompt ? '' : current)
    } catch (requestError) {
      if (controller.signal.aborted) return
      setError(requestError instanceof Error ? requestError.message : 'Sylas could not respond.')
    } finally {
      if (activeRequest.current === controller) {
        activeRequest.current = null
        setIsSubmitting(false)
      }
    }
  }

  function closePanel() {
    activeRequest.current?.abort()
    onClose()
  }

  const action = answer?.suggestedAction

  return (
    <section className="assistant-panel" aria-labelledby="assistant-panel-heading" id="assistant">
      <div className="assistant-panel-header">
        <div className="assistant-panel-title">
          <span aria-hidden="true"><Sparkles size={16} /></span>
          <div>
            <strong id="assistant-panel-heading">Ask Sylas</strong>
            <small>Answers cite current workspace records when relevant</small>
          </div>
        </div>
        <button type="button" className="assistant-close" onClick={closePanel} aria-label="Close Ask Sylas">
          <X size={17} aria-hidden="true" />
        </button>
      </div>

      <div className="assistant-suggestions" aria-label="Suggested questions">
        {suggestedPrompts.map((suggestion) => (
          <button type="button" key={suggestion} onClick={() => setPrompt(suggestion)} disabled={isSubmitting}>
            {suggestion}
          </button>
        ))}
      </div>

      {answer && (
        <div className="assistant-answer" aria-live="polite">
          <span aria-hidden="true"><Sparkles size={15} /></span>
          <div>
            <p>{answer.answer}</p>
            {answer.sources.length > 0 && (
              <div className="assistant-sources" aria-label="Answer sources">
                {answer.sources.map((source) => (
                  <button type="button" key={`${source.kind}-${source.id}`} onClick={() => onOpenSource(source)}>
                    {source.label}
                  </button>
                ))}
              </div>
            )}
            {action && canExecuteAction(action) && (
              <button type="button" className="assistant-action" onClick={() => onExecuteAction(action)}>
                {action.label} <ArrowRight size={14} aria-hidden="true" />
              </button>
            )}
          </div>
        </div>
      )}

      {error && <p className="assistant-error" role="alert">{error}</p>}

      <form className="assistant-form" onSubmit={(event) => void submitQuestion(event)}>
        <label htmlFor="ask-sylas-input" className="sr-only">Ask Sylas a question</label>
        <input
          id="ask-sylas-input"
          value={prompt}
          onChange={(event) => setPrompt(event.target.value)}
          maxLength={2000}
          placeholder="Ask about your schedule, tasks, or connections…"
          autoFocus
        />
        <button type="submit" disabled={!prompt.trim() || isSubmitting} aria-label="Send question">
          {isSubmitting
            ? <LoaderCircle className="spinner" size={16} aria-hidden="true" />
            : <Send size={16} aria-hidden="true" />}
        </button>
      </form>
    </section>
  )
}
