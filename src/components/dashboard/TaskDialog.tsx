import { type FormEvent, useEffect, useState } from 'react'
import { LoaderCircle } from 'lucide-react'
import type { DashboardTask, TaskCreateInput, TaskPriority, TaskStatus } from '../../types/dashboard'
import { fromDateTimeLocal, toDateTimeLocal } from '../../utils/dashboardFormat'
import { Modal } from '../Modal'

interface TaskDialogProps {
  open: boolean
  task: DashboardTask | null
  busy: boolean
  timezone?: string | null
  onClose: () => void
  onSave: (input: TaskCreateInput) => Promise<void>
}

export function TaskDialog({ open, task, busy, timezone, onClose, onSave }: TaskDialogProps) {
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [status, setStatus] = useState<TaskStatus>('todo')
  const [priority, setPriority] = useState<TaskPriority>('normal')
  const [dueAt, setDueAt] = useState('')
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setTitle(task?.title ?? '')
    setDescription(task?.description ?? '')
    setStatus(task?.status ?? 'todo')
    setPriority(task?.priority ?? 'normal')
    setDueAt(toDateTimeLocal(task?.dueAt, timezone))
    setError(null)
  }, [open, task, timezone])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!title.trim()) {
      setError('Enter a task title.')
      return
    }
    setError(null)
    try {
      await onSave({
        title: title.trim(),
        description: description.trim(),
        status,
        priority,
        dueAt: dueAt ? fromDateTimeLocal(dueAt, timezone) : null,
      })
      onClose()
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'The task could not be saved.')
    }
  }

  return (
    <Modal
      open={open}
      title={task ? 'Edit task' : 'Add task'}
      description={task ? 'Update this task’s details and priority.' : 'Create a task in this workspace.'}
      onClose={onClose}
    >
      <form className="entity-form" onSubmit={(event) => void submit(event)}>
        <label>
          <span>Title</span>
          <input autoFocus value={title} onChange={(event) => setTitle(event.target.value)} maxLength={200} required />
        </label>
        <label>
          <span>Description <em>optional</em></span>
          <textarea value={description} onChange={(event) => setDescription(event.target.value)} rows={3} maxLength={4000} />
        </label>
        <div className="form-grid">
          <label>
            <span>Status</span>
            <select value={status} onChange={(event) => setStatus(event.target.value as TaskStatus)}>
              <option value="todo">To do</option>
              <option value="in_progress">In progress</option>
            </select>
          </label>
          <label>
            <span>Priority</span>
            <select value={priority} onChange={(event) => setPriority(event.target.value as TaskPriority)}>
              <option value="low">Low</option>
              <option value="normal">Normal</option>
              <option value="high">High</option>
            </select>
          </label>
        </div>
        <label>
          <span>Due date <em>optional</em></span>
          <input type="datetime-local" value={dueAt} onChange={(event) => setDueAt(event.target.value)} />
        </label>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="form-actions">
          <button type="button" className="secondary-button" onClick={onClose}>Cancel</button>
          <button type="submit" className="primary-button" disabled={busy}>
            {busy && <LoaderCircle className="spinner" size={15} aria-hidden="true" />}
            {busy ? 'Saving…' : task ? 'Save task' : 'Add task'}
          </button>
        </div>
      </form>
    </Modal>
  )
}
