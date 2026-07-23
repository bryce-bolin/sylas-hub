import { Check, Edit3, ListChecks, LoaderCircle, Plus, Trash2 } from 'lucide-react'
import type { DashboardTask } from '../../types/dashboard'
import { formatDateTime } from '../../utils/dashboardFormat'

interface TasksCardProps {
  tasks: DashboardTask[]
  pendingTaskIds: ReadonlySet<number>
  timezone?: string | null
  onToggleTask: (taskId: number, completed: boolean) => Promise<void>
  onAddTask: () => void
  onEditTask: (task: DashboardTask) => void
  onDeleteTask: (taskId: number) => Promise<void>
}

export function TasksCard({
  tasks,
  pendingTaskIds,
  timezone,
  onToggleTask,
  onAddTask,
  onEditTask,
  onDeleteTask,
}: TasksCardProps) {
  const completedTasks = tasks.filter((task) => task.completed).length
  const progress = tasks.length ? Math.round((completedTasks / tasks.length) * 100) : 0

  return (
    <section className="dashboard-card tasks-card" aria-labelledby="tasks-heading" id="tasks">
      <div className="card-heading-row">
        <div>
          <span className="section-kicker">Your priorities</span>
          <h2 id="tasks-heading">Tasks</h2>
        </div>
        <button className="compact-action-button" type="button" onClick={onAddTask}>
          <Plus size={15} aria-hidden="true" /> Add task
        </button>
      </div>

      {tasks.length > 0 && (
        <>
          <div className="task-progress-copy">
            <span><strong>{completedTasks}</strong> of {tasks.length} tasks completed</span>
            <span>{progress}%</span>
          </div>
          <div
            className="task-progress-track"
            role="progressbar"
            aria-label="Tasks completed"
            aria-valuemin={0}
            aria-valuemax={tasks.length}
            aria-valuenow={completedTasks}
            aria-valuetext={`${completedTasks} of ${tasks.length} tasks completed`}
          >
            <span style={{ width: `${progress}%` }} />
          </div>
        </>
      )}

      <div className="task-list">
        {tasks.map((task) => {
          const busy = pendingTaskIds.has(task.id)
          return (
            <article
              className={`task-row${task.completed ? ' is-complete' : ''}`}
              key={task.id}
              id={`task-${task.id}`}
              aria-busy={busy}
            >
              <button
                type="button"
                className="task-checkbox"
                aria-label={`${task.completed ? 'Mark incomplete' : 'Mark complete'}: ${task.title}`}
                disabled={busy}
                onClick={() => void onToggleTask(task.id, !task.completed).catch(() => undefined)}
              >
                {busy
                  ? <LoaderCircle className="spinner" size={13} aria-hidden="true" />
                  : task.completed && <Check size={13} strokeWidth={3} aria-hidden="true" />}
              </button>
              <div className="task-copy">
                <h3>{task.title}</h3>
                <span>
                  {task.source}
                  {task.dueAt ? ` · Due ${formatDateTime(task.dueAt, timezone)}` : ''}
                </span>
                {task.description && <p>{task.description}</p>}
              </div>
              <div className="task-row-actions">
                {!task.completed && (
                  <span className={`task-state task-state--priority-${task.priority}`}>
                    {task.priority === 'normal' ? 'Normal' : task.priority} priority
                  </span>
                )}
                <span className={`task-state task-state--${task.completed ? 'completed' : task.status.replace('_', '-')}`}>
                  {task.completed ? 'Completed' : task.status === 'in_progress' ? 'In progress' : 'To do'}
                </span>
                <button type="button" className="row-icon-button" aria-label={`Edit ${task.title}`} disabled={busy} onClick={() => onEditTask(task)}>
                  <Edit3 size={14} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="row-icon-button row-icon-button--danger"
                  aria-label={`Delete ${task.title}`}
                  disabled={busy}
                  onClick={() => {
                    if (window.confirm(`Delete “${task.title}”? This cannot be undone.`)) {
                      void onDeleteTask(task.id).catch(() => undefined)
                    }
                  }}
                >
                  <Trash2 size={14} aria-hidden="true" />
                </button>
              </div>
            </article>
          )
        })}
        {!tasks.length && (
          <div className="empty-state">
            <ListChecks size={22} aria-hidden="true" />
            <strong>No tasks yet</strong>
            <p>Add a task to start organizing this workspace.</p>
            <button type="button" className="secondary-button" onClick={onAddTask}>
              <Plus size={15} aria-hidden="true" /> Add your first task
            </button>
          </div>
        )}
      </div>
    </section>
  )
}
