import { type FormEvent, type ReactNode, useEffect, useMemo, useState } from 'react'
import {
  Bell,
  Blocks,
  CalendarDays,
  CircleHelp,
  Home,
  LoaderCircle,
  LogOut,
  Search,
  Settings,
  Sparkles,
  SquareCheckBig,
} from 'lucide-react'
import type { DashboardPayload, ProfileUpdate, SearchResult } from '../types/dashboard'
import { formatRelativeTime, initials, safeExternalUrl } from '../utils/dashboardFormat'
import { BrandMark } from './BrandMark'
import { Modal } from './Modal'
import { SearchPalette } from './SearchPalette'

export type DashboardSection = 'home' | 'assistant' | 'tasks' | 'calendar' | 'connections'

interface AppShellProps {
  children: ReactNode
  dashboard: DashboardPayload | null
  currentSection: DashboardSection
  refreshing: boolean
  searchOpen: boolean
  savingProfile: boolean
  signingOut: boolean
  onSearchOpenChange: (open: boolean) => void
  onNavigate: (section: DashboardSection, targetId?: number) => void
  onSearchResult: (result: SearchResult) => void
  onSaveProfile: (profile: ProfileUpdate) => Promise<void>
  onLogout: () => Promise<void>
}

const navigation = [
  { section: 'home' as const, label: 'Home', icon: Home },
  { section: 'assistant' as const, label: 'Sylas assistant', icon: Sparkles },
  { section: 'tasks' as const, label: 'Tasks', icon: SquareCheckBig },
  { section: 'calendar' as const, label: 'Calendar', icon: CalendarDays },
]

function NavigationLink({
  section,
  label,
  icon: Icon,
  currentSection,
  badge,
  onNavigate,
  mobile = false,
}: {
  section: DashboardSection
  label: string
  icon: typeof Home
  currentSection: DashboardSection
  badge?: number
  onNavigate: (section: DashboardSection) => void
  mobile?: boolean
}) {
  const active = currentSection === section
  return (
    <a
      className={`${mobile ? 'mobile-nav-item' : 'nav-item'}${active ? ' is-active' : ''}`}
      href={`#${section}`}
      aria-current={active ? 'page' : undefined}
      aria-label={badge ? `${label}, ${badge} open` : label}
      onClick={(event) => {
        event.preventDefault()
        onNavigate(section)
      }}
    >
      <Icon size={mobile ? 19 : 18} strokeWidth={1.9} aria-hidden="true" />
      <span>{label}</span>
      {!mobile && badge ? <span className="nav-badge">{badge}</span> : null}
    </a>
  )
}

export function AppShell({
  children,
  dashboard,
  currentSection,
  refreshing,
  searchOpen,
  savingProfile,
  signingOut,
  onSearchOpenChange,
  onNavigate,
  onSearchResult,
  onSaveProfile,
  onLogout,
}: AppShellProps) {
  const [notificationsOpen, setNotificationsOpen] = useState(false)
  const [helpOpen, setHelpOpen] = useState(false)
  const [profileOpen, setProfileOpen] = useState(false)
  const [profileName, setProfileName] = useState('')
  const [workspaceName, setWorkspaceName] = useState('')
  const [timezone, setTimezone] = useState('')
  const [profileError, setProfileError] = useState<string | null>(null)

  useEffect(() => {
    function handleShortcut(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        onSearchOpenChange(true)
      }
    }
    window.addEventListener('keydown', handleShortcut)
    return () => window.removeEventListener('keydown', handleShortcut)
  }, [onSearchOpenChange])

  useEffect(() => {
    if (!profileOpen) return
    setProfileName(dashboard?.user.name ?? '')
    setWorkspaceName(dashboard?.user.workspaceName ?? '')
    setTimezone(
      dashboard?.user.timezone
      ?? Intl.DateTimeFormat().resolvedOptions().timeZone
      ?? 'UTC',
    )
    setProfileError(null)
  }, [dashboard?.user.name, dashboard?.user.timezone, dashboard?.user.workspaceName, profileOpen])

  const openTaskCount = dashboard?.tasks.filter((task) => !task.completed).length ?? 0
  const connectionSummary = useMemo(() => {
    if (refreshing) return 'Refreshing workspace…'
    const connections = dashboard?.connections ?? []
    if (!connections.length) return 'No apps connected'
    const errors = connections.filter((connection) => connection.state === 'error').length
    if (errors) return `${errors} connection ${errors === 1 ? 'needs' : 'need'} attention`
    const connected = connections.filter((connection) => connection.state === 'connected')
    if (connected.length !== connections.length) {
      return `${connected.length} of ${connections.length} connected`
    }
    const latest = connected
      .map((connection) => connection.lastSyncedAt)
      .filter((value): value is string => Boolean(value))
      .sort((a, b) => Date.parse(b) - Date.parse(a))[0]
    return latest ? `Synced ${formatRelativeTime(latest)}` : `${connected.length} connected`
  }, [dashboard?.connections, refreshing])

  async function submitProfile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const name = profileName.trim()
    const workspace = workspaceName.trim()
    if (!name || !workspace) {
      setProfileError('Name and workspace name are required.')
      return
    }
    try {
      new Intl.DateTimeFormat(undefined, { timeZone: timezone.trim() }).format()
    } catch {
      setProfileError('Enter a valid IANA timezone, such as America/New_York.')
      return
    }
    setProfileError(null)
    try {
      await onSaveProfile({ name, workspaceName: workspace, timezone: timezone.trim() })
      setProfileOpen(false)
    } catch (error) {
      setProfileError(error instanceof Error ? error.message : 'Profile could not be saved.')
    }
  }

  async function logout() {
    setProfileError(null)
    try {
      await onLogout()
    } catch (error) {
      setProfileError(error instanceof Error ? error.message : 'Could not log out. Try again.')
    }
  }

  const userName = dashboard?.user.name ?? 'Sylas user'
  const userInitials = initials(dashboard?.user.name)
  const activities = dashboard?.appActivities.slice(0, 8) ?? []

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Workspace sidebar">
        <div className="sidebar-top">
          <BrandMark />
          <div className="workspace-switcher workspace-summary">
            <span className="workspace-avatar">{initials(dashboard?.user.workspaceName)}</span>
            <span className="workspace-copy">
              <strong>{dashboard?.user.workspaceName ?? 'Workspace'}</strong>
              <small>{dashboard?.connections.length ?? 0} connected apps</small>
            </span>
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="Primary navigation">
          <div className="nav-group">
            {navigation.map((item) => (
              <NavigationLink
                {...item}
                key={item.section}
                currentSection={currentSection}
                badge={item.section === 'tasks' ? openTaskCount : undefined}
                onNavigate={onNavigate}
              />
            ))}
          </div>
          <div className="nav-group">
            <p className="nav-label">Workspace</p>
            <NavigationLink
              section="connections"
              label="Connected apps"
              icon={Blocks}
              currentSection={currentSection}
              onNavigate={onNavigate}
            />
          </div>
        </nav>

        <div className="sidebar-bottom">
          <button className="nav-item" type="button" onClick={() => setHelpOpen(true)}>
            <CircleHelp size={18} aria-hidden="true" />
            <span>Help & support</span>
          </button>
          <button className="nav-item" type="button" onClick={() => setProfileOpen(true)}>
            <Settings size={18} aria-hidden="true" />
            <span>Workspace settings</span>
          </button>
          <button
            className="profile-button"
            type="button"
            aria-label={`Open account settings for ${userName}`}
            onClick={() => setProfileOpen(true)}
          >
            <span className="profile-avatar">{userInitials}</span>
            <span className="profile-copy">
              <strong>{userName}</strong>
              <small>Account settings</small>
            </span>
          </button>
        </div>
      </aside>

      <div className="app-content">
        <header className="topbar">
          <div className="mobile-brand">
            <BrandMark compact />
            <strong>Sylas Hub</strong>
          </div>
          <button className="search-button" type="button" onClick={() => onSearchOpenChange(true)}>
            <Search size={17} aria-hidden="true" />
            <span>Search tasks, events, and activity</span>
            <kbd>⌘ K</kbd>
          </button>
          <div className="topbar-actions">
            <button
              type="button"
              className="sync-status sync-status--button"
              onClick={() => onNavigate('connections')}
            >
              <i className={dashboard?.connections.some((item) => item.state === 'error') ? 'is-error' : ''} />
              {connectionSummary}
            </button>
            <button
              className="icon-button"
              type="button"
              aria-label="Recent workspace activity"
              onClick={() => setNotificationsOpen(true)}
            >
              <Bell size={19} aria-hidden="true" />
            </button>
            <button
              type="button"
              className="topbar-avatar topbar-avatar--button"
              aria-label={`Open account settings for ${userName}`}
              onClick={() => setProfileOpen(true)}
            >
              {userInitials}
            </button>
          </div>
        </header>
        <main className="main-content" id="main-content">{children}</main>
      </div>

      <nav className="mobile-navigation" aria-label="Mobile navigation">
        {navigation.filter((item) => item.section !== 'assistant').map((item) => (
          <NavigationLink
            {...item}
            mobile
            key={item.section}
            currentSection={currentSection}
            onNavigate={onNavigate}
          />
        ))}
        <NavigationLink
          mobile
          section="connections"
          label="Apps"
          icon={Blocks}
          currentSection={currentSection}
          onNavigate={onNavigate}
        />
      </nav>

      <SearchPalette
        open={searchOpen}
        dashboard={dashboard}
        onClose={() => onSearchOpenChange(false)}
        onSelect={onSearchResult}
      />

      <Modal
        open={notificationsOpen}
        title="Recent workspace activity"
        description="The latest updates loaded from your connected apps."
        onClose={() => setNotificationsOpen(false)}
      >
        <div className="notification-list">
          {activities.map((activity) => {
            const url = safeExternalUrl(activity.externalUrl)
            const content = (
              <>
                <span className="notification-icon"><Bell size={15} aria-hidden="true" /></span>
                <span>
                  <strong>{activity.title}</strong>
                  <small>{activity.app} · {formatRelativeTime(activity.occurredAt)}</small>
                </span>
              </>
            )
            return url ? (
              <a key={activity.id} href={url} target="_blank" rel="noreferrer" className="notification-item">
                {content}
              </a>
            ) : (
              <button
                type="button"
                key={activity.id}
                className="notification-item"
                onClick={() => {
                  setNotificationsOpen(false)
                  onSearchResult({
                    id: `activity-${activity.id}`,
                    type: 'activity',
                    title: activity.title,
                    detail: `${activity.app} · ${activity.description}`,
                    targetId: activity.id,
                    externalUrl: activity.externalUrl,
                  })
                }}
              >
                {content}
              </button>
            )
          })}
          {!activities.length && (
            <div className="empty-state">
              <Bell size={22} aria-hidden="true" />
              <strong>No recent activity</strong>
              <p>Connect and sync an app to bring its latest updates into this workspace.</p>
            </div>
          )}
        </div>
      </Modal>

      <Modal
        open={profileOpen}
        title="Account settings"
        description="Update your profile and workspace details, or log out of Sylas Hub."
        onClose={() => setProfileOpen(false)}
      >
        <form className="entity-form" onSubmit={(event) => void submitProfile(event)}>
          <label>
            <span>Your name</span>
            <input value={profileName} onChange={(event) => setProfileName(event.target.value)} maxLength={200} required />
          </label>
          <label>
            <span>Workspace name</span>
            <input value={workspaceName} onChange={(event) => setWorkspaceName(event.target.value)} maxLength={200} required />
          </label>
          <label>
            <span>Timezone</span>
            <input
              value={timezone}
              onChange={(event) => setTimezone(event.target.value)}
              maxLength={200}
              placeholder="America/New_York"
              spellCheck="false"
              required
            />
            <small>Use an IANA timezone. This controls day grouping and upcoming-event calculations.</small>
          </label>
          {profileError && <p className="form-error" role="alert">{profileError}</p>}
          <div className="form-actions">
            <button
              type="button"
              className="secondary-button logout-button"
              disabled={savingProfile || signingOut}
              onClick={() => void logout()}
            >
              {signingOut
                ? <LoaderCircle className="spinner" size={15} aria-hidden="true" />
                : <LogOut size={15} aria-hidden="true" />}
              {signingOut ? 'Logging out…' : 'Log out'}
            </button>
            <button
              type="button"
              className="secondary-button"
              disabled={signingOut}
              onClick={() => setProfileOpen(false)}
            >
              Cancel
            </button>
            <button type="submit" className="primary-button" disabled={savingProfile || signingOut}>
              {savingProfile && <LoaderCircle className="spinner" size={15} aria-hidden="true" />}
              {savingProfile ? 'Saving…' : 'Save changes'}
            </button>
          </div>
        </form>
      </Modal>

      <Modal
        open={helpOpen}
        title="Using Sylas Hub"
        description="A quick guide to the workspace features available here."
        onClose={() => setHelpOpen(false)}
      >
        <div className="help-grid">
          <article><Search size={18} /><div><strong>Search</strong><p>Press ⌘K or Ctrl+K to find a loaded task, event, or activity.</p></div></article>
          <article><SquareCheckBig size={18} /><div><strong>Tasks</strong><p>Create, update, complete, or remove personal workspace tasks.</p></div></article>
          <article><CalendarDays size={18} /><div><strong>Calendar</strong><p>Add events here or connect an iCalendar URL to import a schedule.</p></div></article>
          <article><Blocks size={18} /><div><strong>Connections</strong><p>Add GitHub or iCalendar, then sync manually and review any connection errors.</p></div></article>
        </div>
      </Modal>
    </div>
  )
}
