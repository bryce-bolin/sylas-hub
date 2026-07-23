import { useCallback, useEffect, useState } from 'react'
import { AppShell, type DashboardSection } from './components/AppShell'
import { DashboardPage } from './components/dashboard/DashboardPage'
import { useDashboard } from './hooks/useDashboard'
import type { SearchResult } from './types/dashboard'

const validSections = new Set<DashboardSection>(['home', 'assistant', 'tasks', 'calendar', 'connections'])
const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '')

function sectionFromHash(): DashboardSection {
  const candidate = window.location.hash.slice(1) as DashboardSection
  return validSections.has(candidate) ? candidate : 'home'
}

function highlightElement(element: HTMLElement) {
  element.scrollIntoView({ behavior: 'smooth', block: 'center' })
  element.classList.add('is-search-highlighted')
  window.setTimeout(() => element.classList.remove('is-search-highlighted'), 1800)
}

function DashboardSignIn() {
  useEffect(() => {
    const authUrl = new URL(`${apiBaseUrl}/login`, window.location.origin)
    const localNext = `${window.location.pathname}${window.location.search}${window.location.hash}`
    authUrl.searchParams.set(
      'next',
      authUrl.origin === window.location.origin ? localNext : window.location.href,
    )
    window.location.replace(authUrl.toString())
  }, [])

  return (
    <main className="auth-screen">
      <section className="auth-card" aria-live="polite">
        <p>Opening secure sign in…</p>
      </section>
    </main>
  )
}

function App() {
  const dashboardState = useDashboard()
  const [currentSection, setCurrentSection] = useState<DashboardSection>(sectionFromHash)
  const [assistantOpen, setAssistantOpen] = useState(() => sectionFromHash() === 'assistant')
  const [searchOpen, setSearchOpen] = useState(false)

  const navigate = useCallback((section: DashboardSection, targetId?: number) => {
    setCurrentSection(section)
    if (section === 'assistant') setAssistantOpen(true)
    window.history.replaceState(null, '', `#${section}`)
    window.setTimeout(() => {
      const target = targetId == null
        ? document.getElementById(section === 'assistant' ? 'assistant' : section)
        : section === 'tasks'
          ? document.getElementById(`task-${targetId}`)
          : section === 'calendar'
            ? document.getElementById(`event-${targetId}`)
            : document.getElementById(`connection-${targetId}`)
              ?? document.getElementById(`activity-${targetId}`)
      if (target) highlightElement(target)
      else document.getElementById('main-content')?.scrollIntoView({ behavior: 'smooth' })
    }, 40)
  }, [])

  useEffect(() => {
    function handleHashChange() {
      const section = sectionFromHash()
      setCurrentSection(section)
      if (section === 'assistant') setAssistantOpen(true)
    }
    window.addEventListener('hashchange', handleHashChange)
    return () => window.removeEventListener('hashchange', handleHashChange)
  }, [])

  const setAssistantVisibility = useCallback((open: boolean) => {
    setAssistantOpen(open)
    if (!open && currentSection === 'assistant') {
      setCurrentSection('home')
      window.history.replaceState(null, '', '#home')
    }
  }, [currentSection])

  function selectSearchResult(result: SearchResult) {
    setSearchOpen(false)
    const section = result.type === 'task' ? 'tasks' : result.type === 'event' ? 'calendar' : 'connections'
    setCurrentSection(section)
    window.history.replaceState(null, '', `#${section}`)
    window.setTimeout(() => {
      const element = document.getElementById(`${result.type}-${result.targetId}`)
      if (element) highlightElement(element)
      else document.getElementById(section)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }, 40)
  }

  if (dashboardState.authenticationRequired) {
    return <DashboardSignIn />
  }

  return (
    <AppShell
      dashboard={dashboardState.dashboard}
      currentSection={currentSection}
      refreshing={dashboardState.refreshing}
      searchOpen={searchOpen}
      savingProfile={dashboardState.savingProfile}
      signingOut={dashboardState.signingOut}
      onSearchOpenChange={setSearchOpen}
      onNavigate={navigate}
      onSearchResult={selectSearchResult}
      onSaveProfile={dashboardState.saveProfile}
      onLogout={dashboardState.signOut}
    >
      <DashboardPage
        state={dashboardState}
        assistantOpen={assistantOpen}
        onAssistantOpenChange={setAssistantVisibility}
        onNavigate={navigate}
      />
    </AppShell>
  )
}

export default App
