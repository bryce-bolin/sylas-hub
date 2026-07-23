import { Component, type ErrorInfo, type ReactNode } from 'react'
import { AlertTriangle } from 'lucide-react'

interface AppErrorBoundaryProps {
  children: ReactNode
}

interface AppErrorBoundaryState {
  failed: boolean
}

export class AppErrorBoundary extends Component<AppErrorBoundaryProps, AppErrorBoundaryState> {
  state: AppErrorBoundaryState = { failed: false }

  static getDerivedStateFromError(): AppErrorBoundaryState {
    return { failed: true }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Sylas Hub render failure', error, info.componentStack)
  }

  render() {
    if (this.state.failed) {
      return (
        <main className="fatal-error" role="alert">
          <AlertTriangle size={28} aria-hidden="true" />
          <h1>Sylas Hub hit an unexpected display error</h1>
          <p>Reload the page to request a fresh workspace snapshot.</p>
          <button type="button" onClick={() => window.location.reload()}>Reload Sylas Hub</button>
        </main>
      )
    }
    return this.props.children
  }
}
