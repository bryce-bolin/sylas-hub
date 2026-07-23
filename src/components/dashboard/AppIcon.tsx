import {
  Blocks,
  CalendarDays,
  GitPullRequest,
  GraduationCap,
  Mail,
  MessageSquareText,
  type LucideIcon,
} from 'lucide-react'
import type { AppIconName } from '../../types/dashboard'
import type { IntegrationIconName } from '../../types/integrations'

const iconMap: Record<string, { icon: LucideIcon; className: string }> = {
  calendar: { icon: CalendarDays, className: 'calendar' },
  google_calendar: { icon: CalendarDays, className: 'google-calendar' },
  googlecalendar: { icon: CalendarDays, className: 'google-calendar' },
  gmail: { icon: Mail, className: 'gmail' },
  mail: { icon: Mail, className: 'gmail' },
  canvas: { icon: GraduationCap, className: 'canvas' },
  slack: { icon: MessageSquareText, className: 'slack' },
  github: { icon: GitPullRequest, className: 'github' },
}

interface AppIconProps {
  name: AppIconName | IntegrationIconName
  size?: 'small' | 'medium'
}

export function AppIcon({ name, size = 'medium' }: AppIconProps) {
  const normalizedName = name.trim().toLowerCase().replace(/[\s-]+/g, '_')
  const entry = iconMap[normalizedName] ?? { icon: Blocks, className: 'connection' }
  const Icon = entry.icon

  return (
    <span className={`app-icon app-icon--${entry.className} app-icon--${size}`} aria-hidden="true">
      <Icon size={size === 'small' ? 15 : 18} strokeWidth={2} />
    </span>
  )
}
