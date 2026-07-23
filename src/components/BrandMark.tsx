import { Sparkles } from 'lucide-react'

interface BrandMarkProps {
  compact?: boolean
}

export function BrandMark({ compact = false }: BrandMarkProps) {
  return (
    <div className="brand" aria-label="Sylas Hub">
      <span className="brand-mark" aria-hidden="true">
        <Sparkles size={compact ? 16 : 18} strokeWidth={2.4} />
      </span>
      {!compact && (
        <span className="brand-name">
          Sylas <strong>Hub</strong>
        </span>
      )}
    </div>
  )
}
