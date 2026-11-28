import { useEffect } from 'react'
import { Siren } from 'lucide-react'

export default function AlertBanner({ alert, onCollapse, onSelect }) {
  useEffect(() => {
    if (!alert || alert.collapsed) return
    const t = setTimeout(onCollapse, 6000)
    return () => clearTimeout(t)
  }, [alert, onCollapse])

  if (!alert) return null
  if (alert.collapsed) {
    return (
      <div className="flex items-center gap-2 border-b border-red-900/60 bg-red-950/40 px-4 py-1 text-xs text-red-300">
        <Siren size={13} />
        <button className="hover:underline" onClick={() => onSelect(alert.sessionId)}>
          Last intrusion diverted: <span className="font-mono">{alert.ip}</span> at {new Date(alert.at).toLocaleTimeString()}
        </button>
      </div>
    )
  }
  return (
    <div className="banner-pulse slide-in mx-3 mt-3 flex items-center justify-center gap-4 rounded-lg border border-red-500 bg-red-600/90 px-6 py-4 text-white">
      <Siren size={30} className="animate-pulse" />
      <div className="text-center">
        <div className="text-2xl font-black tracking-wider">INTRUSION DIVERTED TO AI MIRAGE — {alert.ip}</div>
        {alert.reasons?.length > 0 && (
          <div className="mt-1 font-mono text-xs text-red-100/90">{alert.reasons.slice(0, 2).join('  ·  ')}</div>
        )}
      </div>
      <Siren size={30} className="animate-pulse" />
    </div>
  )
}
