import { UserX } from 'lucide-react'
import Panel from './Panel.jsx'

function Gauge({ value }) {
  const r = 30
  const c = 2 * Math.PI * r
  const color = value >= 80 ? '#ef4444' : value >= 60 ? '#f97316' : value >= 35 ? '#fbbf24' : '#10b981'
  return (
    <svg width="78" height="78" viewBox="0 0 78 78" className="shrink-0">
      <circle cx="39" cy="39" r={r} fill="none" stroke="#1e293b" strokeWidth="8" />
      <circle
        cx="39" cy="39" r={r} fill="none" stroke={color} strokeWidth="8" strokeLinecap="round"
        strokeDasharray={c} strokeDashoffset={c * (1 - value / 100)} transform="rotate(-90 39 39)"
        style={{ transition: 'stroke-dashoffset 0.8s ease' }}
      />
      <text x="39" y="44" textAnchor="middle" className="fill-slate-100 font-mono text-lg font-bold">{value}</text>
    </svg>
  )
}

const Row = ({ k, children }) => (
  <div className="grid grid-cols-[84px_1fr] gap-2 text-xs">
    <span className="text-slate-500">{k}</span>
    <span className="min-w-0 break-words text-slate-200">{children}</span>
  </div>
)

export default function AttackerProfile({ session, analysis, source }) {
  const summaryLabel = source && source.startsWith('ai') ? 'AI summary' : 'Summary'
  return (
    <Panel title="Attacker profile" icon={UserX}>
      {!session || session.status === 'normal' ? (
        <p className="text-xs text-slate-500">Select a diverted session to see the attacker profile.</p>
      ) : (
        <div className="space-y-2.5">
          <div className="flex items-center gap-3">
            <Gauge value={analysis?.risk_score ?? session.risk_score ?? 0} />
            <div className="min-w-0 space-y-1">
              <div className="font-mono text-base text-red-300">{session.client_ip}</div>
              <div className="text-[11px] tracking-wide text-slate-400 uppercase">
                severity: <span className="font-bold text-slate-100">{analysis?.severity || session.severity}</span>
              </div>
              <div className="truncate font-mono text-[11px] text-slate-500" title={session.user_agent}>{session.user_agent}</div>
            </div>
          </div>
          {analysis ? (
            <>
              <Row k="Tools">{analysis.tools_guess.join(', ') || '—'}</Row>
              <Row k="Intent">{analysis.intent}</Row>
              <Row k={summaryLabel}>{analysis.summary}</Row>
              <Row k="Next step">
                <span className="text-amber-200">{analysis.next_likely_step}</span>
              </Row>
            </>
          ) : (
            <p className="animate-pulse text-xs text-slate-400">Detective is analysing the session…</p>
          )}
        </div>
      )}
    </Panel>
  )
}
