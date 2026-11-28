const STATUS = {
  normal: 'bg-emerald-500/15 text-emerald-300 border-emerald-700',
  diverted: 'bg-red-500/15 text-red-300 border-red-700',
  sealed: 'bg-sky-500/15 text-sky-300 border-sky-700',
}
const SEV = {
  low: 'text-slate-300 bg-slate-700/60',
  medium: 'text-amber-200 bg-amber-700/50',
  high: 'text-orange-200 bg-orange-700/60',
  critical: 'text-red-100 bg-red-700/80',
}
const bar = (r) => (r >= 80 ? 'bg-red-500' : r >= 60 ? 'bg-orange-500' : r >= 35 ? 'bg-amber-400' : 'bg-emerald-500')

export default function SessionList({ sessions, selectedId, onSelect }) {
  const list = Object.values(sessions).sort((a, b) =>
    (b.last_event_ts || b.first_seen || '') > (a.last_event_ts || a.first_seen || '') ? 1 : -1,
  )
  return (
    <section className="flex min-h-0 flex-col rounded-lg border border-slate-800 bg-slate-900/50">
      <h2 className="border-b border-slate-800 px-3 py-2 text-xs font-semibold tracking-widest text-slate-400 uppercase">
        Sessions <span className="text-slate-500">({list.length})</span>
      </h2>
      <div className="flex-1 space-y-2 overflow-y-auto p-2">
        {list.length === 0 && <p className="p-3 text-xs text-slate-500">No traffic yet.</p>}
        {list.map((s) => (
          <button
            key={s.id}
            onClick={() => onSelect(s.id)}
            className={`slide-in w-full rounded-md border p-2.5 text-left transition ${
              s.id === selectedId ? 'border-slate-400 bg-slate-800' : 'border-slate-800 bg-slate-900 hover:border-slate-600'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="truncate font-mono text-sm text-slate-100">{s.client_ip}</span>
              <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${STATUS[s.status] || STATUS.normal}`}>
                {s.status}
              </span>
            </div>
            <div className="mt-1.5 flex items-center gap-2 text-[11px] text-slate-400">
              <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${SEV[s.severity] || SEV.low}`}>
                {s.severity || 'low'}
              </span>
              <span>{s.event_count || 0} events</span>
              <span className="ml-auto font-mono">{s.risk_score || 0}</span>
            </div>
            <div className="mt-1.5 h-1.5 overflow-hidden rounded bg-slate-800">
              <div className={`h-full ${bar(s.risk_score || 0)} transition-all duration-700`} style={{ width: `${s.risk_score || 0}%` }} />
            </div>
          </button>
        ))}
      </div>
    </section>
  )
}
