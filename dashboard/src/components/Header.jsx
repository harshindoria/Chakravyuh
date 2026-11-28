import { Activity, Ban, Bell, RotateCcw, ShieldCheck, Users } from 'lucide-react'

function Chip({ icon: Icon, label, value, tone }) {
  return (
    <div className={`flex items-center gap-2 rounded-md border px-2.5 py-1 ${tone}`}>
      <Icon size={14} />
      <span className="text-[11px] tracking-wide text-slate-400 uppercase">{label}</span>
      <span className="font-mono text-sm font-semibold tabular-nums">{value}</span>
    </div>
  )
}

export default function Header({ connected, stats, health, onReset }) {
  const provider = health?.llm_provider || '—'
  const features = health?.llm_features?.length ? ` · ${health.llm_features.join(', ')}` : ''
  return (
    <header className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-slate-800 bg-slate-900/70 px-4 py-2.5">
      <div className="flex items-center gap-3">
        <div className="grid h-9 w-9 place-items-center rounded-full border-2 border-red-500/70 bg-red-500/10 font-black text-red-400">
          ◎
        </div>
        <div>
          <div className="text-lg leading-tight font-black tracking-[0.2em] text-slate-100">AI CHAKRAVYUH</div>
          <div className="text-[11px] text-slate-400">Deception-based intrusion response · War Room</div>
        </div>
        <span
          className={`ml-2 flex items-center gap-1.5 text-xs ${connected ? 'text-emerald-400' : 'text-red-400'}`}
          title="WebSocket"
        >
          <span className={`h-2.5 w-2.5 rounded-full ${connected ? 'bg-emerald-400 shadow-[0_0_8px] shadow-emerald-400' : 'animate-pulse bg-red-500'}`} />
          {connected ? 'live' : 'disconnected'}
        </span>
      </div>
      <div className="flex flex-1 flex-wrap items-center justify-end gap-2">
        <Chip icon={Activity} label="Requests" value={stats.total_requests} tone="border-slate-700 text-slate-200" />
        <Chip icon={Users} label="Diverted" value={stats.diverted_sessions} tone="border-red-900 text-red-300" />
        <Chip icon={Ban} label="Blocked" value={stats.blocked_requests} tone="border-slate-600 text-slate-300" />
        <Chip icon={Bell} label="Canary hits" value={stats.canary_hits} tone="border-amber-800 text-amber-300" />
        <Chip icon={ShieldCheck} label="Rules applied" value={stats.rules_applied} tone="border-emerald-900 text-emerald-300" />
        <span
          className={`rounded-md border px-2 py-1 font-mono text-[11px] uppercase ${
            provider === 'claude'
              ? 'border-orange-700 text-orange-300'
              : provider === 'gemini'
                ? 'border-violet-700 text-violet-300'
                : 'border-slate-600 text-slate-400'
          }`}
          title="LLM provider"
        >
          LLM: {provider}
          {provider !== 'offline' && features}
        </span>
        <button
          onClick={onReset}
          className="flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-400 hover:border-slate-500 hover:text-slate-200"
        >
          <RotateCcw size={12} /> Reset demo
        </button>
      </div>
    </header>
  )
}
