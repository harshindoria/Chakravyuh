import { useState } from 'react'
import { BellRing, FileWarning } from 'lucide-react'
import { api } from '../api.js'
import Panel from './Panel.jsx'

export default function CanaryPanel({ session, tokens, hits }) {
  const [busy, setBusy] = useState(null)
  const simulate = async (token) => {
    setBusy(token)
    try {
      await api.canaryOpen(token)
    } finally {
      setBusy(null)
    }
  }
  const hitCount = (token) => hits.filter((h) => h.token === token).length
  return (
    <Panel title="Canary tokens" icon={BellRing}>
      {!session || session.status === 'normal' ? (
        <p className="text-xs text-slate-500">No decoy files issued.</p>
      ) : (
        <div className="space-y-2">
          {hits.map((h, i) => (
            <div
              key={(h.id || h.ts) + h.token + i}
              className={`${h.fresh ? 'flash-red' : 'bg-red-950/30'} rounded border border-red-700 px-2 py-1.5 text-xs text-red-100`}
            >
              <span className="font-bold">CANARY TRIGGERED</span> — attacker opened <span className="font-mono">{h.label}</span> from{' '}
              <span className="font-mono">{h.source_ip}</span>
              <span className="ml-1 text-red-300/70">{new Date(h.ts).toLocaleTimeString()}</span>
            </div>
          ))}
          {tokens.length === 0 && <p className="text-xs text-slate-500">Waiting for the attacker to download a decoy file…</p>}
          {tokens.map((t) => (
            <div key={t.token} className="flex items-center gap-2 rounded border border-slate-800 bg-slate-900 px-2 py-1.5 text-xs">
              <FileWarning size={13} className={hitCount(t.token) ? 'text-red-400' : 'text-amber-400'} />
              <span className="min-w-0 flex-1 truncate font-mono text-slate-200" title={t.token}>{t.label}</span>
              <span className="text-[10px] text-slate-500 uppercase">{t.kind}</span>
              <span className={`font-mono ${hitCount(t.token) ? 'text-red-300' : 'text-slate-500'}`}>{hitCount(t.token)} hit</span>
              <button
                onClick={() => simulate(t.token)}
                disabled={busy === t.token}
                className="rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-400 hover:border-amber-600 hover:text-amber-300 disabled:opacity-50"
                title="Demo helper: simulates the attacker opening this file on their own machine"
              >
                Simulate attacker opening file
              </button>
            </div>
          ))}
        </div>
      )}
    </Panel>
  )
}
