import { ChevronRight, Crosshair } from 'lucide-react'
import Panel from './Panel.jsx'

export default function MitreChain({ analysis }) {
  const tactics = analysis?.tactics || []
  return (
    <Panel title="MITRE ATT&CK chain" icon={Crosshair}>
      {tactics.length === 0 ? (
        <p className="text-xs text-slate-500">No techniques mapped yet.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-1">
          {tactics.map((t, i) => (
            <div key={t.mitre_id + i} className="slide-in flex items-center gap-1">
              {i > 0 && <ChevronRight size={14} className="text-slate-600" />}
              <div className="rounded-md border border-red-800/70 bg-red-950/40 px-2 py-1">
                <div className="font-mono text-[11px] font-bold text-red-300">{t.mitre_id}</div>
                <div className="text-[10px] leading-tight text-slate-300">{t.name}</div>
              </div>
            </div>
          ))}
        </div>
      )}
    </Panel>
  )
}
