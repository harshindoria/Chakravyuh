import { useState } from 'react'
import { Check, Copy, Lock, ShieldPlus, Wand2 } from 'lucide-react'
import { api } from '../api.js'
import Panel from './Panel.jsx'

function Snippet({ text }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      setTimeout(() => setCopied(false), 1200)
    } catch {
      /* clipboard unavailable */
    }
  }
  return (
    <div className="relative mt-1">
      <pre className="overflow-x-auto rounded bg-black/50 p-2 pr-8 font-mono text-[10px] leading-snug whitespace-pre-wrap break-all text-emerald-200">
        {text}
      </pre>
      <button onClick={copy} className="absolute top-1 right-1 rounded p-1 text-slate-400 hover:text-slate-100" title="Copy">
        {copied ? <Check size={12} /> : <Copy size={12} />}
      </button>
    </div>
  )
}

export default function RulesPanel({ session, rules }) {
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const run = async (label, fn) => {
    setBusy(label)
    setError('')
    try {
      await fn()
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy('')
    }
  }
  const active = session && session.status !== 'normal'
  const sealed = session?.status === 'sealed'
  return (
    <Panel
      title="Block rules"
      icon={ShieldPlus}
      right={
        active && (
          <div className="flex gap-1.5">
            <button
              disabled={!!busy}
              onClick={() => run('gen', () => api.proposeRules(session.id))}
              className="flex items-center gap-1 rounded border border-sky-700 bg-sky-900/40 px-2 py-0.5 text-[11px] text-sky-200 hover:bg-sky-800/60 disabled:opacity-50"
            >
              <Wand2 size={11} /> {busy === 'gen' ? 'Generating…' : 'Generate Rules'}
            </button>
            <button
              disabled={!!busy || sealed}
              onClick={() => run('seal', () => api.seal(session.id))}
              className="flex items-center gap-1 rounded border border-emerald-700 bg-emerald-900/40 px-2 py-0.5 text-[11px] text-emerald-200 hover:bg-emerald-800/60 disabled:opacity-50"
            >
              <Lock size={11} /> {sealed ? 'Sealed' : busy === 'seal' ? 'Sealing…' : 'Apply & Seal'}
            </button>
          </div>
        )
      }
    >
      {error && <p className="mb-2 text-xs text-red-400">{error}</p>}
      {!active ? (
        <p className="text-xs text-slate-500">Rules are generated for diverted sessions.</p>
      ) : rules.length === 0 ? (
        <p className="text-xs text-slate-500">No rules yet — click “Generate Rules”.</p>
      ) : (
        <div className="space-y-2.5">
          {rules.map((r) => (
            <div key={r.id} className="slide-in rounded border border-slate-800 bg-slate-900 p-2">
              <div className="flex items-center gap-2 text-xs">
                <span className="font-mono text-slate-400">{r.id}</span>
                <span className="rounded bg-slate-800 px-1.5 text-[10px] text-slate-300 uppercase">
                  {r.kind} · {r.target}
                </span>
                <span
                  className={`ml-auto rounded px-1.5 text-[10px] font-bold uppercase ${
                    r.status === 'applied' ? 'bg-emerald-700/60 text-emerald-100' : 'bg-amber-700/50 text-amber-100'
                  }`}
                >
                  {r.status}
                </span>
                {r.status === 'proposed' && (
                  <button
                    onClick={() => run(r.id, () => api.applyRule(r.id))}
                    className="rounded border border-slate-600 px-1.5 text-[10px] text-slate-300 hover:border-emerald-600 hover:text-emerald-200"
                  >
                    Apply
                  </button>
                )}
              </div>
              <div className="mt-1 text-xs text-slate-300">{r.description}</div>
              <Snippet text={r.waf_snippet || r.pattern} />
            </div>
          ))}
        </div>
      )}
    </Panel>
  )
}
