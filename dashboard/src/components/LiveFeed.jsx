// NEVER use dangerouslySetInnerHTML — attacker-controlled data
// Every attacker-controlled string below is rendered as a React text child only.
import { useEffect, useRef, useState } from 'react'
import { Pause, Terminal } from 'lucide-react'

const TAG = {
  real: 'bg-emerald-500/15 text-emerald-300 border-emerald-700',
  mirage: 'bg-red-500/15 text-red-300 border-red-700',
  blocked: 'bg-slate-600/30 text-slate-300 border-slate-500',
}
const statusColor = (s) => (s >= 500 ? 'text-red-400' : s >= 400 ? 'text-amber-300' : s >= 300 ? 'text-sky-300' : 'text-emerald-300')

function Line({ ev }) {
  const [open, setOpen] = useState(false)
  const t = new Date(ev.ts).toLocaleTimeString([], { hour12: false }) + '.' + String(new Date(ev.ts).getMilliseconds()).padStart(3, '0')
  const cats = ev.classification?.categories || []
  return (
    <div className="slide-in border-b border-slate-800/60">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-3 py-1 text-left hover:bg-slate-800/50">
        <span className="shrink-0 text-slate-500">{t}</span>
        <span className="w-14 shrink-0 font-semibold text-slate-200">{ev.method}</span>
        <span className="min-w-0 flex-1 truncate text-slate-300">
          {ev.path}
          {ev.query ? <span className="text-slate-500">?{ev.query}</span> : null}
        </span>
        {cats.length > 0 && <span className="hidden shrink-0 text-[10px] text-amber-300/80 xl:inline">{cats.join(',')}</span>}
        <span className={`shrink-0 rounded border px-1.5 text-[10px] font-bold uppercase ${TAG[ev.routed_to] || TAG.blocked}`}>
          {ev.routed_to}
        </span>
        <span className={`w-8 shrink-0 text-right ${statusColor(ev.response_status)}`}>{ev.response_status}</span>
      </button>
      {open && (
        <div className="grid gap-2 bg-slate-900/80 px-3 py-2 text-[11px] md:grid-cols-2">
          <div>
            <div className="mb-1 text-slate-500">request body / headers</div>
            <pre className="max-h-48 overflow-auto rounded bg-black/40 p-2 break-all whitespace-pre-wrap text-slate-300">
              {(ev.body_preview || '(empty body)') + '\n\nUA: ' + (ev.headers?.['user-agent'] || '—')}
            </pre>
            {ev.classification?.reasons?.length > 0 && (
              <pre className="mt-1 rounded bg-black/40 p-2 break-all whitespace-pre-wrap text-amber-300">
                {ev.classification.reasons.join('\n')}
              </pre>
            )}
          </div>
          <div>
            <div className="mb-1 text-slate-500">response preview (plain text)</div>
            <pre className="max-h-48 overflow-auto rounded bg-black/40 p-2 break-all whitespace-pre-wrap text-slate-400">
              {ev.response_preview || '—'}
            </pre>
          </div>
        </div>
      )}
    </div>
  )
}

export default function LiveFeed({ feed, session, lastBlocked }) {
  const box = useRef(null)
  const [hover, setHover] = useState(false)
  const events = session ? feed.filter((e) => e.session_id === session.id) : feed
  const anyIntrusion = feed.some((e) => e.routed_to !== 'real')

  useEffect(() => {
    if (!hover && box.current) box.current.scrollTop = box.current.scrollHeight
  }, [events.length, hover])


  return (
    <section className="flex min-h-0 flex-col rounded-lg border border-slate-800 bg-black/40">
      <div className="flex items-center gap-2 border-b border-slate-800 px-3 py-2">
        <Terminal size={14} className="text-slate-400" />
        <h2 className="text-xs font-semibold tracking-widest text-slate-400 uppercase">Live feed</h2>
        <span className="truncate font-mono text-xs text-slate-500">
          {session ? `session ${session.client_ip} · ${session.id.slice(0, 8)}` : 'all traffic'}
        </span>
        {lastBlocked && (!session || lastBlocked.client_ip === session.client_ip) && (
          <span key={lastBlocked.at} className="flash-red ml-2 rounded border border-red-700 px-2 py-0.5 font-mono text-[11px] text-red-200">
            BLOCKED {lastBlocked.client_ip} {lastBlocked.path} ({lastBlocked.rule_id})
          </span>
        )}
        {hover && (
          <span className="ml-auto flex items-center gap-1 text-[11px] text-amber-300">
            <Pause size={11} /> paused
          </span>
        )}
      </div>
      {events.length === 0 && !anyIntrusion ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-5 text-slate-400">
          <div className="radar" />
          <p className="text-sm tracking-wide">Watching traffic… no intrusions detected.</p>
        </div>
      ) : (
        <div
          ref={box}
          onMouseEnter={() => setHover(true)}
          onMouseLeave={() => setHover(false)}
          className="flex-1 overflow-y-auto font-mono text-xs"
        >
          {events.map((ev) => (
            <Line key={ev.id} ev={ev} />
          ))}
        </div>
      )}
    </section>
  )
}
