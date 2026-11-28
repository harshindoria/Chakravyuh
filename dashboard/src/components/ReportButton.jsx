import { useEffect, useState } from 'react'
import { FileText, Loader2, Timer } from 'lucide-react'
import { api, reportHref } from '../api.js'
import Panel from './Panel.jsx'

const SIX_H = 6 * 3600 * 1000

function Countdown({ from }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [])
  const left = Math.max(0, new Date(from).getTime() + SIX_H - now)
  const h = Math.floor(left / 3600000)
  const m = Math.floor((left % 3600000) / 60000)
  const s = Math.floor((left % 60000) / 1000)
  const pad = (n) => String(n).padStart(2, '0')
  return (
    <div className="flex items-center gap-2 rounded border border-amber-800/70 bg-amber-950/30 px-2 py-1.5">
      <Timer size={14} className="text-amber-400" />
      <span className="text-[11px] text-amber-200/80 uppercase">CERT-In 6-hour window</span>
      <span className={`ml-auto font-mono text-base font-bold ${left < 3600000 ? 'text-red-400' : 'text-amber-300'}`}>
        {pad(h)}:{pad(m)}:{pad(s)}
      </span>
    </div>
  )
}

export default function ReportButton({ session, reportUrl }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [own, setOwn] = useState(null) // { sid, url } from this button's last click
  const url = reportUrl || (own && own.sid === session?.id ? own.url : null)

  const generate = async () => {
    setBusy(true)
    setError('')
    try {
      const r = await api.report(session.id)
      setOwn({ sid: session.id, url: r.pdf_url })
      window.open(reportHref(r.pdf_url), '_blank', 'noopener')
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }
  const active = session && session.status !== 'normal'
  return (
    <Panel title="Compliance report" icon={FileText}>
      {!active ? (
        <p className="text-xs text-slate-500">Available once an intrusion is diverted.</p>
      ) : (
        <div className="space-y-2">
          {session.diverted_at && <Countdown from={session.diverted_at} />}
          <button
            onClick={generate}
            disabled={busy}
            className="flex w-full items-center justify-center gap-2 rounded-md bg-red-600 px-3 py-2 text-sm font-semibold text-white hover:bg-red-500 disabled:opacity-60"
          >
            {busy ? <Loader2 size={15} className="animate-spin" /> : <FileText size={15} />}
            Generate CERT-In &amp; DPDP Report
          </button>
          {url && (
            <a href={reportHref(url)} target="_blank" rel="noopener" className="block text-center text-xs text-sky-300 hover:underline">
              Download draft report PDF ↗
            </a>
          )}
          {error && <p className="text-xs text-red-400">{error}</p>}
        </div>
      )}
    </Panel>
  )
}
