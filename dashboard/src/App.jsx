import { useCallback, useEffect, useReducer, useRef, useState } from 'react'
import { api, connectWS, setToken } from './api.js'
import { initialState, reducer } from './store.js'
import Header from './components/Header.jsx'
import AlertBanner from './components/AlertBanner.jsx'
import SessionList from './components/SessionList.jsx'
import LiveFeed from './components/LiveFeed.jsx'
import AttackerProfile from './components/AttackerProfile.jsx'
import MitreChain from './components/MitreChain.jsx'
import CanaryPanel from './components/CanaryPanel.jsx'
import RulesPanel from './components/RulesPanel.jsx'
import ReportButton from './components/ReportButton.jsx'
import TokenGate from './components/TokenGate.jsx'

// Public deployments protect the SOC API with a token; ask for it once, keep it in localStorage.
export default function App() {
  const [auth, setAuth] = useState('checking') // checking | ok | need | wrong
  useEffect(() => {
    api
      .stats()
      .then(() => setAuth('ok'))
      .catch((e) => setAuth(e.status === 401 ? 'need' : 'ok')) // backend down → dashboard shows "disconnected"
  }, [])
  if (auth === 'checking') return null
  if (auth === 'need' || auth === 'wrong')
    return (
      <TokenGate
        wrong={auth === 'wrong'}
        onSubmit={async (t) => {
          setToken(t)
          try {
            await api.stats()
            setAuth('ok')
          } catch (e) {
            setToken('')
            setAuth(e.status === 401 ? 'wrong' : 'ok')
          }
        }}
      />
    )
  return <Dashboard />
}

function Dashboard() {
  const [state, dispatch] = useReducer(reducer, initialState)
  const selectedRef = useRef(null)
  const sessionsRef = useRef({})
  const refreshTimer = useRef(null)
  useEffect(() => {
    selectedRef.current = state.selectedId
    sessionsRef.current = state.sessions
  }, [state.selectedId, state.sessions])

  const loadDetail = useCallback(async (id) => {
    if (!id) return
    try {
      dispatch({ type: 'DETAIL', detail: await api.session(id) })
    } catch (e) {
      console.warn('detail load failed', e)
    }
  }, [])

  // throttled background refresh of the session list / selected detail
  const scheduleRefresh = useCallback(
    (withDetail) => {
      if (refreshTimer.current) return
      refreshTimer.current = setTimeout(async () => {
        refreshTimer.current = null
        try {
          dispatch({ type: 'SESSIONS', sessions: await api.sessions() })
          if (withDetail) await loadDetail(selectedRef.current)
        } catch {
          /* backend down: WS status shows it */
        }
      }, 400)
    },
    [loadDetail],
  )

  const loadAll = useCallback(async () => {
    try {
      const [health, stats, sessions] = await Promise.all([api.health(), api.stats(), api.sessions()])
      dispatch({ type: 'INIT', health, stats, sessions })
      const current = selectedRef.current && sessions.find((s) => s.id === selectedRef.current)
      const pick = current || sessions.find((s) => s.status !== 'normal')
      if (pick) {
        selectedRef.current = pick.id
        dispatch({ type: 'SELECT', id: pick.id })
        await loadDetail(pick.id)
      } else {
        // no intrusion yet: restore the recent normal traffic into the "all traffic" feed
        await Promise.all(sessions.slice(0, 5).map((s) => loadDetail(s.id)))
      }
    } catch (e) {
      console.warn('initial load failed (backend down?)', e.message)
    }
  }, [loadDetail])

  useEffect(() => {
    const stop = connectWS(
      (msg) => {
        dispatch({ type: 'WS', msg })
        if (msg.type === 'hello') loadAll() // (re)connected → restore from REST
        if (msg.type === 'demo_reset') {
          selectedRef.current = null
          dispatch({ type: 'RESET' })
          loadAll()
        }
        if (msg.type === 'session_diverted') {
          selectedRef.current = msg.data.session_id
          scheduleRefresh(false)
          setTimeout(() => loadDetail(msg.data.session_id), 300)
        }
        if (msg.type === 'event') {
          const ev = msg.data.event
          const known = sessionsRef.current[msg.data.session_id]?.client_ip
          const isFile = (ev.response_preview || '').startsWith('[file ')
          if (!known || known === '?') scheduleRefresh(false)
          if (isFile && msg.data.session_id === selectedRef.current) scheduleRefresh(true) // new canary tokens
        }
      },
      (ok) => dispatch({ type: 'CONNECTED', value: ok }),
    )
    return stop
  }, [loadAll, loadDetail, scheduleRefresh])

  const select = (id) => {
    selectedRef.current = id
    dispatch({ type: 'SELECT', id })
    loadDetail(id)
  }

  const reset = async () => {
    if (!window.confirm('Reset the demo? This wipes all sessions, events, canaries, rules and reports.')) return
    await api.reset()
    dispatch({ type: 'RESET' })
    loadAll()
  }

  const sel = state.selectedId ? state.sessions[state.selectedId] : null
  const analysis = state.selectedId ? state.analyses[state.selectedId] : null

  return (
    <div className="flex h-full flex-col bg-slate-950 text-slate-200">
      <Header connected={state.connected} stats={state.stats} health={state.health} onReset={reset} />
      <AlertBanner alert={state.alert} onCollapse={() => dispatch({ type: 'ALERT_CLEAR' })} onSelect={select} />
      <main className="grid min-h-0 flex-1 grid-cols-[260px_minmax(0,1fr)_400px] gap-3 p-3 2xl:grid-cols-[300px_minmax(0,1fr)_460px]">
        <SessionList sessions={state.sessions} selectedId={state.selectedId} onSelect={select} />
        <LiveFeed feed={state.feed} session={sel} lastBlocked={state.lastBlocked} />
        <aside className="flex min-h-0 flex-col gap-3 overflow-y-auto pr-1">
          <AttackerProfile session={sel} analysis={analysis} source={sel ? state.analysisSource[sel.id] : null} />
          <MitreChain analysis={analysis} />
          <CanaryPanel
            session={sel}
            tokens={(sel && state.canaryTokens[sel.id]) || []}
            hits={state.canaryHits.filter((h) => sel && h.session_id === sel.id)}
          />
          <RulesPanel session={sel} rules={state.rules.filter((r) => sel && r.session_id === sel.id)} />
          <ReportButton session={sel} reportUrl={sel ? state.reportUrl[sel.id] : null} />
        </aside>
      </main>
    </div>
  )
}
