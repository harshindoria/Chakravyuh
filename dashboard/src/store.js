// Plain useReducer store. Handles every WS message type from Section 9.4.
export const FEED_CAP = 300

export const initialState = {
  connected: false,
  health: null,
  stats: { total_requests: 0, diverted_sessions: 0, blocked_requests: 0, canary_hits: 0, rules_applied: 0 },
  sessions: {}, // id -> SessionSummary
  analyses: {}, // id -> AnalysisResult
  analysisSource: {}, // id -> 'ai' | 'ai+rules' | 'rules'
  selectedId: null,
  feed: [], // Event[] (all sessions), capped
  alert: null, // { ip, sessionId, at }
  canaryHits: [], // CanaryHit[] (all sessions)
  canaryTokens: {}, // sessionId -> CanaryToken[]
  rules: [], // Rule[] (all sessions)
  reportUrl: {}, // sessionId -> pdf_url
  lastBlocked: null,
}

const byId = (list) => Object.fromEntries(list.map((x) => [x.id, x]))

function mergeFeed(feed, events) {
  const seen = new Set(feed.map((e) => e.id))
  const merged = feed.concat(events.filter((e) => !seen.has(e.id)))
  merged.sort((a, b) => a.id - b.id)
  return merged.slice(-FEED_CAP)
}

function upsertRules(rules, incoming) {
  const map = byId(rules)
  incoming.forEach((r) => (map[r.id] = r))
  return Object.values(map).sort((a, b) => (a.created_at < b.created_at ? -1 : 1))
}

function touchSession(sessions, id, patch) {
  const prev = sessions[id] || { id, client_ip: '?', status: 'normal', risk_score: 0, severity: 'low', event_count: 0 }
  return { ...sessions, [id]: { ...prev, ...patch } }
}

export function reducer(state, action) {
  switch (action.type) {
    case 'CONNECTED':
      return { ...state, connected: action.value }
    case 'INIT': {
      const sessions = byId(action.sessions)
      const analyses = { ...state.analyses }
      return { ...state, health: action.health, stats: action.stats, sessions, analyses }
    }
    case 'SESSIONS':
      return { ...state, sessions: { ...state.sessions, ...byId(action.sessions) } }
    case 'SELECT':
      return { ...state, selectedId: action.id }
    case 'DETAIL': {
      const d = action.detail
      const { events, canary_hits, canary_tokens, rules, analysis, analysis_source, latest_report_url, ...summary } = d
      const otherHits = state.canaryHits.filter((h) => h.session_id !== d.id)
      return {
        ...state,
        sessions: { ...state.sessions, [d.id]: summary },
        feed: mergeFeed(state.feed, events.slice(-FEED_CAP)),
        canaryHits: otherHits.concat(canary_hits.map((h) => ({ ...h, fresh: false }))),
        canaryTokens: { ...state.canaryTokens, [d.id]: canary_tokens || [] },
        rules: upsertRules(state.rules.filter((r) => r.session_id !== d.id), rules),
        analyses: analysis ? { ...state.analyses, [d.id]: analysis } : state.analyses,
        reportUrl: latest_report_url ? { ...state.reportUrl, [d.id]: latest_report_url } : state.reportUrl,
        analysisSource: analysis_source ? { ...state.analysisSource, [d.id]: analysis_source } : state.analysisSource,
      }
    }
    case 'RESET':
      return { ...initialState, connected: state.connected, health: state.health }
    case 'ALERT_CLEAR':
      return { ...state, alert: state.alert ? { ...state.alert, collapsed: true } : null }
    case 'WS':
      return wsReducer(state, action.msg)
    default:
      return state
  }
}

function wsReducer(state, { type, ts, data }) {
  switch (type) {
    case 'hello':
      return { ...state, connected: true }
    case 'stats':
      return { ...state, stats: data }
    case 'session_diverted':
      return {
        ...state,
        sessions: touchSession(state.sessions, data.session_id, {
          client_ip: data.client_ip,
          status: 'diverted',
          diverted_at: ts,
        }),
        alert: { ip: data.client_ip, sessionId: data.session_id, at: ts, reasons: data.reasons, collapsed: false },
        selectedId: data.session_id, // auto-select the new intrusion
      }
    case 'event': {
      const ev = data.event
      const prev = state.sessions[data.session_id]
      return {
        ...state,
        feed: mergeFeed(state.feed, [ev]),
        sessions: touchSession(state.sessions, data.session_id, {
          event_count: (prev?.event_count || 0) + 1,
          last_event_ts: ev.ts,
        }),
      }
    }
    case 'analysis_update':
      return {
        ...state,
        analyses: { ...state.analyses, [data.session_id]: data.analysis },
        analysisSource: { ...state.analysisSource, [data.session_id]: data.source || 'rules' },
        sessions: touchSession(state.sessions, data.session_id, {
          risk_score: data.analysis.risk_score,
          severity: data.analysis.severity,
        }),
      }
    case 'canary_hit':
      return { ...state, canaryHits: state.canaryHits.concat([{ ...data, ts: data.ts || ts, fresh: true }]) }
    case 'rule_proposed':
      return { ...state, rules: upsertRules(state.rules, data.rules) }
    case 'rule_applied':
      return { ...state, rules: upsertRules(state.rules, [data.rule]) }
    case 'session_sealed':
      return { ...state, sessions: touchSession(state.sessions, data.session_id, { status: 'sealed' }) }
    case 'report_ready':
      return { ...state, reportUrl: { ...state.reportUrl, [data.session_id]: data.pdf_url } }
    case 'blocked':
      return { ...state, lastBlocked: { ...data, at: ts } }
    default:
      return state
  }
}
