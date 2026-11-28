// REST + WebSocket client for the SOC API (Section 9.3 / 9.4).
// Dev (npm run dev): talks to http://localhost:8000. Built and served by the gateway at /_soc/ui/: same origin.
export const API_BASE = import.meta.env.VITE_API_BASE ?? (import.meta.env.DEV ? 'http://localhost:8000' : '')

const TOKEN_KEY = 'chakravyuh.socToken'
export const getToken = () => localStorage.getItem(TOKEN_KEY) || ''
export const setToken = (t) => (t ? localStorage.setItem(TOKEN_KEY, t) : localStorage.removeItem(TOKEN_KEY))

export class ApiError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

async function req(method, path) {
  const headers = getToken() ? { 'X-SOC-Token': getToken() } : {}
  const r = await fetch(API_BASE + path, { method, headers })
  if (!r.ok) throw new ApiError(r.status, `${r.status} ${await r.text()}`)
  return r.json()
}

export const api = {
  health: () => req('GET', '/_soc/health'),
  stats: () => req('GET', '/_soc/stats'),
  sessions: () => req('GET', '/_soc/sessions'),
  session: (id) => req('GET', `/_soc/sessions/${id}`),
  analyze: (id) => req('POST', `/_soc/sessions/${id}/analyze`),
  proposeRules: (id) => req('POST', `/_soc/sessions/${id}/rules/propose`),
  applyRule: (ruleId) => req('POST', `/_soc/rules/${ruleId}/apply`),
  seal: (id) => req('POST', `/_soc/sessions/${id}/seal`),
  report: (id) => req('POST', `/_soc/sessions/${id}/report`),
  reset: () => req('POST', '/_soc/demo/reset'),
  canaryOpen: (token) => req('POST', `/_soc/demo/canary-open/${token}`),
}

const withToken = (url) => (getToken() ? `${url}${url.includes('?') ? '&' : '?'}token=${encodeURIComponent(getToken())}` : url)

// PDF links open in a new tab (no custom headers possible), so the token travels in the query string.
export const reportHref = (pdfUrl) => withToken(API_BASE + pdfUrl)

function wsUrl() {
  const base = API_BASE || `${window.location.protocol}//${window.location.host}`
  return withToken(base.replace(/^http/, 'ws') + '/_soc/ws')
}

// Auto-reconnecting WebSocket (2 s). Returns a disconnect function.
export function connectWS(onMessage, onStatus) {
  let ws
  let retry
  let ping
  let closed = false
  const open = () => {
    ws = new WebSocket(wsUrl())
    ws.onopen = () => {
      onStatus(true)
      ping = setInterval(() => ws.readyState === 1 && ws.send('ping'), 20000)
    }
    ws.onmessage = (e) => {
      try {
        onMessage(JSON.parse(e.data))
      } catch {
        /* ignore malformed frames */
      }
    }
    ws.onclose = (e) => {
      clearInterval(ping)
      onStatus(false)
      if (e.code === 4401) closed = true // wrong token: stop retrying
      if (!closed) retry = setTimeout(open, 2000)
    }
    ws.onerror = () => ws.close()
  }
  open()
  return () => {
    closed = true
    clearTimeout(retry)
    clearInterval(ping)
    if (ws) ws.close()
  }
}
