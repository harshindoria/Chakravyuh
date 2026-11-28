# AI Chakravyuh — Deception-Based Intrusion Response System

A reverse proxy that, instead of blocking attackers, silently diverts them into an AI-generated fake
environment (the **Mirage**), watches everything they do (the **Detective**), then generates validated
block rules and a pre-filled **DRAFT** CERT-In / DPDP incident report (the **Closer**). A live
**War-Room dashboard** shows it all.

Fictional victim: **Bharat Aerotech Systems Pvt Ltd**. All data served to attackers is synthetic.

```
Browser / attacker ──► Gateway :8000 ──clean──► Real vendor portal :8001
                           │ suspicious
                           ▼
                      Mirage (LLM or offline) ─► SQLite chakra.db ─► Detective ─► WebSocket ─► Dashboard :5173
```

## 1. Install (once)

Requires Python 3.11+ and Node 20+.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env              # then edit (see below)
.venv/bin/python -m backend.real_app.seed
cd dashboard && npm install && cd ..
```

## 2. Configure `.env`

| Key | Meaning |
|---|---|
| `LLM_PROVIDER` | `claude` (default), `gemini` or `offline`. If the chosen provider has no key, the app runs offline automatically. |
| `ANTHROPIC_API_KEY` | Claude API key from https://console.anthropic.com (billed separately from Claude.ai / Claude Code plans). Never commit it. |
| `MIRAGE_USE_LLM` / `DETECTIVE_USE_LLM` | Which parts call the LLM. Default: fake pages offline (`false`), attacker analysis via LLM (`true`): about 2–3 calls per attack. |
| `LLM_MAX_CALLS_PER_MIN` | Hard cap on LLM calls (default 4, under Gemini's free-tier 5/min). A `429` pauses all calls automatically; the offline fallback covers the gap. |
| `TRUSTED_IPS` | Comma-separated IPs/CIDRs that are never diverted (your admins, office VPN). Use with `DEMO_MODE=false`. |
| `CLAUDE_MODEL` / `CLAUDE_EFFORT` | Default `claude-opus-5-5` at effort `low` (fastest responses). |
| `GEMINI_API_KEY` / `GEMINI_MODEL` | Optional Google AI Studio key; default model `gemini-3.5-flash`. |
| `LLM_TIMEOUT_SECONDS` | Hard timeout per mirage LLM call (then the offline fallback is used). |
| `DEMO_MODE` | `true` trusts `X-Demo-Client-IP` (simulator fakes attacker IPs) and enables `/_soc/demo/*`. |

Everything else has working defaults.

## 3. Run (3 terminals)

```bash
# Terminal 1 — real portal
.venv/bin/uvicorn backend.real_app.main:app --port 8001
# Terminal 2 — gateway + SOC API
.venv/bin/uvicorn backend.gateway.main:app --port 8000
# Terminal 3 — dashboard
cd dashboard && npm run dev
```

Or all at once: `./run_all.sh` (macOS/Linux) / `run_all.bat` (Windows).

**Public URL for a live demo:** `./start_public.sh` (Cloudflare Tunnel, free) or deploy to Render. See [DEPLOY.md](DEPLOY.md).

- Portal (through the gateway): http://localhost:8000 — login `vendor_demo` / `Vend0r#2026`
- Dashboard: http://localhost:5173

## 4. Demo script (3 minutes)

**Presenting? Use [DEMO_GUIDE.md](DEMO_GUIDE.md)**: stage setup, the full script, judge Q&A and on-stage fixes. Run `.venv/bin/python simulator/preflight.py` right before you present.

1. Dashboard open and calm: *"Watching traffic… no intrusions detected."*
2. `.venv/bin/python simulator/benign.py`: all green **REAL**, nobody diverted.
3. `.venv/bin/python simulator/attack.py`: red banner **INTRUSION DIVERTED TO AI MIRAGE**, live feed,
   risk score, MITRE chain, AI summary. The attacker "wins" (login bypass, employee table, files).
4. The canary fires: the simulator opened the stolen PDF and followed its embedded link.
   (Backup: **Simulate attacker opening file** button in the Canary panel.)
5. Click **Generate Rules** → **Apply & Seal**. Then `.venv/bin/python simulator/attack.py --after-seal` → **403**.
6. Click **Generate CERT-In & DPDP Report** → PDF: timeline, IP, tactics, +6h/+72h deadlines,
   *real requests after detection: 0*.
7. **Reset demo** (header) to run it again. No restart needed.

Add `--fast` to `attack.py` for short pauses. Backup plan if the LLM or Wi-Fi fails: set
`LLM_PROVIDER=offline`, restart the gateway. The on-screen demo is the same.

## 5. Tests

```bash
.venv/bin/python -m pytest tests -q
```

Covers the classifier (benign = 0, malicious detected), gateway flow (diverted sessions never reach the
real app), Mirage fallbacks on garbage LLM output, rule validation (ReDoS / too broad / must match the
payload), seal → 403 end-to-end, and the report's computed zero-leak logic.

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| Dashboard says **disconnected** | Gateway not running on :8000. The dashboard reconnects every 2 s on its own. |
| Portal shows `502 Bad Gateway` | Real app on :8001 not running. Diverted attackers still get the Mirage. |
| Header shows `LLM: OFFLINE` | The chosen provider has no key, or `LLM_PROVIDER=offline`. Expected and fine for the demo. |
| Pages look like the offline ones in Claude/Gemini mode | Check the gateway log for `LLM (...) timeout/failure`. The 4 s `LLM_TIMEOUT_SECONDS` limit applies; raise it slightly if responses are just over. |
| Gemini `429 RESOURCE_EXHAUSTED` | Free tier allows 5 requests/min per model, which a full demo run exceeds. Use Claude, enable Gemini billing, or go offline. |
| Your own browser got diverted | You sent a suspicious request from 127.0.0.1 (sticky for 60 min). Click **Reset demo**. |
| Port already in use | `lsof -i :8000` (or 8001/5173) and stop the old process. |

## 7. Honest limitations

- `/_soc/*` is unauthenticated. Production would put it on a separate network/port with auth.
- Canary links only fire if the attacker's viewer follows the link and can reach the host.
  Production would use a public canary host.
- `X-Demo-Client-IP` is trusted only when `DEMO_MODE=true`.
- LLM deception can be fingerprinted by sophisticated attackers. The value is also in detection,
  analysis and compliance speed.
- The report is a **draft**. Verify fields against the official CERT-In format before submitting.
  The CERT-In category mapping is approximate.
