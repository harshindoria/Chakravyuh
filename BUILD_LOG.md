# BUILD LOG — AI Chakravyuh

## Phase 0 — Scaffolding
- Built: venv + pinned requirements.txt, .env/.env.example, config.py, db.py (6 tables, WAL, lock), models.py, gateway /_soc/health, Vite+React+Tailwind v4 dashboard.
- Run: `.venv/bin/uvicorn backend.gateway.main:app --port 8000` · `cd dashboard && npm run dev`
- Known issues: LLM provider reports "offline" when GEMINI_API_KEY is empty even if LLM_PROVIDER=gemini (intentional safe fallback).

## Phase 1 — Real mock portal
- Built: real.db seed (vendor_demo user, 25 records, 4 docs), FastAPI portal on :8001 (home/login/records/search/documents/download/health), shared portal.css + layout.render_layout().
- Run: `.venv/bin/python -m backend.real_app.seed` then `.venv/bin/uvicorn backend.real_app.main:app --port 8001`
- Known issues: records/search/documents require login (redirect to /login); real_sid sessions are in-memory only.

## Phase 2 — Classifier + sessions + gatekeeper
- Built: classifier (8 categories, decode x2, 64KB cap, brute-force/burst state), sticky sessions (cookie ck_sid, ip+ua, 60-min IP stickiness), catch-all forwarder via shared httpx client, WS manager, /_soc health/stats/sessions/ws, CORS on /_soc/* only.
- Run: start real app (:8001) and gateway (:8000); `.venv/bin/python -m pytest tests -q`
- Known issues: tests/conftest.py added (isolated temp DB + offline LLM for tests); cookie-less requests from a recently diverted IP join that IP's diverted session.

## Phase 3 — Mirage engine
- Built: llm.py (google-genai async, JSON mode, thinking_budget=0, timeout → None), per-session world (LLM → validated, else offline), engine (deterministic routes → LLM → template fallbacks, sanitiser, 60s cache), fake PDF/env/CSV with canary tokens, /c/{token} endpoint.
- Run: gateway with `LLM_PROVIDER=offline` → SQLi login → /admin → /files/f1/download; `curl localhost:8000/c/<token>.pdf`
- Known issues: GET / and GET /login in the mirage reuse the real templates (no tells); /admin/* without the mirage_sid cookie shows a "session expired" login form; portal.css is read from the shared static dir (not via the real app) so the mirage never contacts the real app.

## Phase 4 — Detective
- Built: mitre.py static map, analyzer (LLM prompt 12.3 → AnalysisResult, rule-based fallback from DB facts, post-processing), debounced background trigger (≤1 run / 3 s / session + trailing run), canary hits re-trigger analysis, POST /_soc/sessions/{id}/analyze.
- Run: offline gateway + staged curl attack → `curl localhost:8000/_soc/sessions/<id>` shows analysis.
- Known issues: Detective LLM call gets LLM_TIMEOUT_SECONDS+4 s (it runs in the background, not on the attacker's request path).

## Phase 5 — Closer: rules
- Built: regex validation (length, compile, nested-quantifier/ReDoS check, empty-match, benign-breadth via 24 BENIGN_SAMPLES, must match a real payload), safe escaped-substring builder, ModSecurity/nginx snippets, propose/apply/seal endpoints, in-memory enforcement before classification (reloaded from DB at startup), tests/test_rules.py.
- Run: `.venv/bin/python -m pytest tests/test_rules.py -q`; POST /_soc/sessions/{id}/rules/propose → /seal → re-attack = 403.
- Known issues: seal with no rules yet auto-proposes first; safe builder takes the first classifier-pattern match ≥5 chars (e.g. "' OR 1=1") rather than the literal shortest.

## Phase 6 — Closer: CERT-In / DPDP report
- Built: build_report_json (all facts from DB; impact computed — honesty guard), platypus PDF (DRAFT header + watermark, info tables, timeline, MITRE, IOCs, actions, code fix, WAF snippets, footer), POST /_soc/sessions/{id}/report, GET /_soc/reports/{id}.pdf, tests/test_report.py.
- Run: after an attack, `curl -X POST localhost:8000/_soc/sessions/<id>/report` → open the pdf_url.
- Known issues: report JSON also carries "summary" and per-rule "status" (extra fields); category mapping is approximate (stated in PDF); timeline shows first 20 + last 20 events if >40.

## Phase 7 — War-Room Dashboard
- Built: api.js (REST + auto-reconnect WS), store.js (useReducer, all 9.4 message types, feed cap 300), Header/AlertBanner/SessionList/LiveFeed/AttackerProfile/MitreChain/CanaryPanel/RulesPanel/ReportButton (+ shared Panel.jsx), radar empty state, CERT-In 6h countdown, demo reset + canary-open endpoints.
- Run: `cd dashboard && npm run dev` → http://localhost:5173 (backend on :8000).
- Known issues: Section 9 updated (SessionDetail.canary_tokens, canary_hit.ts). The mandated LiveFeed comment is the only `dangerouslySetInnerHTML` grep hit. Report link is restored only after the report is (re)generated in the current page.

## Phase 8 — Attack simulator
- Built: simulator/attack.py (99 lines; localhost-only guard, fake IP 203.0.113.77, sqlmap → browser UA, 5 stages, canary URLs parsed from stolen files, --fast, --after-seal) and simulator/benign.py (5 normal requests from 198.51.100.23).
- Run: `.venv/bin/python simulator/benign.py` · `.venv/bin/python simulator/attack.py --fast` · seal on dashboard · `.venv/bin/python simulator/attack.py --after-seal`
- Known issues: before sealing, --after-seal returns 200 (the mirage still serves the attacker) — that is expected.

## Phase 9 — Hardening + rehearsal
- Built: README.md, run_all.sh / run_all.bat, global exception handler (portal-styled 500, JSON for /_soc), 413 body cap, try/except around background tasks; Section 15 checklist rehearsed 3× with /_soc/demo/reset (offline): all pass.
- Run: `./run_all.sh`, then follow README §4.
- Known issues: gemini-mode checklist NOT yet run (no GEMINI_API_KEY available during build); 60-second backup screen recording still to do (manual).

## Post-build — Claude provider
- Built: LLM_PROVIDER=claude (official `anthropic` SDK, CLAUDE_MODEL default claude-opus-5-5, effort low, server-side refusal fallbacks, no SDK retries under our own timeout), tests/test_llm_claude.py (fake client); dashboard report link now restored on refresh (SessionDetail.latest_report_url); Gemini model default moved to gemini-3.5-flash (2.5-flash retired for new keys).
- Run: put ANTHROPIC_API_KEY in .env, restart the gateway; header badge shows LLM: CLAUDE.
- Known issues: Claude mode not yet exercised against the live API (no key during build); Gemini free tier (5 req/min) is too small for a full demo run.

## Presentation hardening (offline mode)
- Built: LLM_PROVIDER=offline in .env; simulator/preflight.py (15-step pre-stage check that ends with a reset); run_all.sh checks ports and venv/node_modules and opens the dashboard; honest "Summary" label (not "AI") in offline mode on the dashboard and PDF; dashboard restores normal traffic after a refresh; DEMO_GUIDE.md; demo_backup/ (8 stage screenshots + sample report + attacker terminal output).
- Run: `./run_all.sh` → `.venv/bin/python simulator/preflight.py` → follow DEMO_GUIDE.md §4.
- Known issues: the 60-second screen recording is still a manual step (DEMO_GUIDE §1.6).

## Gemini for the Detective only, trusted IPs, random worlds
- Built: per-feature LLM switches (MIRAGE_USE_LLM=false, DETECTIVE_USE_LLM=true); global LLM cap (LLM_MAX_CALLS_PER_MIN=4) + automatic pause on 429/503; Detective calls the LLM at most once per 15 s per session (rule-based view published first, AI narrative merged with fresh facts after); sessions.analysis_source column + "AI summary" label only when AI wrote it; TRUSTED_IPS allow-list (classifier still logs, never diverts); per-session random fake world (8 employees from pools, seeded by session id); demo_reset WS message clears every open dashboard; tests/test_quota_trusted_world.py. Section 9 updated (health.llm_features, analysis_update.source, SessionDetail.analysis_source, demo_reset).
- Run: LLM_PROVIDER=gemini + key → a full attack made 2 Gemini calls (both 200 OK).
- Known issues: Gemini latency is 5–20 s; the rule-based view shows in the meantime.

## Safety: never lock out the operator
- Built: block rules never IP-block loopback (127.0.0.1 / ::1) or TRUSTED_IPS addresses (payload rules still apply); test added (92 tests).
- Why: during practice the presenter's own browser (127.0.0.1) got diverted and sealed, which made localhost:8000 return 403.

## Fix: Seal didn't block a localhost / recon-only attacker
- Bug: a browser on 127.0.0.1 that only probed paths got status 'sealed' with zero rules (no IP block for loopback, no payload rule), so requests kept flowing to the mirage.
- Fix: a sealed session is now blocked at the gateway (cookie or same IP within 60 min) → 403 + `blocked` WS (rule_id SESSION-SEALED); recon-only attackers also get a validated path rule (e.g. `(?i)^/\.env(?:[/.?]|$)`); report status says "session sealed". Reset demo unlocks. 94 tests; isolated end-to-end check 45/45.

## Public deployment
- Built: SOC_TOKEN auth for /_soc/* (REST, WS, PDFs; /health and /ui public), dashboard token gate + served by the gateway at /_soc/ui/, CLIENT_IP_HEADER (cf-connecting-ip | x-forwarded-for + XFF_TRUSTED_HOPS), X-Demo-Client-IP trusted only with DEMO_MODE or a valid token, CANARY_BASE_URL=auto, ALLOW_DEMO_TOOLS, /_soc/whoami + /_soc/reports/{id}.json; simulators target localhost or YOUR deployment only (simulator/_target.py); start_public.sh (Cloudflare quick tunnel), Dockerfile + render.yaml + deploy/start.sh, DEPLOY.md; tests/test_public_deploy.py (102 tests).
- Verified over the internet (trycloudflare URL): preflight --target public 15/15; real-IP attack (spoof ignored, canary link uses public URL, seal → 403, reset → 200); dashboard token gate in a real browser, no console errors.
- Known issues: Docker image not built locally (no Docker here) — entrypoint tested locally; Render's client-IP header must be confirmed with /_soc/whoami after the first deploy.

## Live on Render + real-world findings
- Deployed: https://ai-chakravyuh.onrender.com (Docker blueprint). /_soc/whoami showed X-Forwarded-For = "client, cloudflare-edge, 10.x render LB" → CLIENT_IP_HEADER=cf-connecting-ip. preflight --target public 15/15; real-IP attack: diverted, canary via public URL, seal → 403, report 0 real requests.
- Finding: Render's Cloudflare edge WAF blocked 4/10 SQLi login payloads (e.g. `admin' OR 1=1 --`); 6/10 passed it and all 10 were caught by our classifier. Simulator now uses `admin' OR '1'='1` (passes the edge WAF, caught by us).
- Gemini free tier is 20 requests/day PER MODEL: added GEMINI_FALLBACK_MODELS with per-model cooldowns (429 → skip that model until its retryDelay; 503/slow → skip briefly; 12 s cap per model while others remain); primary gemini-3.1-flash-lite (~3 s). 103 tests.
