# AI Chakravyuh — Demo & Presentation Guide

Everything you need to set up, run and present the live demo. The fake website (Mirage) always runs
offline. The attacker analysis uses **Gemini** when it's reachable, and falls back to rule-based analysis
when it isn't, so a bad venue Wi-Fi changes the wording, not the demo.

---

## 1. Before the event (once, on the presenting laptop)

1. Confirm `.env` has `DEMO_MODE=true`. For live AI analysis: `LLM_PROVIDER=gemini` with your key,
   `MIRAGE_USE_LLM=false`, `DETECTIVE_USE_LLM=true`. No Wi-Fi at the venue? Set `LLM_PROVIDER=offline`.
2. Start everything: `./run_all.sh`. The dashboard opens at http://localhost:5173.
3. Run the pre-stage check in a second terminal:
   ```bash
   .venv/bin/python simulator/preflight.py
   ```
   It runs the whole demo silently, checks 15 things, then resets. You want **READY TO PRESENT ✔**.
4. Rehearse the script in §4 at least twice, out loud, with a timer.
5. Keep `demo_backup/` open in Finder. It has a screenshot of every stage and a sample report PDF,
   in case anything fails on stage.
6. **Record a 60-second screen capture** of one full run as a video backup
   (macOS: `Cmd + Shift + 5` → Record Selected Portion). Save it next to `demo_backup/`.

## 2. 15 minutes before you go on

| Step | Command / action |
|---|---|
| Plug in power; turn off notifications (Focus → Do Not Disturb) | |
| Start servers (skip if already running) | `./run_all.sh` |
| Pre-stage check | `.venv/bin/python simulator/preflight.py` → **READY TO PRESENT ✔** |
| Refresh the dashboard | http://localhost:5173 should say *"Watching traffic… no intrusions detected."* |
| Zoom | Browser at 100 %. If the projector is low-resolution, `Cmd -` once (the layout is checked at 1366×768). |
| Terminal font | Make it large (`Cmd +` a few times) so the room can read the attacker output. |

## 3. Screen layout on stage

```
┌──────────────────────────────┬───────────────────────────┐
│  Browser: War-Room dashboard │  Terminal (big font)      │
│  http://localhost:5173       │  in the project folder    │
│  (≈ 2/3 of the screen)       │  (≈ 1/3 of the screen)    │
└──────────────────────────────┴───────────────────────────┘
```

Type these commands into the terminal in advance, or keep them in a text file to copy and paste:

```bash
.venv/bin/python simulator/benign.py
.venv/bin/python simulator/attack.py
.venv/bin/python simulator/attack.py --after-seal
```

## 4. The 3-minute script

Actions are in **bold**. What to say is in quotes; say it in your own words.

**0:00 — The problem (dashboard calm, radar spinning)**
> "Attackers need one open window. Defenders have to watch every door. When something does get in,
> India's CERT-In rules give you **six hours** to report it, and the DPDP Act adds a 72-hour duty to the
> Data Protection Board. Today, blocking an attacker teaches them, and analysts drown in alerts."

**0:20 — Normal users don't notice us**
**Run `benign.py`.** Green **REAL** lines appear in the feed.
> "This is a real vendor portal for a fictional aerospace supplier. Normal vendors log in, search parts,
> download documents, and our gateway forwards them untouched."

**0:35 — The attack**
**Run `attack.py`.** Point at the terminal, then the dashboard.
> "Now an attacker: a scanner first, then a SQL-injection login bypass." *(red banner appears)*
> "Instead of blocking, we **silently diverted** them into a mirage: a fake copy of the portal.
> On their side the attack *worked*: they're 'logged in as admin', they see an employee table,
> and they're downloading 'confidential' files. Every name, file and password is fake."

Point at the panels as they fill:
- **Live feed:** "every request they make, marked MIRAGE, and not one reached the real server."
- **Attacker profile:** "risk score, tools (sqlmap, then a browser), intent and likely next step."
- **MITRE ATT&CK chain:** "mapped to the industry framework automatically."

**1:30 — The canary**
The **CANARY TRIGGERED** rows flash red.
> "The stolen PDF has a hidden tracking link. The attacker just opened it on their own machine,
> so we have a second signal and their real IP, even after they've left."

**1:50 — Seal the door**
**Click Generate Rules.**
> "The system writes block rules from the *actual* payload it saw, and every rule is validated:
> it must match the attack and must **not** match normal traffic."

**Click Apply & Seal. Run `attack.py --after-seal`** → the terminal prints **403**, the feed shows **BLOCKED**.
> "Same attack again: blocked. The door is locked against this attacker and this exact payload."

**2:20 — The paperwork**
**Click Generate CERT-In & DPDP Report.** The PDF opens.
> "And the compliance work: timeline, attacker IP, techniques, the 6-hour and 72-hour deadlines, and,
> computed from the logs rather than written by an AI, **zero real requests after detection.**
> Seconds instead of days. It's a draft for a human to verify, not an auto-submission."

**2:45 — Close**
> "We don't just block attackers. We study them, seal the door, and file the paperwork.
> **AI Chakravyuh.**"

## 5. Optional extras (if you have time or a judge asks)

| Show | How |
|---|---|
| The attacker's view of the fake portal | Open `demo_backup/5_attacker_sees_fake_admin.png`. **Don't** type SQL injection into your own browser: it diverts your laptop (127.0.0.1) for 60 minutes. If you do, click **Reset demo**. |
| An event in detail | Click any line in the live feed: request body, the detection reason and the response preview. |
| The canary without the simulator | Click **Simulate attacker opening file** next to a token in the Canary panel. |
| Normal users are still fine after sealing | Run `benign.py` again: all 200. |
| Run it again | Click **Reset demo** (top right), then start from 0:20. No restart needed. |

## 6. Judge Q&A: honest answers

| Question | Answer |
|---|---|
| *"Is the AI live right now?"* | "Yes, for the analysis: the badge says **LLM: GEMINI · detective**, and the profile says **AI summary** when Gemini wrote it. It's called at most once every 15 seconds per attacker and stays under the free-tier quota. Detection itself is rules, because it has to answer in milliseconds. The fake pages come from templates; switching them to AI is one setting. If Gemini is slow or down, the profile shows **Summary** (rule-based) instead." |
| *"Couldn't an attacker tell it's fake?"* | "A sophisticated attacker might eventually fingerprint it. We copy the real portal's look, headers and timing to make that harder. But the value isn't only deception: it's detection, analysis and compliance in seconds." |
| *"What if it blocks a real user?"* | "Every rule is tested against a set of normal requests before it can be applied, and rules are built from the exact payload seen. In the demo, normal users get 200s after sealing." |
| *"Is the report legally valid?"* | "It's a pre-filled **draft** to beat the 6-hour window. A human verifies it against the official CERT-In format before submitting. The CERT-In category mapping is approximate, and the PDF says so." |
| *"Does any real data leak to the attacker?"* | "No. The mirage code has no path to the real database or the real app, and a test enforces that. The report's '0 real requests' is computed from the gateway logs, not written by an AI." |
| *"Is the dashboard secure?"* | "Not yet: it's unauthenticated for the hackathon. In production it would sit on a separate network with login." |
| *"Will the canary always fire?"* | "Only if the attacker's viewer follows the link and can reach our server. In production you'd use a public canary host. It's a bonus signal, not something we rely on." |

## 7. If something goes wrong on stage

| Problem | Fix (≤ 10 seconds) |
|---|---|
| Dashboard says **disconnected** | The gateway stopped. Re-run `./run_all.sh` in a spare terminal; the dashboard reconnects within 2 s. |
| `attack.py` says it can't reach the gateway | Same as above. |
| Banner didn't appear / feed is stale | Refresh the browser (`Cmd R`). The state is restored from the server. |
| Old data from a previous run | Click **Reset demo** (all open dashboards clear themselves). |
| Profile says **Summary**, not **AI summary** | Gemini didn't answer in time or hit its quota; the rule-based analysis is showing. Keep going: wait ~15 s for the next AI refresh, or just present it as is. |
| `--after-seal` printed 200, not 403 | You haven't clicked **Apply & Seal** yet. Click it, then re-run. |
| You attacked from your own browser, sealed it, and now localhost:8000 shows 403 | Expected: Seal blocks that attacker's session, including your laptop. Click **Reset demo** to unlock. |
| PDF didn't open | Click **Download draft report PDF ↗** under the button (pop-up blockers can stop the new tab). |
| Anything else / out of time | Switch to `demo_backup/` screenshots 1→8 and keep talking over them. |
| `./run_all.sh` says a port is in use | An old run is still going. Its message prints the exact command to stop it. |

## 8. Key facts to remember

- Fictional company: **Bharat Aerotech Systems Pvt Ltd**. All data shown is synthetic.
- Attacker IP in the demo: **203.0.113.77** (a reserved documentation range, not a real host).
- Normal user login: `vendor_demo` / `Vend0r#2026`.
- Ports: real app **8001**, gateway **8000**, dashboard **5173**.
- Tests: `.venv/bin/python -m pytest tests -q` (82 tests).
- Before quoting the CERT-In / DPDP figures (6 h, 72 h, ₹ penalties, DPDP timelines) to judges,
  double-check them against the official sources.
