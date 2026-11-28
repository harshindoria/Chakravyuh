# Deploying AI Chakravyuh on the public internet

Two ways to give judges a real, public URL. Both run the same code with public-safe settings:

| | **A. Laptop + Cloudflare Tunnel** | **B. Render (cloud, 24×7)** |
|---|---|---|
| Cost / accounts | Free, no account | Free plan; GitHub + Render accounts |
| Setup time | 1 command | ~20 minutes, once |
| URL | Random `https://….trycloudflare.com`, new on every start | Fixed `https://<name>.onrender.com` |
| Laptop must stay on | Yes | No |
| Catches internet bots while you sleep | Only while running | Yes (free plan sleeps after 15 min idle, ~1 min to wake) |

**Never put this in front of a site you don't own.** The simulators only target localhost or *your*
deployment (`PUBLIC_BASE_URL` / `.public_url`) and refuse everything else.

## What changes in a public deployment

| Setting | Value | Why |
|---|---|---|
| `SOC_TOKEN` | a random secret | The dashboard, its API, WebSocket and report PDFs require it. Without it, anyone could read your data or reset the demo. |
| `DEMO_MODE` | `false` | Strangers can't fake their IP with `X-Demo-Client-IP`. Simulators still can: they send the SOC token. |
| `ALLOW_DEMO_TOOLS` | `true` | Keeps **Reset demo** and **Simulate attacker opening file** working (token-protected). |
| `CLIENT_IP_HEADER` | `cf-connecting-ip` (tunnel) / see step 5 (Render) | The gateway sees each visitor's real IP, not the proxy's. |
| `CANARY_BASE_URL` | `auto` | Canary links inside stolen files point to the public URL, so they fire from the attacker's machine. |
| Real app | listens on `127.0.0.1` only | Attackers can't bypass the gateway. |
| Dashboard | served by the gateway at `/_soc/ui/` | One URL for everything. It asks for the SOC token once. |

---

## A. Laptop + Cloudflare Tunnel (fastest; use this for the evaluation)

```bash
brew install cloudflared        # once
./start_public.sh               # keep this terminal open; Ctrl-C stops everything
```

It prints:
```
Website (share with anyone):  https://<random>.trycloudflare.com
War-Room dashboard:           https://<random>.trycloudflare.com/_soc/ui/
Dashboard password (token):   <SOC_TOKEN from .env>
```

In a second terminal:
```bash
.venv/bin/python simulator/preflight.py --target public   # 15-step check over the internet → READY ✔
.venv/bin/python simulator/attack.py   --target public
.venv/bin/python simulator/attack.py   --target public --after-seal
```

**Live demo with judges:** give them the website URL. They can open it on their phones and try
`admin' OR 1=1 --` as the username. You watch them get diverted on the dashboard, with their real IP.

Notes:
- `./run_all.sh` (localhost) and `./start_public.sh` use the same ports. Stop one before starting the other.
- The random URL changes on every start, and the script updates `.public_url` and `PUBLIC_BASE_URL` for the simulators.
- The SOC token lives in `.env` (`SOC_TOKEN=`). Change it there anytime.

---

## B. Render (free cloud, fixed URL)

1. **Put the project on GitHub** (private repo is fine). `.env`, the databases and `reports/` are gitignored, so your keys don't leave your laptop:
   ```bash
   git init && git add . && git commit -m "AI Chakravyuh"
   # create an empty repo on github.com, then:
   git remote add origin https://github.com/<you>/ai-chakravyuh.git
   git push -u origin main
   ```
2. On https://render.com: **New → Blueprint** → connect GitHub → pick the repo. Render reads `render.yaml`
   (Docker build: dashboard + Python app in one container).
3. When asked, paste your **`GEMINI_API_KEY`** (or leave it empty to run offline).
4. Wait for the first build (~5–10 min). Your site: `https://ai-chakravyuh.onrender.com` (or the name Render shows).
5. **Check the visitor IP (1 minute).** Verified on 2026-11-29: Render sits behind Cloudflare, so `render.yaml`
   uses `CLIENT_IP_HEADER=cf-connecting-ip` (X-Forwarded-For looked like `you, cloudflare-edge, 10.x-render-lb`).
   Re-check after any change: in Render → your service → **Environment**, copy `SOC_TOKEN`, then open
   `https://<your-app>.onrender.com/_soc/whoami?token=<SOC_TOKEN>`:
   - `client_ip_seen` is **your** public IP (compare with https://ifconfig.me) → done.
   - `proxy_headers` shows `cf-connecting-ip` with your IP → set `CLIENT_IP_HEADER=cf-connecting-ip` in Render.
   - `x-forwarded-for` lists several IPs and yours isn't the last one → set `XFF_TRUSTED_HOPS` to its
     position counted from the right (2 = second from right), redeploy, and check again.
6. Dashboard: `https://<your-app>.onrender.com/_soc/ui/` → enter the `SOC_TOKEN`.
7. On your laptop, set `PUBLIC_BASE_URL=https://<your-app>.onrender.com` and the same `SOC_TOKEN` in `.env`, then:
   ```bash
   .venv/bin/python simulator/preflight.py --target public
   ```

Free-plan facts (from Render's docs): the service sleeps after 15 minutes without traffic and takes about a minute
to wake. Open the URL a few minutes before presenting. The database lives inside the container, so it's wiped
on every redeploy (fine for a demo).

---

## What visitors and attackers see

| Visitor | Sees |
|---|---|
| Normal user | The Bharat Aerotech vendor portal (`vendor_demo` / `Vend0r#2026`), served by the real app |
| Attacker (SQLi, `/admin` probing, `/.env`, scanners) | A convincing fake admin console, fake employees (different for each attacker), fake files with canaries; after **Apply & Seal**, `403 Forbidden` |
| Internet bots | Fake `.env` files with canary links, 403/404 pages for `/wp-admin`, `/phpmyadmin`… |
| You (SOC) | `/_soc/ui/` after entering the token: every visitor live, AI analysis, rules, reports |

## Known limits (be honest if asked)
- One server process: the WebSocket and the applied rules live in memory (scaling out would need Redis).
- SQLite in the container: data resets on redeploy.
- The dashboard is protected by one shared token, not per-user logins.
