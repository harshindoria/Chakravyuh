"""Pre-stage check: runs the whole demo once against the running servers, verifies every step,
then resets so the dashboard starts clean. Localhost or YOUR public deployment only.

Usage:  .venv/bin/python simulator/preflight.py                 (localhost)
        .venv/bin/python simulator/preflight.py --target public  (your tunnel / cloud URL)
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

import requests
from _target import auth_headers, resolve

ROOT = Path(__file__).resolve().parents[1]
_args = argparse.ArgumentParser()
_args.add_argument("--target", default="http://localhost:8000")
TARGET = _args.parse_args().target
B = resolve(TARGET)
LOCAL = "localhost" in B or "127.0.0.1" in B
DASH = "http://localhost:5173" if LOCAL else B + "/_soc/ui/"
PY = sys.executable
soc = requests.Session()  # SOC API calls carry the token (needed in public deployments)
soc.headers.update(auth_headers())
G, R, X = "\033[92m", "\033[91m", "\033[0m"
failed = []


def check(name, cond, hint=""):
    print(f"  {G + 'PASS' if cond else R + 'FAIL'}{X}  {name}" + ("" if cond else f"   → {hint}"))
    if not cond:
        failed.append(name)
    return cond


def sim(*args):
    return subprocess.run([PY, str(ROOT / "simulator" / args[0]), *args[1:], "--target", B],
                          capture_output=True, text=True, cwd=ROOT)


def main():
    print("AI Chakravyuh — pre-stage check\n")
    try:
        health = soc.get(B + "/_soc/health", timeout=5).json()
    except requests.RequestException:
        check("gateway running on :8000", False, "start everything with ./run_all.sh")
        return
    check(f"gateway up at {B} (LLM: {health['llm_provider']})", health["ok"])
    check("SOC API accessible (token ok)", soc.get(B + "/_soc/stats").status_code == 200, "set SOC_TOKEN in .env to the server's token")
    try:
        if LOCAL:
            check("real portal up on :8001", requests.get("http://localhost:8001/health", timeout=5).ok, "./run_all.sh")
        check(f"dashboard up ({DASH})", requests.get(DASH, timeout=10).ok, "dashboard not served")
    except requests.RequestException as e:
        check("real portal + dashboard reachable", False, str(e)[:80])
        return

    soc.post(B + "/_soc/demo/reset", timeout=10)
    s = requests.Session()
    s.headers.update({"X-Demo-Client-IP": "198.51.100.40", **auth_headers()})
    s.post(B + "/login", data={"username": "vendor_demo", "password": "Vend0r#2026"})
    check("normal user: login + search + PDF download through gateway",
          "result(s)" in s.get(B + "/search?q=bolt").text and s.get(B + "/documents/1/download").content.startswith(b"%PDF"))
    check("benign.py → all 200, nobody diverted",
          sim("benign.py").returncode == 0 and soc.get(B + "/_soc/stats").json()["diverted_sessions"] == 0)

    out = sim("attack.py", "--fast")
    check("attack.py → login bypass + employee table + files stolen",
          out.returncode == 0 and "SUCCEEDED" in out.stdout and "found employees" in out.stdout and "stole" in out.stdout)
    time.sleep(4)  # let the Detective finish
    sess = [x for x in soc.get(B + "/_soc/sessions").json() if x["status"] == "diverted"]
    if not check("attacker session diverted", len(sess) == 1):
        return
    sid = sess[0]["id"]
    det = soc.get(B + f"/_soc/sessions/{sid}").json()
    a = det["analysis"] or {}
    check(f"analysis ready (risk {a.get('risk_score')}, {len(a.get('tactics', []))} MITRE techniques)",
          a.get("risk_score", 0) > 60 and len(a.get("tactics", [])) >= 2)
    check(f"canary fired ({len(det['canary_hits'])} hits)", len(det["canary_hits"]) >= 1)
    rules = soc.post(B + f"/_soc/sessions/{sid}/rules/propose").json()
    check(f"Generate Rules → {len(rules)} validated rules", len(rules) >= 2)
    check("Apply & Seal → sealed", soc.post(B + f"/_soc/sessions/{sid}/seal").json()["status"] == "sealed")
    check("re-attack after seal → 403", "HTTP 403" in sim("attack.py", "--after-seal").stdout)
    rep = soc.post(B + f"/_soc/sessions/{sid}/report").json()
    pdf_ok = soc.get(B + rep["pdf_url"]).content.startswith(b"%PDF")
    rj = soc.get(B + f"/_soc/reports/{rep['report_id']}.json").json()
    check("report PDF: attacker IP + 0 real requests after detection",
          pdf_ok and rj.get("attacker", {}).get("ip") == "203.0.113.77"
          and rj.get("impact_assessment", {}).get("real_requests_after_detection") == 0)
    check("normal user still fine after seal", sim("benign.py").returncode == 0)

    soc.post(B + "/_soc/demo/reset", timeout=10)
    check("demo reset → clean dashboard", soc.get(B + "/_soc/stats").json()["total_requests"] == 0)


if __name__ == "__main__":
    main()
    print(f"\n{G}READY TO PRESENT ✔{X}  (dashboard is clean — refresh {DASH})" if not failed
          else f"\n{R}NOT READY: {len(failed)} check(s) failed{X} — see hints above")
    sys.exit(1 if failed else 0)
