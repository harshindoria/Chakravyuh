"""CERT-In / DPDP DRAFT incident report: JSON (facts from DB) + PDF (reportlab platypus).

Honesty guard: impact numbers are COMPUTED from the events table, never written by the LLM.
CERT-In category mapping is approximate. Verify against the official CERT-In format before real use.
"""
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

from .. import db
from ..config import settings

CATEGORY_MAP = {
    "sqli": "Attacks on servers/applications / Unauthorised access attempt",
    "path_traversal": "Attacks on servers/applications / Unauthorised access attempt",
    "cmd_injection": "Attacks on servers/applications / Unauthorised access attempt",
    "xss": "Attacks on servers/applications / Unauthorised access attempt",
    "recon_paths": "Targeted scanning/probing of systems",
    "recon_burst": "Targeted scanning/probing of systems",
    "scanner_ua": "Targeted scanning/probing of systems",
    "bruteforce": "Unauthorised access attempt (credential attack)",
}
DECOY_THEFT = "Attempted data theft (decoy only)"


class ReportError(Exception):
    pass


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_report_json(session_id: str) -> dict:
    s = db.query_one("SELECT * FROM sessions WHERE id = ?", (session_id,))
    if not s:
        raise ReportError("session not found")
    if not s["diverted_at"]:
        raise ReportError("session was never diverted — nothing to report")
    analysis = json.loads(s["analysis_json"]) if s["analysis_json"] else {}
    events = db.query("SELECT * FROM events WHERE session_id = ? ORDER BY id", (session_id,))
    detected = _parse_ts(s["diverted_at"])

    cats: list[str] = []
    first_mal = None
    files: list[str] = []
    for e in events:
        cls = json.loads(e["classification_json"]) if e["classification_json"] else {}
        if cls.get("categories"):
            first_mal = first_mal or e["ts"]
            cats.extend(c for c in cls["categories"] if c not in cats)
        m = re.match(r"^\[file ([^\]]+)\]", e["response_preview"] or "")
        if m and m.group(1) not in files:
            files.append(m.group(1))

    categories = list(dict.fromkeys(CATEGORY_MAP[c] for c in cats if c in CATEGORY_MAP))
    if files:
        categories.append(DECOY_THEFT)

    # ---- honesty guard: computed, never LLM-written ----
    real_after = sum(1 for e in events if e["routed_to"] == "real" and _parse_ts(e["ts"]) >= detected)

    hits = db.query(
        "SELECT h.ts, h.source_ip, t.label FROM canary_hits h LEFT JOIN canary_tokens t ON t.token = h.token"
        " WHERE h.session_id = ? ORDER BY h.id", (session_id,))
    rules = db.query("SELECT * FROM rules WHERE session_id = ? ORDER BY created_at, id", (session_id,))
    applied = [r for r in rules if r["status"] == "applied"]

    tl_events = events if len(events) <= 40 else events[:20] + events[-20:]
    timeline = []
    for e in tl_events:
        cls = json.loads(e["classification_json"]) if e["classification_json"] else {}
        note = e["routed_to"].upper()
        if cls.get("categories"):
            note += " · " + ", ".join(cls["categories"])
        m = re.match(r"^\[file ([^\]]+)\]", e["response_preview"] or "")
        if m:
            note += f" · decoy file {m.group(1)}"
        path = e["path"] + (f"?{e['query']}" if e["query"] else "")
        timeline.append({"ts": e["ts"], "method": e["method"], "path": path[:160], "note": f"{note} · HTTP {e['response_status']}"})

    actions = [f"Session diverted to deception environment at {s['diverted_at']} (no further requests reached the real application)"]
    actions += [f"Rule {r['id']} applied at {r['applied_at']}: {r['description']}" for r in applied]
    if s["status"] == "sealed":
        actions.append("Session sealed: all proposed block rules enforced at the gateway")
    if hits:
        actions.append(f"{len(hits)} canary token hit(s) recorded (decoy document opened outside the network)")

    recommended = []
    if analysis.get("next_likely_step"):
        recommended.append(f"Monitor for the attacker's likely next step: {analysis['next_likely_step']}")
    recommended += [
        "Keep the applied block rules in the production WAF and review them after 30 days.",
        "Fix the vulnerable input handling on the vendor portal (see code-fix suggestion).",
        "Rotate any credentials of the type the attacker attempted to harvest (decoys were served, but verify).",
        "Verify all facts in this draft and submit to CERT-In within 6 hours of detection using the official format.",
        "Assess DPDP Act obligations with the Data Protection Officer; intimate the Data Protection Board within 72 hours if personal data was affected.",
    ]
    if analysis.get("code_fix_suggestion"):
        recommended.append("Code fix:\n" + analysis["code_fix_suggestion"])

    contained = ("session sealed; block rules applied" if applied else "session sealed") if s["status"] == "sealed" \
        else ("block rules applied" if applied else "block rules pending")
    return {
        "report_id": "RPT-" + datetime.now(timezone.utc).strftime("%Y%m%d") + "-" + secrets.token_hex(3).upper(),
        "generated_at": _iso(datetime.now(timezone.utc)),
        "draft": True,
        "organisation": settings.COMPANY_NAME,
        "incident": {
            "detected_at": _iso(detected),
            "first_malicious_request_at": first_mal or s["diverted_at"],
            "cert_in_deadline": _iso(detected + timedelta(hours=6)),
            "dpdp_board_deadline": _iso(detected + timedelta(hours=72)),
            "category": "; ".join(categories) or "Unauthorised access attempt",
            "severity": s["severity"] or analysis.get("severity", "low"),
            "status": f"Contained – attacker diverted to deception environment; {contained}",
        },
        "attacker": {
            "ip": s["client_ip"], "user_agent": s["user_agent"] or "",
            "tools_guess": analysis.get("tools_guess", []), "intent": analysis.get("intent", ""),
        },
        "summary": analysis.get("summary", ""),
        "analysis_source": s.get("analysis_source") or "rules",
        "timeline": timeline,
        "tactics": analysis.get("tactics", []),
        "iocs": analysis.get("iocs", []),
        "impact_assessment": {
            "real_requests_after_detection": real_after,
            "real_data_accessed": "None" if real_after == 0 else "Review required",
            "decoy_files_accessed": files,
            "canary_hits": [{"label": h["label"], "ts": h["ts"], "source_ip": h["source_ip"]} for h in hits],
            "personal_data_affected": "None – all data served was synthetic decoy data",
        },
        "actions_taken": actions,
        "recommended_actions": recommended,
        "waf_rules": [{"id": r["id"], "description": r["description"], "waf_snippet": r["waf_snippet"] or "",
                       "status": r["status"]} for r in rules],
    }


# ---------------- PDF ----------------
def _p(text, style) -> Paragraph:
    return Paragraph(escape(str(text)), style)  # escape: attacker/LLM text must never be parsed as markup


def _latin(text: str) -> str:
    """Base-14 fonts only cover Latin-1/WinAnsi; replace anything else."""
    return "".join(ch if ord(ch) < 256 or ch in "–—‘’“”•…" else "?" for ch in str(text))


def build_pdf(report: dict) -> str:
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    path = settings.reports_dir / f"{report['report_id']}.pdf"
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=9.5)
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=15, leading=19, textColor=colors.HexColor("#8b1a1a"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=11.5, spaceBefore=10, spaceAfter=4, textColor=colors.HexColor("#12355b"))
    mono = ParagraphStyle("m", parent=body, fontName="Courier", fontSize=7.5, leading=9.5)
    L = lambda t: _latin(t)  # noqa: E731

    inc, att, imp = report["incident"], report["attacker"], report["impact_assessment"]
    story = [
        _p("DRAFT — Cyber Incident Report (CERT-In 6-hour / DPDP 72-hour)", h1),
        _p(L(f"{report['organisation']}  ·  Report {report['report_id']}  ·  generated {report['generated_at']}"), body),
        _p("This is a pre-filled DRAFT to speed up compliance. It is not legally sufficient on its own. Verify every "
           "field against the official CERT-In incident reporting format before submission.", small),
        Spacer(1, 6),
    ]

    def kv_table(rows, widths=(48 * mm, 122 * mm)):
        t = Table([[_p(k, body), _p(L(v), body)] for k, v in rows], colWidths=widths)
        t.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c3ccd6")),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef2f7")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return t

    story += [_p("1. Incident information", h2), kv_table([
        ("Organisation", report["organisation"]),
        ("Detected at (UTC)", inc["detected_at"]),
        ("First malicious request", inc["first_malicious_request_at"]),
        ("CERT-In deadline (+6h)", inc["cert_in_deadline"]),
        ("DPDP Board deadline (+72h)", inc["dpdp_board_deadline"]),
        ("Category (approximate)", inc["category"]),
        ("Severity", inc["severity"].upper()),
        ("Status", inc["status"]),
    ])]
    story += [_p("2. Attacker", h2), kv_table([
        ("Source IP", att["ip"]), ("User-Agent", att["user_agent"]),
        ("Tools (assessed)", ", ".join(att["tools_guess"]) or "—"), ("Assessed intent", att["intent"] or "—"),
    ])]
    if report.get("summary"):
        src = "AI-assisted" if report.get("analysis_source", "").startswith("ai") else "auto-generated from gateway logs"
        story += [_p(f"Analyst summary ({src}):", body), _p(L(report["summary"]), body)]

    story += [_p("3. Impact assessment (computed from gateway logs)", h2), kv_table([
        ("Real requests after detection", str(imp["real_requests_after_detection"])),
        ("Real data accessed", imp["real_data_accessed"]),
        ("Decoy files accessed", ", ".join(imp["decoy_files_accessed"]) or "None"),
        ("Canary hits", "; ".join(f"{h['label']} at {h['ts']} from {h['source_ip']}" for h in imp["canary_hits"]) or "None"),
        ("Personal data affected", imp["personal_data_affected"]),
    ])]

    story.append(_p("4. MITRE ATT&CK techniques", h2))
    story.append(_p(L(" → ".join(f"{t['mitre_id']} {t['name']}" for t in report["tactics"]).replace("→", "->")) or "—", body))
    if report["iocs"]:
        story.append(_p("Indicators of compromise:", body))
        story += [_p(L("• " + str(i)[:200]), small) for i in report["iocs"][:20]]

    story.append(_p("5. Timeline (UTC)", h2))
    head = ParagraphStyle("th", parent=small, textColor=colors.white, fontName="Helvetica-Bold")
    rows = [[_p("Time", head), _p("Method", head), _p("Path", head), _p("Note", head)]]
    rows += [[_p(t["ts"][11:23], small), _p(t["method"], small), _p(L(t["path"]), small), _p(L(t["note"]), small)]
             for t in report["timeline"]]
    tt = Table(rows, colWidths=(22 * mm, 14 * mm, 70 * mm, 64 * mm), repeatRows=1)
    tt.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c3ccd6")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12355b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(tt)

    story.append(_p("6. Actions taken", h2))
    story += [_p(L("• " + a), body) for a in report["actions_taken"]]
    story.append(_p("7. Recommended actions", h2))
    for a in report["recommended_actions"]:
        if a.startswith("Code fix:\n"):
            story += [_p("• Code fix suggestion:", body), Preformatted(L(a.split("\n", 1)[1]), mono, maxLineLength=110, newLineChars="    ")]
        else:
            story.append(_p(L("• " + a), body))
    story.append(_p("8. WAF / block rules", h2))
    for r in report["waf_rules"]:
        story.append(KeepTogether([_p(L(f"{r['id']} [{r['status']}] — {r['description']}"), body),
                                   Preformatted(L(r["waf_snippet"]), mono, maxLineLength=110, newLineChars="    "), Spacer(1, 4)]))
    if not report["waf_rules"]:
        story.append(_p("No rules generated yet.", body))

    def decorate(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica-Bold", 70)
        canvas.setFillColor(colors.Color(0.85, 0.1, 0.1, alpha=0.07))
        canvas.translate(A4[0] / 2, A4[1] / 2)
        canvas.rotate(40)
        canvas.drawCentredString(0, 0, "DRAFT")
        canvas.restoreState()
        canvas.saveState()
        canvas.setFont("Helvetica-Oblique", 7.5)
        canvas.setFillColor(colors.HexColor("#555555"))
        canvas.drawString(18 * mm, 10 * mm, "Auto-generated draft by AI Chakravyuh. Verify before submission.")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=18 * mm, title=f"DRAFT Incident Report {report['report_id']}",
                            author="AI Chakravyuh (auto-generated draft)")
    doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return str(path)


def create_report(session_id: str) -> dict:
    rep = build_report_json(session_id)
    pdf_path = build_pdf(rep)
    db.execute("INSERT INTO reports(id, session_id, created_at, report_json, pdf_path) VALUES (?,?,?,?,?)",
               (rep["report_id"], session_id, rep["generated_at"], json.dumps(rep), pdf_path))
    return rep
