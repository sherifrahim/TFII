"""In-app bug reports (TIBUG-xxx).

Anyone signed in can file one. The browser attaches what it recorded locally since the page loaded: recent console errors
and warnings, uncaught errors, the API calls it made (method, path, status, timing; never bodies or headers), the
navigation and clicks that led here (labels only, never what was typed), the page and browser details, and, unless the
reporter left it out, a screenshot taken just before the form opened.

Only admins can see reports (`admin.panel`): reporters get the reference number and nothing else back. Diagnostics are
scrubbed again here of anything that looks like a token or key, whatever the browser did.
"""
import base64
import json
import re
from datetime import datetime
from typing import List, Optional

import psycopg2.extras
from fastapi import Depends, HTTPException, Response
from pydantic import BaseModel, Field

REF_PREFIX = "TIBUG"
SEVERITIES = ("low", "medium", "high", "blocker")
STATUSES = ("new", "triaged", "in_progress", "fixed", "wont_fix", "duplicate")
MAX_DIAG_BYTES = 256 * 1024
MAX_SHOT_BYTES = 3 * 1024 * 1024
MAX_PER_HOUR = 10

_SECRETS = [
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [redacted]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}"), "[redacted-jwt]"),
    (re.compile(r"(?i)\b(api[_-]?key|apikey|x-api-key|x-apikey|auth-key|token|secret|password|passwd)(\"?\s*[:=]\s*\"?)[^\s\"&,;]{4,}"), r"\1\2[redacted]"),
    (re.compile(r"\b(sk|gsk|pk|ghp|gho|xox[abp])[-_][A-Za-z0-9_-]{16,}"), "[redacted-key]"),
]


def ref_of(n: int) -> str:
    return f"{REF_PREFIX}-{n:03d}"


def number_of(ref: str) -> Optional[int]:
    m = re.fullmatch(rf"(?i){REF_PREFIX}-?0*(\d{{1,7}})", (ref or "").strip())
    return int(m.group(1)) if m else None


def scrub(value):
    """Remove anything that looks like a credential from strings anywhere in a JSON-like value."""
    if isinstance(value, str):
        for rx, rep in _SECRETS:
            value = rx.sub(rep, value)
        return value
    if isinstance(value, list):
        return [scrub(v) for v in value]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if re.search(r"(?i)authorization|cookie|password|token|secret|api[_-]?key", str(k)):
                out[k] = "[redacted]"
            else:
                out[k] = scrub(v)
        return out
    return value


def decode_screenshot(data_url: Optional[str]) -> Optional[tuple]:
    """(mime, bytes) from a data: URL of a PNG/JPEG/WebP screenshot, or None. Rejects anything else."""
    if not data_url:
        return None
    m = re.fullmatch(r"data:(image/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=\s]+)", data_url.strip())
    if not m:
        raise HTTPException(status_code=400, detail="The screenshot must be a PNG, JPEG or WebP image.")
    raw = base64.b64decode(m.group(2), validate=False)
    if len(raw) > MAX_SHOT_BYTES:
        raise HTTPException(status_code=413, detail="The screenshot is too large (over 3 MB). Leave it out and describe what you saw.")
    magic = {"image/png": b"\x89PNG", "image/jpeg": b"\xff\xd8\xff", "image/webp": b"RIFF"}[m.group(1)]
    if not raw.startswith(magic):
        raise HTTPException(status_code=400, detail="The screenshot is not a valid image.")
    return m.group(1), raw


class BugReportIn(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field("", max_length=8000)
    expected: str = Field("", max_length=4000)
    severity: str = "medium"
    page: str = Field("", max_length=500)
    diagnostics: dict = Field(default_factory=dict)
    screenshot: Optional[str] = None                   # data: URL


class BugReportUpdate(BaseModel):
    status: Optional[str] = None
    admin_note: Optional[str] = Field(None, max_length=8000)
    severity: Optional[str] = None


def _row_out(r: dict, full: bool = False) -> dict:
    out = {"ref": ref_of(r["id"]), "id": r["id"], "title": r["title"], "severity": r["severity"], "status": r["status"],
           "reporter": r["reporter_name"], "page": r["page"], "has_screenshot": bool(r.get("has_screenshot")),
           "created_at": r["created_at"].isoformat() if r.get("created_at") else None,
           "updated_at": r["updated_at"].isoformat() if r.get("updated_at") else None,
           "counts": r.get("counts") or {}}
    if full:
        out.update(description=r["description"], expected=r["expected"], admin_note=r["admin_note"],
                   diagnostics=r["diagnostics"] or {}, reporter_role=r.get("reporter_role"))
    return out


def _counts(diag: dict) -> dict:
    net = diag.get("network") or []
    return {"console": len(diag.get("console") or []), "errors": len(diag.get("errors") or []),
            "events": len(diag.get("events") or []), "network": len(net),
            "failed_requests": sum(1 for n in net if isinstance(n, dict) and (n.get("status") == 0 or (n.get("status") or 0) >= 400))}


def register(app, d):
    get_db, current = d.get_db, d.get_current_user
    admin = d.require_cap("admin.panel")

    @app.post("/v2/bug-reports")
    def file_report(body: BugReportIn, user=Depends(current), conn=Depends(get_db)):
        if body.severity not in SEVERITIES:
            raise HTTPException(status_code=400, detail=f"Severity must be one of: {', '.join(SEVERITIES)}.")
        diag_json = json.dumps(body.diagnostics or {}, default=str)
        if len(diag_json) > MAX_DIAG_BYTES:
            raise HTTPException(status_code=413, detail="The attached diagnostics are too large.")
        shot = decode_screenshot(body.screenshot)
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM bug_reports WHERE reporter_id = %s AND created_at > NOW() - INTERVAL '1 hour'", (user["id"],))
        if cur.fetchone()[0] >= MAX_PER_HOUR:
            raise HTTPException(status_code=429, detail=f"You have filed {MAX_PER_HOUR} reports in the last hour. Please wait a little before filing more.")
        diag = scrub(json.loads(diag_json))
        cur.execute("""INSERT INTO bug_reports (title, description, expected, severity, page, reporter_id, reporter_name, reporter_role,
                           diagnostics, counts) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                    (scrub(body.title.strip()), scrub(body.description.strip()), scrub(body.expected.strip()), body.severity,
                     scrub(body.page.strip()), user["id"], user.get("username", ""), user.get("role", ""),
                     psycopg2.extras.Json(diag), psycopg2.extras.Json(_counts(diag))))
        rid = cur.fetchone()[0]
        if shot:
            cur.execute("INSERT INTO bug_report_screenshots (report_id, mime, data) VALUES (%s,%s,%s)", (rid, shot[0], psycopg2.Binary(shot[1])))
        ref = ref_of(rid)
        d.create_notification(conn, "bug_report", f"{ref}: {body.title.strip()[:120]}",
                              f"{user.get('username', 'someone')} reported a {body.severity} bug on {body.page or 'an unknown page'}.",
                              "warning" if body.severity in ("high", "blocker") else "info",
                              {"ref": ref, "report_id": rid, "route": f"/platform/bug-reports/{ref}"})
        conn.commit()
        return {"ref": ref, "id": rid}

    @app.get("/v2/bug-reports")
    def list_reports(status: str = "", user=Depends(admin), conn=Depends(get_db)):
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        q = """SELECT b.id, b.title, b.severity, b.status, b.reporter_name, b.page, b.created_at, b.updated_at, b.counts,
                      EXISTS (SELECT 1 FROM bug_report_screenshots s WHERE s.report_id = b.id) AS has_screenshot
               FROM bug_reports b"""
        args = []
        if status:
            if status == "open":
                q += " WHERE b.status IN ('new', 'triaged', 'in_progress')"
            elif status in STATUSES:
                q += " WHERE b.status = %s"; args.append(status)
            else:
                raise HTTPException(status_code=400, detail="Unknown status.")
        cur.execute(q + " ORDER BY b.id DESC LIMIT 500", args)
        rows = [_row_out(r) for r in cur.fetchall()]
        cur.execute("SELECT status, COUNT(*) AS n FROM bug_reports GROUP BY status")
        return {"reports": rows, "by_status": {r["status"]: r["n"] for r in cur.fetchall()}}

    def _load(conn, ref):
        n = number_of(ref)
        if n is None:
            raise HTTPException(status_code=404, detail="No such report.")
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("""SELECT b.*, EXISTS (SELECT 1 FROM bug_report_screenshots s WHERE s.report_id = b.id) AS has_screenshot
                       FROM bug_reports b WHERE b.id = %s""", (n,))
        r = cur.fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="No such report.")
        return r

    @app.get("/v2/bug-reports/{ref}")
    def get_report(ref: str, user=Depends(admin), conn=Depends(get_db)):
        return _row_out(_load(conn, ref), full=True)

    @app.get("/v2/bug-reports/{ref}/screenshot")
    def get_screenshot(ref: str, user=Depends(admin), conn=Depends(get_db)):
        r = _load(conn, ref)
        cur = conn.cursor()
        cur.execute("SELECT mime, data FROM bug_report_screenshots WHERE report_id = %s", (r["id"],))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="This report has no screenshot.")
        return Response(content=bytes(row[1]), media_type=row[0],
                        headers={"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
                                 "Content-Security-Policy": "default-src 'none'"})

    @app.patch("/v2/bug-reports/{ref}")
    def update_report(ref: str, body: BugReportUpdate, user=Depends(admin), conn=Depends(get_db)):
        r = _load(conn, ref)
        sets, args = [], []
        if body.status is not None:
            if body.status not in STATUSES:
                raise HTTPException(status_code=400, detail=f"Status must be one of: {', '.join(STATUSES)}.")
            sets.append("status = %s"); args.append(body.status)
        if body.severity is not None:
            if body.severity not in SEVERITIES:
                raise HTTPException(status_code=400, detail=f"Severity must be one of: {', '.join(SEVERITIES)}.")
            sets.append("severity = %s"); args.append(body.severity)
        if body.admin_note is not None:
            sets.append("admin_note = %s"); args.append(body.admin_note)
        if sets:
            cur = conn.cursor()
            cur.execute(f"UPDATE bug_reports SET {', '.join(sets)}, updated_at = NOW() WHERE id = %s", args + [r["id"]])
            conn.commit()
        return _row_out(_load(conn, ref), full=True)
