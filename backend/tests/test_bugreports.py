"""In-app bug reports: anyone signed in files one; only admins see them; secrets never survive; screenshots are images."""
import base64

PNG_1PX = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
SHOT = "data:image/png;base64," + base64.b64encode(PNG_1PX).decode()


def _report(**kw):
    body = {"title": "Bulk lookup export fails", "description": "Clicked Download Excel, nothing happened.", "expected": "A file",
            "severity": "high", "page": "#/osint/bulk",
            "diagnostics": {"console": [{"level": "error", "message": "TypeError: x is undefined", "at": "2026-12-01T10:00:00Z"}],
                            "errors": [{"message": "Unhandled rejection: boom"}],
                            "network": [{"method": "POST", "path": "/export/xlsx", "status": 500, "ms": 120},
                                        {"method": "GET", "path": "/v2/me", "status": 200, "ms": 20}],
                            "events": [{"type": "nav", "to": "#/osint/bulk"}, {"type": "click", "label": "Download Excel"}],
                            "env": {"ua": "Mozilla/5.0", "viewport": "1440x900"}},
            "screenshot": SHOT}
    body.update(kw)
    return body


def test_anyone_signed_in_files_a_report_and_gets_a_tibug_reference(client, analyst, admin, db):
    r = client.post("/v2/bug-reports", json=_report(), headers=analyst)
    assert r.status_code == 200, r.text
    ref = r.json()["ref"]
    assert ref.startswith("TIBUG-") and int(ref.split("-")[1]) >= 5                 # continues from the four filed by hand
    assert set(r.json()) == {"ref", "id"}                                          # the reporter gets the number, nothing else
    cur = db.cursor()
    cur.execute("SELECT title FROM notifications WHERE type = 'bug_report' ORDER BY id DESC LIMIT 1")
    assert cur.fetchone()[0].startswith(ref)                                       # admins are told in the notification centre


def test_only_admins_can_list_read_or_update_reports(client, analyst, admin, explorer):
    ref = client.post("/v2/bug-reports", json=_report(title="Graph does not load"), headers=analyst).json()["ref"]
    for who in (analyst, explorer):
        assert client.get("/v2/bug-reports", headers=who).status_code == 403
        assert client.get(f"/v2/bug-reports/{ref}", headers=who).status_code == 403
        assert client.get(f"/v2/bug-reports/{ref}/screenshot", headers=who).status_code == 403
        assert client.patch(f"/v2/bug-reports/{ref}", json={"status": "fixed"}, headers=who).status_code == 403
    assert client.get("/v2/bug-reports").status_code == 401

    lst = client.get("/v2/bug-reports", headers=admin).json()
    row = next(x for x in lst["reports"] if x["ref"] == ref)
    assert row["has_screenshot"] and row["counts"] == {"console": 1, "errors": 1, "events": 2, "network": 2, "failed_requests": 1}
    full = client.get(f"/v2/bug-reports/{ref}", headers=admin).json()
    assert full["description"].startswith("Clicked") and full["diagnostics"]["network"][0]["status"] == 500
    shot = client.get(f"/v2/bug-reports/{ref}/screenshot", headers=admin)
    assert shot.status_code == 200 and shot.headers["content-type"] == "image/png" and shot.content == PNG_1PX
    upd = client.patch(f"/v2/bug-reports/{ref}", json={"status": "in_progress", "admin_note": "Reproduced."}, headers=admin).json()
    assert upd["status"] == "in_progress" and upd["admin_note"] == "Reproduced."
    assert client.get("/v2/bug-reports?status=open", headers=admin).json()["reports"][0]["ref"] == ref
    assert client.patch(f"/v2/bug-reports/{ref}", json={"status": "bogus"}, headers=admin).status_code == 400
    assert client.get("/v2/bug-reports/TIBUG-99999", headers=admin).status_code == 404


def test_credentials_are_scrubbed_from_everything_stored(client, analyst, admin):
    leak = {"console": [{"level": "error", "message": "fetch failed Authorization: Bearer abcdef1234567890abcdef token=s3cr3tvalue"}],
            "network": [{"method": "GET", "path": "/x?api_key=AKIA1234567890", "status": 401}],
            "env": {"Authorization": "Bearer zzz", "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJlLXZhbHVl"}}
    ref = client.post("/v2/bug-reports", json=_report(title="Leaky api_key=hunter2hunter2", diagnostics=leak, screenshot=None), headers=analyst).json()["ref"]
    full = client.get(f"/v2/bug-reports/{ref}", headers=admin).json()
    text = str(full)
    for secret in ("abcdef1234567890abcdef", "s3cr3tvalue", "AKIA1234567890", "zzz", "eyJhbGciOiJIUzI1NiJ9", "hunter2hunter2"):
        assert secret not in text, secret
    assert not full["has_screenshot"]


def test_a_screenshot_must_really_be_an_image_and_reports_are_rate_limited(client, analyst2):
    bad = "data:image/png;base64," + base64.b64encode(b"<svg onload=alert(1)>").decode()
    assert client.post("/v2/bug-reports", json=_report(screenshot=bad), headers=analyst2).status_code == 400
    assert client.post("/v2/bug-reports", json=_report(screenshot="data:text/html;base64,PGgxPg=="), headers=analyst2).status_code == 400
    assert client.post("/v2/bug-reports", json=_report(severity="urgent"), headers=analyst2).status_code == 400
    assert client.post("/v2/bug-reports", json=_report(title="x"), headers=analyst2).status_code == 422
    codes = [client.post("/v2/bug-reports", json=_report(screenshot=None, title=f"Report number {i}"), headers=analyst2).status_code for i in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429


def test_the_admin_notification_links_to_the_report(client, analyst, admin):
    ref = client.post("/v2/bug-reports", json=_report(title="Notification link check", screenshot=None), headers=analyst).json()["ref"]
    items = client.get("/v2/notifications", headers=admin).json()["items"]
    n = next(i for i in items if i["title"].startswith(ref))
    assert n["route"] == f"/platform/bug-reports/{ref}"
