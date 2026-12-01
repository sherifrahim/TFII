"""User-reported TFII bugs (TIBUG-xxx), each pinned by a test."""
import asyncio

import pytest


# ── TIBUG-003: a hash VirusTotal does not know came back as "Daily quota ... reached" ─────────────────────────────────
@pytest.fixture
def vt(monkeypatch):
    import main
    calls = []

    async def fake_vt_hash(h, conn=None, key=None, user_id=None):
        calls.append((h, key))
        if conn:
            main.log_api_call(conn, "virustotal", h, False, user_id)      # the real function counts the call the same way
        return {"source": "VirusTotal", "found": False, "vt_score": 0, "note": "VirusTotal has no record of this hash."}
    monkeypatch.setattr(main, "vt_hash", fake_vt_hash)
    monkeypatch.setitem(main.PLATFORM_KEYS, "virustotal", "vt_platform")
    monkeypatch.setattr(main, "DAILY_FREE_QUOTA", 2)
    return calls


def _enrich(value, conn, user):
    import main
    return asyncio.run(main.enrich("SHA256", value, 50, conn, user=user))


def test_an_unknown_hash_says_not_found_and_looking_it_up_again_costs_no_quota(client, vt):
    import main
    user = {"id": "tibug3-user-a", "role": "analyst"}            # no personal key: free checks on the platform key
    conn = main.get_db_direct()
    try:
        h = "a1" * 32
        for _ in range(4):                                       # the same unknown hash, again and again
            out = _enrich(h, conn, user)
            assert out["virustotal"]["found"] is False and "quota" not in str(out["virustotal"]).lower()
        assert len(vt) == 1                                      # asked VirusTotal once; the rest came from the cache
        assert main.get_user_daily_usage(conn, user["id"], "virustotal") == 1
    finally:
        conn.rollback(); conn.close()


def test_the_cache_is_shared_and_checked_before_the_quota(client, vt):
    import main
    conn = main.get_db_direct()
    try:
        h = "b2" * 32
        _enrich(h, conn, {"id": "tibug3-user-b", "role": "analyst"})
        spent = {"id": "tibug3-user-c", "role": "analyst"}
        for v in ("c3" * 32, "d4" * 32):                         # user c uses up both free checks on other hashes
            _enrich(v, conn, spent)
        out = _enrich(h, conn, spent)                            # a value already answered today still gets its answer
        assert out["virustotal"]["found"] is False and len(vt) == 3
        over = _enrich("e5" * 32, conn, spent)                   # a genuinely new value now is over the quota, and says so
        assert "Daily quota of 2 free checks reached" in over["virustotal"]["error"] and len(vt) == 3
    finally:
        conn.rollback(); conn.close()


def test_no_key_configured_is_not_reported_as_quota_reached(client, vt, monkeypatch):
    import main
    monkeypatch.setitem(main.PLATFORM_KEYS, "virustotal", "")
    conn = main.get_db_direct()
    try:
        out = _enrich("f6" * 32, conn, {"id": "tibug3-user-d", "role": "analyst"})
        assert out["virustotal"] == {"skipped": True} and vt == []
    finally:
        conn.rollback(); conn.close()


def test_errors_are_never_cached(client, monkeypatch):
    import main
    calls = []

    async def failing(h, conn=None, key=None, user_id=None):
        calls.append(h)
        return {"source": "VirusTotal", "error": "Rate limit reached"}
    monkeypatch.setattr(main, "vt_hash", failing)
    monkeypatch.setitem(main.PLATFORM_KEYS, "virustotal", "vt_platform")
    conn = main.get_db_direct()
    try:
        for _ in range(2):
            out = _enrich("0a" * 32, conn, {"id": "admin-like", "role": "admin"})
            assert out["virustotal"]["error"] == "Rate limit reached"
        assert len(calls) == 2                                   # a transient failure is asked again, not remembered
    finally:
        conn.rollback(); conn.close()


# ── TIBUG-001: a CSV import reported "Imported 1000 · skipped 0 · 1 errors" and silently dropped the rest ─────────────
@pytest.fixture
def no_upstream(monkeypatch):
    import main

    async def offline(ioc_type, value, base, conn=None, **kw):
        return {"calculated_confidence": base, "confidence_reasons": [], "enriched_at": "2026-12-01T00:00:00+00:00"}
    monkeypatch.setattr(main, "enrich", offline)


def _upload(client, headers, name, data):
    return client.post("/iocs/import/csv", files={"file": (name, data)}, headers=headers)


def test_an_oversized_file_is_refused_with_a_reason_not_half_imported(client, analyst, no_upstream, db):
    import main
    body = "type,value\n" + "".join(f"IPv4,10.9.{i // 250}.{i % 250 + 1}\n" for i in range(main.MAX_IMPORT_ITEMS + 1))
    r = _upload(client, analyst, "big.csv", body.encode())
    assert r.status_code == 413 and "1,001 rows" in r.json()["detail"] and "Split it" in r.json()["detail"]
    cur = db.cursor(); cur.execute("SELECT COUNT(*) FROM iocs WHERE value LIKE '10.9.%'")
    assert cur.fetchone()[0] == 0                                          # nothing half-imported


def test_rows_are_checked_deduplicated_and_every_error_says_which_row_and_why(client, analyst, no_upstream, db):
    body = ("type,value,confidence,tlp\n"
            "ipv4,10.77.0.1,80,green\n"                    # type case and TLP case are normalised
            ",10.77.0.2,,\n"                               # blank type: worked out from the value
            "IPv4,10.77.0.1,80,GREEN\n"                    # duplicate within the file
            "Domain,not a domain!,50,AMBER\n"              # invalid value for its type
            "Hash,abc,50,AMBER\n"                          # unknown type
            "IPv4,10.77.0.3,high,AMBER\n"                  # confidence is not a number
            "IPv4,10.77.0.4,50,PURPLE\n"                   # unknown TLP
            ",,,\n")                                       # blank row
    r = _upload(client, analyst, "mixed.csv", body.encode())
    assert r.status_code == 200, r.text
    d = r.json()
    assert (d["imported"], d["duplicates"], d["skipped"], d["rows"]) == (2, 1, 1, 8)
    assert [e["row"] for e in d["errors"]] == [5, 6, 7, 8]
    assert "not a valid Domain" in d["errors"][0]["error"] and "unknown type 'Hash'" in d["errors"][1]["error"]
    assert "not a number" in d["errors"][2]["error"] and "unknown TLP" in d["errors"][3]["error"]
    cur = db.cursor(); cur.execute("SELECT type, tlp FROM iocs WHERE value = '10.77.0.1'")
    assert cur.fetchall() == [("IPv4", "GREEN")]
    # importing the same file again adds nothing: "de-duplicated by value" now holds
    again = _upload(client, analyst, "mixed.csv", body.encode()).json()
    assert again["imported"] == 0 and again["duplicates"] == 3


def test_an_xlsx_file_imports_too_with_its_own_row_numbers(client, analyst, no_upstream):
    import xlsx_export
    data = xlsx_export.build(["type", "value", "confidence"], [["IPv4", "10.78.0.1", 70], ["Domain", "bad value", 50]], title="My list")
    d = _upload(client, analyst, "list.xlsx", data).json()
    assert d["imported"] == 1 and d["errors"] == [{"row": 6, "error": "'bad value' is not a valid Domain"}]   # title, blank, header, then data


# ── Exports: a structured, bordered Excel workbook instead of CSV ──────────────────────────────────────────────────
def test_the_xlsx_export_is_structured_bordered_and_never_writes_formulas(client, analyst):
    import io
    from openpyxl import load_workbook
    r = client.post("/export/xlsx", headers=analyst, json={
        "headers": ["input", "verdict", "score"], "rows": [["=HYPERLINK(\"http://x\")", "malicious", 90], ["8.8.8.8", "clean", 0]],
        "title": "Bulk lookup", "filename": "tfii bulk/lookup", "status_column": "verdict"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/vnd.openxmlformats")
    assert 'filename="tfii-bulk-lookup.xlsx"' in r.headers["content-disposition"]
    ws = load_workbook(io.BytesIO(r.content)).active
    assert ws["A1"].value == "Bulk lookup" and [c.value for c in ws[4]] == ["input", "verdict", "score"]
    assert ws["A4"].font.bold and ws.freeze_panes == "A5" and ws.auto_filter.ref == "A4:C6"
    a5 = ws["A5"]
    assert a5.data_type == "s" and a5.value.startswith("=HYPERLINK")                 # text, not a live formula
    assert all(ws.cell(row=r_, column=c).border.left.style == "thin" for r_ in range(4, 7) for c in range(1, 4))
    assert ws["B5"].fill.fgColor.rgb.endswith("F8D7DA") and ws["B6"].fill.fgColor.rgb.endswith("D4EDDA")
    assert client.post("/export/xlsx", json={"headers": ["a"], "rows": []}).status_code == 401
    assert client.post("/export/xlsx", headers=analyst, json={"headers": [], "rows": []}).status_code == 400


def test_an_explicit_refresh_asks_again_and_updates_the_cached_answer(client, vt):
    import main
    conn = main.get_db_direct()
    try:
        user = {"id": "tibug3-user-e", "role": "admin"}
        h = "7b" * 32
        _enrich(h, conn, user); _enrich(h, conn, user)
        assert len(vt) == 1
        asyncio.run(main.enrich("SHA256", h, 50, conn, force=True, user=user))
        assert len(vt) == 2
    finally:
        conn.rollback(); conn.close()
