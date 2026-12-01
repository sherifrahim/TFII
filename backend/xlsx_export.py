"""Structured Excel workbooks for TFII's table exports, and reading .xlsx files for import.

An export is one sheet: a title row, a styled header (bold, filled, frozen, with filters), every cell bordered, columns
sized to their content and verdicts colour-coded. Indicators are third-party text, so nothing in a cell is ever written
as a formula: a value that starts with =, +, - or @ is stored as plain text.
"""
import io
import re
from datetime import datetime, timezone
from typing import Iterable, List, Optional

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

MAX_ROWS = 10000
MAX_COLS = 40
MAX_CELL = 32000                                  # Excel's own limit is 32,767 characters

_THIN = Side(style="thin", color="9AA4B2")
BORDER = Border(left=_THIN, right=_THIN, top=_THIN, bottom=_THIN)
HEADER_FILL = PatternFill("solid", fgColor="1F2A44")
HEADER_FONT = Font(bold=True, color="FFFFFF")
TITLE_FONT = Font(bold=True, size=13)
ZEBRA = PatternFill("solid", fgColor="F4F6FA")
VERDICT_FILL = {"malicious": "F8D7DA", "suspicious": "FFF3CD", "clean": "D4EDDA", "unknown": "E2E3E5", "invalid": "E2E3E5"}
_SHEET_BAD = re.compile(r"[\[\]:*?/\\]")


def _cell_value(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, (int, float)):
        return v
    s = str(v)[:MAX_CELL]
    return s


def build(headers: List[str], rows: Iterable[list], *, title: str = "TFII export", sheet: str = "Results",
          status_column: Optional[str] = None) -> bytes:
    """Bytes of an .xlsx with one bordered table. Raises ValueError for an oversized or malformed table."""
    headers = [str(h)[:100] for h in (headers or [])]
    if not headers or len(headers) > MAX_COLS:
        raise ValueError(f"between 1 and {MAX_COLS} columns are needed")
    rows = list(rows or [])
    if len(rows) > MAX_ROWS:
        raise ValueError(f"at most {MAX_ROWS:,} rows per export")
    wb = Workbook()
    ws = wb.active
    ws.title = (_SHEET_BAD.sub(" ", sheet or "Results").strip() or "Results")[:31]

    ws.cell(row=1, column=1, value=str(title)[:200]).font = TITLE_FONT
    ws.cell(row=2, column=1, value=f"Exported {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} · {len(rows):,} rows").font = Font(italic=True, color="6B7280")
    hdr = 4
    for c, h in enumerate(headers, 1):
        cell = ws.cell(row=hdr, column=c, value=h)
        cell.font, cell.fill, cell.border = HEADER_FONT, HEADER_FILL, BORDER
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    status_idx = headers.index(status_column) if status_column in headers else None
    widths = [len(h) for h in headers]
    for r, row in enumerate(rows):
        row = list(row)[:len(headers)] + [""] * max(0, len(headers) - len(row))
        fill = None
        if status_idx is not None:
            color = VERDICT_FILL.get(str(row[status_idx]).strip().lower())
            fill = PatternFill("solid", fgColor=color) if color else None
        for c, v in enumerate(row, 1):
            val = _cell_value(v)
            cell = ws.cell(row=hdr + 1 + r, column=c, value=val)
            if isinstance(val, str) and val[:1] in ("=", "+", "-", "@"):
                cell.data_type = "s"                        # never a formula
            cell.border = BORDER
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            if fill is not None and c - 1 == status_idx:
                cell.fill = fill
                cell.font = Font(bold=True)
            elif r % 2:
                cell.fill = ZEBRA
            widths[c - 1] = max(widths[c - 1], min(60, max((len(x) for x in str(val).split("\n")), default=0)))
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(c)].width = max(8, min(60, w + 2))
    ws.freeze_panes = ws.cell(row=hdr + 1, column=1)
    ws.auto_filter.ref = f"A{hdr}:{get_column_letter(len(headers))}{hdr + max(1, len(rows))}"
    ws.sheet_view.zoomScale = 110
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def read_rows(data: bytes) -> List[dict]:
    """Rows of the first sheet of an .xlsx as dicts keyed by the header row (lower-cased). The header is the first row
    that has a 'value' column, so a title above the table is fine. Raises ValueError for a file that is not a workbook."""
    try:
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception:
        raise ValueError("not a readable .xlsx workbook")
    ws = wb.worksheets[0]
    header, out = None, []
    for n, values in enumerate(ws.iter_rows(values_only=True), 1):
        cells = ["" if v is None else str(v).strip() for v in values]
        if header is None:
            if "value" in [c.lower() for c in cells]:
                header = [c.lower() for c in cells]
            continue
        if not any(cells):
            continue
        row = {h: cells[i] if i < len(cells) else "" for i, h in enumerate(header) if h}
        row["_row"] = n                                  # the sheet's own row number, for error messages
        out.append(row)
    wb.close()
    if header is None:
        raise ValueError("no header row with a 'value' column")
    return out
