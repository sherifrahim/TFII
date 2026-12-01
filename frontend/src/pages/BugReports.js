import React, { useEffect, useMemo, useState } from "react";
import { api, apiJSON, useApi } from "../lib/api";
import { navigate, enc } from "../lib/router";
import { copy, fmtDateTime, timeAgo } from "../lib/format";
import { Badge, Button, Callout, EmptyState, ErrorState, Field, Modal, PageHeader, Panel, Segmented, Select, Skeleton, Tabs, useToast } from "../components/ui";

// Platform → Bug reports (admins only): every TIBUG filed from the app, with the screenshot, logs, failed requests and
// the clicks that led up to it.
const SEV_TONE = { low: "low", medium: "medium", high: "high", blocker: "critical" };
const STATUS_TONE = { new: "accent", triaged: "medium", in_progress: "high", fixed: "success", wont_fix: "low", duplicate: "low" };
const STATUS_LABEL = { new: "New", triaged: "Triaged", in_progress: "In progress", fixed: "Fixed", wont_fix: "Won't fix", duplicate: "Duplicate" };
const STATUSES = Object.keys(STATUS_LABEL);

export default function BugReportsPage({ refId }) {
  return refId ? <BugReportDetail refId={refId} /> : <BugReportList />;
}

function BugReportList() {
  const [filter, setFilter] = useState("open");
  const list = useApi(`/v2/bug-reports${filter === "all" ? "" : `?status=${filter}`}`, [filter]);
  const by = list.data?.by_status || {};
  const open = (by.new || 0) + (by.triaged || 0) + (by.in_progress || 0);
  return (
    <div className="page">
      <PageHeader title="Bug reports" sub="Filed from inside TFII with a screenshot, recent errors, failed requests and the clicks that led there. Only admins can see them." />
      <Segmented aria-label="Show" value={filter} onChange={setFilter}
        options={[["open", `Open (${open})`], ["new", `New (${by.new || 0})`], ["fixed", `Fixed (${by.fixed || 0})`], ["all", "All"]]} />
      <Panel tight bodyStyle={{ padding: 0 }} style={{ marginTop: 12 }}>
        {list.error ? <ErrorState error={list.error} onRetry={list.reload} /> : !list.data ? <div style={{ padding: 16 }}><Skeleton h={120} /></div>
          : !list.data.reports.length ? <EmptyState icon="bug" title="No reports here" desc="People can file one from the account menu or the command palette (Report a bug)." />
          : (
            <table className="tbl"><thead><tr><th>Ref</th><th>What went wrong</th><th>Severity</th><th>Status</th><th>Signals</th><th>Reporter</th><th>Filed</th></tr></thead>
              <tbody>{list.data.reports.map(r => (
                <tr key={r.ref} className="clickable" onClick={() => navigate(`/platform/bug-reports/${enc(r.ref)}`)} tabIndex={0}
                  onKeyDown={e => { if (e.key === "Enter") navigate(`/platform/bug-reports/${enc(r.ref)}`); }}>
                  <td className="mono primary">{r.ref}</td>
                  <td><div className="trunc" style={{ maxWidth: 420 }}>{r.title}</div><div className="faint xs mono trunc">{r.page}</div></td>
                  <td><Badge tone={SEV_TONE[r.severity]}>{r.severity}</Badge></td>
                  <td><Badge tone={STATUS_TONE[r.status]} dot>{STATUS_LABEL[r.status] || r.status}</Badge></td>
                  <td className="xs muted">{r.counts.errors ? `${r.counts.errors} errors · ` : ""}{r.counts.failed_requests ? `${r.counts.failed_requests} failed requests` : "no failed requests"}{r.has_screenshot ? " · screenshot" : ""}</td>
                  <td>{r.reporter}</td>
                  <td className="muted" title={fmtDateTime(r.created_at)}>{timeAgo(r.created_at)}</td>
                </tr>))}
              </tbody>
            </table>)}
      </Panel>
    </div>
  );
}

function useScreenshot(refId, has) {
  const [src, setSrc] = useState(null);
  useEffect(() => {
    if (!has) return undefined;
    let alive = true;
    // Fetched with the session (an <img> cannot send it), shown as a data: URL so the page's CSP needs no change.
    api(`/v2/bug-reports/${enc(refId)}/screenshot`).then(r => (r.ok ? r.blob() : null)).then(b => {
      if (!b || !alive) return;
      const fr = new FileReader();
      fr.onload = () => { if (alive) setSrc(fr.result); };
      fr.readAsDataURL(b);
    }).catch(() => {});
    return () => { alive = false; };
  }, [refId, has]);
  return src;
}

export function timeline(diag) {
  const rows = [];
  (diag.events || []).forEach(e => rows.push({ at: e.at, kind: e.type === "nav" ? "Page" : "Click", text: e.type === "nav" ? e.to : e.label }));
  (diag.network || []).forEach(n => rows.push({ at: n.at, kind: "Request", text: `${n.method} ${n.path} → ${n.status || "no response"} (${n.ms} ms)`, bad: !n.status || n.status >= 400 }));
  (diag.console || []).forEach(c => rows.push({ at: c.at, kind: c.level === "error" ? "Console error" : "Console warning", text: c.message, bad: c.level === "error" }));
  (diag.errors || []).forEach(e => rows.push({ at: e.at, kind: "Uncaught error", text: e.message, bad: true }));
  return rows.sort((a, b) => String(a.at).localeCompare(String(b.at)));
}

export function reportMarkdown(r) {
  const d = r.diagnostics || {};
  const failed = (d.network || []).filter(n => !n.status || n.status >= 400);
  return [`## ${r.ref}: ${r.title}`, `Severity: ${r.severity} · Status: ${r.status} · Reporter: ${r.reporter} · Page: ${r.page} · Filed: ${r.created_at}`,
    r.description && `### What happened\n${r.description}`, r.expected && `### Expected\n${r.expected}`,
    (d.errors || []).length && `### Errors\n${d.errors.map(e => `- ${e.message}`).join("\n")}`,
    failed.length && `### Failed requests\n${failed.map(n => `- ${n.method} ${n.path} → ${n.status || "no response"}`).join("\n")}`,
    d.env && `### Environment\n${Object.entries(d.env).map(([k, v]) => `- ${k}: ${v}`).join("\n")}`].filter(Boolean).join("\n\n");
}

function BugReportDetail({ refId }) {
  const rep = useApi(`/v2/bug-reports/${enc(refId)}`, [refId]);
  const toast = useToast();
  const [tab, setTab] = useState("timeline");
  const [edit, setEdit] = useState(null);
  const [zoom, setZoom] = useState(false);
  const r = rep.data;
  const shot = useScreenshot(refId, r?.has_screenshot);
  useEffect(() => { if (r) setEdit({ status: r.status, severity: r.severity, admin_note: r.admin_note || "" }); }, [r]);
  const tl = useMemo(() => (r ? timeline(r.diagnostics || {}) : []), [r]);
  if (rep.error) return <div className="page"><ErrorState error={rep.error} onRetry={rep.reload} /></div>;
  if (!r || !edit) return <div className="page"><Skeleton h={240} /></div>;
  const d = r.diagnostics || {};
  const dirty = edit.status !== r.status || edit.severity !== r.severity || edit.admin_note !== (r.admin_note || "");

  async function save() {
    try { await apiJSON(`/v2/bug-reports/${enc(refId)}`, { method: "PATCH", body: edit }); toast(`${r.ref} updated`, "ok"); rep.reload(true); }
    catch (e) { toast(e.message, "error"); }
  }
  return (
    <div className="page">
      <PageHeader eyebrow={<span className="mono">{r.ref}</span>} title={r.title}
        sub={<>Filed {fmtDateTime(r.created_at)} by <strong>{r.reporter}</strong> ({r.reporter_role}) on <span className="mono">{r.page || "?"}</span></>}
        actions={<><Button icon="copy" onClick={() => { copy(reportMarkdown(r)); toast("Copied as Markdown", "ok"); }}>Copy as Markdown</Button>
          <Button icon="chevronLeft" onClick={() => navigate("/platform/bug-reports")}>All reports</Button></>} />
      <div className="grid g-main-side">
        <div className="stack">
          <Panel title="What happened">
            <p style={{ whiteSpace: "pre-wrap", margin: 0 }}>{r.description || <span className="faint">No description.</span>}</p>
            {r.expected && <><div className="faint xs" style={{ marginTop: 12 }}>Expected</div><p style={{ whiteSpace: "pre-wrap", margin: "4px 0 0" }}>{r.expected}</p></>}
          </Panel>
          {r.has_screenshot && (
            <Panel title="Screenshot" sub="Taken automatically just before the report form opened.">
              {shot ? <button className="linkish" onClick={() => setZoom(true)} style={{ display: "block", width: "100%", padding: 0, border: 0, background: "none" }} aria-label="Enlarge screenshot">
                <img src={shot} alt={`Screenshot attached to ${r.ref}`} style={{ width: "100%", borderRadius: 6, border: "1px solid var(--line)" }} />
              </button> : <Skeleton h={200} />}
            </Panel>
          )}
          <Panel tight bodyStyle={{ padding: 0 }}>
            <div style={{ padding: "10px 12px 0" }}>
              <Tabs value={tab} onChange={setTab} tabs={[
                { id: "timeline", label: "Timeline", count: tl.length },
                { id: "errors", label: "Errors", count: (d.errors || []).length + (d.console || []).filter(c => c.level === "error").length },
                { id: "network", label: "Requests", count: (d.network || []).length },
                { id: "env", label: "Environment" }]} />
            </div>
            {tab === "timeline" && <Rows rows={tl.map(t => [fmtTime(t.at), t.kind, t.text, t.bad])} empty="Nothing was recorded." />}
            {tab === "errors" && <Rows rows={[...(d.errors || []).map(e => [fmtTime(e.at), "Uncaught", `${e.message}${e.stack ? `\n${e.stack}` : ""}`, true]),
              ...(d.console || []).map(c => [fmtTime(c.at), c.level, c.message, c.level === "error"])]} empty="No errors or warnings were recorded." />}
            {tab === "network" && <Rows rows={(d.network || []).map(n => [fmtTime(n.at), `${n.method} ${n.status || "—"}`, `${n.path} (${n.ms} ms)`, !n.status || n.status >= 400])} empty="No requests were recorded." />}
            {tab === "env" && <Rows rows={Object.entries(d.env || {}).map(([k, v]) => ["", k, String(v ?? ""), false])} empty="No environment details." />}
          </Panel>
        </div>
        <div className="stack">
          <Panel title="Triage">
            <Field label="Status"><Select value={edit.status} onChange={v => setEdit({ ...edit, status: v })} options={STATUSES.map(s => [s, STATUS_LABEL[s]])} /></Field>
            <Field label="Severity"><Select value={edit.severity} onChange={v => setEdit({ ...edit, severity: v })} options={["low", "medium", "high", "blocker"].map(s => [s, s])} /></Field>
            <Field label="Admin note"><textarea className="textarea" rows={5} value={edit.admin_note} onChange={e => setEdit({ ...edit, admin_note: e.target.value })} placeholder="What was found, the fix, links" /></Field>
            <Button variant="primary" onClick={save} disabled={!dirty}>Save</Button>
          </Panel>
          <Panel title="At a glance">
            <div className="small">{(d.errors || []).length} uncaught errors · {(d.console || []).length} console messages</div>
            <div className="small">{(d.network || []).filter(n => !n.status || n.status >= 400).length} failed of {(d.network || []).length} requests</div>
            <div className="small">{(d.events || []).length} clicks and page changes</div>
            {d.env?.ua && <div className="faint xs" style={{ marginTop: 8 }}>{d.env.ua}</div>}
          </Panel>
          {r.status === "new" && <Callout tone="ok">New. Set it to Triaged once someone has looked at it.</Callout>}
        </div>
      </div>
      {zoom && shot && <Modal wide title={`${r.ref} screenshot`} onClose={() => setZoom(false)}><img src={shot} alt={`Screenshot attached to ${r.ref}, full size`} style={{ width: "100%" }} /></Modal>}
    </div>
  );
}

function fmtTime(at) {
  if (!at) return "";
  try { return new Date(at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }); } catch { return ""; }
}

function Rows({ rows, empty }) {
  if (!rows.length) return <div className="faint small" style={{ padding: 16 }}>{empty}</div>;
  return (
    <table className="tbl"><tbody>{rows.map(([t, k, text, bad], i) => (
      <tr key={i}>
        <td className="mono xs muted" style={{ width: 80, whiteSpace: "nowrap" }}>{t}</td>
        <td className="xs" style={{ width: 130 }}>{bad ? <Badge tone="critical">{k}</Badge> : <span className="muted">{k}</span>}</td>
        <td className="mono xs" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{text}</td>
      </tr>))}
    </tbody></table>
  );
}
