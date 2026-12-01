import React, { useEffect, useState } from "react";
import { apiJSON } from "../lib/api";
import { captureScreenshot, snapshot } from "../lib/diagnostics";
import { Button, Callout, Check, Field, Modal, Segmented } from "./ui";

// "Report a bug": the screenshot is taken first, so the form is not in it; then the person describes what happened and
// sees exactly what is attached. Only admins can read reports; the reporter gets the TIBUG reference back.
export function openBugReport() { window.dispatchEvent(new Event("tf:bug")); }

export default function BugReportHost() {
  const [state, setState] = useState(null);           // { shot, diag } while the form is open
  useEffect(() => {
    let busy = false;
    const h = async () => {
      if (busy) return;
      busy = true;
      const diag = snapshot();                        // what led up to this moment, before the form adds its own events
      const shot = await captureScreenshot();
      setState({ shot, diag });
      busy = false;
    };
    window.addEventListener("tf:bug", h);
    return () => window.removeEventListener("tf:bug", h);
  }, []);
  if (!state) return null;
  return <BugReportModal {...state} onClose={() => setState(null)} />;
}

const SEVERITY = [["low", "Low"], ["medium", "Medium"], ["high", "High"], ["blocker", "Blocker"]];

function BugReportModal({ shot, diag, onClose }) {
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [expected, setExpected] = useState("");
  const [severity, setSeverity] = useState("medium");
  const [withShot, setWithShot] = useState(!!shot);
  const [withDiag, setWithDiag] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [done, setDone] = useState(null);
  const failed = diag.network.filter(n => n.status === 0 || n.status >= 400).length;

  async function submit() {
    setBusy(true); setErr(null);
    try {
      const out = await apiJSON("/v2/bug-reports", { method: "POST", body: {
        title: title.trim(), description: description.trim(), expected: expected.trim(), severity, page: diag.env.page,
        diagnostics: withDiag ? diag : { env: diag.env }, screenshot: withShot ? shot : null } });
      setDone(out.ref);
    } catch (e) { setErr(e.message); }
    setBusy(false);
  }

  if (done) {
    return (
      <Modal title="Thanks, it's reported" onClose={onClose} footer={<Button variant="primary" onClick={onClose}>Done</Button>}>
        <Callout tone="ok">Your report is <strong className="mono" data-testid="bug-ref">{done}</strong>. Quote this number if you follow up; the admins have been told.</Callout>
      </Modal>
    );
  }
  return (
    <Modal wide title="Report a bug" onClose={onClose} footer={<>
      <Button onClick={onClose}>Cancel</Button>
      <Button variant="primary" icon="bug" onClick={submit} loading={busy} disabled={title.trim().length < 3}>Send report</Button>
    </>}>
      <div data-no-capture>
        <Field label="What went wrong?"><input className="input" value={title} onChange={e => setTitle(e.target.value)} maxLength={200} placeholder="e.g. Bulk lookup export downloads an empty file" autoFocus /></Field>
        <Field label="What did you do, and what happened?"><textarea className="textarea" rows={4} value={description} onChange={e => setDescription(e.target.value)} maxLength={8000} placeholder="Steps, and what you saw" /></Field>
        <Field label="What did you expect? (optional)"><textarea className="textarea" rows={2} value={expected} onChange={e => setExpected(e.target.value)} maxLength={4000} /></Field>
        <Field label="How bad is it?"><Segmented options={SEVERITY} value={severity} onChange={setSeverity} aria-label="Severity" /></Field>

        <div className="faint small" style={{ margin: "10px 0 6px" }}>Attached automatically (only admins can see reports):</div>
        {shot ? (
          <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 220px) 1fr", gap: 12, alignItems: "start" }}>
            <img src={shot} alt="Screenshot of the page as it was when you opened this form" style={{ width: "100%", borderRadius: 6, border: "1px solid var(--line)", opacity: withShot ? 1 : 0.35 }} />
            <div>
              <Check checked={withShot} onChange={setWithShot}>Include this screenshot</Check>
              <div className="faint xs" style={{ marginTop: 4 }}>Leave it out if it shows anything you would rather not share.</div>
            </div>
          </div>
        ) : <div className="faint xs">No screenshot could be taken of this page.</div>}
        <div style={{ marginTop: 10 }}>
          <Check checked={withDiag} onChange={setWithDiag}>Include diagnostics</Check>
          <div className="faint xs" style={{ marginTop: 4 }} data-testid="bug-diag-summary">
            {diag.errors.length} errors, {diag.console.length} console messages, {diag.network.length} recent requests ({failed} failed), {diag.events.length} recent clicks and page changes, and your browser and page details.
            Nothing you typed, and no keys or tokens, are included.
          </div>
        </div>
        {err && <Callout tone="error" style={{ marginTop: 12 }}>{err}</Callout>}
      </div>
    </Modal>
  );
}
