// What the app records for bug reports. Everything stays in this tab's memory, in small rolling buffers, and leaves the
// browser only inside a report the person chooses to send. Recorded: console errors and warnings, uncaught errors and
// rejected promises, API calls (method, path, status, timing; never bodies, headers or query values), page changes and
// clicks (the button or link label, never what was typed). The server scrubs credentials again on arrival.

const LIMITS = { console: 50, errors: 30, network: 60, events: 80 };
const buf = { console: [], errors: [], network: [], events: [] };
const startedAt = new Date().toISOString();
let installed = false;

const SECRET_RX = [
  [/\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [redacted]"],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}/g, "[redacted-jwt]"],
  [/\b(api[_-]?key|apikey|token|secret|password|auth-key)(\s*[:=]\s*)[^\s"&,;]{4,}/gi, "$1$2[redacted]"],
];

export function scrubText(s, max = 500) {
  let t = String(s ?? "");
  for (const [rx, rep] of SECRET_RX) t = t.replace(rx, rep);
  return t.length > max ? t.slice(0, max) + "…" : t;
}

function push(kind, item) {
  const list = buf[kind];
  list.push({ at: new Date().toISOString(), ...item });
  if (list.length > LIMITS[kind]) list.splice(0, list.length - LIMITS[kind]);
}

function describe(v) {
  if (v instanceof Error) return `${v.name}: ${v.message}`;
  if (typeof v === "string") return v;
  try { return JSON.stringify(v); } catch { return String(v); }
}

// Only the path and the names of query parameters: values can be search terms or indicators.
export function safePath(path) {
  const [p, q] = String(path || "").split("?");
  if (!q) return p;
  const keys = q.split("&").map(kv => kv.split("=")[0]).filter(Boolean);
  return `${p}?${keys.map(k => `${k}=…`).join("&")}`;
}

export function recordApi({ method, path, status, ms }) {
  push("network", { method: (method || "GET").toUpperCase(), path: safePath(path), status: status ?? 0, ms: Math.round(ms || 0) });
}

function label(el) {
  const target = el.closest("button, a, [role=button], [role=tab], [role=menuitem], summary, label");
  if (!target) return null;
  const text = (target.getAttribute("aria-label") || target.getAttribute("title") || target.textContent || "").replace(/\s+/g, " ").trim();
  return text ? text.slice(0, 80) : `<${target.tagName.toLowerCase()}>`;
}

export function installDiagnostics() {
  if (installed || typeof window === "undefined") return;
  installed = true;
  for (const level of ["error", "warn"]) {
    const orig = console[level].bind(console);
    console[level] = (...args) => {
      try { push("console", { level, message: scrubText(args.map(describe).join(" ")) }); } catch { /* never break logging */ }
      orig(...args);
    };
  }
  window.addEventListener("error", e => {
    push("errors", { message: scrubText(e.message || describe(e.error)), source: scrubText(`${e.filename || ""}:${e.lineno || ""}`, 200),
      stack: scrubText(e.error?.stack || "", 1500) });
  });
  window.addEventListener("unhandledrejection", e => {
    push("errors", { message: scrubText(`Unhandled rejection: ${describe(e.reason)}`), stack: scrubText(e.reason?.stack || "", 1500) });
  });
  window.addEventListener("hashchange", () => push("events", { type: "nav", to: safePath(window.location.hash) }));
  document.addEventListener("click", e => {
    const l = e.target instanceof Element ? label(e.target) : null;
    if (l) push("events", { type: "click", label: scrubText(l, 80) });
  }, true);
  push("events", { type: "nav", to: safePath(window.location.hash || "#/") });
}

export function environment() {
  const n = typeof navigator !== "undefined" ? navigator : {};
  return {
    page: safePath(window.location.hash || "#/"),
    ua: n.userAgent, language: n.language, platform: n.userAgentData?.platform || n.platform,
    viewport: `${window.innerWidth}x${window.innerHeight}`, screen: `${window.screen?.width}x${window.screen?.height}`, dpr: window.devicePixelRatio,
    timezone: (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch { return ""; } })(),
    theme: document.documentElement.getAttribute("data-theme") || "", online: n.onLine,
    session_started: startedAt, captured_at: new Date().toISOString(),
  };
}

export function snapshot() {
  return { console: [...buf.console], errors: [...buf.errors], network: [...buf.network], events: [...buf.events], env: environment() };
}

// A picture of the page as it is now, before any report form is drawn over it. JPEG, at most 1600 px wide.
export async function captureScreenshot() {
  try {
    const { default: html2canvas } = await import("html2canvas");
    const scale = Math.min(1, 1600 / Math.max(1, window.innerWidth));
    const canvas = await html2canvas(document.body, {
      scale, logging: false, useCORS: false, backgroundColor: getComputedStyle(document.body).backgroundColor || "#0b0f17",
      width: window.innerWidth, height: window.innerHeight, x: window.scrollX, y: window.scrollY,
      ignoreElements: el => el.hasAttribute?.("data-no-capture"),
      // html2canvas draws a copy of the page, where entrance animations (tf-rise, tf-fade) restart from opacity 0 and
      // whole panels came out blank. Freeze every element at its final state in that copy only.
      onclone: doc => {
        const st = doc.createElement("style");
        st.textContent = "*, *::before, *::after { animation: none !important; transition: none !important; }";
        doc.head.appendChild(st);
      },
    });
    return canvas.toDataURL("image/jpeg", 0.72);
  } catch (e) {
    push("console", { level: "warn", message: `Screenshot failed: ${describe(e)}` });
    return null;
  }
}
