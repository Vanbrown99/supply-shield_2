import "./style.css";
import { api, ApiError } from "./api";
import { fromDrop, fromInput, keep, MAX_FILES, readUpload, type PickedFile } from "./files";
import { formatDate, getLang, initialLang, LANGUAGES, reasonText, setLang, t } from "./i18n";
import type { Finding, Lang, Level, ProjectInfo, Scan, ScanListItem, Settings, SkippedFile, TrendPoint, UploadFile } from "./types";

const FILES_SHOWN = 50;

type View = "scan" | "history" | "trends" | "settings";
const VIEWS: View[] = ["scan", "history", "trends", "settings"];

const LEVELS: Level[] = ["critical", "high", "medium", "low", "none"];
const GATE_LEVELS: Level[] = ["low", "medium", "high", "critical", "none"];
const WEIGHT_KEYS = ["transitive_factor", "dev_factor", "no_fix_factor", "unpinned_penalty", "typosquat_weight"];

const state = {
  view: "scan" as View,
  settings: null as Settings | null,
  files: [] as UploadFile[],
  project: "",
  scan: null as Scan | null,
  history: [] as ScanListItem[],
  projects: [] as ProjectInfo[],
  trendProject: "",
  trend: [] as TrendPoint[],
  database: "",
  filters: { q: "", level: "", eco: "", onlyIssues: true },
  expanded: new Set<string>(),
  busy: false,
  message: null as { kind: "error" | "ok" | "info"; text: string } | null,
};

const app = document.getElementById("app")!;

function esc(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!,
  );
}

function safeUrl(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}

function errorText(e: unknown): string {
  if (e instanceof ApiError && e.status === 0) return t("error.api_unreachable");
  return t("error.generic", { error: e instanceof Error ? e.message : String(e) });
}

function badge(level: Level): string {
  return `<span class="badge lv-${level}">${esc(t(`level.${level}`))}</span>`;
}

// ---------------------------------------------------------------- layout

function render(): void {
  const lang = getLang();
  app.innerHTML = `
    <header class="topbar">
      <div class="brand">
        <svg viewBox="0 0 24 24" width="28" height="28" aria-hidden="true"><path fill="currentColor" d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5z"/><path fill="#0f172a" d="m10.5 15.5-3-3 1.4-1.4 1.6 1.6 4.6-4.6 1.4 1.4z"/></svg>
        <div><strong>${esc(t("app.title"))}</strong><small>${esc(t("app.tagline"))}</small></div>
      </div>
      <nav>
        ${VIEWS
          .map((v) => `<button class="nav ${state.view === v ? "active" : ""}" data-view="${v}">${esc(t(`nav.${v}`))}</button>`)
          .join("")}
      </nav>
      <div class="lang-switch" role="group" aria-label="Language">
        ${LANGUAGES.map((l) => `<button data-lang="${l}" class="${l === lang ? "active" : ""}" title="${esc(t(`lang.${l}`))}">${l.toUpperCase()}</button>`).join("")}
      </div>
    </header>
    ${state.message ? `<div class="flash ${state.message.kind}">${esc(state.message.text)}</div>` : ""}
    <main>${state.view === "scan" ? scanView() : state.view === "history" ? historyView()
      : state.view === "trends" ? trendsView() : settingsView()}</main>`;
  if (state.view === "scan" && state.scan) renderTable();
}

// ---------------------------------------------------------------- scan view

function scanView(): string {
  return `
    <section class="card">
      <h2>${esc(t("scan.title"))}</h2>
      <label class="dropzone" id="dropzone">
        <input type="file" id="file-input" multiple hidden />
        <span>${esc(t("scan.drop"))} <u>${esc(t("scan.browse"))}</u></span>
        <small>${esc(t("scan.supported"))}</small>
      </label>
      <div class="row folder-row">
        <label class="secondary-btn">
          <input type="file" id="folder-input" webkitdirectory multiple hidden />📁 ${esc(t("scan.browse_folder"))}
        </label>
      </div>
      <details class="paste">
        <summary>${esc(t("scan.paste_toggle"))}</summary>
        <input id="paste-name" placeholder="${esc(t("scan.paste_name"))}" />
        <textarea id="paste-content" rows="6" placeholder="${esc(t("scan.paste_content"))}"></textarea>
        <button class="secondary" id="paste-add">${esc(t("scan.add_pasted"))}</button>
      </details>
      ${state.files.length ? `
        <h3>${esc(t("scan.selected_files"))} (${state.files.length})</h3>
        <ul class="files">${state.files.slice(0, FILES_SHOWN).map((f, i) => `
          <li><code>${esc(f.name)}</code><span>${(f.size / 1024).toFixed(1)} KB${f.encoding === "base64" ? " · bin" : ""}</span>
          <button class="link" data-remove="${i}">${esc(t("scan.remove"))}</button></li>`).join("")}
        </ul>
        ${state.files.length > FILES_SHOWN ? `<small class="muted">${esc(t("scan.more_files", { count: state.files.length - FILES_SHOWN }))}</small>` : ""}` : ""}
      <div class="row">
        <input id="project" placeholder="${esc(t("scan.project"))}" value="${esc(state.project)}" />
        <button id="run" ${state.busy ? "disabled" : ""}>${esc(state.busy ? t("scan.running") : t("scan.run"))}</button>
      </div>
    </section>
    ${state.scan ? resultsView(state.scan) : ""}`;
}

function gauge(index: number, grade: string): string {
  const r = 52;
  const c = 2 * Math.PI * r;
  const lvl: Level = index >= 90 ? "critical" : index >= 70 ? "high" : index >= 40 ? "medium" : index > 0 ? "low" : "none";
  return `
    <svg class="gauge" viewBox="0 0 120 120" role="img" aria-label="${esc(t("summary.risk_index"))} ${index}">
      <circle cx="60" cy="60" r="${r}" class="track"/>
      <circle cx="60" cy="60" r="${r}" class="value stroke-${lvl}" stroke-dasharray="${(c * index) / 100} ${c}" transform="rotate(-90 60 60)"/>
      <text x="60" y="58" class="grade">${esc(grade)}</text>
      <text x="60" y="80" class="index">${index}/100</text>
    </svg>`;
}

function resultsView(scan: Scan): string {
  const s = scan.summary;
  const network = scan.kind === "network";
  const total = Math.max(1, s.dependencies);
  const ecoMax = Math.max(1, ...Object.values(s.by_ecosystem));
  const gateText = s.gate.threshold === "none"
    ? t("gate.disabled")
    : s.gate.passed
      ? t("gate.passed", { threshold: t(`level.${s.gate.threshold}`) })
      : t("gate.failed", { count: s.gate.failing, threshold: t(`level.${s.gate.threshold}`) });
  const osvNote = scan.osv_status === "offline" ? t("results.osv_offline")
    : scan.osv_status === "error" || scan.osv_status === "partial" ? t("results.osv_error") : "";
  return `
    <section class="card">
      <div class="results-head">
        <div>
          <h2>${esc(t("results.title"))} — ${esc(scan.project)} <span class="tag">${esc(t(`kind.${scan.kind ?? "dependencies"}`))}</span></h2>
          <small>${esc(formatDate(scan.created_at))} · ${esc(t("results.parsed_files"))}: ${scan.parsed_files.map((f) => `<code>${esc(f)}</code>`).join(", ")}</small>
        </div>
        <div class="exports">
          <button class="secondary" data-export="json">${esc(t("results.export_json"))}</button>
          <button class="secondary" data-export="sbom">${esc(t("results.export_sbom"))}</button>
          <button class="secondary" data-export="sarif">${esc(t("results.export_sarif"))}</button>
        </div>
      </div>
      ${osvNote ? `<div class="flash warn">${esc(osvNote)}</div>` : ""}
      ${scan.errors.length ? `<div class="flash error"><strong>${esc(t("results.errors"))}:</strong> ${scan.errors.map((e) => `${esc(e.file)}: ${esc(e.error)}`).join("<br>")}</div>` : ""}
      ${s.inferred ? `<div class="flash info">${esc(t("results.inferred_note", { count: s.inferred }))}</div>` : ""}
      ${skippedPanel(scan.skipped_files ?? [])}
      <div class="overview">
        <div class="metric gauge-box">${gauge(s.risk_index, s.grade)}<span>${esc(t("summary.risk_index"))}</span></div>
        <div class="metrics">
          ${metric(t(network ? "summary.services" : "summary.dependencies"), s.dependencies)}
          ${metric(t(network ? "summary.services_with_issues" : "summary.vulnerable"), s.vulnerable)}
          ${metric(t(network ? "summary.issues" : "summary.vulnerabilities"), s.vulnerabilities)}
          ${network ? "" : metric(t("summary.typosquats"), s.typosquats, s.typosquats > 0)}
          ${network ? "" : metric(t("summary.malicious"), s.malicious, s.malicious > 0)}
          <div class="metric gate ${s.gate.passed ? "pass" : "fail"}"><b>${s.gate.passed ? "✔" : "✖"}</b><span>${esc(t("summary.gate"))}</span><small>${esc(gateText)}</small></div>
        </div>
      </div>
      <div class="charts">
        <div>
          <h3>${esc(t("summary.by_level"))}</h3>
          <div class="stack">${LEVELS.filter((l) => s.by_level[l]).map((l) =>
            `<div class="seg bg-${l}" style="width:${(100 * s.by_level[l]) / total}%" title="${esc(t(`level.${l}`))}: ${s.by_level[l]}"></div>`).join("")}</div>
          <ul class="legend">${LEVELS.map((l) => `<li><i class="bg-${l}"></i>${esc(t(`level.${l}`))} <b>${s.by_level[l]}</b></li>`).join("")}</ul>
        </div>
        <div>
          <h3>${esc(t("summary.by_ecosystem"))}</h3>
          ${Object.entries(s.by_ecosystem).map(([eco, n]) => `
            <div class="hbar"><span>${esc(eco)}</span><div><i style="width:${(100 * n) / ecoMax}%"></i></div><b>${n}</b></div>`).join("")}
        </div>
      </div>
    </section>
    <section class="card">
      <div class="filters">
        <input id="f-q" type="search" placeholder="${esc(t("results.filter_search"))}" value="${esc(state.filters.q)}" />
        <select id="f-level"><option value="">${esc(t("results.filter_level_all"))}</option>
          ${LEVELS.map((l) => `<option value="${l}" ${state.filters.level === l ? "selected" : ""}>${esc(t(`level.${l}`))}</option>`).join("")}</select>
        <select id="f-eco"><option value="">${esc(t("results.filter_eco_all"))}</option>
          ${Object.keys(s.by_ecosystem).map((e) => `<option ${state.filters.eco === e ? "selected" : ""}>${esc(e)}</option>`).join("")}</select>
        <label class="check"><input id="f-issues" type="checkbox" ${state.filters.onlyIssues ? "checked" : ""}/> ${esc(t("results.only_issues"))}</label>
      </div>
      <div id="results-table"></div>
    </section>`;
}

function skippedPanel(skipped: SkippedFile[]): string {
  if (!skipped.length) return "";
  const text = (s: SkippedFile) => {
    const { file: _f, reason, ...params } = s;
    return t(`skip.${reason}`, params as Record<string, string | number>);
  };
  return `
    <details class="skipped">
      <summary>${esc(t("results.skipped_title", { count: skipped.length }))}</summary>
      <ul>${skipped.slice(0, 200).map((s) => `<li><code>${esc(s.file)}</code> — ${esc(text(s))}</li>`).join("")}</ul>
    </details>`;
}

function metric(label: string, value: number, alert = false): string {
  return `<div class="metric ${alert ? "alert" : ""}"><b>${value}</b><span>${esc(label)}</span></div>`;
}

function fixOf(f: Finding): string {
  const r = f.reasons.find((x) => x.code === "reason.fix_available");
  return r ? String(r.params.version) : "";
}

function renderTable(): void {
  const host = document.getElementById("results-table");
  if (!host || !state.scan) return;
  const { q, level, eco, onlyIssues } = state.filters;
  const rows = state.scan.findings.filter((f) =>
    (!onlyIssues || f.risk_level !== "none") &&
    (!level || f.risk_level === level) &&
    (!eco || f.dependency.ecosystem === eco) &&
    (!q || f.dependency.name.toLowerCase().includes(q.toLowerCase())));
  if (!rows.length) {
    host.innerHTML = `<p class="empty">${esc(t("results.none_found"))}</p>`;
    return;
  }
  host.innerHTML = `
    <table class="findings">
      <thead><tr>
        <th>${esc(t("col.level"))}</th><th class="num">${esc(t("col.score"))}</th><th>${esc(t("col.package"))}</th>
        <th>${esc(t("col.version"))}</th><th>${esc(t("col.ecosystem"))}</th><th>${esc(t("col.type"))}</th>
        <th class="num">${esc(t("col.vulns"))}</th><th>${esc(t("col.fix"))}</th>
      </tr></thead>
      <tbody>${rows.map((f) => row(f)).join("")}</tbody>
    </table>`;
}

function row(f: Finding): string {
  const d = f.dependency;
  const key = d.purl;
  const open = state.expanded.has(key);
  const tags = [d.direct ? t("dep.direct") : t("dep.transitive")];
  if (d.dev) tags.push(t("dep.dev"));
  if (d.inferred) tags.push(t("dep.inferred"));
  else if (!d.pinned) tags.push(t("dep.unpinned"));
  return `
    <tr class="finding ${open ? "open" : ""}" data-toggle="${esc(key)}">
      <td>${badge(f.risk_level)}</td>
      <td class="num"><b>${f.risk_score.toFixed(1)}</b></td>
      <td><span class="caret">${open ? "▾" : "▸"}</span> ${esc(d.name)} ${f.typosquat ? `<span class="tag warn">⚠ typosquat</span>` : ""}</td>
      <td><code>${esc(d.version ?? "*")}</code></td>
      <td>${esc(d.ecosystem)}</td>
      <td>${tags.map((x) => `<span class="tag">${esc(x)}</span>`).join(" ")}</td>
      <td class="num">${f.vulnerabilities.length || ""}</td>
      <td>${fixOf(f) ? `<code class="fix">${esc(fixOf(f))}</code>` : ""}</td>
    </tr>
    ${open ? `<tr class="detail"><td colspan="8">${detail(f)}</td></tr>` : ""}`;
}

function detail(f: Finding): string {
  return `
    <div class="detail-grid">
      <div>
        <h4>${esc(t("detail.reasons"))}</h4>
        ${f.reasons.length ? `<ul class="reasons">${f.reasons.map((r) => `<li>${esc(reasonText(r))}</li>`).join("")}</ul>` : "<p>—</p>"}
        <p class="purl"><code>${esc(f.dependency.purl)}</code> · ${esc(f.dependency.source)}</p>
      </div>
      <div>
        ${f.vulnerabilities.length ? `<h4>${esc(t("detail.vulns"))} (${f.vulnerabilities.length})</h4>
        <ul class="vulns">${[...f.vulnerabilities].sort((a, b) => (b.cvss_score ?? 0) - (a.cvss_score ?? 0)).map((v) => `
          <li>
            <div class="vhead">${badge(v.severity)}
              ${v.id.startsWith("SS-") ? `<strong>${esc(v.id)}</strong>`
                : `<a href="https://osv.dev/vulnerability/${encodeURIComponent(v.id)}" target="_blank" rel="noopener noreferrer">${esc(v.id)}</a>`}
              <span class="cvss">${esc(t("detail.cvss"))} ${v.cvss_score ?? "?"}</span>
            </div>
            <div>${esc(t(v.summary, v.summary_params ?? {}))}</div>
            <small>
              ${v.fixed_versions.length ? `${esc(t("detail.fixed_in"))}: ${v.fixed_versions.map((x) => `<code>${esc(x)}</code>`).join(", ")}` : v.id.startsWith("SS-") ? "" : esc(t("detail.no_fix"))}
              ${v.aliases.length ? ` · ${esc(t("detail.aliases"))}: ${esc(v.aliases.join(", "))}` : ""}
              ${v.published ? ` · ${esc(t("detail.published"))} ${esc(formatDate(v.published))}` : ""}
            </small>
            ${v.references.length ? `<small class="refs">${v.references.map(safeUrl).filter(Boolean).slice(0, 3)
              .map((u) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(new URL(u!).hostname)}</a>`).join(" · ")}</small>` : ""}
          </li>`).join("")}</ul>` : ""}
      </div>
    </div>`;
}

// ---------------------------------------------------------------- history / settings

function historyView(): string {
  return `
    <section class="card">
      <h2>${esc(t("history.title"))}</h2>
      ${!state.history.length ? `<p class="empty">${esc(t("history.empty"))}</p>` : `
      <table class="findings">
        <thead><tr><th>${esc(t("history.date"))}</th><th>${esc(t("history.project"))}</th><th>${esc(t("summary.grade"))}</th>
          <th class="num">${esc(t("summary.risk_index"))}</th><th class="num">${esc(t("summary.dependencies"))}</th>
          <th class="num">${esc(t("summary.vulnerabilities"))}</th><th>${esc(t("summary.gate"))}</th><th></th></tr></thead>
        <tbody>${state.history.map((h) => `
          <tr>
            <td>${esc(formatDate(h.created_at))}</td><td>${esc(h.project)}</td>
            <td><span class="grade-pill g-${esc(h.summary.grade)}">${esc(h.summary.grade)}</span></td>
            <td class="num">${h.summary.risk_index}</td><td class="num">${h.summary.dependencies}</td>
            <td class="num">${h.summary.vulnerabilities}</td>
            <td>${h.summary.gate.passed ? "✔" : "✖"}</td>
            <td class="actions"><button class="link" data-open="${esc(h.id)}">${esc(t("history.open"))}</button>
              <button class="link danger" data-delete="${esc(h.id)}">${esc(t("history.delete"))}</button></td>
          </tr>`).join("")}</tbody>
      </table>`}
    </section>`;
}

function trendChart(points: TrendPoint[]): string {
  const W = 760, H = 240, L = 40, R = 40, T = 16, B = 34;
  const n = points.length;
  const x = (i: number) => (n === 1 ? L + (W - L - R) / 2 : L + (i * (W - L - R)) / (n - 1));
  const vMax = Math.max(1, ...points.map((p) => p.vulnerabilities));
  const yRisk = (v: number) => T + (H - T - B) * (1 - v / 100);
  const yVuln = (v: number) => T + (H - T - B) * (1 - v / vMax);
  const line = (f: (p: TrendPoint) => number) => points.map((p, i) => `${x(i).toFixed(1)},${f(p).toFixed(1)}`).join(" ");
  const step = Math.max(1, Math.ceil(n / 8));
  const locale = getLang() === "fr" ? "fr-FR" : "en-GB";
  const sameDay = n > 0 && points[0].created_at.slice(0, 10) === points[n - 1].created_at.slice(0, 10);
  const tick = (iso: string) => sameDay
    ? new Date(iso).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" })
    : new Date(iso).toLocaleDateString(locale);
  return `
    <svg class="trend" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(t("trends.title"))}">
      ${[0, 25, 50, 75, 100].map((v) => `<line class="grid" x1="${L}" x2="${W - R}" y1="${yRisk(v)}" y2="${yRisk(v)}"/>
        <text class="axis" x="${L - 6}" y="${yRisk(v) + 4}" text-anchor="end">${v}</text>`).join("")}
      <text class="axis vuln" x="${W - R + 6}" y="${yVuln(vMax) + 4}">${vMax}</text>
      <text class="axis vuln" x="${W - R + 6}" y="${yVuln(0) + 4}">0</text>
      <polyline class="l-vuln" points="${line((p) => yVuln(p.vulnerabilities))}"/>
      <polyline class="l-risk" points="${line((p) => yRisk(p.risk_index))}"/>
      ${points.map((p, i) => `<circle class="dot g-${esc(p.grade)}" cx="${x(i)}" cy="${yRisk(p.risk_index)}" r="5">
        <title>${esc(formatDate(p.created_at))} · ${esc(t("trends.risk_index"))} ${p.risk_index} (${esc(p.grade)}) · ${esc(t("trends.vulnerabilities"))} ${p.vulnerabilities}</title></circle>`).join("")}
      ${points.map((p, i) => (i % step === 0 || i === n - 1)
        ? `<text class="axis" x="${x(i)}" y="${H - 10}" text-anchor="middle">${esc(tick(p.created_at))}</text>` : "").join("")}
    </svg>
    <ul class="legend"><li><i class="sw-risk"></i>${esc(t("trends.risk_index"))}</li><li><i class="sw-vuln"></i>${esc(t("trends.vulnerabilities"))}</li></ul>`;
}

function trendsView(): string {
  if (!state.projects.length) return `<section class="card"><h2>${esc(t("trends.title"))}</h2><p class="empty">${esc(t("trends.empty"))}</p></section>`;
  const pts = state.trend;
  const last = pts[pts.length - 1];
  const prev = pts[pts.length - 2];
  const delta = last && prev ? Math.round((last.risk_index - prev.risk_index) * 10) / 10 : 0;
  const trendWord = delta < 0 ? t("trends.improved") : delta > 0 ? t("trends.degraded") : t("trends.stable");
  return `
    <section class="card">
      <div class="results-head">
        <h2>${esc(t("trends.title"))}</h2>
        <label class="inline">${esc(t("trends.project"))}
          <select id="trend-project">${state.projects.map((p) =>
            `<option value="${esc(p.project)}" ${p.project === state.trendProject ? "selected" : ""}>${esc(p.project)} (${p.scans})</option>`).join("")}</select>
        </label>
      </div>
      ${last ? `
      <div class="metrics trend-metrics">
        <div class="metric"><b><span class="grade-pill g-${esc(last.grade)}">${esc(last.grade)}</span> ${last.risk_index}</b><span>${esc(t("trends.risk_index"))}</span></div>
        <div class="metric ${delta > 0 ? "alert" : ""}"><b>${delta > 0 ? "▲ +" : delta < 0 ? "▼ " : "= "}${delta}</b><span>${esc(t("trends.delta"))} · ${esc(trendWord)}</span></div>
        <div class="metric"><b>${last.vulnerabilities}</b><span>${esc(t("trends.vulnerabilities"))}</span></div>
        <div class="metric"><b>${pts.length}</b><span>${esc(t("trends.scans"))}</span></div>
        <div class="metric"><b class="small">${esc(formatDate(last.created_at))}</b><span>${esc(t("trends.last_scan"))}</span></div>
      </div>
      ${trendChart(pts)}
      <table class="findings">
        <thead><tr><th>${esc(t("history.date"))}</th><th>${esc(t("summary.grade"))}</th><th class="num">${esc(t("trends.risk_index"))}</th>
          <th class="num">${esc(t("summary.dependencies"))}</th><th class="num">${esc(t("trends.vulnerabilities"))}</th>
          ${LEVELS.slice(0, 4).map((l) => `<th class="num">${esc(t(`level.${l}`))}</th>`).join("")}<th>${esc(t("summary.gate"))}</th><th></th></tr></thead>
        <tbody>${[...pts].reverse().map((p) => `<tr>
          <td>${esc(formatDate(p.created_at))}</td><td><span class="grade-pill g-${esc(p.grade)}">${esc(p.grade)}</span></td>
          <td class="num">${p.risk_index}</td><td class="num">${p.dependencies}</td><td class="num">${p.vulnerabilities}</td>
          <td class="num">${p.critical}</td><td class="num">${p.high}</td><td class="num">${p.medium}</td><td class="num">${p.low}</td>
          <td>${p.gate_passed ? "✔" : "✖"}</td><td class="actions"><button class="link" data-open="${esc(p.id)}">${esc(t("history.open"))}</button></td>
        </tr>`).join("")}</tbody>
      </table>` : ""}
    </section>`;
}

async function loadTrend(project: string): Promise<void> {
  state.trendProject = project;
  state.trend = project ? await api.trends(project) : [];
}

function settingsView(): string {
  const s = state.settings;
  if (!s) return `<section class="card"><p class="empty">${esc(t("error.api_unreachable"))}</p></section>`;
  return `
    <section class="card">
      <h2>${esc(t("settings.title"))}</h2>
      ${state.database ? `<p class="db-status">${esc(t("settings.database"))} : <code>${esc(state.database)}</code></p>` : ""}
      <form id="settings-form" class="settings">
        <label>${esc(t("settings.language"))}
          <select name="language">${LANGUAGES.map((l) => `<option value="${l}" ${s.language === l ? "selected" : ""}>${esc(t(`lang.${l}`))}</option>`).join("")}</select>
          <small>${esc(t("settings.language_help"))}</small>
        </label>
        <label>${esc(t("settings.fail_on"))}
          <select name="fail_on">${GATE_LEVELS.map((l) => `<option value="${l}" ${s.fail_on === l ? "selected" : ""}>${esc(t(`level.${l}`))}</option>`).join("")}</select>
          <small>${esc(t("settings.fail_on_help"))}</small>
        </label>
        <label class="check"><input type="checkbox" name="offline" ${s.offline ? "checked" : ""}/> ${esc(t("settings.offline"))}</label>
        <label class="check"><input type="checkbox" name="include_dev" ${s.include_dev ? "checked" : ""}/> ${esc(t("settings.include_dev"))}</label>
        <label class="check"><input type="checkbox" name="typosquat_detection" ${s.typosquat_detection ? "checked" : ""}/> ${esc(t("settings.typosquat"))}</label>
        <label class="check"><input type="checkbox" name="source_imports" ${s.source_imports ? "checked" : ""}/> ${esc(t("settings.source_imports"))}</label>
        <label>${esc(t("settings.cache_ttl"))}<input type="number" min="0" name="cache_ttl_hours" value="${s.cache_ttl_hours}"/></label>
        <label>${esc(t("settings.osv_url"))}<input type="url" name="osv_url" value="${esc(s.osv_url)}"/></label>
        <fieldset><legend>${esc(t("settings.weights"))}</legend>
          ${WEIGHT_KEYS.map((k) => `<label>${esc(t(`weights.${k}`))}<input type="number" step="0.05" min="0" name="w.${k}" value="${s.weights[k]}"/></label>`).join("")}
        </fieldset>
        <button type="submit">${esc(t("settings.save"))}</button>
      </form>
    </section>`;
}

// ---------------------------------------------------------------- actions

function flash(kind: "error" | "ok", text: string): void {
  state.message = { kind, text };
  render();
  if (kind === "ok") setTimeout(() => { state.message = null; render(); }, 2500);
}

async function changeLanguage(lang: Lang): Promise<void> {
  setLang(lang);
  render();
  // The language is a project setting: persist it so the CLI and SARIF reports follow it too.
  try {
    state.settings = await api.saveSettings({ language: lang });
  } catch {
    /* offline dashboard: keep the local choice */
  }
}

async function addFiles(picked: PickedFile[]): Promise<void> {
  const kept = picked.filter((p) => keep(p.path, p.file.size));
  const filtered = picked.length - kept.length;
  const byName = new Map(state.files.map((f) => [f.name, f]));
  let overflow = 0;
  for (const p of kept) {
    if (!byName.has(p.path) && byName.size >= MAX_FILES) { overflow++; continue; }
    byName.set(p.path, await readUpload(p));
  }
  state.files = [...byName.values()];
  const notes = [filtered ? t("scan.filtered", { count: filtered }) : "",
    overflow ? t("scan.too_many", { max: MAX_FILES, count: overflow }) : ""].filter(Boolean);
  state.message = notes.length ? { kind: "info", text: notes.join(" ") } : null;
  render();
}

async function runScan(): Promise<void> {
  if (!state.files.length) return flash("error", t("scan.no_files"));
  state.busy = true;
  state.message = null;
  render();
  try {
    state.scan = await api.scan(state.project || "project", state.files);
    state.expanded.clear();
  } catch (e) {
    state.message = { kind: "error", text: errorText(e) };
  } finally {
    state.busy = false;
    render();
  }
}

function download(name: string, data: unknown): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function exportScan(kind: string): Promise<void> {
  const scan = state.scan;
  if (!scan) return;
  const base = `supply-shield-${scan.project}-${scan.id}`.replace(/[^\w.-]+/g, "_");
  try {
    if (kind === "json") download(`${base}.json`, scan);
    if (kind === "sbom") download(`${base}.cdx.json`, await api.sbom(scan.id));
    if (kind === "sarif") download(`${base}.sarif`, await api.sarif(scan.id, getLang()));
  } catch (e) {
    flash("error", errorText(e));
  }
}

async function openView(view: View): Promise<void> {
  state.view = view;
  state.message = null;
  render();
  try {
    if (view === "history") state.history = await api.listScans();
    if (view === "settings") {
      state.settings = await api.getSettings();
      state.database = (await api.health()).database;
    }
    if (view === "trends") {
      state.projects = await api.projects();
      const keep = state.projects.some((p) => p.project === state.trendProject);
      await loadTrend(keep ? state.trendProject : state.projects[0]?.project ?? "");
    }
    render();
  } catch (e) {
    flash("error", errorText(e));
  }
}

async function saveSettings(form: HTMLFormElement): Promise<void> {
  const fd = new FormData(form);
  const weights: Record<string, number> = {};
  WEIGHT_KEYS.forEach((k) => (weights[k] = Number(fd.get(`w.${k}`))));
  const body: Partial<Settings> = {
    language: fd.get("language") as Lang,
    fail_on: fd.get("fail_on") as Level,
    offline: fd.has("offline"),
    include_dev: fd.has("include_dev"),
    typosquat_detection: fd.has("typosquat_detection"),
    source_imports: fd.has("source_imports"),
    cache_ttl_hours: Number(fd.get("cache_ttl_hours")),
    osv_url: String(fd.get("osv_url")),
    weights,
  };
  try {
    state.settings = await api.saveSettings(body);
    setLang(state.settings.language);
    flash("ok", t("settings.saved"));
  } catch (e) {
    flash("error", t("settings.error", { error: e instanceof Error ? e.message : String(e) }));
  }
}

// ---------------------------------------------------------------- events (delegated)

app.addEventListener("click", (ev) => {
  const el = (ev.target as HTMLElement).closest<HTMLElement>("[data-view],[data-lang],[data-remove],[data-export],[data-toggle],[data-open],[data-delete],#run,#paste-add");
  if (!el) return;
  const d = el.dataset;
  if (d.view) void openView(d.view as View);
  else if (d.lang) void changeLanguage(d.lang as Lang);
  else if (d.remove) { state.files.splice(Number(d.remove), 1); render(); }
  else if (d.export) void exportScan(d.export);
  else if (d.toggle) {
    state.expanded.has(d.toggle) ? state.expanded.delete(d.toggle) : state.expanded.add(d.toggle);
    renderTable();
  } else if (d.open) {
    api.getScan(d.open).then((s) => { state.scan = s; state.expanded.clear(); state.view = "scan"; render(); })
      .catch((e) => flash("error", errorText(e)));
  } else if (d.delete) {
    if (confirm(t("history.confirm_delete"))) {
      const id = d.delete;
      api.deleteScan(id).then(() => {
        state.history = state.history.filter((h) => h.id !== id);
        if (state.scan?.id === id) state.scan = null;
        render();
      }).catch((e) => flash("error", errorText(e)));
    }
  } else if (el.id === "run") void runScan();
  else if (el.id === "paste-add") {
    ev.preventDefault();
    const name = (document.getElementById("paste-name") as HTMLInputElement).value.trim();
    const content = (document.getElementById("paste-content") as HTMLTextAreaElement).value;
    if (name && content) {
      state.files = state.files.filter((f) => f.name !== name)
        .concat({ name, content, encoding: "utf-8", size: new Blob([content]).size });
      render();
    }
  }
});

app.addEventListener("input", (ev) => {
  const el = ev.target as HTMLInputElement;
  if (el.id === "project") state.project = el.value;
  if (el.id === "f-q") { state.filters.q = el.value; renderTable(); }
});

app.addEventListener("change", (ev) => {
  const el = ev.target as HTMLInputElement;
  if (el.id === "file-input" || el.id === "folder-input") { void addFiles(fromInput(el.files)); el.value = ""; }
  if (el.id === "f-level") { state.filters.level = el.value; renderTable(); }
  if (el.id === "f-eco") { state.filters.eco = el.value; renderTable(); }
  if (el.id === "f-issues") { state.filters.onlyIssues = el.checked; renderTable(); }
  if (el.id === "trend-project") {
    loadTrend(el.value).then(render).catch((e) => flash("error", errorText(e)));
  }
});

app.addEventListener("submit", (ev) => {
  ev.preventDefault();
  void saveSettings(ev.target as HTMLFormElement);
});

for (const type of ["dragover", "dragleave", "drop"] as const) {
  app.addEventListener(type, (ev) => {
    const zone = (ev.target as HTMLElement).closest("#dropzone");
    if (!zone) return;
    ev.preventDefault();
    zone.classList.toggle("over", type === "dragover");
    if (type === "drop") fromDrop((ev as DragEvent).dataTransfer).then(addFiles).catch((e) => flash("error", errorText(e)));
  });
}

// ---------------------------------------------------------------- boot

setLang(initialLang());
render();
api.getSettings()
  .then((s) => { state.settings = s; setLang(s.language); render(); })
  .catch(() => { /* server unreachable: the error is reported on first action */ });
