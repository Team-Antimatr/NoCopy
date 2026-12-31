/**
 * Premium self-contained Executive HTML Report generator.
 * Styled to match NoCopy's dark-violet design system (#000000 / #0b0711 / #9d4edd),
 * zero external dependencies, interactive severity filtering, copy-fix buttons,
 * SVG 6-dimension chart, and clean print/PDF formatting.
 */

function esc(str) {
  return String(str == null ? "" : str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function ratingPercent(rating) {
  if (rating === "critical") return 100;
  if (rating === "high") return 74;
  if (rating === "moderate") return 46;
  return 18;
}

function ratingColor(rating) {
  if (rating === "critical") return "#f87171";
  if (rating === "high") return "#fbbf24";
  if (rating === "moderate") return "#60a5fa";
  return "#4ade80";
}

function badgeHtml(rating) {
  const cls =
    rating === "critical"
      ? "badge-critical"
      : rating === "high"
      ? "badge-high"
      : rating === "moderate"
      ? "badge-moderate"
      : "badge-low";
  return `<span class="badge ${cls}">${esc(rating.toUpperCase())}</span>`;
}

function effortBadgeClass(band) {
  if (band === "Automated < 1 hr extraction") return "effort-critical";
  if (band === "Scripted recon exposed") return "effort-high";
  if (band === "Partial surface exposed") return "effort-moderate";
  return "effort-low";
}

function renderDimensionSvg(dimensions) {
  const rowH = 44;
  const height = dimensions.length * rowH + 16;
  const rows = dimensions
    .map((dim, idx) => {
      const y = idx * rowH + 10;
      const pct = ratingPercent(dim.rating);
      const barW = Math.round((pct / 100) * 340);
      const color = ratingColor(dim.rating);
      return `
        <g transform="translate(0, ${y})">
          <text x="0" y="18" fill="#9d4edd" font-size="12" font-weight="700" font-family="ui-monospace, SFMono-Regular, monospace">${esc(dim.id)}</text>
          <text x="34" y="18" fill="#ffffff" font-size="13" font-weight="600">${esc(dim.name)}</text>
          <rect x="255" y="6" width="340" height="14" rx="7" fill="#1a1029" stroke="#2a1842" stroke-width="1"/>
          <rect x="255" y="6" width="${barW}" height="14" rx="7" fill="${color}"/>
          <text x="610" y="18" fill="${color}" font-size="11" font-weight="700" font-family="ui-monospace, SFMono-Regular, monospace">${esc(dim.rating.toUpperCase())}</text>
        </g>`;
    })
    .join("");

  return `<svg viewBox="0 0 690 ${height}" class="dim-svg" role="img" aria-label="6-Dimension IP Exposure Profile">${rows}</svg>`;
}

function renderComparisonSection(comp) {
  const reductionPct =
    comp.before.findings.length > 0
      ? Math.round((comp.resolvedCount / comp.before.findings.length) * 100)
      : 0;

  const rows = comp.before.dimensions
    .map((bDim, idx) => {
      const aDim = comp.after.dimensions[idx];
      const bCount = bDim.id === "D6" ? "advisory" : `${bDim.findingCount}`;
      const aCount = aDim.id === "D6" ? "advisory" : `${aDim.findingCount}`;
      return `
        <tr>
          <td><span class="mono-accent">${esc(bDim.id)}</span> ${esc(bDim.name)}</td>
          <td>${badgeHtml(bDim.rating)} <span class="muted">(${bCount})</span></td>
          <td class="arrow-cell">→</td>
          <td>${badgeHtml(aDim.rating)} <span class="muted">(${aCount})</span></td>
        </tr>`;
    })
    .join("");

  return `
    <section class="card comparison-card">
      <div class="section-head">
        <div>
          <p class="eyebrow">BEFORE VS. AFTER BENCHMARK</p>
          <h2>Hardening Posture Uplift</h2>
        </div>
        <div class="uplift-pill">
          <span class="effort-pill ${effortBadgeClass(comp.before.effortBand)}">${esc(comp.before.effortBand)}</span>
          <span class="uplift-arrow">→</span>
          <span class="effort-pill ${effortBadgeClass(comp.after.effortBand)}">${esc(comp.after.effortBand)}</span>
        </div>
      </div>
      <div class="delta-metrics">
        <div class="metric-tile">
          <span class="metric-label">Static &amp; API Leaks Eliminated</span>
          <span class="metric-val val-green">${comp.resolvedCount}/${comp.before.findings.length} (${reductionPct}%)</span>
        </div>
        <div class="metric-tile">
          <span class="metric-label">Before Findings</span>
          <span class="metric-val val-red">${comp.before.findings.length}</span>
        </div>
        <div class="metric-tile">
          <span class="metric-label">After Findings</span>
          <span class="metric-val val-white">${comp.after.findings.length}</span>
        </div>
        <div class="metric-tile">
          <span class="metric-label">Rule Classes Cleared</span>
          <span class="metric-val val-violet">${comp.resolvedRuleIds.length}</span>
        </div>
      </div>
      <div class="table-wrap">
        <table class="delta-table">
          <thead>
            <tr>
              <th>Dimension</th>
              <th>Before (${esc(comp.before.meta.projectName)})</th>
              <th></th>
              <th>After (${esc(comp.after.meta.projectName)})</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </section>`;
}

export function renderHtmlReport(result, comparison = null) {
  const active = comparison ? comparison.before : result;
  const titleProject = comparison
    ? `${comparison.before.meta.projectName} → ${comparison.after.meta.projectName}`
    : result.meta.projectName;
  const d6 = result.dimensions.find((d) => d.id === "D6");

  const findingCards = result.findings
    .map((f, idx) => {
      const fixBlock = f.fixExample
        ? `<div class="fix-code-wrap">
            <div class="fix-code-bar">
              <span>Recommended Implementation Pattern</span>
              <button type="button" class="copy-btn" data-copy-idx="${idx}">Copy Snippet</button>
            </div>
            <pre class="code-block" id="fix-code-${idx}">${esc(f.fixExample)}</pre>
          </div>`
        : "";

      return `
        <article class="finding-card" data-severity="${esc(f.severity)}" data-search="${esc(
        `${f.ruleId} ${f.dimension} ${f.title} ${f.file} ${f.vector}`.toLowerCase()
      )}">
          <div class="finding-top">
            <div class="finding-title-group">
              ${badgeHtml(f.severity)}
              <span class="rule-id">${esc(f.ruleId)}</span>
              <span class="dim-chip">${esc(f.dimension)}</span>
              <h3>${esc(f.title)}</h3>
            </div>
            <span class="vector-tag">${esc(f.vector)}</span>
          </div>
          <div class="finding-loc">
            <code>${esc(f.file)}:${f.line}</code>
          </div>
          ${f.snippet ? `<pre class="snippet-line">${esc(f.snippet)}</pre>` : ""}
          <p class="finding-summary">${esc(f.summary)}</p>
          <div class="remediation-box">
            <strong>Remediation:</strong> ${esc(f.remediation)}
          </div>
          ${fixBlock}
        </article>`;
    })
    .join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NoCopy IP Posture Audit — ${esc(titleProject)}</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #000000;
      --surface: #0b0711;
      --elevated: #140d1e;
      --border: #2a1842;
      --violet: #9d4edd;
      --violet-soft: #deb7ff;
      --violet-deep: #3c096c;
      --text: #ffffff;
      --muted: #b8accf;
      --red: #fca5a5;
      --red-bg: #3f1116;
      --amber: #fcd34d;
      --amber-bg: #3b2809;
      --blue: #93c5fd;
      --blue-bg: #172554;
      --green: #86efac;
      --green-bg: #103320;
      --sans: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }
    .page {
      max-width: 1120px;
      margin: 0 auto;
      padding: 36px 24px 64px;
      position: relative;
    }
    .glow {
      position: fixed;
      inset: -120px auto auto 50%;
      transform: translateX(-50%);
      width: min(920px, 95vw);
      height: 260px;
      background: radial-gradient(ellipse at center, rgba(157, 78, 221, 0.28) 0%, rgba(60, 9, 108, 0.14) 50%, transparent 75%);
      filter: blur(36px);
      pointer-events: none;
      z-index: 0;
    }
    .content { position: relative; z-index: 1; display: flex; flex-direction: column; gap: 24px; }
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 20px; letter-spacing: -0.4px; }
    .brand-mark {
      width: 12px; height: 12px; border-radius: 9999px;
      background: linear-gradient(135deg, var(--violet), #deb7ff);
      box-shadow: 0 0 14px rgba(157, 78, 221, 0.8);
    }
    .trust-pill {
      display: inline-flex; align-items: center; gap: 8px;
      padding: 6px 14px; border-radius: 9999px;
      background: var(--green-bg); border: 1px solid rgba(134, 239, 172, 0.3);
      color: var(--green); font-size: 12px; font-weight: 600; font-family: var(--mono);
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 20px;
      padding: 26px;
    }
    .hero-grid {
      display: grid;
      grid-template-columns: 1.5fr 1fr;
      gap: 24px;
      align-items: center;
    }
    .eyebrow {
      margin: 0 0 6px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.1em;
      color: var(--violet);
      font-family: var(--mono);
    }
    h1 { margin: 0 0 10px; font-size: clamp(24px, 3vw, 34px); letter-spacing: -0.5px; }
    h2 { margin: 0; font-size: 20px; letter-spacing: -0.3px; }
    h3 { margin: 0; font-size: 15px; font-weight: 600; }
    .meta-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 14px; }
    .meta-chip {
      padding: 4px 11px; border-radius: 9999px;
      background: var(--elevated); border: 1px solid var(--border);
      color: var(--muted); font-size: 12px; font-family: var(--mono);
    }
    .effort-box {
      background: var(--elevated);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 20px;
      text-align: center;
    }
    .effort-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); font-weight: 600; }
    .effort-pill {
      display: inline-block;
      margin: 10px 0 8px;
      padding: 8px 18px;
      border-radius: 9999px;
      font-size: 18px;
      font-weight: 700;
      font-family: var(--mono);
    }
    .effort-critical { background: var(--red-bg); color: var(--red); border: 1px solid rgba(252,165,165,0.3); }
    .effort-high { background: var(--amber-bg); color: var(--amber); border: 1px solid rgba(252,211,77,0.3); }
    .effort-moderate { background: var(--blue-bg); color: var(--blue); border: 1px solid rgba(147,197,253,0.3); }
    .effort-low { background: var(--green-bg); color: var(--green); border: 1px solid rgba(134,239,172,0.3); }
    .gate-note { font-size: 12px; color: var(--muted); margin: 0; }
    .delta-metrics {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin: 18px 0;
    }
    .metric-tile {
      background: var(--elevated);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 14px 16px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .metric-label { font-size: 12px; color: var(--muted); }
    .metric-val { font-size: 22px; font-weight: 700; font-family: var(--mono); }
    .val-red { color: var(--red); }
    .val-amber { color: var(--amber); }
    .val-blue { color: var(--blue); }
    .val-green { color: var(--green); }
    .val-violet { color: var(--violet-soft); }
    .val-white { color: var(--text); }
    .dim-svg { width: 100%; height: auto; display: block; margin-top: 16px; }
    .section-head {
      display: flex; align-items: center; justify-content: space-between;
      flex-wrap: wrap; gap: 14px; margin-bottom: 14px;
    }
    .uplift-pill { display: flex; align-items: center; gap: 10px; }
    .uplift-arrow { color: var(--violet); font-size: 20px; font-weight: 700; }
    .badge {
      display: inline-block; padding: 3px 9px; border-radius: 9999px;
      font-size: 11px; font-weight: 700; font-family: var(--mono);
    }
    .badge-critical { background: var(--red-bg); color: var(--red); }
    .badge-high { background: var(--amber-bg); color: var(--amber); }
    .badge-moderate { background: var(--blue-bg); color: var(--blue); }
    .badge-low { background: var(--green-bg); color: var(--green); }
    .table-wrap { overflow-x: auto; }
    .delta-table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
    .delta-table th, .delta-table td { padding: 11px 12px; border-bottom: 1px solid var(--border); text-align: left; }
    .delta-table th { color: var(--violet-soft); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }
    .arrow-cell { color: var(--violet); font-weight: 700; text-align: center; }
    .mono-accent { color: var(--violet); font-family: var(--mono); font-weight: 700; margin-right: 6px; }
    .muted { color: var(--muted); font-size: 12px; }
    .filter-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .filter-btn {
      padding: 6px 13px; border-radius: 9999px;
      border: 1px solid var(--border); background: var(--elevated);
      color: var(--muted); font-size: 12px; font-weight: 600; cursor: pointer;
    }
    .filter-btn.is-active {
      border-color: var(--violet); color: #ffffff;
      background: linear-gradient(90deg, var(--violet-deep), #7b2cbf);
    }
    .search-input {
      padding: 7px 13px; border-radius: 9999px;
      border: 1px solid var(--border); background: var(--bg);
      color: var(--text); font-size: 12.5px; min-width: 210px;
    }
    .findings-list { display: flex; flex-direction: column; gap: 14px; }
    .finding-card {
      background: var(--elevated);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .finding-top { display: flex; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; gap: 10px; }
    .finding-title-group { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
    .rule-id { font-family: var(--mono); font-size: 12px; color: var(--violet-soft); font-weight: 600; }
    .dim-chip {
      padding: 2px 7px; border-radius: 6px; background: #240046; color: var(--violet-soft);
      font-family: var(--mono); font-size: 11px; font-weight: 700;
    }
    .vector-tag { font-size: 11.5px; color: var(--muted); font-family: var(--mono); }
    .finding-loc code { font-family: var(--mono); font-size: 12px; color: #e2d4f8; }
    .snippet-line, .code-block {
      margin: 0; padding: 10px 12px; border-radius: 10px;
      background: var(--bg); border: 1px solid var(--border);
      font-family: var(--mono); font-size: 12px; color: #d8ccf0; overflow-x: auto;
    }
    .finding-summary { margin: 0; font-size: 13.5px; color: var(--muted); }
    .remediation-box {
      padding: 10px 12px; border-radius: 10px;
      background: rgba(16, 51, 32, 0.45); border: 1px solid rgba(134, 239, 172, 0.22);
      font-size: 13px; color: #dcfce7;
    }
    .fix-code-wrap { display: flex; flex-direction: column; gap: 6px; }
    .fix-code-bar {
      display: flex; align-items: center; justify-content: space-between;
      font-size: 11.5px; color: var(--muted); font-family: var(--mono);
    }
    .copy-btn {
      padding: 4px 10px; border-radius: 9999px;
      border: 1px solid var(--border); background: var(--surface);
      color: var(--violet-soft); font-size: 11px; cursor: pointer;
    }
    .copy-btn:hover { border-color: var(--violet); }
    .advisory-card {
      border-color: rgba(157, 78, 221, 0.45);
      background: linear-gradient(180deg, rgba(60, 9, 108, 0.22), var(--surface));
    }
    .footer {
      text-align: center; font-size: 12px; color: var(--muted);
      padding-top: 12px; border-top: 1px solid var(--border);
    }
    @media (max-width: 820px) {
      .hero-grid { grid-template-columns: 1fr; }
      .delta-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    @media print {
      body { background: #ffffff; color: #111111; }
      .glow, .filter-bar, .copy-btn { display: none !important; }
      .card, .finding-card, .effort-box, .metric-tile { border-color: #cccccc; background: #ffffff; color: #111111; }
      .snippet-line, .code-block { background: #f6f6f6; color: #111111; }
    }
  </style>
</head>
<body>
  <div class="glow" aria-hidden="true"></div>
  <div class="page">
    <div class="content">
      <header class="topbar">
        <div class="brand">
          <span class="brand-mark" aria-hidden="true"></span>
          <span>NoCopy</span>
          <span class="muted">Cloneability &amp; IP Posture Audit v${esc(result.version)}</span>
        </div>
        <span class="trust-pill">● 100% LOCAL · ZERO-SOURCE-RETENTION</span>
      </header>

      <section class="card hero-grid">
        <div>
          <p class="eyebrow">EXECUTIVE IP POSTURE REPORT</p>
          <h1>${esc(titleProject)}</h1>
          <p class="muted">Evaluated offline against automated AI reverse-engineering vectors (<code>morluto/rea</code>, <code>alextnetto/res</code>, logged-off API scraping, and DTSA/EU Trade Secrets readiness).</p>
          <div class="meta-row">
            ${active.meta.stack.map((s) => `<span class="meta-chip">${esc(s)}</span>`).join("")}
            <span class="meta-chip">${active.meta.filesScanned} files scanned</span>
            <span class="meta-chip">${active.meta.durationMs} ms</span>
            <span class="meta-chip">${esc(result.meta.scannedAt.slice(0, 19).replace("T", " "))} UTC</span>
          </div>
        </div>
        <div class="effort-box">
          <div class="effort-label">Automated Extraction Posture</div>
          <div class="effort-pill ${effortBadgeClass(result.effortBand)}">${esc(result.effortBand)}</div>
          <p class="gate-note">${
            result.p0GateTriggered
              ? "Critical static or logged-off API leak present"
              : "No critical static or logged-off API leaks detected"
          }</p>
        </div>
      </section>

      ${comparison ? renderComparisonSection(comparison) : ""}

      <section class="card">
        <div class="section-head">
          <div>
            <p class="eyebrow">6-DIMENSION EXPOSURE PROFILE</p>
            <h2>Target Posture Breakdown (${esc(result.meta.projectName)})</h2>
          </div>
        </div>
        <div class="delta-metrics">
          <div class="metric-tile"><span class="metric-label">Critical</span><span class="metric-val val-red">${result.counts.critical}</span></div>
          <div class="metric-tile"><span class="metric-label">High</span><span class="metric-val val-amber">${result.counts.high}</span></div>
          <div class="metric-tile"><span class="metric-label">Moderate</span><span class="metric-val val-blue">${result.counts.moderate}</span></div>
          <div class="metric-tile"><span class="metric-label">Low</span><span class="metric-val val-green">${result.counts.low}</span></div>
        </div>
        ${renderDimensionSvg(result.dimensions)}
      </section>

      <section class="card">
        <div class="section-head">
          <div>
            <p class="eyebrow">PRIORITIZED REMEDIATION</p>
            <h2>Findings (${result.findings.length})</h2>
          </div>
          <div class="filter-bar">
            <button type="button" class="filter-btn is-active" data-filter="all">All (${result.findings.length})</button>
            <button type="button" class="filter-btn" data-filter="critical">Critical (${result.counts.critical})</button>
            <button type="button" class="filter-btn" data-filter="high">High (${result.counts.high})</button>
            <button type="button" class="filter-btn" data-filter="moderate">Moderate (${result.counts.moderate})</button>
            <button type="button" class="filter-btn" data-filter="low">Low (${result.counts.low})</button>
            <input type="search" id="finding-search" class="search-input" placeholder="Filter by file, rule, vector..." aria-label="Filter findings" />
          </div>
        </div>
        <div class="findings-list" id="findings-list">
          ${
            findingCards ||
            `<div class="remediation-box"><strong>Clean Posture:</strong> Zero static IP exposure findings detected across D1–D5.</div>`
          }
        </div>
      </section>

      ${
        d6 && d6.advisory
          ? `<section class="card advisory-card">
              <p class="eyebrow">D6 · SCOPE BOUNDARY ADVISORY</p>
              <h2>What Static &amp; Runtime Hardening Cannot Stop (Client-Side &amp; Clean-Room Limits)</h2>
              <p style="margin:10px 0 0;color:#e2d4f8;font-size:14px;">${esc(d6.advisory)}</p>
            </section>`
          : ""
      }

      <footer class="footer">
        Generated locally by <strong>@nocopy/cli v${esc(result.version)}</strong> · Zero source code uploaded · Technical posture report (not formal legal advice).
      </footer>
    </div>
  </div>
  <script>
    (function () {
      var activeFilter = 'all';
      var searchInput = document.getElementById('finding-search');
      var cards = Array.prototype.slice.call(document.querySelectorAll('.finding-card'));
      var buttons = Array.prototype.slice.call(document.querySelectorAll('.filter-btn'));

      function applyFilters() {
        var q = (searchInput ? searchInput.value : '').trim().toLowerCase();
        cards.forEach(function (card) {
          var sev = card.getAttribute('data-severity');
          var hay = card.getAttribute('data-search') || '';
          var matchSev = activeFilter === 'all' || sev === activeFilter;
          var matchQ = !q || hay.indexOf(q) !== -1;
          card.style.display = matchSev && matchQ ? '' : 'none';
        });
      }

      buttons.forEach(function (btn) {
        btn.addEventListener('click', function () {
          activeFilter = btn.getAttribute('data-filter') || 'all';
          buttons.forEach(function (b) { b.classList.toggle('is-active', b === btn); });
          applyFilters();
        });
      });

      if (searchInput) searchInput.addEventListener('input', applyFilters);

      document.addEventListener('click', function (e) {
        var btn = e.target && e.target.closest ? e.target.closest('.copy-btn') : null;
        if (!btn) return;
        var idx = btn.getAttribute('data-copy-idx');
        var pre = document.getElementById('fix-code-' + idx);
        if (!pre || !navigator.clipboard) return;
        navigator.clipboard.writeText(pre.textContent || '').then(function () {
          btn.textContent = 'Copied';
          setTimeout(function () { btn.textContent = 'Copy Snippet'; }, 1400);
        });
      });
    })();
  </script>
</body>
</html>`;
}
