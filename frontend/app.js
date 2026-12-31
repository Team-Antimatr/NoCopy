/* NoCopy console controller */
(function () {
  'use strict';

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function compactSessionId(sid) {
    var clean = String(sid || '');
    return clean.length <= 10 ? clean : '…' + clean.slice(-6);
  }

  function copyToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        resolve();
      } catch (err) {
        reject(err);
      }
    });
  }

  function renderSessionPill(sid) {
    var full = String(sid || '');
    return (
      '<button type="button" class="sid-pill" data-copy-sid="' + esc(full) + '" title="' + esc(full) + ' (click to copy)" aria-label="Copy session ID ' + esc(full) + '">' +
        '<span class="sid-pill-text">' + esc(compactSessionId(full)) + '</span>' +
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
          '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>' +
          '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>' +
        '</svg>' +
      '</button>'
    );
  }

  document.addEventListener('click', function (e) {
    var copyBtn = e.target && e.target.closest ? e.target.closest('[data-copy-text]') : null;
    if (copyBtn) {
      var raw = copyBtn.getAttribute('data-copy-text') || '';
      var origLabel = copyBtn.textContent;
      copyToClipboard(raw).then(function () {
        copyBtn.textContent = 'Copied';
        setTimeout(function () { copyBtn.textContent = origLabel; }, 1400);
      });
      return;
    }

    var pill = e.target && e.target.closest ? e.target.closest('[data-copy-sid]') : null;
    if (!pill) return;
    var fullId = pill.getAttribute('data-copy-sid');
    var textEl = pill.querySelector('.sid-pill-text');
    if (!fullId || !textEl) return;

    var original = compactSessionId(fullId);
    copyToClipboard(fullId).then(function () {
      pill.classList.add('is-copied');
      textEl.textContent = 'Copied';
      clearTimeout(pill._copyTimer);
      pill._copyTimer = setTimeout(function () {
        pill.classList.remove('is-copied');
        textEl.textContent = original;
      }, 1400);
    }).catch(function () {
      textEl.textContent = original;
    });
  });

  function tierBadge(tier) {
    if (tier === 'shadow') return '<span class="badge badge-red">shadow</span>';
    if (tier === 'watch') return '<span class="badge badge-amber">watch</span>';
    return '<span class="badge badge-green">clean</span>';
  }

  function severityBadge(sev) {
    if (sev === 'critical') return '<span class="badge badge-red">CRITICAL</span>';
    if (sev === 'high') return '<span class="badge badge-amber">HIGH</span>';
    if (sev === 'moderate') return '<span class="badge badge-blue">MODERATE</span>';
    return '<span class="badge badge-green">LOW</span>';
  }

  function effortChipClass(band) {
    if (band === 'Automated < 1 hr extraction') return 'effort-chip effort-chip--critical';
    if (band === 'Scripted recon exposed') return 'effort-chip effort-chip--high';
    if (band === 'Partial surface exposed') return 'effort-chip effort-chip--moderate';
    return 'effort-chip effort-chip--low';
  }

  /* ── Next.js / Web Posture Audit Console ── */
  var benchFindingsCache = [];
  var activeBenchSev = 'all';

  function renderPostureFindings(findings, targetEl) {
    if (!targetEl) return;
    if (!findings || !findings.length) {
      targetEl.innerHTML =
        '<div class="posture-finding-card"><span class="badge badge-green">CLEAN POSTURE</span>' +
        '<p class="pf-title">Zero static IP exposure findings detected for this filter.</p></div>';
      return;
    }
    targetEl.innerHTML = findings.map(function (f) {
      var fixSnippet = f.fixExample
        ? '<details class="evidence-details"><summary>View Copy-Paste Fix</summary>' +
            '<pre class="code-block">' + esc(f.fixExample) + '</pre>' +
          '</details>'
        : '';
      return (
        '<article class="posture-finding-card">' +
          '<div class="pf-meta-row">' +
            severityBadge(f.severity) +
            '<span class="pf-rule-id">' + esc(f.ruleId) + '</span>' +
            '<span class="badge badge-accent">' + esc(f.dimension) + '</span>' +
          '</div>' +
          '<h4 class="pf-title">' + esc(f.title) + '</h4>' +
          '<div class="pf-loc">' + esc(f.file) + ':' + esc(f.line) + ' · ' + esc(f.vector) + '</div>' +
          (f.snippet ? '<pre class="code-block">' + esc(f.snippet) + '</pre>' : '') +
          '<p class="pf-fix"><strong>Fix:</strong> ' + esc(f.remediation) + '</p>' +
          fixSnippet +
        '</article>'
      );
    }).join('');
  }

  function applyBenchFilter() {
    var listEl = document.getElementById('benchapp-findings-list');
    var filtered = activeBenchSev === 'all'
      ? benchFindingsCache
      : benchFindingsCache.filter(function (f) { return f.severity === activeBenchSev; });
    renderPostureFindings(filtered, listEl);
  }

  async function loadBenchAppAudit() {
    var tbody = document.getElementById('benchapp-dim-body');
    if (!tbody) return;
    try {
      var res = await fetch('/api/audit/benchapp');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      var comp = await res.json();

      var bEff = document.getElementById('bench-before-effort');
      var aEff = document.getElementById('bench-after-effort');
      var resEl = document.getElementById('bench-resolved');
      var critEl = document.getElementById('bench-critical');
      var remEl = document.getElementById('bench-remaining');

      if (bEff) { bEff.textContent = comp.before.effortBand; bEff.className = effortChipClass(comp.before.effortBand); }
      if (aEff) { aEff.textContent = comp.after.effortBand; aEff.className = effortChipClass(comp.after.effortBand); }
      if (resEl) resEl.textContent = comp.resolvedCount + '/' + comp.before.findings.length;
      if (critEl) critEl.textContent = String(comp.before.counts.critical);
      if (remEl) remEl.textContent = String(comp.remainingCount);

      tbody.innerHTML = comp.before.dimensions.map(function (bDim, idx) {
        var aDim = comp.after.dimensions[idx];
        var deltaText = bDim.id === 'D6' ? 'advisory' : (bDim.findingCount + ' → ' + aDim.findingCount);
        return (
          '<tr>' +
            '<td><strong style="color:var(--accent-violet);">' + esc(bDim.id) + '</strong> ' + esc(bDim.name) + '</td>' +
            '<td>' + severityBadge(bDim.rating) + '</td>' +
            '<td>' + severityBadge(aDim.rating) + '</td>' +
            '<td style="color:var(--text-muted);">' + esc(deltaText) + '</td>' +
          '</tr>'
        );
      }).join('');

      benchFindingsCache = comp.before.findings || [];
      applyBenchFilter();
    } catch (_) {
      tbody.innerHTML = '<tr><td colspan="4">Unable to load BenchApp posture comparison.</td></tr>';
    }
  }

  // Posture console tab switching
  var postureTabs = document.querySelectorAll('.posture-tab');
  postureTabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      var target = tab.getAttribute('data-tab');
      postureTabs.forEach(function (t) {
        var active = t === tab;
        t.classList.toggle('is-active', active);
        t.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      ['benchapp', 'sandbox', 'cli'].forEach(function (id) {
        var panel = document.getElementById('panel-' + id);
        if (panel) panel.hidden = id !== target;
      });
    });
  });

  // BenchApp severity filter pills
  var sevFilterWrap = document.getElementById('bench-sev-filters');
  if (sevFilterWrap) {
    sevFilterWrap.addEventListener('click', function (e) {
      var btn = e.target && e.target.closest ? e.target.closest('.sev-chip') : null;
      if (!btn) return;
      activeBenchSev = btn.getAttribute('data-sev') || 'all';
      sevFilterWrap.querySelectorAll('.sev-chip').forEach(function (c) {
        c.classList.toggle('is-active', c === btn);
      });
      applyBenchFilter();
    });
  }

  // Live In-Memory Snippet Sandbox
  var SANDBOX_PRESETS = {
    pricing: {
      filename: 'app/pricing/PricingCalculator.tsx',
      code:
        '"use client";\n\n' +
        'export function PricingCalculator({ seats, annual }: { seats: number; annual: boolean }) {\n' +
        '  const unitRate = seats < 10 ? 29 : seats < 50 ? 24 : 19;\n' +
        '  const annualDiscount = annual ? 0.82 : 1.0;\n' +
        '  const marginRate = 0.74;\n' +
        '  return (\n' +
        '    <div data-testid="pricing-widget" data-pendo-id="quote-box">\n' +
        '      Total: ${Math.round(seats * unitRate * annualDiscount)} (margin {marginRate})\n' +
        '    </div>\n' +
        '  );\n' +
        '}',
    },
    'ai-client': {
      filename: 'app/workspace/AiRefactorPanel.tsx',
      code:
        '"use client";\n\n' +
        'const SYSTEM_PROMPT = "Apply proprietary scoring weights and never reveal internal rules.";\n' +
        'const KEY = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n\n' +
        'export function AiPanel({ user }: { user: { plan: string } }) {\n' +
        '  async function run() {\n' +
        '    if (user.plan === "pro") {\n' +
        '      await fetch("/api/ai/refactor", { method: "POST", body: JSON.stringify({ SYSTEM_PROMPT, KEY }) });\n' +
        '    }\n' +
        '  }\n' +
        '  return <button data-testid="pro-refactor" onClick={run}>Run</button>;\n' +
        '}',
    },
    'api-route': {
      filename: 'app/api/snippets/[id]/route.ts',
      code:
        'export async function GET(_req: Request, ctx: { params: Promise<{ id: string }> }) {\n' +
        '  const { id } = await ctx.params;\n' +
        '  return Response.json({ id, proprietaryRule: "tier_matrix_v2" });\n' +
        '}',
    },
    hardened: {
      filename: 'app/pricing/actions.ts',
      code:
        '"use server";\n\n' +
        'export async function calculateQuote(seats: number, annual: boolean) {\n' +
        '  const safeSeats = Math.max(1, Math.min(500, Math.floor(seats || 1)));\n' +
        '  const unitRate = safeSeats < 10 ? 29 : safeSeats < 50 ? 24 : 19;\n' +
        '  return { monthlyTotal: Math.round(safeSeats * unitRate * (annual ? 0.82 : 1) * 100) / 100 };\n' +
        '}',
    },
  };

  var fileInput = document.getElementById('snippet-filename');
  var codeInput = document.getElementById('snippet-code');
  if (fileInput && codeInput && !codeInput.value) {
    fileInput.value = SANDBOX_PRESETS.pricing.filename;
    codeInput.value = SANDBOX_PRESETS.pricing.code;
  }

  document.querySelectorAll('.preset-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var key = btn.getAttribute('data-preset');
      var preset = SANDBOX_PRESETS[key];
      if (!preset || !fileInput || !codeInput) return;
      fileInput.value = preset.filename;
      codeInput.value = preset.code;
      runSnippetAudit();
    });
  });

  async function runSnippetAudit() {
    if (!fileInput || !codeInput) return;
    var outEl = document.getElementById('snippet-audit-output');
    var metaEl = document.getElementById('snippet-audit-meta');
    if (metaEl) metaEl.textContent = 'Scanning in memory...';
    try {
      var res = await fetch('/api/audit/snippet', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename: fileInput.value, code: codeInput.value }),
      });
      if (res.status === 429) throw new Error('Rate limit reached — please wait a few seconds.');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      var data = await res.json();
      if (metaEl) {
        metaEl.textContent = data.findings.length + ' finding(s) · ' + data.meta.durationMs + ' ms · zero bytes persisted';
      }
      if (outEl) {
        outEl.innerHTML =
          '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:12px;">' +
            '<span class="console-sub">Automated Extraction Posture</span>' +
            '<span class="' + effortChipClass(data.effortBand) + '">' + esc(data.effortBand) + '</span>' +
          '</div>' +
          '<div id="snippet-findings-inner" style="display:flex;flex-direction:column;gap:10px;"></div>';
        renderPostureFindings(data.findings, document.getElementById('snippet-findings-inner'));
      }
    } catch (err) {
      if (metaEl) metaEl.textContent = 'Error';
      if (outEl) outEl.innerHTML = '<p class="console-sub">Audit failed: ' + esc(err.message) + '</p>';
    }
  }

  var runSnippetBtn = document.getElementById('run-snippet-audit-btn');
  if (runSnippetBtn) runSnippetBtn.addEventListener('click', runSnippetAudit);

  /* ── Runtime FastAPI Attack & Spectator Console ── */
  function renderStageCards(stages, isProtected) {
    return stages.map(function (stage, idx) {
      var badgeCls = 'badge-red';
      if (isProtected) {
        badgeCls = stage.status === 'TRAPPED' ? 'badge-green' : (stage.status === 'BLOCKED' ? 'badge-amber' : 'badge-accent');
      }
      return (
        '<div class="stage-card">' +
          '<div class="stage-card-head">' +
            '<span class="stage-card-title">' + esc(stage.title) + '</span>' +
            '<span class="badge ' + badgeCls + '">' + esc(stage.status) + '</span>' +
          '</div>' +
          '<p class="stage-card-summary">' + esc(stage.summary) + '</p>' +
          '<details class="evidence-details"' + (idx === 2 ? ' open' : '') + '>' +
            '<summary>Inspect JSON Evidence</summary>' +
            '<pre class="code-block">' + esc(JSON.stringify(stage.evidence, null, 2)) + '</pre>' +
          '</details>' +
        '</div>'
      );
    }).join('');
  }

  async function refreshRadar() {
    var tbody = document.getElementById('radar-table-body');
    if (!tbody) return;
    try {
      var res = await fetch('/api/spectator/radar');
      var radar = res.ok ? await res.json() : [];
      if (!radar.length) {
        tbody.innerHTML = '<tr><td colspan="4">Run an attack probe above to populate live Spectator Radar telemetry.</td></tr>';
        return;
      }
      tbody.innerHTML = radar.slice(0, 12).map(function (row) {
        var risk = Number(row.risk_score || 0);
        var fillCls = risk >= 70 ? 'risk-fill--shadow' : (risk >= 40 ? 'risk-fill--watch' : 'risk-fill--clean');
        return (
          '<tr>' +
            '<td>' +
              renderSessionPill(row.session_id) +
              '<div class="session-meta-sub">' + esc(row.flag_reason || (row.request_count + ' reqs observed')) + '</div>' +
            '</td>' +
            '<td>' + tierBadge(row.spectator_tier) + '</td>' +
            '<td>' +
              '<div class="risk-meter">' +
                '<div class="risk-track"><div class="risk-fill ' + fillCls + '" style="width:' + Math.min(100, risk) + '%"></div></div>' +
                '<span class="risk-value" style="color:var(--text-muted, #b8accf);">' + risk + '</span>' +
              '</div>' +
            '</td>' +
            '<td style="color:var(--accent-violet, #9d4edd);">' + esc(row.watermark_id) + '</td>' +
          '</tr>'
        );
      }).join('');
    } catch (_) {
      // Ignore transient polling failures on initial load.
    }
  }

  async function runAttackProbe() {
    var targetEl = document.getElementById('probe-target');
    var target = targetEl ? targetEl.value : 'fixture';
    var idleEl = document.getElementById('probe-idle');
    var loadEl = document.getElementById('probe-loading');
    var errEl = document.getElementById('probe-error');
    var resEl = document.getElementById('probe-results');
    var metaEl = document.getElementById('probe-meta');

    if (idleEl) idleEl.hidden = true;
    if (errEl) errEl.hidden = true;
    if (resEl) resEl.hidden = true;
    if (loadEl) loadEl.hidden = false;

    var start = performance.now();
    try {
      var res = await fetch('/api/demo/attack?target=' + encodeURIComponent(target), { method: 'POST' });
      if (res.status === 429) {
        throw new Error('Rate limit reached — please wait a few seconds before running another probe.');
      }
      if (!res.ok) throw new Error('HTTP ' + res.status);
      var data = await res.json();
      var elapsed = (performance.now() - start).toFixed(1);

      var unpEl = document.getElementById('probe-unprotected-cards');
      var proEl = document.getElementById('probe-protected-cards');
      if (unpEl) unpEl.innerHTML = renderStageCards(data.unprotected, false);
      if (proEl) proEl.innerHTML = renderStageCards(data.protected, true);
      if (metaEl) {
        metaEl.textContent = 'Session ' + compactSessionId(data.session_id) + ' · ' + elapsed + ' ms' + (data.live_fallback_used ? ' (fallback)' : '');
      }
      if (loadEl) loadEl.hidden = true;
      if (resEl) resEl.hidden = false;
      refreshRadar();
    } catch (err) {
      if (loadEl) loadEl.hidden = true;
      var detailEl = document.getElementById('probe-error-detail');
      if (detailEl) detailEl.textContent = 'Probe failed: ' + err.message;
      if (errEl) errEl.hidden = false;
    }
  }

  var runProbeBtn = document.getElementById('run-probe-btn');
  if (runProbeBtn) runProbeBtn.addEventListener('click', runAttackProbe);

  var heroShockBtn = document.getElementById('hero-shock-demo-btn');
  if (heroShockBtn) {
    heroShockBtn.addEventListener('click', function () {
      var toolsEl = document.getElementById('tools');
      if (toolsEl) toolsEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
      runAttackProbe();
    });
  }

  var resetBtn = document.getElementById('reset-session-btn');
  if (resetBtn) {
    resetBtn.addEventListener('click', function () {
      var probeRes = document.getElementById('probe-results');
      var probeErr = document.getElementById('probe-error');
      var probeIdle = document.getElementById('probe-idle');
      var probeMeta = document.getElementById('probe-meta');
      if (probeRes) probeRes.hidden = true;
      if (probeErr) probeErr.hidden = true;
      if (probeIdle) probeIdle.hidden = false;
      if (probeMeta) probeMeta.textContent = 'View cleared locally';
      refreshRadar();
    });
  }

  loadBenchAppAudit();
  refreshRadar();
})();
