/* NoCopy — Vanilla JS Console Controller (Zero-Build) */
(function () {
  'use strict';

  var lastFlaggedDecoyJson = null;

  var DIAGRAM_DETAILS = {
    '1': {
      ghostdom: {
        tag: 'GhostDOM · Plane A',
        copy: 'Strips data-testid, data-cy, data-qa, data-pendo-id, and Sentry attributes while preserving aria-* accessibility, then injects a continuous guard (window.__re setter trap, MutationObserver for #__re-out dumps, prototype/CDP checks, and zero-trajectory click telemetry).'
      },
      polymorphic: {
        tag: 'Polymorphic API · Plane B',
        copy: 'Renames JSON keys via session-bound HMAC-SHA256 and encodes values with a per-session XOR cipher—with zero X-Shield-Decode-Map response header leakage. Browser apps receive a single-use compiled JS decoder closure.'
      },
      sdui: {
        tag: 'SDUI & Server Actions · Plane B',
        copy: 'Keeps pricing math, entitlements, and Pro workflows completely off client JS bundles—evaluating HMAC-signed X-Entitlement-Token headers and session-bound SDUI action tokens strictly on the server.'
      },
      spectator: {
        tag: 'Hidden Spectator · Composite Risk',
        copy: 'Binds risk to composite keys (IP subnet + TLS/JA3/UA + account ID) so cookie rotation cannot reset risk_score to 0. Detects sequential ID enumeration, JS bundle sweeps, and tamper beacons before flipping silently to 200 OK watermarked decoys.'
      }
    },
    '2': {
      client: {
        tag: 'Ingress · Client / Bot',
        copy: 'Browsers, mobile apps, and automated REA/RES agents hit standard routes. Legitimate users receive full upstream status codes, auth headers, and zero CAPTCHA friction.'
      },
      proxy: {
        tag: 'Universal Proxy · /proxy/target',
        copy: 'Session-scoped reverse proxy (admin-token gated for global defaults) with DNS-resolved SSRF checks at register & fetch time, HTML/CSS root-relative asset rewriting, Authorization/Cookie forwarding, and silent .map quarantine.'
      },
      middleware: {
        tag: 'FastAPI Middleware · Contract-Safe',
        copy: 'Drop-in NoCopyShieldMiddleware defaults to api_mode="compatible" (zero breakage for unmodified frontends) with optional api_mode="polymorphic" using OpenAPI key discovery and single-use compiled decoders.'
      },
      origin: {
        tag: 'Upstream Origin · Protected',
        copy: 'Internal origins, source maps, pricing formulas, and Pro workflows remain isolated server-side; shadow-flagged agents receive 200 OK watermarked decoys and stub JS bundles.'
      }
    }
  };

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function compactSessionId(sid) {
    var clean = String(sid || '');
    if (clean.length <= 10) return clean;
    return '…' + clean.slice(-6);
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

  function renderSessionPillHtml(sid) {
    var full = String(sid || '');
    var shortLabel = compactSessionId(full);
    return (
      '<button type="button" class="sid-pill" data-copy-sid="' + esc(full) + '" title="' + esc(full) + ' (click to copy)" aria-label="Copy session ID ' + esc(full) + '">' +
        '<span class="sid-pill-text">' + esc(shortLabel) + '</span>' +
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
          '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>' +
          '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>' +
        '</svg>' +
      '</button>'
    );
  }

  // Global delegated handler for copyable session ID pills
  document.addEventListener('click', function (e) {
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

  // 1. Live Gateway Health Check (fixed-width pill -> zero layout shift)
  async function checkHealth() {
    var dot = document.getElementById('gateway-health-dot');
    var txt = document.getElementById('gateway-health-text');
    if (!dot || !txt) return;
    try {
      var res = await fetch('/health');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      var data = await res.json();
      dot.className = 'health-dot is-online';
      txt.textContent = 'Gateway Online v' + (data.version || '0.3.0');
    } catch (err) {
      dot.className = 'health-dot is-offline';
      txt.textContent = 'Gateway Offline';
    }
  }

  // 2. Interactive Architecture Diagram Node Inspector
  function selectDiagramNode(diagramId, nodeKey) {
    var group = DIAGRAM_DETAILS[diagramId];
    if (!group || !group[nodeKey]) return;

    document.querySelectorAll('[data-diagram="' + diagramId + '"]').forEach(function (btn) {
      var active = btn.getAttribute('data-node') === nodeKey;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    var tagEl = document.getElementById('d' + diagramId + '-inspector-tag');
    var copyEl = document.getElementById('d' + diagramId + '-inspector-copy');
    if (tagEl) tagEl.textContent = group[nodeKey].tag;
    if (copyEl) copyEl.textContent = group[nodeKey].copy;
  }

  document.querySelectorAll('[data-diagram][data-node]').forEach(function (btn) {
    var dId = btn.getAttribute('data-diagram');
    var nKey = btn.getAttribute('data-node');
    btn.addEventListener('click', function () {
      selectDiagramNode(dId, nKey);
    });
    btn.addEventListener('mouseenter', function () {
      selectDiagramNode(dId, nKey);
    });
    btn.addEventListener('focus', function () {
      selectDiagramNode(dId, nKey);
    });
  });

  // 3. Sticky Scrollspy Navigation & Mobile Drawer
  function setActiveNav(sectionId) {
    document.querySelectorAll('[data-nav-link]').forEach(function (link) {
      var active = link.getAttribute('data-nav-link') === sectionId;
      if (active) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    });
  }

  document.querySelectorAll('[data-nav-link]').forEach(function (link) {
    link.addEventListener('click', function () {
      setActiveNav(link.getAttribute('data-nav-link'));
    });
  });

  var mobileBtn = document.getElementById('mobile-menu-btn');
  var mobileDrawer = document.getElementById('mobile-nav-drawer');
  if (mobileBtn && mobileDrawer) {
    mobileBtn.addEventListener('click', function () {
      var nextHidden = !mobileDrawer.hidden;
      mobileDrawer.hidden = nextHidden;
      mobileBtn.setAttribute('aria-expanded', nextHidden ? 'false' : 'true');
    });
    mobileDrawer.querySelectorAll('.mobile-nav-item').forEach(function (item) {
      item.addEventListener('click', function () {
        mobileDrawer.hidden = true;
        mobileBtn.setAttribute('aria-expanded', 'false');
      });
    });
  }

  if ('IntersectionObserver' in window) {
    var spyIds = ['overview', 'about', 'console', 'radar', 'results'];
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting && entry.target.id) {
          setActiveNav(entry.target.id);
        }
      });
    }, { rootMargin: '-25% 0px -60% 0px', threshold: 0.01 });
    spyIds.forEach(function (id) {
      var el = document.getElementById(id);
      if (el) observer.observe(el);
    });
  }

  // 4. Console Tab Switcher
  var tabNames = ['probe', 'poly', 'proxy', 'watermark'];
  function activateTab(tabName) {
    tabNames.forEach(function (name) {
      var panel = document.getElementById('tab-panel-' + name);
      var btn = document.querySelector('[data-console-tab="' + name + '"]');
      var active = name === tabName;
      if (panel) panel.hidden = !active;
      if (btn) btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
  }

  document.querySelectorAll('[data-console-tab]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      activateTab(btn.getAttribute('data-console-tab'));
    });
  });

  // 5. Live Spectator Radar & Defense Trace Log
  function tierBadgeHtml(tier) {
    if (tier === 'shadow') return '<span class="badge badge-red">shadow</span>';
    if (tier === 'watch') return '<span class="badge badge-amber">watch</span>';
    return '<span class="badge badge-green">clean</span>';
  }

  function actionBadgeHtml(action) {
    var cls = 'badge-neutral';
    if (action === 'TRAP_TRIGGERED' || action === 'CLIENT_TAMPER_DETECTED') cls = 'badge-red';
    else if (action === 'DECOY_SERVED' || action === 'ARTIFACT_QUARANTINED') cls = 'badge-accent';
    else if (action === 'SPECTATOR_WATCH') cls = 'badge-amber';
    else if (action === 'POLY_MUTATE' || action === 'PASS') cls = 'badge-green';
    return '<span class="badge ' + cls + '">' + esc(action) + '</span>';
  }

  async function refreshRadarAndLogs() {
    try {
      var responses = await Promise.all([
        fetch('/api/spectator/radar'),
        fetch('/api/logs?limit=25')
      ]);
      var radar = responses[0].ok ? await responses[0].json() : [];
      var logs = responses[1].ok ? await responses[1].json() : [];

      var countEl = document.getElementById('radar-count-badge');
      if (countEl) countEl.textContent = radar.length + (radar.length === 1 ? ' session' : ' sessions');

      var tbody = document.getElementById('radar-table-body');
      if (tbody) {
        if (!radar.length) {
          tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No sessions recorded yet. Run an Attack Probe or Tamper Simulation above.</td></tr>';
        } else {
          tbody.innerHTML = radar.slice(0, 12).map(function (row) {
            var risk = Number(row.risk_score || 0);
            var fillCls = risk >= 70 ? 'risk-fill--shadow' : (risk >= 40 ? 'risk-fill--watch' : 'risk-fill--clean');
            return (
              '<tr>' +
                '<td>' +
                  renderSessionPillHtml(row.session_id) +
                  '<div class="session-meta-sub">' + esc(row.flag_reason || (row.request_count + ' reqs observed')) + '</div>' +
                '</td>' +
                '<td>' + tierBadgeHtml(row.spectator_tier) + '</td>' +
                '<td>' +
                  '<div class="risk-meter">' +
                    '<div class="risk-track"><div class="risk-fill ' + fillCls + '" style="width:' + Math.min(100, risk) + '%"></div></div>' +
                    '<span class="mono" style="font-size:11.5px; color:var(--text-muted, #b8accf);">' + risk + '</span>' +
                  '</div>' +
                '</td>' +
                '<td class="mono" style="font-size:11.5px; color:var(--accent-violet, #9d4edd);">' + esc(row.watermark_id) + '</td>' +
              '</tr>'
            );
          }).join('');
        }
      }

      var logsCountEl = document.getElementById('logs-count-badge');
      if (logsCountEl) logsCountEl.textContent = logs.length + ' recent events';

      var feed = document.getElementById('trace-logs-feed');
      if (feed) {
        if (!logs.length) {
          feed.innerHTML = '<div class="empty-cell">No trace events recorded yet.</div>';
        } else {
          feed.innerHTML = logs.map(function (entry) {
            return (
              '<div class="trace-row">' +
                '<div class="trace-row-top">' +
                  '<div class="trace-row-left">' +
                    actionBadgeHtml(entry.action) +
                    '<span class="trace-plane">' + esc(entry.plane) + '</span>' +
                  '</div>' +
                  renderSessionPillHtml(entry.session_id) +
                '</div>' +
                '<div class="trace-path" title="' + esc(entry.path) + '">' + esc(entry.path) + '</div>' +
              '</div>'
            );
          }).join('');
        }
      }
    } catch (err) {
      // Non-fatal background refresh
    }
  }

  // 6. Tab 1: Live 3-Stage Attack Probe
  function renderStageCards(stages, isProtected) {
    return stages.map(function (s, idx) {
      var badgeCls = 'badge-red';
      if (isProtected) {
        badgeCls = s.status === 'TRAPPED' ? 'badge-green' : (s.status === 'BLOCKED' ? 'badge-amber' : 'badge-accent');
      }
      return (
        '<div class="stage-card">' +
          '<div class="stage-card-head">' +
            '<span class="stage-card-title">' + esc(s.title) + '</span>' +
            '<span class="badge ' + badgeCls + '">' + esc(s.status) + '</span>' +
          '</div>' +
          '<p class="stage-card-summary">' + esc(s.summary) + '</p>' +
          '<details class="evidence-details"' + (idx === 2 ? ' open' : '') + '>' +
            '<summary>Inspect JSON Evidence</summary>' +
            '<pre class="code-block">' + esc(JSON.stringify(s.evidence, null, 2)) + '</pre>' +
          '</details>' +
        '</div>'
      );
    }).join('');
  }

  async function executeLiveProbe() {
    var targetSelect = document.getElementById('probe-target');
    var target = targetSelect ? targetSelect.value : 'fixture';
    var idleEl = document.getElementById('probe-idle');
    var loadEl = document.getElementById('probe-loading');
    var errEl = document.getElementById('probe-error');
    var resEl = document.getElementById('probe-results');
    var metaEl = document.getElementById('probe-meta');

    activateTab('probe');
    idleEl.hidden = true;
    errEl.hidden = true;
    resEl.hidden = true;
    loadEl.hidden = false;

    var start = performance.now();
    try {
      var res = await fetch('/api/demo/attack?target=' + encodeURIComponent(target), { method: 'POST' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      var data = await res.json();
      var elapsed = (performance.now() - start).toFixed(1);

      document.getElementById('probe-unprotected-cards').innerHTML = renderStageCards(data.unprotected, false);
      document.getElementById('probe-protected-cards').innerHTML = renderStageCards(data.protected, true);
      if (data.protected && data.protected[2] && data.protected[2].evidence) {
        lastFlaggedDecoyJson = JSON.stringify(data.protected[2].evidence, null, 2);
      }

      metaEl.textContent = 'Session ' + compactSessionId(data.session_id) + ' · ' + elapsed + ' ms' + (data.live_fallback_used ? ' (fallback)' : '');
      loadEl.hidden = true;
      resEl.hidden = false;
      refreshRadarAndLogs();
    } catch (err) {
      loadEl.hidden = true;
      document.getElementById('probe-error-detail').textContent = 'Probe failed: ' + err.message;
      errEl.hidden = false;
    }
  }

  var runProbeBtn = document.getElementById('run-probe-btn');
  if (runProbeBtn) runProbeBtn.addEventListener('click', executeLiveProbe);

  var heroProbeBtn = document.getElementById('hero-run-probe-btn');
  if (heroProbeBtn) {
    heroProbeBtn.addEventListener('click', function () {
      var consoleEl = document.getElementById('console');
      if (consoleEl) consoleEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
      executeLiveProbe();
    });
  }

  // 7. Tab 2: Polymorphic Diff & Decoder
  var runPolyBtn = document.getElementById('run-poly-btn');
  if (runPolyBtn) {
    runPolyBtn.addEventListener('click', async function () {
      var out = document.getElementById('poly-output');
      out.innerHTML = '<div class="state-box" style="grid-column:1 / -1;"><span class="meta-caption" style="color:var(--accent-soft);">Fetching two independent sessions…</span></div>';
      try {
        var res = await fetch('/api/demo/polymorphic-compare');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        var data = await res.json();
        var hdrBadge = data.decode_map_header_leaked ? '<span class="badge badge-red">Header Exposed</span>' : '<span class="badge badge-green">No Wire Decode Map</span>';
        out.innerHTML =
          '<div class="sub-panel">' +
            '<div class="sub-panel-head"><span class="sub-panel-title">Session A (Scrambled + XOR)</span>' + renderSessionPillHtml(data.session_a.session_id) + '</div>' +
            '<pre class="code-block code-block--tall">' + esc(JSON.stringify(data.session_a.payload, null, 2)) + '</pre>' +
          '</div>' +
          '<div class="sub-panel">' +
            '<div class="sub-panel-head"><span class="sub-panel-title">Session B (Disjoint Keys)</span>' + renderSessionPillHtml(data.session_b.session_id) + '</div>' +
            '<pre class="code-block code-block--tall">' + esc(JSON.stringify(data.session_b.payload, null, 2)) + '</pre>' +
          '</div>' +
          '<div class="sub-panel sub-panel--success">' +
            '<div class="sub-panel-head"><span class="sub-panel-title">Server / Compiled Decode</span>' + hdrBadge + '</div>' +
            '<pre class="code-block code-block--tall">' + esc(JSON.stringify(data.decoded_session_a, null, 2)) + '</pre>' +
          '</div>';
        refreshRadarAndLogs();
      } catch (err) {
        out.innerHTML = '<div class="state-box state-box--error" style="grid-column:1 / -1;"><p class="stage-card-summary" style="color:#fca5a5;">Comparison failed: ' + esc(err.message) + '</p></div>';
      }
    });
  }

  // 8. Tab 3: Universal Proxy & RES Tamper Lab
  async function loadCurrentTarget() {
    var box = document.getElementById('proxy-register-result');
    if (!box) return;
    try {
      var res = await fetch('/api/targets/current');
      var data = await res.json();
      document.getElementById('proxy-frontend-input').value = data.frontend_url || '';
      document.getElementById('proxy-backend-input').value = data.backend_url || '';
      box.textContent = JSON.stringify({ active_target: data }, null, 2);
    } catch (err) {
      box.textContent = 'Could not load current target.';
    }
  }

  var proxyForm = document.getElementById('proxy-register-form');
  if (proxyForm) {
    proxyForm.addEventListener('submit', async function (e) {
      e.preventDefault();
      var box = document.getElementById('proxy-register-result');
      var fe = document.getElementById('proxy-frontend-input').value.trim();
      var be = document.getElementById('proxy-backend-input').value.trim();
      var payload = be ? { frontend_url: fe, backend_url: be } : { frontend_url: fe };
      try {
        var res = await fetch('/api/targets/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        var data = await res.json();
        box.textContent = 'HTTP ' + res.status + '\n' + JSON.stringify(data, null, 2);
      } catch (err) {
        box.textContent = 'Error: ' + err.message;
      }
    });
  }

  var ssrfBtn = document.getElementById('test-ssrf-btn');
  if (ssrfBtn) {
    ssrfBtn.addEventListener('click', async function () {
      var box = document.getElementById('proxy-register-result');
      var res = await fetch('/api/targets/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ frontend_url: 'http://169.254.169.254/latest/meta-data/' })
      });
      var data = await res.json();
      box.textContent = 'SSRF Guard Response -> HTTP ' + res.status + '\n' + JSON.stringify(data, null, 2);
    });
  }

  var resTamperBtn = document.getElementById('sim-res-tamper-btn');
  if (resTamperBtn) {
    resTamperBtn.addEventListener('click', async function () {
      var box = document.getElementById('res-tamper-result');
      var sid = 'res-sim-' + Math.random().toString(16).slice(2, 8);
      box.textContent = 'Sending client tamper beacon for ' + sid + '…';
      try {
        var sigRes = await fetch('/api/spectator/signal', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Shield-Session': sid },
          body: JSON.stringify({ session_id: sid, signal_type: 'res_window_re_detected', path: '/protected/app' })
        });
        var sigData = await sigRes.json();
        var decoyRes = await fetch('/protected/api/snippets', {
          headers: { 'X-Shield-Session': sid }
        });
        var decoyData = await decoyRes.json();
        lastFlaggedDecoyJson = JSON.stringify(decoyData, null, 2);
        box.textContent = JSON.stringify({
          step_1_beacon_recorded: sigData,
          step_2_subsequent_api_http_status: decoyRes.status,
          step_3_watermarked_shadow_decoy: decoyData
        }, null, 2);
        refreshRadarAndLogs();
      } catch (err) {
        box.textContent = 'Simulation failed: ' + err.message;
      }
    });
  }

  // 9. Tab 4: Trap-Street Forensic Watermark Verifier
  var loadWmBtn = document.getElementById('load-sample-wm-btn');
  if (loadWmBtn) {
    loadWmBtn.addEventListener('click', async function () {
      var input = document.getElementById('watermark-input');
      if (lastFlaggedDecoyJson) {
        input.value = lastFlaggedDecoyJson;
        return;
      }
      var sid = 'leaker-demo-' + Math.random().toString(16).slice(2, 6);
      await fetch('/api/spectator/signal', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: sid, signal_type: 'fetch_monkey_patched', path: '/protected/app' })
      });
      var decoyRes = await fetch('/protected/api/snippets', { headers: { 'X-Shield-Session': sid } });
      var decoyData = await decoyRes.json();
      lastFlaggedDecoyJson = JSON.stringify(decoyData, null, 2);
      input.value = lastFlaggedDecoyJson;
      refreshRadarAndLogs();
    });
  }

  var verifyWmBtn = document.getElementById('verify-wm-btn');
  if (verifyWmBtn) {
    verifyWmBtn.addEventListener('click', async function () {
      var input = document.getElementById('watermark-input').value.trim();
      var out = document.getElementById('watermark-result');
      if (!input) {
        out.textContent = 'Paste a JSON payload or click "Load Latest Flagged Leak" first.';
        return;
      }
      var res = await fetch('/api/watermark/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload: input })
      });
      var data = await res.json();
      out.textContent = JSON.stringify(data, null, 2);
    });
  }

  // 10. Radar Refresh & Synchronized Reset
  var refreshBtn = document.getElementById('refresh-radar-btn');
  if (refreshBtn) refreshBtn.addEventListener('click', refreshRadarAndLogs);

  var resetBtn = document.getElementById('reset-session-btn') || document.getElementById('reset-demo-btn');
  if (resetBtn) {
    resetBtn.addEventListener('click', async function () {
      await fetch('/api/sessions/reset', { method: 'POST' });
      lastFlaggedDecoyJson = null;
      var probeRes = document.getElementById('probe-results');
      var probeErr = document.getElementById('probe-error');
      var probeIdle = document.getElementById('probe-idle');
      var probeMeta = document.getElementById('probe-meta');
      var wmInput = document.getElementById('watermark-input');
      var wmResult = document.getElementById('watermark-result');
      var resTamper = document.getElementById('res-tamper-result');
      if (probeRes) probeRes.hidden = true;
      if (probeErr) probeErr.hidden = true;
      if (probeIdle) probeIdle.hidden = false;
      if (probeMeta) probeMeta.textContent = 'Ready';
      if (wmInput) wmInput.value = '';
      if (wmResult) wmResult.textContent = 'Awaiting payload verification…';
      if (resTamper) resTamper.textContent = 'Click "Trigger RES window.__re Tamper" to post a live client integrity beacon and inspect the subsequent 200 OK watermarked decoy.';
      refreshRadarAndLogs();
    });
  }

  // Initial Hydration
  checkHealth();
  loadCurrentTarget();
  refreshRadarAndLogs();
})();
