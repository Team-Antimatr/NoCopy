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

  var resetBtn = document.getElementById('reset-session-btn');
  if (resetBtn) {
    resetBtn.addEventListener('click', async function () {
      var statusNote = 'Ready';
      try {
        var res = await fetch('/api/sessions/reset', { method: 'POST' });
        if (res.status === 403) {
          statusNote = 'View cleared (global reset requires admin token)';
        }
      } catch (_) {
        statusNote = 'View cleared locally';
      }
      var probeRes = document.getElementById('probe-results');
      var probeErr = document.getElementById('probe-error');
      var probeIdle = document.getElementById('probe-idle');
      var probeMeta = document.getElementById('probe-meta');
      if (probeRes) probeRes.hidden = true;
      if (probeErr) probeErr.hidden = true;
      if (probeIdle) probeIdle.hidden = false;
      if (probeMeta) probeMeta.textContent = statusNote;
      refreshRadar();
    });
  }

  refreshRadar();
})();
