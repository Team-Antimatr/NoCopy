/* NoCopy console controller */
(function () {
  'use strict';

  var COPY_ICON_SVG =
    '<svg class="copy-ico copy-ico--default" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<rect x="5.5" y="5.5" width="8" height="8" rx="1.5"></rect>' +
      '<path d="M10.5 5.5V3.5a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2"></path>' +
    '</svg>' +
    '<svg class="copy-ico copy-ico--done" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<polyline points="3.5 8.5 6.5 11.5 12.5 4.5"></polyline>' +
    '</svg>';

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

  function formatTimestamp(date) {
    var d = date || new Date();
    var hh = String(d.getHours()).padStart(2, '0');
    var mm = String(d.getMinutes()).padStart(2, '0');
    var ss = String(d.getSeconds()).padStart(2, '0');
    var ms = String(d.getMilliseconds()).padStart(3, '0');
    return hh + ':' + mm + ':' + ss + '.' + ms;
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

  /* ── Lightweight Zero-Dependency Single-Pass Syntax Tinting ── */
  function highlightBash(raw) {
    return esc(raw).replace(
      /(#[^\n]*)|(--[a-zA-Z0-9-]+|\s-[a-zA-Z0-9]\b)|(\.\/[^\s\\]+)|([a-zA-Z0-9_.-]+\.(?:html|sarif|mjs|ts|tsx|js|json))|(\b(?:node|curl|uvicorn|pytest)\b)/g,
      function (match, cmt, flag, relPath, file, cmd) {
        if (cmt) return '<span class="tok-cmt">' + cmt + '</span>';
        if (flag) {
          return flag.charAt(0) === ' '
            ? ' <span class="tok-flag">' + flag.slice(1) + '</span>'
            : '<span class="tok-flag">' + flag + '</span>';
        }
        if (relPath) return '<span class="tok-str">' + relPath + '</span>';
        if (file) return '<span class="tok-prop">' + file + '</span>';
        if (cmd) return '<span class="tok-cmd">' + cmd + '</span>';
        return match;
      }
    );
  }

  function highlightCode(raw) {
    return esc(raw).replace(
      /(\/\/[^\n]*)|(&quot;(?:\\.|[^&]|&(?!quot;))*?&quot;|'(?:\\.|[^'])*?'|`(?:\\.|[^`])*?`)|(\b(?:export|default|async|function|const|let|var|return|if|else|await|import|from|type|interface|new|try|catch|throw|true|false|null|undefined)\b)|(\b\d+(?:\.\d+)?\b)/g,
      function (match, cmt, str, kw, num) {
        if (cmt) return '<span class="tok-cmt">' + cmt + '</span>';
        if (str) return '<span class="tok-str">' + str + '</span>';
        if (kw) return '<span class="tok-kw">' + kw + '</span>';
        if (num) return '<span class="tok-num">' + num + '</span>';
        return match;
      }
    );
  }

  function highlightJson(raw) {
    return esc(raw).replace(
      /(&quot;(?:\\.|[^&]|&(?!quot;))*?&quot;)(\s*:)?|\b(true|false|null)\b|(-?\b\d+(?:\.\d+)?\b)/g,
      function (match, str, colon, lit, num) {
        if (str) {
          return colon
            ? '<span class="tok-kw">' + str + '</span>' + colon
            : '<span class="tok-str">' + str + '</span>';
        }
        if (lit || num) return '<span class="tok-num">' + match + '</span>';
        return match;
      }
    );
  }

  function applyStaticSyntaxTinting() {
    document.querySelectorAll('[data-syntax]').forEach(function (el) {
      var lang = el.getAttribute('data-syntax');
      var raw = el.textContent || '';
      if (lang === 'bash') el.innerHTML = highlightBash(raw);
      else if (lang === 'ts' || lang === 'js') el.innerHTML = highlightCode(raw);
      else if (lang === 'json') el.innerHTML = highlightJson(raw);
    });
  }

  function renderCopyButton(rawText, label) {
    return (
      '<button type="button" class="cli-copy-btn" data-copy-text="' + esc(rawText) + '">' +
        COPY_ICON_SVG +
        '<span class="copy-label">' + esc(label || 'Copy') + '</span>' +
      '</button>'
    );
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

  /* ── Global Click Delegation for Tactile Copy Controls ── */
  document.addEventListener('click', function (e) {
    var copyBtn = e.target && e.target.closest ? e.target.closest('[data-copy-text]') : null;
    if (copyBtn) {
      var raw = copyBtn.getAttribute('data-copy-text') || '';
      var labelEl = copyBtn.querySelector('.copy-label');
      var origLabel = labelEl ? labelEl.textContent : copyBtn.textContent;
      copyToClipboard(raw).then(function () {
        copyBtn.classList.add('is-copied');
        if (labelEl) labelEl.textContent = 'Copied';
        else copyBtn.textContent = 'Copied';
        clearTimeout(copyBtn._copyTimer);
        copyBtn._copyTimer = setTimeout(function () {
          copyBtn.classList.remove('is-copied');
          if (labelEl) labelEl.textContent = origLabel;
          else copyBtn.textContent = origLabel;
        }, 1600);
      }).catch(function () {
        // Ignore clipboard denial in restricted contexts.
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
      }, 1500);
    }).catch(function () {
      textEl.textContent = original;
    });
  });

  /* ── Navbar Scroll Polish, Scroll-Spy & Mobile Drawer ── */
  var navbarEl = document.getElementById('site-navbar');
  var navToggle = document.getElementById('mobile-nav-toggle');
  var mobileDrawer = document.getElementById('mobile-nav-drawer');

  function setMobileNavOpen(open) {
    if (!navToggle || !mobileDrawer) return;
    navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    mobileDrawer.hidden = !open;
  }

  if (navToggle && mobileDrawer) {
    navToggle.addEventListener('click', function () {
      var isOpen = navToggle.getAttribute('aria-expanded') === 'true';
      setMobileNavOpen(!isOpen);
    });

    mobileDrawer.addEventListener('click', function (e) {
      if (e.target && e.target.closest && e.target.closest('a')) {
        setMobileNavOpen(false);
      }
    });

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && navToggle.getAttribute('aria-expanded') === 'true') {
        setMobileNavOpen(false);
        navToggle.focus();
      }
    });

    window.addEventListener('resize', function () {
      if (window.innerWidth > 860 && !mobileDrawer.hidden) {
        setMobileNavOpen(false);
      }
    });
  }

  var SPY_IDS = ['overview', 'posture', 'about', 'results', 'tools'];

  function setActiveNavHash(activeId) {
    document.querySelectorAll('.nav-links a, .mobile-nav-links a').forEach(function (link) {
      var isMatch = link.getAttribute('href') === '#' + activeId;
      link.classList.toggle('is-active', isMatch);
      if (isMatch) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
  }

  function updateNavbarScrollState() {
    if (navbarEl) {
      navbarEl.classList.toggle('is-scrolled', window.scrollY > 10);
    }
    var current = 'overview';
    var threshold = 140;
    for (var i = 0; i < SPY_IDS.length; i++) {
      var sec = document.getElementById(SPY_IDS[i]);
      if (!sec) continue;
      if (sec.getBoundingClientRect().top <= threshold) {
        current = SPY_IDS[i];
      }
    }
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 40) {
      current = 'tools';
    }
    setActiveNavHash(current);
  }

  window.addEventListener('scroll', updateNavbarScrollState, { passive: true });
  updateNavbarScrollState();

  /* ── Subtle One-Time Scroll Reveals ── */
  function initScrollReveals() {
    var prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced || !('IntersectionObserver' in window)) return;
    document.documentElement.classList.add('js-reveal-ready');
    var nodes = document.querySelectorAll('.reveal');
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08, rootMargin: '0px 0px -32px 0px' });
    nodes.forEach(function (el) {
      var rect = el.getBoundingClientRect();
      if (rect.top < window.innerHeight * 0.92) {
        el.classList.add('is-visible');
      } else {
        io.observe(el);
      }
    });
  }

  /* ── Badges & Severity Helpers ── */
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
        '<div class="posture-finding-card posture-finding-card--clean">' +
          '<div class="pf-meta-row"><span class="badge badge-green">CLEAN POSTURE</span></div>' +
          '<p class="pf-title">Zero static IP exposure findings detected for this filter.</p>' +
        '</div>';
      return;
    }
    targetEl.innerHTML = findings.map(function (f) {
      var sevMod = 'posture-finding-card--' + esc(f.severity || 'low');
      var fixSnippet = f.fixExample
        ? '<details class="evidence-details"><summary>View Copy-Paste Fix</summary>' +
            '<div class="evidence-code-wrap">' +
              '<div class="code-chrome-bar code-chrome-bar--compact">' +
                '<span class="chrome-title">recommended fix</span>' +
                renderCopyButton(f.fixExample, 'Copy') +
              '</div>' +
              '<pre class="code-block">' + highlightCode(f.fixExample) + '</pre>' +
            '</div>' +
          '</details>'
        : '';
      return (
        '<article class="posture-finding-card ' + sevMod + '">' +
          '<div class="pf-meta-row">' +
            severityBadge(f.severity) +
            '<span class="pf-rule-id">' + esc(f.ruleId) + '</span>' +
            '<span class="badge badge-accent">' + esc(f.dimension) + '</span>' +
          '</div>' +
          '<h4 class="pf-title">' + esc(f.title) + '</h4>' +
          '<div class="pf-loc">' + esc(f.file) + ':' + esc(f.line) + ' · ' + esc(f.vector) + '</div>' +
          (f.snippet ? '<pre class="code-block">' + highlightCode(f.snippet) + '</pre>' : '') +
          '<p class="pf-fix"><strong>Fix:</strong> ' + esc(f.remediation) + '</p>' +
          fixSnippet +
        '</article>'
      );
    }).join('');
  }

  function applyBenchFilter() {
    var listEl = document.getElementById('benchapp-findings-list');
    var countEl = document.getElementById('bench-findings-count');
    var filtered = activeBenchSev === 'all'
      ? benchFindingsCache
      : benchFindingsCache.filter(function (f) { return f.severity === activeBenchSev; });
    if (countEl) {
      countEl.textContent = filtered.length + (filtered.length === 1 ? ' finding' : ' findings');
    }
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
            '<td><span class="dim-id-tag">' + esc(bDim.id) + '</span><span class="dim-name-text">' + esc(bDim.name) + '</span></td>' +
            '<td>' + severityBadge(bDim.rating) + '</td>' +
            '<td>' + severityBadge(aDim.rating) + '</td>' +
            '<td class="dim-delta-num">' + esc(deltaText) + '</td>' +
          '</tr>'
        );
      }).join('');

      benchFindingsCache = comp.before.findings || [];
      applyBenchFilter();
    } catch (_) {
      tbody.innerHTML = '<tr><td colspan="4" class="table-empty-cell">Unable to load BenchApp posture comparison.</td></tr>';
    }
  }

  // Posture console tab switching (mouse + keyboard arrows)
  var postureTabs = Array.prototype.slice.call(document.querySelectorAll('.posture-tab'));
  function activatePostureTab(tab) {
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
    if (target === 'sandbox') {
      syncEditorGutter();
    }
  }

  postureTabs.forEach(function (tab, idx) {
    tab.addEventListener('click', function () {
      activatePostureTab(tab);
    });
    tab.addEventListener('keydown', function (e) {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        var nextIdx = e.key === 'ArrowRight'
          ? (idx + 1) % postureTabs.length
          : (idx - 1 + postureTabs.length) % postureTabs.length;
        activatePostureTab(postureTabs[nextIdx]);
        postureTabs[nextIdx].focus();
      }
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

  /* ── Live In-Memory Snippet Audit Workbench ── */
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
  var gutterEl = document.getElementById('snippet-line-numbers');
  var boundaryBadgeEl = document.getElementById('snippet-boundary-badge');
  var inspectorPillEl = document.getElementById('snippet-inspector-pill');
  var presetButtons = Array.prototype.slice.call(document.querySelectorAll('.preset-btn'));

  function updateBoundaryBadge() {
    if (!boundaryBadgeEl || !fileInput || !codeInput) return;
    var path = (fileInput.value || '').toLowerCase();
    var src = codeInput.value || '';
    if (/next\.config\./.test(path)) {
      boundaryBadgeEl.textContent = 'BUILD CONFIG';
      boundaryBadgeEl.className = 'boundary-pill boundary-pill--config';
    } else if (/\/api\/|route\.[jt]sx?$/.test(path)) {
      boundaryBadgeEl.textContent = 'API ROUTE';
      boundaryBadgeEl.className = 'boundary-pill boundary-pill--api';
    } else if (/^\s*['"]use server['"]/.test(src) || /actions\.[jt]s$/.test(path)) {
      boundaryBadgeEl.textContent = 'SERVER BOUNDARY';
      boundaryBadgeEl.className = 'boundary-pill boundary-pill--server';
    } else {
      boundaryBadgeEl.textContent = 'CLIENT BUNDLE';
      boundaryBadgeEl.className = 'boundary-pill boundary-pill--client';
    }
  }

  function syncEditorGutter() {
    if (!gutterEl || !codeInput) return;
    var lineCount = Math.max(13, (codeInput.value || '').split('\n').length);
    var lines = [];
    for (var i = 1; i <= lineCount; i++) lines.push(String(i));
    gutterEl.textContent = lines.join('\n');
    gutterEl.scrollTop = codeInput.scrollTop;
  }

  function setActivePreset(activeKey) {
    presetButtons.forEach(function (b) {
      var isMatch = b.getAttribute('data-preset') === activeKey;
      b.classList.toggle('is-active', isMatch);
      b.setAttribute('aria-selected', isMatch ? 'true' : 'false');
    });
  }

  if (fileInput && codeInput) {
    if (!codeInput.value) {
      fileInput.value = SANDBOX_PRESETS.pricing.filename;
      codeInput.value = SANDBOX_PRESETS.pricing.code;
    }
    syncEditorGutter();
    updateBoundaryBadge();

    codeInput.addEventListener('input', function () {
      syncEditorGutter();
      updateBoundaryBadge();
    });
    codeInput.addEventListener('scroll', function () {
      if (gutterEl) gutterEl.scrollTop = codeInput.scrollTop;
    });
    codeInput.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        runSnippetAudit();
      }
    });
    fileInput.addEventListener('input', updateBoundaryBadge);
  }

  presetButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var key = btn.getAttribute('data-preset');
      var preset = SANDBOX_PRESETS[key];
      if (!preset || !fileInput || !codeInput) return;
      setActivePreset(key);
      fileInput.value = preset.filename;
      codeInput.value = preset.code;
      syncEditorGutter();
      updateBoundaryBadge();
      runSnippetAudit();
    });
  });

  async function runSnippetAudit() {
    if (!fileInput || !codeInput) return;
    var outEl = document.getElementById('snippet-audit-output');
    var metaEl = document.getElementById('snippet-audit-meta');
    var runBtn = document.getElementById('run-snippet-audit-btn');
    if (metaEl) metaEl.textContent = 'Scanning in memory...';
    if (inspectorPillEl) inspectorPillEl.textContent = 'Scanning...';
    if (runBtn) runBtn.disabled = true;
    if (outEl) {
      outEl.innerHTML =
        '<div class="workbench-empty-state">' +
          '<div class="scan-progress-track" aria-hidden="true"><div class="scan-progress-bar"></div></div>' +
          '<p class="console-sub">Evaluating client/server boundary and static IP exposure rules in memory...</p>' +
        '</div>';
    }
    try {
      var res = await fetch('/api/audit/snippet', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename: fileInput.value, code: codeInput.value }),
      });
      if (res.status === 429) throw new Error('Rate limit reached — please wait a few seconds.');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      var data = await res.json();
      var count = data.findings.length;
      if (metaEl) {
        metaEl.textContent = count + ' finding(s) · ' + data.meta.durationMs + ' ms · zero bytes persisted';
      }
      if (inspectorPillEl) {
        inspectorPillEl.textContent = count === 0 ? 'Clean (0)' : (count + (count === 1 ? ' Finding' : ' Findings'));
      }
      if (outEl) {
        outEl.innerHTML =
          '<div class="workbench-results-head">' +
            '<span class="console-sub" style="margin:0;">Automated Extraction Posture</span>' +
            '<span class="' + effortChipClass(data.effortBand) + '">' + esc(data.effortBand) + '</span>' +
          '</div>' +
          '<div id="snippet-findings-inner" class="workbench-findings-stack"></div>';
        renderPostureFindings(data.findings, document.getElementById('snippet-findings-inner'));
      }
    } catch (err) {
      if (metaEl) metaEl.textContent = 'Error';
      if (inspectorPillEl) inspectorPillEl.textContent = 'Failed';
      if (outEl) {
        outEl.innerHTML = '<div class="workbench-error-box">Audit failed: ' + esc(err.message) + '</div>';
      }
    } finally {
      if (runBtn) runBtn.disabled = false;
    }
  }

  var runSnippetBtn = document.getElementById('run-snippet-audit-btn');
  if (runSnippetBtn) runSnippetBtn.addEventListener('click', runSnippetAudit);

  /* ── Runtime Browser Chrome & SOC Telemetry Console ── */
  var activePreviewMode = 'protected';
  var isProbing = false;
  var socLogEntries = [];

  var browserWinEl = document.getElementById('runtime-browser-window');
  var browserUrlEl = document.getElementById('browser-url-text');
  var browserStatusPill = document.getElementById('browser-status-pill');
  var browserStatusText = document.getElementById('browser-status-text');
  var browserStripEl = document.getElementById('browser-preview-strip');
  var probeTargetEl = document.getElementById('probe-target');
  var colProtectedEl = document.getElementById('probe-col-protected');
  var colUnprotectedEl = document.getElementById('probe-col-unprotected');
  var modeSwitchBtns = Array.prototype.slice.call(document.querySelectorAll('.mode-switch-btn'));

  function appendSocLog(tag, tagClass, message) {
    var streamEl = document.getElementById('soc-log-stream');
    var countEl = document.getElementById('soc-log-count');
    socLogEntries.push({
      time: formatTimestamp(new Date()),
      tag: tag,
      tagClass: tagClass,
      message: message,
    });
    if (socLogEntries.length > 40) socLogEntries.shift();
    if (countEl) {
      countEl.textContent = socLogEntries.length + (socLogEntries.length === 1 ? ' event' : ' events');
    }
    if (!streamEl) return;
    streamEl.innerHTML = socLogEntries.map(function (entry) {
      return (
        '<div class="soc-log-entry">' +
          '<span class="soc-log-time">[' + esc(entry.time) + ']</span>' +
          '<span class="soc-log-tag ' + esc(entry.tagClass) + '">' + esc(entry.tag) + '</span>' +
          '<span class="soc-log-msg">' + esc(entry.message) + '</span>' +
        '</div>'
      );
    }).join('');
    streamEl.scrollTop = streamEl.scrollHeight;
  }

  function updateBrowserChrome() {
    var target = probeTargetEl ? probeTargetEl.value : 'fixture';
    if (browserWinEl) browserWinEl.setAttribute('data-preview-mode', activePreviewMode);

    if (browserUrlEl) {
      if (target === 'live') {
        browserUrlEl.textContent = activePreviewMode === 'protected'
          ? 'https://nocopy.shield/proxy/snipy/dashboard.html'
          : 'https://aws2-frontend.vercel.app/dashboard.html';
      } else {
        browserUrlEl.textContent = activePreviewMode === 'protected'
          ? 'https://snipy.local/protected/app'
          : 'https://snipy.local/unprotected/app';
      }
    }

    if (browserStatusPill && browserStatusText) {
      if (isProbing) {
        browserStatusPill.className = 'browser-status-pill browser-status-pill--probing';
        browserStatusText.textContent = 'Probing Target';
      } else if (activePreviewMode === 'protected') {
        browserStatusPill.className = 'browser-status-pill browser-status-pill--protected';
        browserStatusText.textContent = 'Shield Active';
      } else {
        browserStatusPill.className = 'browser-status-pill browser-status-pill--unprotected';
        browserStatusText.textContent = 'Surface Exposed';
      }
    }

    if (browserStripEl) {
      if (activePreviewMode === 'protected') {
        browserStripEl.innerHTML =
          '<span class="preview-chip preview-chip--good">GhostDOM: 0 testids</span>' +
          '<span class="preview-chip preview-chip--good">Pre-Load Guard: Armed</span>' +
          '<span class="preview-chip preview-chip--accent">Honeypot: /__trap/*</span>' +
          '<span class="preview-chip preview-chip--good">SDUI Paywall: Server-Gated</span>' +
          '<span class="preview-chip preview-chip--accent">Shadow Mode: Silent 200 OK</span>';
      } else {
        browserStripEl.innerHTML =
          '<span class="preview-chip preview-chip--bad">DOM Selectors: data-testid Exposed</span>' +
          '<span class="preview-chip preview-chip--bad">Client JS: user.plan === &quot;pro&quot;</span>' +
          '<span class="preview-chip preview-chip--bad">Honeypot: None</span>' +
          '<span class="preview-chip preview-chip--bad">API Schema: Plaintext JSON</span>';
      }
    }

    modeSwitchBtns.forEach(function (btn) {
      var isMatch = btn.getAttribute('data-preview-mode') === activePreviewMode;
      btn.classList.toggle('is-active', isMatch);
      btn.setAttribute('aria-selected', isMatch ? 'true' : 'false');
    });

    if (colProtectedEl) colProtectedEl.classList.toggle('is-focused', activePreviewMode === 'protected');
    if (colUnprotectedEl) colUnprotectedEl.classList.toggle('is-focused', activePreviewMode === 'unprotected');
  }

  modeSwitchBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var nextMode = btn.getAttribute('data-preview-mode') || 'protected';
      if (nextMode === activePreviewMode) return;
      activePreviewMode = nextMode;
      updateBrowserChrome();
      appendSocLog(
        activePreviewMode === 'protected' ? 'SHIELD' : 'WARN',
        activePreviewMode === 'protected' ? 'soc-log-tag--shield' : 'soc-log-tag--warn',
        'Target viewport switched to ' + activePreviewMode.toUpperCase() + ' inspection mode.'
      );
    });
  });

  if (probeTargetEl) {
    probeTargetEl.addEventListener('change', function () {
      updateBrowserChrome();
      appendSocLog(
        'PROBE',
        'soc-log-tag--probe',
        'Target selector updated to ' + (probeTargetEl.value === 'live' ? 'Live Snipy (aws2-frontend.vercel.app)' : 'Local Snipy Fixture') + '.'
      );
    });
  }

  function renderStageCards(stages, isProtected) {
    return stages.map(function (stage, idx) {
      var badgeCls = 'badge-red';
      if (isProtected) {
        badgeCls = stage.status === 'TRAPPED' ? 'badge-green' : (stage.status === 'BLOCKED' ? 'badge-amber' : 'badge-accent');
      }
      var jsonPretty = JSON.stringify(stage.evidence, null, 2);
      return (
        '<div class="stage-card">' +
          '<div class="stage-card-head">' +
            '<span class="stage-card-title">' + esc(stage.title) + '</span>' +
            '<span class="badge ' + badgeCls + '">' + esc(stage.status) + '</span>' +
          '</div>' +
          '<p class="stage-card-summary">' + esc(stage.summary) + '</p>' +
          '<details class="evidence-details"' + (idx === 2 ? ' open' : '') + '>' +
            '<summary>Inspect JSON Evidence</summary>' +
            '<div class="evidence-code-wrap">' +
              '<div class="code-chrome-bar code-chrome-bar--compact">' +
                '<span class="chrome-title">evidence.json</span>' +
                renderCopyButton(jsonPretty, 'Copy') +
              '</div>' +
              '<pre class="code-block">' + highlightJson(jsonPretty) + '</pre>' +
            '</div>' +
          '</details>' +
        '</div>'
      );
    }).join('');
  }

  function updateSocKpis(radar) {
    var rows = Array.isArray(radar) ? radar : [];
    var totalEl = document.getElementById('soc-kpi-sessions');
    var shadowEl = document.getElementById('soc-kpi-shadow');
    var peakEl = document.getElementById('soc-kpi-peak-risk');
    var wmEl = document.getElementById('soc-kpi-watermarks');
    var syncEl = document.getElementById('soc-last-sync');

    var shadowCount = 0;
    var peakRisk = 0;
    var wmCount = 0;
    rows.forEach(function (r) {
      if (r.spectator_tier === 'shadow') shadowCount += 1;
      var risk = Number(r.risk_score || 0);
      if (risk > peakRisk) peakRisk = risk;
      if (r.watermark_id) wmCount += 1;
    });

    if (totalEl) totalEl.textContent = String(rows.length);
    if (shadowEl) shadowEl.textContent = String(shadowCount);
    if (peakEl) peakEl.textContent = peakRisk + '/100';
    if (wmEl) wmEl.textContent = String(wmCount);
    if (syncEl) syncEl.textContent = 'Synced ' + formatTimestamp(new Date());
  }

  async function refreshRadar(silent) {
    var tbody = document.getElementById('radar-table-body');
    if (!tbody) return;
    try {
      var res = await fetch('/api/spectator/radar');
      var radar = res.ok ? await res.json() : [];
      updateSocKpis(radar);

      if (!radar.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="table-empty-cell">Run an attack probe above to populate live Spectator Radar telemetry.</td></tr>';
        if (!silent) {
          appendSocLog('RADAR', 'soc-log-tag--radar', 'Connected to /api/spectator/radar · 0 active sessions observed.');
        }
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
                '<span class="risk-value">' + risk + '</span>' +
              '</div>' +
            '</td>' +
            '<td class="watermark-cell">' + esc(row.watermark_id) + '</td>' +
          '</tr>'
        );
      }).join('');

      if (!silent) {
        var top = radar[0];
        appendSocLog(
          'RADAR',
          'soc-log-tag--radar',
          'Telemetry synced · ' + radar.length + ' session(s) tracked · top risk ' + Number(top.risk_score || 0) + '/100 (' + compactSessionId(top.session_id) + ').'
        );
      }
    } catch (_) {
      // Ignore transient polling failures on initial load.
    }
  }

  async function runAttackProbe() {
    var target = probeTargetEl ? probeTargetEl.value : 'fixture';
    var idleEl = document.getElementById('probe-idle');
    var loadEl = document.getElementById('probe-loading');
    var errEl = document.getElementById('probe-error');
    var resEl = document.getElementById('probe-results');
    var metaEl = document.getElementById('probe-meta');
    var runBtn = document.getElementById('run-probe-btn');

    isProbing = true;
    updateBrowserChrome();
    if (runBtn) runBtn.disabled = true;
    if (idleEl) idleEl.hidden = true;
    if (errEl) errEl.hidden = true;
    if (resEl) resEl.hidden = true;
    if (loadEl) loadEl.hidden = false;

    appendSocLog('PROBE', 'soc-log-tag--probe', 'Dispatching POST /api/demo/attack?target=' + target + ' against synthetic attacker IP...');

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

      var decoyWm = data.protected && data.protected[2] && data.protected[2].evidence && data.protected[2].evidence._trace_wm;
      appendSocLog(
        'SHIELD',
        'soc-log-tag--shield',
        'Probe complete in ' + elapsed + ' ms · session ' + compactSessionId(data.session_id) + ' silently trapped (200 OK decoy' + (decoyWm ? ', ' + decoyWm : '') + ').'
      );
      refreshRadar(false);
    } catch (err) {
      if (loadEl) loadEl.hidden = true;
      var detailEl = document.getElementById('probe-error-detail');
      if (detailEl) detailEl.textContent = 'Probe failed: ' + err.message;
      if (errEl) errEl.hidden = false;
      appendSocLog('WARN', 'soc-log-tag--warn', 'Attack probe error: ' + err.message);
    } finally {
      isProbing = false;
      if (runBtn) runBtn.disabled = false;
      updateBrowserChrome();
    }
  }

  var runProbeBtn = document.getElementById('run-probe-btn');
  if (runProbeBtn) runProbeBtn.addEventListener('click', runAttackProbe);

  var heroShockBtn = document.getElementById('hero-shock-demo-btn');
  if (heroShockBtn) {
    heroShockBtn.addEventListener('click', function () {
      var toolsEl = document.getElementById('tools');
      var prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (toolsEl) toolsEl.scrollIntoView({ behavior: prefersReduced ? 'auto' : 'smooth', block: 'start' });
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
      appendSocLog('RADAR', 'soc-log-tag--radar', 'Cleared local probe viewport and refreshed radar telemetry.');
      refreshRadar(true);
    });
  }

  /* ── Initialize ── */
  applyStaticSyntaxTinting();
  initScrollReveals();
  updateBrowserChrome();
  loadBenchAppAudit();
  refreshRadar(false);
})();
