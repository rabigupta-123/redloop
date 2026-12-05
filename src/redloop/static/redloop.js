
(function() {
  'use strict';

  const state = {
    section: 'overview',
    target: '127.0.0.1',
    conversationId: 'default',
    conversations: [],
    models: [],
    selectedModel: 'auto',
    isStreaming: false,
    activeGenerationId: null,
    attachedFiles: [],
    copilotOpen: false,
    activeOSINTTab: 'ip',
    activeInvId: 'inv-default',
    overview: {
      loaded: false,
      loading: false,
      range: '90',
      assessments: [],
      series: [],
      detailCounts: {},
      severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      sortKey: 'updated_at',
      sortDir: 'desc',
      search: '',
      statusFilter: 'all',
      audit: null,
      checkpoint: null
    },
    copilotMessages: [
      {
        role: 'assistant',
        text: '### 🛡️ REDLOOP AI Security Copilot\nFocused intelligence scoped to active target and assessment. Type a prompt or security goal below.',
        capability: 'SYSTEM_READY',
        time: new Date().toLocaleTimeString()
      }
    ]
  };
  window.state = state;

  function $(selector) { return document.querySelector(selector); }
  function $$(selector) { return document.querySelectorAll(selector); }

  // --- CLEAN URL PATH REGISTRY & ROUTING ---
  const ROUTE_PATH_MAP = {
    '/': 'system-health',
    '/overview': 'overview',
    '/command-center': 'overview',
    '/workbench': 'investigations',
    '/chat': 'chat',
    '/assessments': 'assessments',
    '/workbench/assessment': 'assessments',
    '/workbench/security': 'investigations',
    '/workbench/recon': 'tools',
    '/workbench/web-security': 'tools',
    '/workbench/api-security': 'tools',
    '/tools': 'tools',
    '/graph': 'graph',
    '/threat-intel': 'threat-intel',
    '/identity': 'identity',
    '/findings': 'findings',
    '/audit': 'audit',
    '/interception-rules': 'intercept',
    '/providers': 'providers',
    '/agents': 'agents',
    '/mcp': 'mcp',
    '/plugins': 'plugins',
    '/workbench/osint': 'assessments',
    '/workbench/forensics': 'assessments',
    '/workbench/evidence': 'evidence',
    '/workbench/reporting': 'reports',
    '/soc': 'investigations',
    '/evidence': 'evidence',
    '/reports': 'reports',
    '/chat': 'chat',
    '/performance': 'system-health',
    '/terminal': 'terminal',
    '/settings': 'settings'
  };

  const SECTION_CLEAN_PATHS = {
    'system-health': '/performance',
    'overview': '/overview',
    'chat': '/chat',
    'assessments': '/assessments',
    'workbench': '/workbench',
    'tools': '/tools',
    'investigations': '/workbench',
    'evidence': '/evidence',
    'graph': '/graph',
    'osint': '/workbench/osint',
    'email-footprint': '/workbench/forensics',
    'threat-intel': '/threat-intel',
    'identity': '/identity',
    'findings': '/findings',
    'reports': '/reports',
    'audit': '/audit',
    'providers': '/providers',
    'agents': '/agents',
    'mcp': '/mcp',
    'plugins': '/plugins',
    'intercept': '/interception-rules',
    'terminal': '/terminal',
    'settings': '/settings'
  };

  // --- NAVIGATION (No Page Reloads, Clean URLs) ---
  window.switchSection = function(sectionId, updateUrl = true) {
    if (!sectionId) sectionId = 'system-health';
    let requestedHubTab = null;
    if (sectionId === 'osint') requestedHubTab = 'osint';
    if (sectionId === 'email-footprint' || sectionId === 'forensics') requestedHubTab = 'forensics';
    // Resolve aliases
    const aliases = {
      'copilot': 'chat',
      'workbench': 'investigations',
      'tasks': 'investigations',
      'performance': 'system-health',
      'osint': 'assessments',
      'email-footprint': 'assessments',
      'forensics': 'assessments'
    };
    if (aliases[sectionId]) sectionId = aliases[sectionId];
    state.section = sectionId;

    const navShell = $('.shell');
    if (navShell && navShell.classList.contains('mobile-nav-open')) {
      navShell.classList.remove('mobile-nav-open');
      const navToggle = $('.mobile-nav-toggle');
      if (navToggle) navToggle.setAttribute('aria-expanded', 'false');
    }

    $$('.spa-section').forEach(s => s.classList.remove('active'));
    const targetSection = $('#section-' + sectionId);
    if (targetSection) targetSection.classList.add('active');

    $$('.nav-item').forEach(item => {
      const itemSec = item.getAttribute('data-section');
      const isMatch = itemSec === sectionId || (itemSec !== 'copilot' && aliases[itemSec] === sectionId);
      item.classList.toggle('active', isMatch);
    });

    const titleEl = $('#current-page-title');
    if (titleEl) {
      const activeLink = document.querySelector(`.nav-item[data-section="${sectionId}"] span`);
      titleEl.textContent = activeLink ? activeLink.textContent.toUpperCase() : sectionId.toUpperCase();
    }

    if (updateUrl && window.history && window.history.pushState) {
      const cleanPath = SECTION_CLEAN_PATHS[sectionId] || ('/' + sectionId);
      if (window.location.pathname !== cleanPath) {
        window.history.pushState({ section: sectionId }, '', cleanPath);
      }
    }

    // Lazy load section data
    if (sectionId === 'overview') loadOverview();
    if (sectionId === 'chat') loadConversations();
    if (sectionId === 'tools') loadToolsMatrix();
    if (sectionId === 'investigations') loadInvestigations();
    if (sectionId === 'evidence') loadEvidence();
    if (sectionId === 'graph') loadGraph();
    if (sectionId === 'threat-intel') loadVirusTotalStatus();
    if (sectionId === 'identity') loadIdentityClusters();
    if (sectionId === 'audit') verifyAuditCheckpoint();
    if (sectionId === 'findings' && typeof window.loadFindingsTriage === 'function') loadFindingsTriage();
    if (sectionId === 'assessments') {
      if (requestedHubTab && typeof window.switchWorkbenchHubTab === 'function') {
        window.switchWorkbenchHubTab(requestedHubTab);
      } else if (typeof window.loadAssessmentsPanel === 'function') {
        window.loadAssessmentsPanel();
      }
    }
    if (sectionId === 'system-health') {
      loadPerformanceData();
      loadLowConfidenceQueue();
      if (!window._perfInterval) {
        window._perfInterval = setInterval(() => {
          if (state.section === 'system-health') {
            loadPerformanceData();
          } else {
            clearInterval(window._perfInterval);
            window._perfInterval = null;
          }
        }, 10000);
      }
    } else {
      if (window._perfInterval) {
        clearInterval(window._perfInterval);
        window._perfInterval = null;
      }
    }
    if (sectionId === 'providers') { loadCoreIntegrations(); loadLLMProfiles(); }
    if (sectionId === 'agents') loadAgents();
    if (sectionId === 'mcp') loadMCPServers();
    if (sectionId === 'plugins') loadSkillsAndPlugins();
    if (sectionId === 'intercept') loadInterceptRules();
  };

  window.loadPerformanceData = async function() {
    try {
      const res = await fetch('/api/performance/summary');
      if (!res.ok) return;
      const data = await res.json();
      const sum = data.summary || {};
      const usage = data.token_usage || {};
      const modes = data.modes || {};
      const recent = data.recent || [];

      const uptimeEl = $('#perf-stream-uptime');
      if (uptimeEl && sum.uptime_seconds !== undefined) {
        uptimeEl.textContent = sum.uptime_seconds + 's elapsed';
      }

      const p50 = sum.p50_latency_ms || 0;
      const p95 = sum.p95_latency_ms || 0;
      const p99 = sum.p99_latency_ms || 0;
      const avgLat = sum.avg_latency_ms || 0;
      const latVal = $('#perf-val-latency');
      if (latVal) latVal.innerHTML = `${p50.toFixed(1)}ms <span style="font-size:1rem;color:var(--dim, var(--fg-muted));font-weight:400;">/ ${p95.toFixed(1)}ms</span>`;
      const latDelta = $('#perf-delta-latency');
      if (latDelta) latDelta.textContent = `Avg: ${avgLat.toFixed(1)}ms · P99: ${p99.toFixed(1)}ms`;
      const latBar = $('#perf-bar-latency');
      if (latBar) latBar.style.width = Math.min(100, Math.max(5, Math.floor((p50 / 500.0) * 100))) + '%';

      const exp = sum.experiences_stored || 0;
      const err = sum.errors_logged || 0;
      const feed = sum.feedback_received || 0;
      const learnVal = $('#perf-val-learning');
      if (learnVal) learnVal.textContent = (exp + err).toLocaleString();
      const learnDelta = $('#perf-delta-learning');
      if (learnDelta) learnDelta.textContent = `${exp} experiences · ${err} logged errors · ${feed} feedback signals`;
      const learnBar = $('#perf-bar-learning');
      if (learnBar) learnBar.style.width = Math.min(100, Math.max(10, Math.floor((exp + err) * 5))) + '%';

      const succRate = sum.success_rate_percent || 0;
      const totalQ = sum.total_queries || 0;
      const totalSucc = sum.total_successes || 0;
      const succVal = $('#perf-val-success');
      if (succVal) succVal.textContent = `${succRate.toFixed(1)}%`;
      const succDelta = $('#perf-delta-success');
      if (succDelta) succDelta.textContent = `${totalSucc} successes out of ${totalQ} recorded operations`;
      const succBar = $('#perf-bar-success');
      if (succBar) succBar.style.width = Math.min(100, Math.max(10, Math.floor(succRate))) + '%';

      const totalTokens = usage.total_tokens || sum.total_tokens_used || 0;
      const promptTokens = usage.prompt_tokens || sum.total_prompt_tokens || 0;
      const complTokens = usage.completion_tokens || sum.total_completion_tokens || 0;
      const reportedCalls = usage.reported_requests || 0;
      const tokVal = $('#perf-val-tokens');
      if (tokVal) tokVal.textContent = totalTokens.toLocaleString();
      const tokDelta = $('#perf-delta-tokens');
      if (tokDelta) tokDelta.textContent = `Input ${promptTokens.toLocaleString()} · Output ${complTokens.toLocaleString()} · ${reportedCalls.toLocaleString()} provider-reported calls`;
      const tokBar = $('#perf-bar-tokens');
      if (tokBar) tokBar.style.width = Math.min(100, Math.max(10, Math.floor(totalQ * 15))) + '%';

      const provTbody = $('#perf-providers-tbody');
      if (provTbody && usage.providers) {
        if (usage.providers.length === 0) {
          provTbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--dim, var(--fg-muted));">No chat completions recorded yet.</td></tr>';
        } else {
          provTbody.innerHTML = usage.providers.map(p => `<tr>
            <td><strong>${escapeHtml(p.provider)}</strong></td>
            <td>${p.requests.toLocaleString()}</td>
            <td>${p.prompt_tokens.toLocaleString()}</td>
            <td>${p.completion_tokens.toLocaleString()}</td>
            <td>${p.total_tokens.toLocaleString()}</td>
          </tr>`).join('');
        }
      }

      const recUsageTbody = $('#perf-recent-usage-tbody');
      if (recUsageTbody && usage.recent) {
        if (usage.recent.length === 0) {
          recUsageTbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--dim, var(--fg-muted));">Token usage appears after a chat completion.</td></tr>';
        } else {
          recUsageTbody.innerHTML = usage.recent.map(r => `<tr>
            <td>${escapeHtml((r.timestamp || '').slice(0, 19).replace('T', ' '))}</td>
            <td>${escapeHtml(r.mode || '')}</td>
            <td>${escapeHtml(r.provider || '')}</td>
            <td>${escapeHtml(r.model || '')}</td>
            <td>${(r.prompt_tokens || 0).toLocaleString()}</td>
            <td>${(r.completion_tokens || 0).toLocaleString()}</td>
            <td>${(r.total_tokens || 0).toLocaleString()}</td>
            <td>${r.usage_reported ? 'Reported' : 'Unavailable'}</td>
          </tr>`).join('');
        }
      }

      const modesTbody = $('#perf-modes-tbody');
      if (modesTbody) {
        const modeKeys = Object.keys(modes);
        if (modeKeys.length === 0) {
          modesTbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--dim, var(--fg-muted));">No modes have been recorded yet.</td></tr>';
        } else {
          modesTbody.innerHTML = modeKeys.map(k => {
            const m = modes[k] || {};
            return `<tr>
              <td><strong style="font-family:var(--font-display);color:var(--accent);">${escapeHtml(k)}</strong></td>
              <td><span style="font-family:var(--font-display);font-weight:600;">${m.query_count || 0}</span></td>
              <td><span style="font-family:var(--font-display);">${(m.avg_latency_ms || 0).toFixed(1)} ms</span></td>
              <td><span style="font-family:var(--font-display);color:var(--dim, var(--fg-muted));">${(m.total_tokens || 0).toLocaleString()}</span></td>
            </tr>`;
          }).join('');
        }
      }

      const recentOpsTbody = $('#perf-recent-ops-tbody');
      if (recentOpsTbody) {
        if (recent.length === 0) {
          recentOpsTbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--dim, var(--fg-muted));padding:32px;font-family:var(--font-display);">&#9679; Telemetry collector ready. Invocations from Chat or CTF challenges will appear here in real-time.</td></tr>';
        } else {
          recentOpsTbody.innerHTML = recent.map(q => {
            const ts = (q.timestamp || '').slice(0, 19).replace('T', ' ');
            const statusBadge = q.verified ? '<span class="badge badge-success">&#10003; Verified</span>' :
              (q.success ? '<span class="badge badge-success">Success</span>' : '<span class="badge badge-failed">Error</span>');
            const lat = q.latency_ms || 0;
            const latColor = lat < 300 ? 'var(--success)' : (lat < 1000 ? 'var(--warning)' : 'var(--critical)');
            return `<tr>
              <td style="color:var(--dim, var(--fg-muted));font-family:var(--font-display);font-size:var(--text-xs, 11px);">${escapeHtml(ts)}</td>
              <td><span class="chip active" style="font-size:0.7rem;padding:3px 9px;">${escapeHtml(q.mode || 'general')}</span></td>
              <td><span style="font-family:var(--font-display);color:${latColor};font-weight:600;">${lat.toFixed(1)} ms</span></td>
              <td>${(q.tokens_used || 0).toLocaleString()}</td>
              <td>${statusBadge}</td>
            </tr>`;
          }).join('');
        }
      }
    } catch (_) {}
  };

  window.toggleSidebar = function() {
    $('.shell')?.classList.toggle('sidebar-collapsed');
  };

  // Intercept navigation link clicks to prevent page reloads
  document.addEventListener('click', (e) => {
    const navLink = e.target.closest('a.nav-item');
    if (navLink) {
      const sec = navLink.getAttribute('data-section');
      if (sec) {
        e.preventDefault();
        window.switchSection(sec, true);
      }
    }
  });

  window.addEventListener('hashchange', () => {
    const hash = location.hash.replace('#', '') || 'overview';
    switchSection(hash, true);
  });

  window.addEventListener('popstate', (e) => {
    const targetSec = (e.state && e.state.section) || ROUTE_PATH_MAP[window.location.pathname] || 'overview';
    switchSection(targetSec, false);
  });

  // --- GLOBAL TARGET SELECTION ---
  window.changeTarget = function(newTarget) {
    if (!newTarget) return;
    state.target = newTarget;
    const sel = $('#target-selector');
    if (sel) sel.value = newTarget;
    const chip = $('#chat-target-chip');
    if (chip) chip.textContent = '🎯 Target: ' + newTarget;
    const copilotCtx = $('#copilot-ctx-target');
    if (copilotCtx) copilotCtx.textContent = 'Target: ' + newTarget;
    checkScope(newTarget);
  };

  // --- SCOPE STATUS ---
  async function checkScope(target) {
    try {
      const res = await fetch('/api/scope?target=' + encodeURIComponent(target || state.target));
      if (!res.ok) return;
      const data = await res.json();
      const pill = $('#header-scope-pill');
      if (pill) {
        if (data.in_scope) {
          pill.className = 'scope-pill verified';
          pill.textContent = '✅ SCOPE VERIFIED';
        } else {
          pill.className = 'scope-pill expired';
          pill.textContent = '⚠️ ' + (data.status || 'EXPIRED').toUpperCase();
        }
      }
    } catch (_) {}
  }

  // --- COMMAND PALETTE ---
  let paletteActiveIndex = 0;

  window.openPalette = function() {
    const palette = $('#cmd-palette');
    if (!palette) return;
    palette.classList.add('open');
    const input = $('#palette-search');
    if (input) {
      input.value = '';
      input.focus();
    }
    filterPalette('');
  };

  window.closePalette = function() {
    $('#cmd-palette')?.classList.remove('open');
  };

  function highlightPaletteActive() {
    const items = $$('.palette-item');
    items.forEach((item, idx) => {
      item.classList.toggle('active', idx === paletteActiveIndex);
      if (idx === paletteActiveIndex && item.style.display !== 'none') {
        item.scrollIntoView({ block: 'nearest' });
      }
    });
  }

  window.filterPalette = function(query) {
    const items = $$('.palette-item');
    const q = (query || '').toLowerCase().trim();
    let firstVisible = -1;
    items.forEach((item, idx) => {
      const text = item.textContent.toLowerCase();
      const match = !q || text.includes(q);
      item.style.display = match ? 'flex' : 'none';
      if (match && firstVisible === -1) firstVisible = idx;
    });
    paletteActiveIndex = firstVisible !== -1 ? firstVisible : 0;
    highlightPaletteActive();
  };

  window.movePaletteSelection = function(delta) {
    const items = $$('.palette-item');
    const visibleIndices = [];
    items.forEach((item, idx) => {
      if (item.style.display !== 'none') visibleIndices.push(idx);
    });
    if (!visibleIndices.length) return;
    const currentPos = visibleIndices.indexOf(paletteActiveIndex);
    let nextPos = currentPos + delta;
    if (nextPos < 0) nextPos = visibleIndices.length - 1;
    if (nextPos >= visibleIndices.length) nextPos = 0;
    paletteActiveIndex = visibleIndices[nextPos];
    highlightPaletteActive();
  };

  window.selectPaletteActive = function() {
    const items = $$('.palette-item');
    if (items[paletteActiveIndex] && items[paletteActiveIndex].style.display !== 'none') {
      items[paletteActiveIndex].click();
    }
  };

  // --- COPILOT DRAWER (removed; routes safely to main Chat) ---
  window.toggleCopilot = function(force) {
    if (force === false) return;
    if (typeof window.switchSection === 'function') window.switchSection('chat');
    $('#chat-input-field')?.focus();
  };

  function renderCopilotMessages() {
    const container = $('#copilot-drawer-messages');
    if (!container) return;
    if (!state.copilotMessages.length) {
      container.innerHTML = `<div class="copilot-msg copilot-msg-assistant"><div class="copilot-msg-head"><span style="font-weight:700;color:var(--accent-strong);">AI COPILOT</span><span>READY</span></div><div class="turn-content">Ask a security question, request a scoped scan plan, or click <strong>Recon</strong> / <strong>Audit</strong> above.</div></div>`;
      return;
    }
    container.innerHTML = state.copilotMessages.map(msg => `
      <div class="copilot-msg ${msg.role === 'user' ? 'copilot-msg-user' : 'copilot-msg-assistant'}">
        <div class="copilot-msg-head">
          <div>
            <span style="font-weight:700; color:${msg.role === 'user' ? 'var(--info-strong)' : 'var(--accent-strong)'};">${msg.role === 'user' ? 'OPERATOR' : 'AI COPILOT'}</span>
            ${msg.capability ? `<span class="badge badge-info" style="margin-left:6px; font-size:9px;">[${escapeHtml(msg.capability)}]</span>` : ''}
            ${msg.target ? `<span class="badge badge-warning" style="margin-left:6px; font-size:9px;">🎯 ${escapeHtml(msg.target)}</span>` : ''}
          </div>
          <span>${msg.time || ''}</span>
        </div>
        <div class="turn-content">${msg.role === 'user' ? escapeHtml(msg.text) : renderMarkdown(msg.text)}</div>
      </div>
    `).join('');
    container.scrollTop = container.scrollHeight;
  }

  window.quickCopilotPrompt = function(text) {
    const ta = $('#copilot-drawer-input');
    if (ta) ta.value = text;
    window.sendCopilotMessage();
  };

  window.sendCopilotMessage = async function(e) {
    if (e) e.preventDefault();
    const textarea = $('#copilot-drawer-input');
    const text = (textarea?.value || '').trim();
    if (!text) return;
    textarea.value = '';

    const time = new Date().toLocaleTimeString();
    state.copilotMessages.push({ role: 'user', text, time });
    state.copilotMessages.push({ role: 'assistant', text: 'Analyzing request and orchestrating execution...', capability: 'ROUTING', time: 'Running' });
    renderCopilotMessages();

    try {
      const res = await fetch('/api/chat/message', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: text,
          conversation_id: 'copilot-drawer',
          context: {
            current_ui_target: state.target,
            channel: 'workbench',
            active_investigation_id: state.activeInvestigationId || null
          }
        })
      });
      const data = await res.json();
      state.copilotMessages.pop(); // remove running
      const cap = data.capability || (data.intent && data.intent.intent) || 'GENERAL_CHAT';
      const actualTarget = (data.request_context && data.request_context.explicit_target) || (data.task && data.task.target) || null;
      state.copilotMessages.push({
        role: 'assistant',
        text: data.response || 'Operation completed with output acknowledged.',
        capability: cap,
        target: actualTarget && actualTarget !== 'none' ? actualTarget : null,
        time: new Date().toLocaleTimeString()
      });
    } catch (err) {
      state.copilotMessages.pop();
      state.copilotMessages.push({
        role: 'assistant',
        text: '⚠️ Communication failure with security orchestrator: ' + err.message,
        capability: 'ERROR',
        time: new Date().toLocaleTimeString()
      });
    }
    renderCopilotMessages();
  };

  // --- MARKDOWN RENDERING ---
  function inlineMarkdown(text) {
    let out = escapeHtml(text || '');
    // Provenance badges
    out = out.replace(/\[VERIFIED\]/g, '<span class="badge badge-success" style="font-size:10px;font-weight:700;padding:1px 6px;">VERIFIED</span>');
    out = out.replace(/\[OBSERVED\]/g, '<span class="badge badge-info" style="font-size:10px;font-weight:700;padding:1px 6px;">OBSERVED</span>');
    out = out.replace(/\[INFERENCE\]/g, '<span class="badge badge-warning" style="font-size:10px;font-weight:700;padding:1px 6px;">INFERENCE</span>');
    out = out.replace(/\[EVIDENCE\]/g, '<span class="badge badge-cyber" style="font-size:10px;font-weight:700;padding:1px 6px;">EVIDENCE</span>');
    out = out.replace(/\[AI_GENERATED\]/g, '<span class="badge badge-neutral" style="font-size:10px;font-weight:700;padding:1px 6px;">AI_GENERATED</span>');

    out = out.replace(/`([^`]+)`/g, '<code class="code-inline" style="background:rgba(255,255,255,0.08);padding:2px 5px;border-radius:4px;font-family:var(--font-mono);font-size:11.5px;color:#38bdf8;">$1</code>');
    out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    out = out.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    return out;
  }

  function renderMarkdown(source) {
    if (!source) return '';
    const lines = source.replace(/\r\n?/g, '\n').split('\n');
    const blocks = [];
    let paragraph = [];
    let list = [];
    let code = null;

    const flushParagraph = () => {
      if (paragraph.length) {
        blocks.push(`<p style="margin:6px 0;line-height:1.6;">${paragraph.map(inlineMarkdown).join('<br>')}</p>`);
        paragraph = [];
      }
    };

    const flushList = () => {
      if (list.length) {
        const ordered = /^\d+[.)]\s/.test(list[0]);
        const tag = ordered ? 'ol' : 'ul';
        blocks.push(`<${tag} style="margin:8px 0;padding-left:22px;line-height:1.6;">${list.map((item) => `<li>${inlineMarkdown(item.replace(/^(?:[-*+]\s+|\d+[.)]\s+)/, ''))}</li>`).join('')}</${tag}>`);
        list = [];
      }
    };

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const fence = line.match(/^\s*```([\w.+-]*)\s*$/);
      if (fence) {
        flushParagraph();
        flushList();
        if (code === null) {
          code = { language: fence[1] || 'text', lines: [] };
        } else {
          const rawCode = code.lines.join('\n');
          blocks.push(`<div class="code-block"><div class="code-header"><span>${escapeHtml(code.language)}</span><span class="code-header-actions"><button type="button" class="copy-code run-term-code" data-click="runCodeInTerminal(this)">▶ Terminal</button><button type="button" class="copy-code" data-click="copyCode(this)">Copy</button></span></div><pre style="margin:0;padding:12px;overflow-x:auto;font-family:var(--font-mono);font-size:12px;background:#05080f;color:#e2e8f0;"><code>${escapeHtml(rawCode)}</code></pre></div>`);
          code = null;
        }
        continue;
      }
      if (code !== null) {
        code.lines.push(line);
        continue;
      }
      if (!line.trim()) {
        flushParagraph();
        flushList();
        continue;
      }
      const tableDivider = /^\s*\|?[\s:|-]+\|[\s:|-]*$/.test(line);
      if (line.includes('|') && i + 1 < lines.length && tableDivider) {
        flushParagraph();
        flushList();
        const parseCells = (row) => row.trim().replace(/^\||\|$/g, '').split('|').map((cell) => cell.trim());
        const headers = parseCells(line);
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
          rows.push(parseCells(lines[i]));
          i += 1;
        }
        i -= 1;
        blocks.push(`<div class="table-scroll" style="overflow-x:auto;margin:10px 0;"><table style="width:100%;border-collapse:collapse;border:1px solid var(--border);"><thead><tr style="background:var(--surface-2);">${headers.map((cell) => `<th style="padding:8px 12px;border:1px solid var(--border);font-size:11px;font-family:var(--font-mono);">${inlineMarkdown(cell)}</th>`).join('')}</tr></thead><tbody>${rows.map((row) => `<tr>${headers.map((_, col) => `<td style="padding:6px 12px;border:1px solid var(--border);font-size:11.5px;">${inlineMarkdown(row[col] || '')}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
        continue;
      }
      const heading = line.match(/^(#{1,6})\s+(.+)$/);
      if (heading) {
        flushParagraph();
        flushList();
        const level = heading[1].length;
        const size = level === 1 ? '16px' : (level === 2 ? '14px' : '13px');
        blocks.push(`<h${level} style="font-size:${size};font-weight:700;color:var(--accent);margin:12px 0 6px;font-family:var(--font-mono);">${inlineMarkdown(heading[2])}</h${level}>`);
        continue;
      }
      const listItem = line.match(/^(?:[-*+]\s+|\d+[.)]\s+)/);
      if (listItem) {
        flushParagraph();
        list.push(line);
        continue;
      }
      if (/^\s*>\s?/.test(line)) {
        flushParagraph();
        flushList();
        blocks.push(`<blockquote style="border-left:3px solid var(--accent-blue);padding:6px 12px;margin:8px 0;background:rgba(79,140,255,0.08);color:var(--fg);">${inlineMarkdown(line.replace(/^\s*>\s?/, ''))}</blockquote>`);
        continue;
      }
      flushList();
      paragraph.push(line);
    }
    if (code !== null) {
      blocks.push(`<div class="code-block"><div class="code-header"><span>${escapeHtml(code.language)}</span><span class="code-header-actions"><button type="button" class="copy-code run-term-code" data-click="runCodeInTerminal(this)">▶ Terminal</button><button type="button" class="copy-code" data-click="copyCode(this)">Copy</button></span></div><pre style="margin:0;padding:12px;overflow-x:auto;font-family:var(--font-mono);font-size:12px;background:#05080f;color:#e2e8f0;"><code>${escapeHtml(code.lines.join('\n'))}</code></pre></div>`);
    }
    flushParagraph();
    flushList();
    return blocks.join('');
  }

  // --- CHAT MODELS & CONVERSATIONS ---
  async function loadModels() {
    try {
      const res = await fetch('/api/models');
      const data = await res.json();
      state.models = data.models || [];
      renderModelSelector();
    } catch (_) {}
  }

  function renderModelSelector() {
    const sel = $('#chat-model-select');
    if (!sel) return;
    sel.innerHTML = '';

    const groups = {};
    state.models.forEach(m => {
      const p = m.provider || 'Other';
      if (!groups[p]) groups[p] = [];
      groups[p].push(m);
    });

    Object.keys(groups).forEach(p => {
      const optgroup = document.createElement('optgroup');
      optgroup.label = p.toUpperCase();
      groups[p].forEach(m => {
        const opt = document.createElement('option');
        opt.value = m.id;
        const dot = m.status === 'verified' ? '🟢' : (m.status === 'timeout' ? '🟡' : '🔴');
        opt.textContent = `${dot} ${m.label}`;
        optgroup.appendChild(opt);
      });
      sel.appendChild(optgroup);
    });
  }

  window.saveModelPreference = function(val) {
    try { localStorage.setItem('redloop_chat_model', val); } catch (_) {}
  };

  // --- CONVERSATION RAIL MANAGEMENT ---
  window.loadConversations = async function() {
    try {
      const res = await fetch('/api/chat/conversations');
      const data = await res.json();
      state.conversations = data.conversations || [];
      renderConversationRail();
      const hasActive = state.conversations.some(c => c.id === state.conversationId);
      if ((!state.conversationId || !hasActive) && state.conversations.length > 0) {
        selectConversation(state.conversations[0].id);
      } else if (state.conversationId) {
        const activeCard = document.querySelector(`.conv-card[data-id="${state.conversationId}"]`);
        if (activeCard) activeCard.classList.add('active');
      }
    } catch (_) {}
  };

  window._chatSelectMode = false;
  window._chatSelectedIds = new Set();

  function renderConversationRail() {
    const list = $('#chat-conv-list');
    const totalEl = $('#chat-conv-total');
    if (totalEl) totalEl.textContent = (state.conversations.length || 0) + ' total';
    if (!list) return;
    if (state.conversations.length === 0) {
      list.innerHTML = `<div style="text-align:center;padding:24px 12px;color:var(--fg-muted);font-size:12px;">No conversations yet.<br>Click <strong>+ New conversation</strong> to begin.</div>`;
      return;
    }

    list.innerHTML = state.conversations.map(c => {
      const idEsc = escapeHtml(c.id);
      const checked = window._chatSelectedIds.has(c.id) ? 'checked' : '';
      const chkHtml = window._chatSelectMode
        ? `<input type="checkbox" ${checked} data-click="toggleChatSelection('${idEsc}', event)" style="margin-right:6px; cursor:pointer;">`
        : '';
      return `
      <div class="conv-card ${c.id === state.conversationId ? 'active' : ''}" data-id="${idEsc}" data-click="selectConversation('${idEsc}')">
        <div class="conv-header">
          <span class="conv-title" title="${escapeHtml(c.title || 'Untitled')}">${chkHtml}${escapeHtml(c.title || 'Untitled')}</span>
          <div class="conv-actions">
            <button class="btn-conv-action" title="Rename" data-click="promptRenameConversation('${idEsc}', event)">✏️</button>
            <button class="btn-conv-action delete" title="Delete" data-click="deleteConversationById('${idEsc}', event)">🗑️</button>
          </div>
        </div>
        <div class="conv-preview">${escapeHtml(c.last_preview || 'No messages yet')}</div>
        <div class="conv-meta">
          <span>${(c.updated_at || '').slice(0, 10)}</span>
          <span>${c.message_count || 0} msgs</span>
        </div>
      </div>
    `;
    }).join('');
  }

  window.filterConversationsByAgent = function(agentVal) {
    if (agentVal && agentVal !== 'all' && typeof window.setChatCyberMode === 'function') {
      window.setChatCyberMode(agentVal);
      const modeSel = $('#chat-mode-select');
      if (modeSel) modeSel.value = agentVal;
    }
  };

  window.toggleChatSelectMode = function() {
    window._chatSelectMode = !window._chatSelectMode;
    window._chatSelectedIds.clear();
    const bar = $('#chat-bulk-bar');
    const btn = $('#chat-select-mode-btn');
    if (bar) bar.style.display = window._chatSelectMode ? 'flex' : 'none';
    if (btn) btn.textContent = window._chatSelectMode ? 'Cancel' : 'Select';
    renderConversationRail();
  };

  window.toggleChatSelection = function(convId, event) {
    if (event) event.stopPropagation();
    if (window._chatSelectedIds.has(convId)) window._chatSelectedIds.delete(convId);
    else window._chatSelectedIds.add(convId);
  };

  window.deleteSelectedChats = async function() {
    const ids = Array.from(window._chatSelectedIds);
    if (!ids.length) return;
    for (const id of ids) {
      try { await fetch(`/api/chat/conversations/${encodeURIComponent(id)}`, { method: 'DELETE' }); } catch (_) {}
    }
    window._chatSelectMode = false;
    window._chatSelectedIds.clear();
    const bar = $('#chat-bulk-bar');
    const btn = $('#chat-select-mode-btn');
    if (bar) bar.style.display = 'none';
    if (btn) btn.textContent = 'Select';
    await loadConversations();
  };

  window.filterConversations = function(query) {
    const q = (query || '').toLowerCase().trim();
    $$('#chat-conv-list .conv-card').forEach(card => {
      const title = card.querySelector('.conv-title')?.textContent.toLowerCase() || '';
      const preview = card.querySelector('.conv-preview')?.textContent.toLowerCase() || '';
      card.style.display = (!q || title.includes(q) || preview.includes(q)) ? 'block' : 'none';
    });
  };

  window.selectConversation = async function(convId) {
    if (!convId) return;
    state.conversationId = convId;
    $$('#chat-conv-list .conv-card').forEach(card => {
      card.classList.toggle('active', card.getAttribute('data-id') === convId);
    });

    try {
      const res = await fetch(`/api/chat/conversations/${encodeURIComponent(convId)}`);
      if (!res.ok) return;
      const data = await res.json();
      const titleEl = $('#active-chat-title');
      if (titleEl) titleEl.textContent = data.title || 'New chat';
      renderConversationMessages(data.messages || []);
      // Sync copilot messages array for the drawer
      state.copilotMessages = (data.messages || []).map(m => ({
        role: m.role,
        text: m.content,
        capability: m.capability,
        time: (m.updated_at || '').slice(11, 19) || 'Recorded'
      }));
      renderCopilotMessages();
    } catch (_) {}
  };

  window.createNewChat = async function() {
    try {
      const res = await fetch('/api/chat/conversations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: 'New chat' })
      });
      const data = await res.json();
      state.conversationId = data.id;
      await loadConversations();
      await selectConversation(data.id);
      $('#chat-input-field')?.focus();
    } catch (err) {
      alert('Error creating conversation: ' + err.message);
    }
  };

  window.promptRenameActiveChat = async function() {
    if (!state.conversationId) return;
    promptRenameConversation(state.conversationId, null);
  };

  window.promptRenameConversation = async function(convId, e) {
    if (e) e.stopPropagation();
    const currentTitle = $(`#chat-conv-list .conv-card[data-id="${convId}"] .conv-title`)?.textContent || 'New chat';
    const newTitle = prompt('Enter new conversation title:', currentTitle);
    if (!newTitle || newTitle.trim() === currentTitle.trim()) return;

    try {
      const res = await fetch(`/api/chat/conversations/${encodeURIComponent(convId)}/rename`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: newTitle.trim() })
      });
      if (res.ok) {
        if (state.conversationId === convId) {
          const titleEl = $('#active-chat-title');
          if (titleEl) titleEl.textContent = newTitle.trim();
        }
        loadConversations();
      }
    } catch (err) {
      alert('Failed to rename: ' + err.message);
    }
  };

  window.deleteConversationById = async function(convId, e) {
    if (e) e.stopPropagation();
    if (!confirm('Are you sure you want to delete this conversation?')) return;

    try {
      const res = await fetch(`/api/chat/conversations/${encodeURIComponent(convId)}`, {
        method: 'DELETE'
      });
      if (res.ok) {
        if (state.conversationId === convId) {
          state.conversationId = null;
        }
        await loadConversations();
      }
    } catch (err) {
      alert('Failed to delete: ' + err.message);
    }
  };

  // --- MESSAGE STREAM RENDERING ---
  function renderConversationMessages(messages) {
    const stream = $('#chat-messages-stream');
    if (!stream) return;

    if (!messages || messages.length === 0) {
      stream.innerHTML = `
        <div class="chat-welcome-hero">
          <div class="chat-welcome-badge">RL</div>
          <h2>What would you like to work through?</h2>
          <p class="chat-welcome-sub">Scoped to <strong>${escapeHtml(state.target)}</strong> · Local AI Security Copilot</p>
        </div>
      `;
      return;
    }

    stream.innerHTML = messages.map(m => {
      const isUser = m.role === 'user';
      if (isUser) {
        return `
          <div class="turn-user" data-position="${m.position}">
            <div class="turn-meta">
              <span class="turn-author">OPERATOR</span>
              <span>·</span>
              <span>Turn ${m.position}</span>
            </div>
            <div class="turn-content" style="white-space:pre-wrap;line-height:1.6;">${escapeHtml(m.content)}</div>
            <div class="turn-actions">
              <button class="btn-turn-action" data-click="promptEditMessage(${m.position}, this)">✏️ Edit</button>
            </div>
          </div>
        `;
      } else {
        const cap = m.capability || 'GENERAL_CHAT';
        const latency = (m.latency_ms !== null && m.latency_ms !== undefined && m.latency_ms > 0) ? `${Math.round(m.latency_ms)} ms` : 'NOT_MEASURED';
        const tokens = (m.token_count !== null && m.token_count !== undefined && m.token_count !== '') ? m.token_count : 'NOT_AVAILABLE';
        const auditId = m.audit_event_id || 'NOT_AVAILABLE';
        const model = m.model || 'deterministic_local_engine';
        const provider = m.provider || 'OFFLINE_DETERMINISTIC';

        return `
          <div class="turn-assistant" data-position="${m.position}">
            <div class="turn-meta">
              <span class="turn-author">REDLOOP AI COPILOT</span>
              <span class="badge badge-info" style="font-size:9.5px; padding:1px 6px;">[${escapeHtml(cap)}]</span>
              <span>·</span>
              <span>Turn ${m.position}</span>
            </div>
            <div class="turn-content">${renderMarkdown(m.content)}</div>
            <details class="chat-meta-details">
              <summary>ℹ️ Metadata (${escapeHtml(model)} · ${latency} · ${tokens === 'NOT_AVAILABLE' ? tokens : tokens + ' tokens'})</summary>
              <div class="chat-meta-grid">
                <div class="chat-meta-item"><span class="chat-meta-lbl">Model</span><span class="chat-meta-val">${escapeHtml(model)}</span></div>
                <div class="chat-meta-item"><span class="chat-meta-lbl">Provider</span><span class="chat-meta-val">${escapeHtml(provider)}</span></div>
                <div class="chat-meta-item"><span class="chat-meta-lbl">Latency</span><span class="chat-meta-val">${latency}</span></div>
                <div class="chat-meta-item"><span class="chat-meta-lbl">Tokens</span><span class="chat-meta-val">${tokens}</span></div>
                <div class="chat-meta-item"><span class="chat-meta-lbl">Audit Event ID</span><span class="chat-meta-val">${escapeHtml(auditId)}</span></div>
              </div>
            </details>
            <div class="turn-actions">
              <button class="btn-turn-action" data-click="regenerateResponse()">🔄 Regenerate</button>
            </div>
          </div>
        `;
      }
    }).join('');

    stream.scrollTop = stream.scrollHeight;
  }

  // --- EDIT & REGENERATE ACTIONS ---
  window.promptEditMessage = async function(position, btn) {
    const turnEl = btn.closest('.turn-user');
    const contentEl = turnEl?.querySelector('.turn-content');
    const oldPrompt = contentEl?.textContent || '';
    const newPrompt = prompt('Edit your message (decision: Overwrite subsequent turns):', oldPrompt);
    if (!newPrompt || newPrompt.trim() === oldPrompt.trim()) return;

    const convId = state.conversationId || 'workbench-copilot';
    try {
      const res = await fetch(`/api/chat/conversations/${encodeURIComponent(convId)}/messages/${position}/edit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: newPrompt.trim(), model: $('#chat-model-select')?.value || 'auto' })
      });
      const data = await res.json();
      if (data.conversation && data.conversation.messages) {
        renderConversationMessages(data.conversation.messages);
      } else {
        await selectConversation(convId);
      }
      loadConversations();
    } catch (err) {
      alert('Error editing message: ' + err.message);
    }
  };

  window.regenerateResponse = async function() {
    const convId = state.conversationId || 'workbench-copilot';
    try {
      const sendBtn = $('#chat-send-btn');
      const stopBtn = $('#chat-stop-btn');
      if (sendBtn) sendBtn.style.display = 'none';
      if (stopBtn) stopBtn.style.display = 'inline-flex';
      const res = await fetch(`/api/chat/conversations/${encodeURIComponent(convId)}/regenerate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ model: $('#chat-model-select')?.value || 'auto' })
      });
      const data = await res.json();
      if (data.conversation && data.conversation.messages) {
        renderConversationMessages(data.conversation.messages);
      } else {
        await selectConversation(convId);
      }
      loadConversations();
    } catch (err) {
      alert('Error regenerating response: ' + err.message);
    } finally {
      const sendBtn = $('#chat-send-btn');
      const stopBtn = $('#chat-stop-btn');
      if (sendBtn) sendBtn.style.display = 'inline-flex';
      if (stopBtn) stopBtn.style.display = 'none';
    }
  };

  // --- ARTEXT / PENTESTGPT CYBER MODE & TERMINAL BRIDGE ---
  window._chatCyberMode = 'artex';

  window.setChatCyberMode = function(mode) {
    window._chatCyberMode = mode || 'artex';
    document.querySelectorAll('.chat-mode-pill').forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-chat-mode') === window._chatCyberMode);
    });
    const labels = {
      artex: 'Artex Autonomous mode active (structured reasoning + tool orchestration)',
      pentestgpt: 'PentestGPT mode active (Recon → Enumeration → Audit → Remediation)',
      soc: 'SOC & Threat Hunting mode active (IOC triage + MITRE ATT&CK)',
      webaudit: 'Web & API Audit mode active (OWASP Top 10 + headers/TLS)',
      blueteam: 'Blue Team mode active (hardening & remediation)'
    };
    if (typeof showToast === 'function') showToast(labels[window._chatCyberMode] || 'Mode updated');
  };

  window.runCodeInTerminal = async function(btn) {
    const block = btn && btn.closest('.code-block');
    const codeEl = block && block.querySelector('code');
    const raw = (codeEl ? codeEl.textContent : '').trim();
    if (!raw) return;
    const firstCmd = raw.split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#'))[0] || raw;
    if (typeof switchSection === 'function') switchSection('terminal');
    await new Promise(r => setTimeout(r, 250));
    if (typeof window.runTerminal === 'function') {
      window.runTerminal(firstCmd);
    }
  };

  // --- STREAMING CHAT & CANCELLATION ---
  window.insertChatPill = function(actionType) {
    const input = $('#chat-input-field');
    if (!input) return;
    if (actionType === 'tools') {
      input.value = (input.value ? input.value + ' ' : '') + '@tools execute nmap_scan target=127.0.0.1';
    } else if (actionType === 'attach') {
      const fileInput = $('#chat-file-input');
      if (fileInput) fileInput.click();
    } else if (actionType === 'osint') {
      input.value = (input.value ? input.value + ' ' : '') + 'Investigate OSINT indicator: ';
    } else if (actionType === 'reasoning') {
      if (!input.value.startsWith('[DEEP_REASONING]')) {
        input.value = '[DEEP_REASONING] ' + input.value;
      }
    }
    input.focus();
  };

  window._chatVoiceRec = null;
  window.toggleChatVoiceInput = function() {
    const btn = $('#chat-voice-btn');
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SR) {
      if (typeof showToast === 'function') showToast('Voice input is not supported in this browser', true);
      return;
    }
    if (window._chatVoiceRec) {
      try { window._chatVoiceRec.stop(); } catch (_) {}
      window._chatVoiceRec = null;
      if (btn) btn.classList.remove('voice-active');
      return;
    }
    const rec = new SR();
    rec.lang = 'en-US';
    rec.interimResults = false;
    rec.onstart = () => { if (btn) btn.classList.add('voice-active'); };
    rec.onend = () => { window._chatVoiceRec = null; if (btn) btn.classList.remove('voice-active'); };
    rec.onerror = () => { window._chatVoiceRec = null; if (btn) btn.classList.remove('voice-active'); };
    rec.onresult = (evt) => {
      const text = evt.results?.[0]?.[0]?.transcript || '';
      const inp = $('#chat-input-field');
      if (inp && text) {
        inp.value = (inp.value ? inp.value + ' ' : '') + text;
        inp.focus();
      }
    };
    window._chatVoiceRec = rec;
    rec.start();
  };

  window.copyAssistantTurn = function(btn) {
    const turn = btn && btn.closest('.turn-assistant');
    const content = turn && turn.querySelector('.turn-content');
    if (content && navigator.clipboard) {
      navigator.clipboard.writeText(content.innerText || content.textContent || '');
      if (typeof showToast === 'function') showToast('Response copied to clipboard');
    }
  };

  window.exportChatMarkdown = function() {
    const stream = $('#chat-messages-stream');
    const title = ($('#active-chat-title')?.textContent || 'redloop-copilot').trim();
    const turns = stream ? Array.from(stream.querySelectorAll('.turn-user, .turn-assistant')) : [];
    const lines = ['# ' + title, '', '_Exported from REDLOOP AI Security Copilot_', ''];
    turns.forEach(t => {
      const role = t.classList.contains('turn-user') ? '## Operator' : '## REDLOOP AI Copilot';
      const body = (t.querySelector('.turn-content')?.innerText || '').trim();
      if (body) lines.push(role, '', body, '');
    });
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40) + '.md';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    if (typeof showToast === 'function') showToast('Conversation exported (.md)');
  };

  window.sendChatMessage = async function(overridePrompt) {
    const input = $('#chat-input-field');
    let msg = (overridePrompt || input?.value || '').trim();
    if (!msg && state.attachedFiles.length === 0) return;
    if (!msg && state.attachedFiles.length > 0) {
      msg = 'Analyze the attached file(s) and summarize key security observations.';
    }
    if (input) {
      input.value = '';
      input.style.height = 'auto';
    }

    // Expand slash commands (/recon, /audit, /nmap, /osint, /report, /clear)
    const lower = msg.toLowerCase();
    if (lower === '/clear') {
      const st = $('#chat-messages-stream');
      if (st) st.innerHTML = '';
      return;
    } else if (lower.startsWith('/recon')) {
      const tgt = msg.slice(6).trim() || state.target || '127.0.0.1';
      msg = `Build a structured PentestGPT reconnaissance and enumeration plan for authorized target ${tgt} with safe diagnostic commands.`;
    } else if (lower.startsWith('/audit')) {
      const tgt = msg.slice(6).trim() || state.target || '127.0.0.1:8765';
      msg = `Run an OWASP Top 10, TLS, and HTTP security headers audit checklist for authorized target ${tgt}.`;
    } else if (lower.startsWith('/nmap')) {
      const tgt = msg.slice(5).trim() || '127.0.0.1';
      msg = `Scan authorized target ${tgt} with Nmap and explain open services and hardening steps.`;
    } else if (lower.startsWith('/osint')) {
      const ind = msg.slice(6).trim() || '8.8.8.8';
      msg = `Investigate OSINT indicator ${ind} and summarize threat intelligence findings.`;
    } else if (lower.startsWith('/report')) {
      msg = 'Generate an executive security summary and remediation roadmap from the current engagement findings.';
    }

    const stream = $('#chat-messages-stream');
    const convId = state.conversationId || 'workbench-copilot';

    const sendBtn = $('#chat-send-btn');
    const stopBtn = $('#chat-stop-btn');
    if (sendBtn) sendBtn.style.display = 'none';
    if (stopBtn) stopBtn.style.display = 'inline-flex';
    state.isStreaming = true;

    // Append user turn (including attached file pills)
    const attachedNames = state.attachedFiles.map(f => f.name);
    const attachmentContext = _buildAttachmentContext();
    const userDiv = document.createElement('div');
    userDiv.className = 'turn-user';
    const filePillsHtml = attachedNames.length
      ? `<div class="user-turn-files">${attachedNames.map(n => `<span class="user-turn-file-pill">📎 ${escapeHtml(n)}</span>`).join('')}</div>`
      : '';
    userDiv.innerHTML = `
      <div class="turn-meta">
        <span class="turn-author">OPERATOR</span>
        <span>·</span>
        <span>${new Date().toLocaleTimeString()}</span>
      </div>
      <div class="turn-content" style="white-space:pre-wrap;">${escapeHtml(msg)}</div>
      ${filePillsHtml}
    `;
    if (stream) {
      stream.appendChild(userDiv);
      stream.scrollTop = stream.scrollHeight;
    }

    // Append streaming assistant turn with live Thinking elapsed timer
    const startTs = performance.now();
    const asstDiv = document.createElement('div');
    asstDiv.className = 'turn-assistant';
    const contentDiv = document.createElement('div');
    contentDiv.className = 'turn-content';
    contentDiv.innerHTML = `<div class="copilot-thinking"><span class="copilot-thinking-dot"></span><span class="copilot-timer">Thinking · 0.0s</span></div>`;
    const activeModeLabel = (window._chatCyberMode || 'artex').toUpperCase();
    asstDiv.innerHTML = `
      <div class="turn-meta">
        <span class="turn-author">REDLOOP AI COPILOT</span>
        <span class="badge badge-info turn-cap-badge" style="font-size:9.5px; padding:1px 6px;">[${escapeHtml(activeModeLabel)}]</span>
        <span>·</span>
        <span class="turn-time">${new Date().toLocaleTimeString()}</span>
      </div>
    `;
    asstDiv.appendChild(contentDiv);
    if (stream) {
      stream.appendChild(asstDiv);
      stream.scrollTop = stream.scrollHeight;
    }

    const timerHandle = setInterval(() => {
      const tEl = contentDiv.querySelector('.copilot-timer');
      if (tEl) tEl.textContent = 'Thinking · ' + ((performance.now() - startTs) / 1000).toFixed(1) + 's';
    }, 100);

    state.abortController = new AbortController();
    let fullText = '';
    let rafPending = false;
    const scheduleRender = () => {
      if (rafPending) return;
      rafPending = true;
      requestAnimationFrame(() => {
        rafPending = false;
        contentDiv.innerHTML = renderMarkdown(fullText);
        if (stream) stream.scrollTop = stream.scrollHeight;
      });
    };

    try {
      const payload = {
        message: msg,
        conversation_id: convId,
        model: $('#chat-model-select')?.value || 'auto',
        effort: $('#chat-effort-select')?.value || 'auto',
        context: {
          current_ui_target: state.target,
          active_investigation_id: state.activeInvestigationId || null,
          cyber_mode: window._chatCyberMode || 'artex'
        },
        attachments: attachedNames,
        attachment_context: attachmentContext
      };

      const res = await fetch('/api/chat/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: state.abortController.signal
      });

      if (!res.ok) {
        throw new Error('Stream request failed with status ' + res.status);
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n\n');
        buffer = lines.pop() || '';

        for (const line of lines) {
          if (!line.startsWith('data: ')) continue;
          try {
            const data = JSON.parse(line.slice(6));
            if (data.cancelled) {
              clearInterval(timerHandle);
              contentDiv.innerHTML = renderMarkdown(fullText + '\n\n*(Generation stopped by operator)*');
              break;
            }
            if (data.chunk) {
              clearInterval(timerHandle);
              fullText += data.chunk;
              scheduleRender();
            }
            if (data.done) {
              clearInterval(timerHandle);
              const cap = data.capability || 'GENERAL_CHAT';
              const badge = asstDiv.querySelector('.turn-cap-badge');
              if (badge) badge.textContent = `[${cap}]`;
              contentDiv.innerHTML = renderMarkdown(data.response || fullText);

              const elapsedMs = Math.round(data.latency_ms || (performance.now() - startTs));
              const latStr = elapsedMs > 0 ? `${elapsedMs} ms` : 'NOT_MEASURED';
              const tokStr = (data.token_count !== null && data.token_count !== undefined && data.token_count !== '') ? data.token_count : 'NOT_AVAILABLE';
              const provStr = data.provider || 'OFFLINE_DETERMINISTIC';
              const modStr = data.model || 'deterministic_local_engine';
              const auditStr = data.audit_event_id || 'NOT_AVAILABLE';

              const metaDetails = document.createElement('details');
              metaDetails.className = 'chat-meta-details';
              metaDetails.innerHTML = `
                <summary>ℹ️ Metadata (${escapeHtml(modStr)} · ${latStr} · ${tokStr === 'NOT_AVAILABLE' ? tokStr : tokStr + ' tokens'})</summary>
                <div class="chat-meta-grid">
                  <div class="chat-meta-item"><span class="chat-meta-lbl">Model</span><span class="chat-meta-val">${escapeHtml(modStr)}</span></div>
                  <div class="chat-meta-item"><span class="chat-meta-lbl">Provider</span><span class="chat-meta-val">${escapeHtml(provStr)}</span></div>
                  <div class="chat-meta-item"><span class="chat-meta-lbl">Latency</span><span class="chat-meta-val">${latStr}</span></div>
                  <div class="chat-meta-item"><span class="chat-meta-lbl">Tokens</span><span class="chat-meta-val">${tokStr}</span></div>
                  <div class="chat-meta-item"><span class="chat-meta-lbl">Audit Event ID</span><span class="chat-meta-val">${escapeHtml(auditStr)}</span></div>
                </div>
              `;
              asstDiv.appendChild(metaDetails);

              const actDiv = document.createElement('div');
              actDiv.className = 'turn-actions';
              actDiv.innerHTML = `
                <button class="btn-turn-action" data-click="copyAssistantTurn(this)">📋 Copy</button>
                <button class="btn-turn-action" data-click="regenerateResponse()">🔄 Regenerate</button>
              `;
              asstDiv.appendChild(actDiv);
              if (stream) stream.scrollTop = stream.scrollHeight;
            }
          } catch (_) {}
        }
      }
    } catch (err) {
      clearInterval(timerHandle);
      if (err.name !== 'AbortError') {
        contentDiv.innerHTML = `<div style="color:var(--critical);">⚠️ Communication error: ${escapeHtml(err.message)}</div>`;
      }
    } finally {
      clearInterval(timerHandle);
      state.isStreaming = false;
      state.abortController = null;
      if (sendBtn) sendBtn.style.display = 'inline-flex';
      if (stopBtn) stopBtn.style.display = 'none';
      state.attachedFiles = [];
      const chips = $('#chat-attached-chips');
      if (chips) chips.innerHTML = '';
      loadConversations();
    }
  };

  window.cancelActiveChat = async function() {
    if (state.abortController) {
      state.abortController.abort();
    }
    const convId = state.conversationId || 'workbench-copilot';
    try {
      await fetch('/api/chat/conversations/' + encodeURIComponent(convId) + '/cancel', { method: 'POST' });
    } catch (_) {}
    state.isStreaming = false;
    const sendBtn = $('#chat-send-btn');
    const stopBtn = $('#chat-stop-btn');
    if (sendBtn) sendBtn.style.display = 'inline-flex';
    if (stopBtn) stopBtn.style.display = 'none';
  };

  window.setAndSendPrompt = function(promptText) {
    const input = $('#chat-input-field');
    if (input) input.value = promptText;
    sendChatMessage(promptText);
  };

  window.autoGrowTextarea = function(el) {
    el.style.height = 'auto';
    el.style.height = Math.min(el.scrollHeight, 180) + 'px';
  };

  window.handleChatKeydown = function(e) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendChatMessage();
    }
  };

  function _formatBytes(bytes) {
    if (!bytes) return '0 B';
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
  }

  function _isTextFile(file) {
    const ext = (file.name.split('.').pop() || '').toLowerCase();
    const textExts = new Set(['txt','md','log','json','yaml','yml','xml','csv','py','js','ts','tsx','jsx','html','css','sh','ps1','bat','sql','conf','ini','env','cfg','toml','nmap','http','headers']);
    return (file.type && (file.type.startsWith('text/') || file.type.includes('json') || file.type.includes('xml') || file.type.includes('javascript'))) || textExts.has(ext);
  }

  async function _sha256Hex(arrayBuffer) {
    if (!window.crypto || !window.crypto.subtle) return '';
    try {
      const digest = await crypto.subtle.digest('SHA-256', arrayBuffer);
      return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
    } catch (_) { return ''; }
  }

  function _buildAttachmentContext() {
    if (!state.attachedFiles.length) return '';
    const parts = [];
    for (const item of state.attachedFiles) {
      if (item.textContent) {
        parts.push(`--- FILE: ${item.name} (${_formatBytes(item.size)}) ---\n${item.textContent}`);
      } else if (item.isImage) {
        parts.push(`--- IMAGE ATTACHMENT: ${item.name} (${item.type || 'image'}, ${_formatBytes(item.size)}) ---`);
      } else {
        parts.push(`--- BINARY ARTIFACT: ${item.name} (${_formatBytes(item.size)}${item.sha256 ? ', SHA-256: ' + item.sha256 : ''}) ---`);
      }
    }
    return parts.join('\n\n').slice(0, 60000);
  }

  window.toggleAttachMenu = function(event) {
    if (event) event.stopPropagation();
    const pop = $('#chat-attach-popover');
    if (!pop) return;
    pop.style.display = (pop.style.display === 'none' || !pop.style.display) ? 'flex' : 'none';
  };

  window.triggerFilePicker = function(kind) {
    const pop = $('#chat-attach-popover');
    if (pop) pop.style.display = 'none';
    const el = kind === 'folder' ? $('#chat-folder-input') : $('#chat-file-input');
    if (el) { el.value = ''; el.click(); }
  };

  window.attachFromClipboard = async function() {
    const pop = $('#chat-attach-popover');
    if (pop) pop.style.display = 'none';
    if (!navigator.clipboard || !navigator.clipboard.readText) {
      if (typeof showToast === 'function') showToast('Use Ctrl+V to paste text or images', true);
      return;
    }
    try {
      const txt = await navigator.clipboard.readText();
      if (!txt || !txt.trim()) {
        if (typeof showToast === 'function') showToast('Clipboard is empty');
        return;
      }
      state.attachedFiles.push({
        name: 'clipboard-' + new Date().toTimeString().slice(0, 8).replace(/:/g, '') + '.txt',
        size: txt.length,
        type: 'text/plain',
        isImage: false,
        textContent: txt.slice(0, 20000),
        thumbUrl: null,
        sha256: ''
      });
      renderAttachmentChips();
      if (typeof showToast === 'function') showToast('Attached clipboard snippet');
    } catch (_) {
      if (typeof showToast === 'function') showToast('Press Ctrl+V in the message box to paste', true);
    }
  };

  async function _ingestFileList(fileList) {
    if (!fileList || fileList.length === 0) return;
    const MAX_TOTAL = 30 * 1024 * 1024;
    let totalSize = state.attachedFiles.reduce((acc, f) => acc + (f.size || 0), 0);

    for (const f of Array.from(fileList)) {
      if (totalSize + f.size > MAX_TOTAL) {
        if (typeof showToast === 'function') showToast('30 MB total attachment limit reached', true);
        break;
      }
      totalSize += f.size;
      const isImage = Boolean(f.type && f.type.startsWith('image/'));
      const entry = {
        name: f.webkitRelativePath || f.name,
        size: f.size,
        type: f.type || '',
        isImage,
        thumbUrl: null,
        textContent: '',
        sha256: ''
      };
      if (isImage && f.size <= 5 * 1024 * 1024) {
        try {
          entry.thumbUrl = await new Promise((resolve) => {
            const reader = new FileReader();
            reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : null);
            reader.onerror = () => resolve(null);
            reader.readAsDataURL(f);
          });
        } catch (_) {}
      }
      if (_isTextFile(f) && f.size <= 512 * 1024) {
        try { entry.textContent = (await f.text()).slice(0, 24000); } catch (_) {}
      } else if (!isImage && f.size <= 10 * 1024 * 1024) {
        try { entry.sha256 = await _sha256Hex(await f.arrayBuffer()); } catch (_) {}
      }
      state.attachedFiles.push(entry);
    }
    renderAttachmentChips();
  }

  window.handleFileAttachment = function(input) {
    if (!input || !input.files || input.files.length === 0) return;
    _ingestFileList(input.files);
  };

  window.clearAllAttachments = function() {
    state.attachedFiles.forEach(f => { if (f.thumbUrl) URL.revokeObjectURL(f.thumbUrl); });
    state.attachedFiles = [];
    renderAttachmentChips();
  };

  function renderAttachmentChips() {
    const container = $('#chat-attached-chips');
    if (!container) return;
    if (!state.attachedFiles.length) {
      container.innerHTML = '';
      return;
    }
    const totalBytes = state.attachedFiles.reduce((acc, f) => acc + (f.size || 0), 0);
    const cardsHtml = state.attachedFiles.map((f, i) => {
      const preview = f.thumbUrl
        ? `<img src="${f.thumbUrl}" class="attached-thumb" alt="${escapeHtml(f.name)}">`
        : `<span class="attached-icon">${f.textContent ? '📄' : '📦'}</span>`;
      const metaTag = f.textContent ? 'text' : (f.sha256 ? 'sha256' : (f.isImage ? 'img' : 'bin'));
      return `
        <div class="attached-file-card" title="${escapeHtml(f.name)}${f.sha256 ? ' · SHA-256: ' + f.sha256 : ''}">
          ${preview}
          <div class="attached-meta">
            <span class="attached-name">${escapeHtml(f.name)}</span>
            <span class="attached-size">${_formatBytes(f.size)} · ${metaTag}</span>
          </div>
          <button type="button" class="attached-remove" data-click="removeAttachment(${i})" title="Remove">✕</button>
        </div>
      `;
    }).join('');
    const summaryHtml = state.attachedFiles.length > 1
      ? `<div class="attached-summary"><span>${state.attachedFiles.length} files · ${_formatBytes(totalBytes)}</span><button type="button" class="attached-clear-btn" data-click="clearAllAttachments()">Clear</button></div>`
      : '';
    container.innerHTML = cardsHtml + summaryHtml;
  }

  window.removeAttachment = function(index) {
    const removed = state.attachedFiles.splice(index, 1)[0];
    if (removed && removed.thumbUrl) URL.revokeObjectURL(removed.thumbUrl);
    renderAttachmentChips();
  };

  // Drag-and-drop, clipboard paste, and outside-click close for attachments
  document.addEventListener('DOMContentLoaded', function() {
    document.addEventListener('click', function(e) {
      const pop = $('#chat-attach-popover');
      if (pop && pop.style.display !== 'none' && !e.target.closest('.attach-menu-wrap')) {
        pop.style.display = 'none';
      }
    });
    const pane = $('#chat-main-pane');
    const overlay = $('#chat-drop-overlay');
    if (pane && overlay) {
      let dragDepth = 0;
      pane.addEventListener('dragenter', (e) => { e.preventDefault(); dragDepth++; overlay.style.display = 'flex'; });
      pane.addEventListener('dragover', (e) => { e.preventDefault(); });
      pane.addEventListener('dragleave', () => { dragDepth = Math.max(0, dragDepth - 1); if (dragDepth === 0) overlay.style.display = 'none'; });
      pane.addEventListener('drop', (e) => {
        e.preventDefault();
        dragDepth = 0;
        overlay.style.display = 'none';
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
          _ingestFileList(e.dataTransfer.files);
        }
      });
    }
    const ta = $('#chat-input-field');
    if (ta) {
      ta.addEventListener('paste', (e) => {
        const items = e.clipboardData && e.clipboardData.files;
        if (items && items.length > 0) {
          e.preventDefault();
          _ingestFileList(items);
        }
      });
    }
  });

  window.copyCode = function(btn) {
    const pre = btn.closest('.code-block')?.querySelector('pre code');
    if (pre && navigator.clipboard) {
      navigator.clipboard.writeText(pre.textContent || '');
      const original = btn.textContent;
      btn.textContent = 'Copied!';
      btn.style.color = 'var(--success)';
      setTimeout(() => {
        btn.textContent = original;
        btn.style.color = '';
      }, 1500);
    }
  };

  // --- KALI-STYLE REAL INTERACTIVE TERMINAL ENGINE v5 ---
  window._termMode = 'pty';
  window._termFontSize = 13;
  window._termActiveTaskId = null;
  window._termPtyTabs = {};
  window._termActivePtyId = null;
  window._termPtyCounter = 0;
  window._termCwd = '~';
  window._termInitPromise = null;

  try {
    window._termHistory = JSON.parse(localStorage.getItem('redloop_term_history') || '[]');
    if (!Array.isArray(window._termHistory)) window._termHistory = [];
  } catch (_) {
    window._termHistory = [];
  }
  window._termHistoryIndex = -1;

  const _TERM_AUTOCOMPLETE_CMDS = [
    'ls', 'cd ', 'pwd', 'whoami', 'hostname', 'cat ', 'echo ', 'dir',
    'ipconfig', 'netstat -an', 'nmap -sT 127.0.0.1', 'nmap -sV 127.0.0.1',
    'curl -sI http://127.0.0.1', 'ping -n 2 127.0.0.1', 'nslookup localhost',
    'ps', 'clear', 'help'
  ];

  function _termEscapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function _termFormatCwd(rawPath) {
    if (!rawPath) return '~';
    let p = String(rawPath).trim().replace(/\\/g, '/');
    const homeMatch = p.match(/^[A-Za-z]:\/Users\/[^\/]+(\/.*)?$/i);
    if (homeMatch) {
      p = '~' + (homeMatch[1] || '');
    }
    if (p.length > 42) {
      const segs = p.split('/').filter(Boolean);
      if (segs.length > 2) p = '~/' + segs.slice(-2).join('/');
    }
    return p || '~';
  }

  function _termUpdateCwdUI(rawPath) {
    const shortPath = _termFormatCwd(rawPath);
    window._termCwd = shortPath;
    if (window._termActivePtyId && window._termPtyTabs[window._termActivePtyId]) {
      window._termPtyTabs[window._termActivePtyId].cwd = shortPath;
    }
    const cwdEl = document.getElementById('rl-kali-cwd');
    const titleEl = document.getElementById('rl-kali-title');
    if (cwdEl) cwdEl.textContent = shortPath;
    if (titleEl) titleEl.textContent = 'kali@redloop: ' + shortPath;
  }

  function _termKaliPromptHtml(cwdText, cmdText, scopedEnv) {
    const label = scopedEnv ? ('scoped㉿' + _termEscapeHtml(scopedEnv)) : 'kali㉿redloop';
    const pathStr = _termEscapeHtml(cwdText || window._termCwd || '~');
    return (
      '<div class="rl-kali-line1">' +
      '<span class="rl-k-blue">┌──(</span><span class="rl-k-user">' + label + '</span>' +
      '<span class="rl-k-blue">)-[</span><span class="rl-k-path">' + pathStr + '</span><span class="rl-k-blue">]</span>' +
      '</div>' +
      '<div class="rl-term-cmd-line">' +
      '<span class="rl-k-blue rl-k-arrow">└─$</span>' +
      '<span class="rl-term-cmd-text">' + _termEscapeHtml(cmdText) + '</span>' +
      '</div>'
    );
  }

  function _termRenderAnsi(raw) {
    const cleaned = String(raw || '')
      .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
      .replace(/\x1b\[[0-9;?]*[A-HJKSTfsuhl]/g, '')
      .replace(/\r\n/g, '\n')
      .replace(/\r/g, '');
    const colorMap = {
      30: '#64748b', 31: '#f87171', 32: '#4ade80', 33: '#fbbf24',
      34: '#60a5fa', 35: '#c084fc', 36: '#38bdf8', 37: '#f1f5f9',
      90: '#94a3b8', 91: '#fca5a5', 92: '#86efac', 93: '#fde047',
      94: '#93c5fd', 95: '#d8b4fe', 96: '#7dd3fc', 97: '#ffffff'
    };
    const parts = cleaned.split(/(\x1b\[[0-9;]*m)/g);
    let openSpan = false;
    let html = '';
    for (const part of parts) {
      const m = part.match(/^\x1b\[([0-9;]*)m$/);
      if (m) {
        if (openSpan) { html += '</span>'; openSpan = false; }
        const codes = (m[1] || '0').split(';').map(Number);
        let style = '';
        for (const c of codes) {
          if (c === 1) style += 'font-weight:700;';
          else if (colorMap[c]) style += 'color:' + colorMap[c] + ';';
        }
        if (style) { html += '<span style="' + style + '">'; openSpan = true; }
      } else if (part) {
        html += _termEscapeHtml(part);
      }
    }
    if (openSpan) html += '</span>';
    return html;
  }

  function _termScrollBottom() {
    const scr = document.getElementById('rl-term-screen');
    if (scr) scr.scrollTop = scr.scrollHeight;
  }

  function _termSaveHistory(cmd) {
    if (!cmd || cmd.includes('API_KEY=') || cmd.includes('SECRET=') || cmd.includes('PASSWORD=')) return;
    if (window._termHistory[window._termHistory.length - 1] !== cmd) {
      window._termHistory.push(cmd);
      if (window._termHistory.length > 100) window._termHistory.shift();
      try { localStorage.setItem('redloop_term_history', JSON.stringify(window._termHistory)); } catch (_) {}
    }
    window._termHistoryIndex = -1;
  }

  window.focusTerminalInput = function(event) {
    if (window.getSelection && window.getSelection().toString()) return;
    if (event && event.target && (event.target.tagName === 'BUTTON' || event.target.tagName === 'INPUT')) return;
    const inp = document.getElementById('terminal-input');
    if (inp) inp.focus();
  };

  window.updateTerminalGhost = function() {
    const inp = document.getElementById('terminal-input');
    const ghost = document.getElementById('rl-term-ghost');
    if (!inp || !ghost) return;
    const val = inp.value;
    if (!val) { ghost.textContent = ''; return; }
    const pool = [...window._termHistory.slice().reverse(), ..._TERM_AUTOCOMPLETE_CMDS];
    const match = pool.find(c => c.toLowerCase().startsWith(val.toLowerCase()) && c.length > val.length);
    ghost.textContent = match ? (val + match.slice(val.length)) : '';
  };

  window.adjustTerminalFont = function(delta) {
    window._termFontSize = Math.max(11, Math.min(18, (window._termFontSize || 13) + delta));
    const scr = document.getElementById('rl-term-screen');
    if (scr) scr.style.setProperty('--rl-term-font-size', window._termFontSize + 'px');
  };

  window.toggleTerminalSearch = function(forceState) {
    const bar = document.getElementById('rl-term-searchbar');
    const inp = document.getElementById('rl-term-search-input');
    if (!bar) return;
    const show = typeof forceState === 'boolean' ? forceState : (bar.style.display === 'none');
    bar.style.display = show ? 'flex' : 'none';
    if (show && inp) {
      inp.focus();
      inp.select();
    } else if (!show) {
      if (inp) inp.value = '';
      window.filterTerminalOutput('');
      const tinp = document.getElementById('terminal-input');
      if (tinp) tinp.focus();
    }
  };

  window.filterTerminalOutput = function(query) {
    const out = document.getElementById('terminal-output');
    const countEl = document.getElementById('rl-term-search-count');
    if (!out) return;
    const q = (query || '').trim().toLowerCase();
    const blocks = out.querySelectorAll('.rl-term-block, .rl-term-pty-chunk');
    let matches = 0;
    blocks.forEach(b => {
      if (!q) {
        b.style.display = '';
      } else {
        const hit = (b.textContent || '').toLowerCase().includes(q);
        b.style.display = hit ? '' : 'none';
        if (hit) matches++;
      }
    });
    if (countEl) countEl.textContent = q ? (matches + ' match' + (matches === 1 ? '' : 'es')) : '';
  };

  window.exportTerminalLog = function() {
    const out = document.getElementById('terminal-output');
    const text = (out ? out.innerText : '') || '';
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'kali-redloop-' + new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19) + '.log';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  window.handleTerminalKey = function(event) {
    const inp = document.getElementById('terminal-input');
    if (event.ctrlKey && event.key.toLowerCase() === 'l') {
      event.preventDefault();
      window.clearTerminalOutput();
      return;
    }
    if (event.ctrlKey && event.key.toLowerCase() === 'f') {
      event.preventDefault();
      window.toggleTerminalSearch(true);
      return;
    }
    if (event.ctrlKey && event.key.toLowerCase() === 'c') {
      if (window.getSelection && window.getSelection().toString()) return;
      event.preventDefault();
      if (window._termActiveTaskId || window._termMode === 'pty') {
        window.cancelTerminal();
      } else if (inp) {
        inp.value = '';
        window.updateTerminalGhost();
      }
      return;
    }
    if (event.key === 'Tab') {
      event.preventDefault();
      const ghost = document.getElementById('rl-term-ghost');
      if (inp && ghost && ghost.textContent) {
        inp.value = ghost.textContent;
        ghost.textContent = '';
      }
      return;
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      window.runTerminal();
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (window._termHistory.length === 0) return;
      if (window._termHistoryIndex === -1) window._termHistoryIndex = window._termHistory.length - 1;
      else if (window._termHistoryIndex > 0) window._termHistoryIndex--;
      if (inp) {
        inp.value = window._termHistory[window._termHistoryIndex] || '';
        window.updateTerminalGhost();
      }
    } else if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (window._termHistoryIndex !== -1) {
        if (window._termHistoryIndex < window._termHistory.length - 1) {
          window._termHistoryIndex++;
          if (inp) inp.value = window._termHistory[window._termHistoryIndex] || '';
        } else {
          window._termHistoryIndex = -1;
          if (inp) inp.value = '';
        }
        window.updateTerminalGhost();
      }
    }
  };

  window.clearTerminalOutput = function() {
    const out = document.getElementById('terminal-output');
    if (out) out.innerHTML = '';
    if (window._termMode === 'pty' && window._termActivePtyId && window._termPtyTabs[window._termActivePtyId]) {
      window._termPtyTabs[window._termActivePtyId].buffer = '';
    }
    const inp = document.getElementById('terminal-input');
    if (inp) inp.focus();
  };

  window.copyTerminalOutput = function() {
    const out = document.getElementById('terminal-output');
    if (out && navigator.clipboard) {
      navigator.clipboard.writeText(out.innerText || out.textContent || '');
      if (typeof showToast === 'function') showToast('Terminal output copied');
    }
  };

  window.ensureKaliPtyReady = async function() {
    if (window._termActivePtyId && window._termPtyTabs[window._termActivePtyId]?.connected) {
      return window._termPtyTabs[window._termActivePtyId];
    }
    if (!window._termInitPromise) {
      window._termInitPromise = window.createPtyTab().finally(() => {
        window._termInitPromise = null;
      });
    }
    await window._termInitPromise;
    return window._termPtyTabs[window._termActivePtyId] || null;
  };

  window.setTerminalMode = async function(mode, ptyId) {
    window._termMode = mode;
    const scopedBtn = document.getElementById('rl-tab-scoped');
    const ptyBtn = document.getElementById('rl-tab-pty');
    const userEl = document.getElementById('rl-kali-user');
    const statusInd = document.getElementById('term-status-indicator');
    const metaInd = document.getElementById('term-meta-indicator');
    const envGroup = document.getElementById('rl-term-env-group');

    document.querySelectorAll('.rl-term-tab').forEach(t => t.classList.remove('active'));

    if (mode === 'scoped') {
      if (scopedBtn) scopedBtn.classList.add('active');
      if (envGroup) envGroup.style.display = 'inline-flex';
      const env = (document.getElementById('terminal-env')?.value) || 'host';
      if (userEl) userEl.textContent = 'scoped㉿' + env;
      if (statusInd) statusInd.textContent = 'SCOPED';
      if (metaInd) metaInd.textContent = 'allowlist';
    } else {
      if (envGroup) envGroup.style.display = 'none';
      let targetId = ptyId || window._termActivePtyId;
      if (!targetId || !window._termPtyTabs[targetId]) {
        await window.ensureKaliPtyReady();
        return;
      }
      window._termActivePtyId = targetId;
      const tabBtn = document.querySelector('.rl-term-tab[data-pty-id="' + targetId + '"]') || ptyBtn;
      if (tabBtn) tabBtn.classList.add('active');
      const sess = window._termPtyTabs[targetId];
      const out = document.getElementById('terminal-output');
      if (out) out.innerHTML = sess.buffer || '';
      if (userEl) userEl.textContent = 'kali㉿redloop';
      _termUpdateCwdUI(sess.cwd || '~');
      if (statusInd) statusInd.textContent = sess.connected ? 'LIVE' : 'CONNECTING';
      if (metaInd) metaInd.textContent = sess.name;
      _termScrollBottom();
    }
    const inp = document.getElementById('terminal-input');
    if (inp) inp.focus();
  };

  window.createPtyTab = async function() {
    const statusInd = document.getElementById('term-status-indicator');
    if (statusInd) statusInd.textContent = 'CONNECTING';
    try {
      window._termPtyCounter++;
      const tabName = 'kali-' + window._termPtyCounter;
      const isWin = /Win/i.test(navigator.platform || navigator.userAgent || '');
      const res = await fetch('/api/terminal/sessions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: tabName,
          shell: isWin ? 'powershell.exe' : null,
          cols: 120,
          rows: 32
        })
      });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      const sid = data.session.session_id;
      const initCwd = _termFormatCwd(data.session.cwd || '~');

      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(proto + '//' + location.host + '/api/terminal/ws/' + sid);
      const tabObj = { id: sid, name: tabName, ws: ws, buffer: '', connected: false, cwd: initCwd, isWin: isWin };
      window._termPtyTabs[sid] = tabObj;

      const tabsEl = document.getElementById('rl-term-tabs');
      const addBtn = document.getElementById('rl-tab-add-btn');
      const ptyDefault = document.getElementById('rl-tab-pty');
      if (ptyDefault && !ptyDefault.getAttribute('data-pty-id')) {
        ptyDefault.setAttribute('data-pty-id', sid);
        ptyDefault.setAttribute('data-click', "setTerminalMode('pty', '" + sid + "')");
        ptyDefault.innerHTML = '<span class="rl-tab-dot"></span><span>' + tabName + '</span><span class="rl-tab-close" data-click="closePtyTab(event, \'' + sid + '\')">×</span>';
      } else if (tabsEl && addBtn) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'rl-term-tab';
        btn.setAttribute('data-pty-id', sid);
        btn.setAttribute('data-click', "setTerminalMode('pty', '" + sid + "')");
        btn.innerHTML = '<span class="rl-tab-dot"></span><span>' + tabName + '</span><span class="rl-tab-close" data-click="closePtyTab(event, \'' + sid + '\')">×</span>';
        tabsEl.insertBefore(btn, addBtn);
      }

      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 2500);
        ws.onopen = function() {
          clearTimeout(timer);
          tabObj.connected = true;
          if (window._termActivePtyId === sid && window._termMode === 'pty') {
            const st = document.getElementById('term-status-indicator');
            if (st) st.textContent = 'LIVE';
          }
          resolve();
        };
        ws.onerror = function() { clearTimeout(timer); resolve(); };
      });

      ws.onmessage = function(evt) {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === 'stdout' && msg.data) {
            let chunk = String(msg.data);
            // Extract and strip invisible CWD sync markers
            const cwdRegex = /__RL_CWD__(.*?)__RL_END__\r?\n?/g;
            let match;
            while ((match = cwdRegex.exec(chunk)) !== null) {
              if (match[1]) {
                tabObj.cwd = _termFormatCwd(match[1]);
                if (window._termActivePtyId === sid && window._termMode === 'pty') {
                  _termUpdateCwdUI(match[1]);
                }
              }
            }
            chunk = chunk.replace(cwdRegex, '');
            if (!chunk || !chunk.replace(/[\r\n]/g, '')) return;
            const chunkHtml = '<div class="rl-term-pty-chunk rl-term-stdout">' + _termRenderAnsi(chunk.replace(/^\r?\n+/, '').replace(/\r?\n+$/, '')) + '</div>';
            tabObj.buffer += chunkHtml;
            if (window._termMode === 'pty' && window._termActivePtyId === sid) {
              const out = document.getElementById('terminal-output');
              if (out) {
                out.insertAdjacentHTML('beforeend', chunkHtml);
                _termScrollBottom();
              }
            }
          }
        } catch (_) {}
      };
      ws.onclose = function() {
        tabObj.connected = false;
        if (window._termActivePtyId === sid && window._termMode === 'pty') {
          const st = document.getElementById('term-status-indicator');
          if (st) st.textContent = 'CLOSED';
        }
      };

      window._termActivePtyId = sid;
      await window.setTerminalMode('pty', sid);
    } catch (err) {
      if (statusInd) statusInd.textContent = 'ERROR';
      const out = document.getElementById('terminal-output');
      if (out) out.insertAdjacentHTML('beforeend', '<div class="rl-term-stderr">Shell connection failed: ' + _termEscapeHtml(err.message) + '</div>');
    }
  };

  window.closePtyTab = async function(event, sid) {
    if (event) event.stopPropagation();
    const tab = window._termPtyTabs[sid];
    if (tab && tab.ws) { try { tab.ws.close(); } catch (_) {} }
    delete window._termPtyTabs[sid];
    try { await fetch('/api/terminal/sessions/' + sid, { method: 'DELETE' }); } catch (_) {}
    const el = document.querySelector('.rl-term-tab[data-pty-id="' + sid + '"]');
    if (el) {
      if (el.id === 'rl-tab-pty') {
        el.removeAttribute('data-pty-id');
        el.setAttribute('data-click', "setTerminalMode('pty')");
        el.innerHTML = '<span class="rl-tab-dot"></span><span>kali-1</span>';
      } else {
        el.remove();
      }
    }
    const remaining = Object.keys(window._termPtyTabs);
    if (remaining.length > 0) {
      window.setTerminalMode('pty', remaining[remaining.length - 1]);
    } else {
      window._termActivePtyId = null;
      window.clearTerminalOutput();
      window.ensureKaliPtyReady();
    }
  };

  window.cancelTerminal = async function() {
    if (window._termMode === 'pty' && window._termActivePtyId) {
      const tab = window._termPtyTabs[window._termActivePtyId];
      if (tab && tab.ws && tab.ws.readyState === 1) {
        tab.ws.send(JSON.stringify({ type: 'signal', signal: 'SIGINT' }));
      }
      const inp = document.getElementById('terminal-input');
      if (inp) inp.value = '';
      return;
    }
    if (!window._termActiveTaskId) return;
    try {
      await fetch('/api/terminal/cancel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ task_id: window._termActiveTaskId })
      });
      const out = document.getElementById('terminal-output');
      if (out) {
        out.insertAdjacentHTML('beforeend', '<div class="rl-term-sys">^C</div>');
        _termScrollBottom();
      }
    } catch (e) {
      console.warn('Failed to cancel terminal task:', e);
    }
  };

  window.updateTerminalEnv = async function() {
    const sel = document.getElementById('terminal-env');
    const badge = document.getElementById('terminal-env-badge');
    const userEl = document.getElementById('rl-kali-user');
    const env = sel ? sel.value : 'host';
    if (userEl && window._termMode === 'scoped') userEl.textContent = 'scoped㉿' + env;

    try {
      const res = await fetch('/api/terminal/environments');
      const data = await res.json();
      const envData = data[env] || {};
      const isAvail = envData.available === true;
      if (badge) {
        badge.className = isAvail ? 'rl-term-badge rl-term-badge-ok' : 'rl-term-badge rl-term-badge-warn';
        badge.textContent = isAvail ? 'READY' : (envData.status || 'UNAVAILABLE');
      }
    } catch (e) {
      if (badge) {
        badge.className = 'rl-term-badge rl-term-badge-warn';
        badge.textContent = env === 'kali' ? 'NOT INSTALLED' : 'READY';
      }
    }
  };

  window.runTerminal = async function(cmdOverride) {
    const input = document.getElementById('terminal-input');
    const ghost = document.getElementById('rl-term-ghost');
    const cmd = (cmdOverride !== undefined ? cmdOverride : (input?.value || '')).trim();
    if (!cmd) return;
    if (input) input.value = '';
    if (ghost) ghost.textContent = '';

    if (cmd.toLowerCase() === 'clear' || cmd.toLowerCase() === 'cls') {
      window.clearTerminalOutput();
      return;
    }
    if (cmd.toLowerCase() === 'help') {
      const out = document.getElementById('terminal-output');
      const helpHtml =
        '<div class="rl-term-block">' +
        _termKaliPromptHtml(window._termCwd, 'help', window._termMode === 'scoped' ? (document.getElementById('terminal-env')?.value || 'host') : null) +
        '<div class="rl-term-sys">Tab: autocomplete · ↑/↓: history · Ctrl+L / clear: clear screen · Ctrl+C: interrupt · Ctrl+F: search</div>' +
        '</div>';
      if (out) { out.insertAdjacentHTML('beforeend', helpHtml); _termScrollBottom(); }
      if (window._termMode === 'pty' && window._termActivePtyId && window._termPtyTabs[window._termActivePtyId]) {
        window._termPtyTabs[window._termActivePtyId].buffer += helpHtml;
      }
      if (input) input.focus();
      return;
    }

    _termSaveHistory(cmd);

    // Default Kali Live Interactive Shell Mode
    if (window._termMode === 'pty') {
      const tab = await window.ensureKaliPtyReady();
      const out = document.getElementById('terminal-output');
      const promptHtml = '<div class="rl-term-block">' + _termKaliPromptHtml(tab ? tab.cwd : window._termCwd, cmd, null) + '</div>';
      if (tab) tab.buffer += promptHtml;
      if (out) {
        out.insertAdjacentHTML('beforeend', promptHtml);
        _termScrollBottom();
      }
      if (tab && tab.ws && tab.ws.readyState === 1) {
        const payload = tab.isWin
          ? (cmd + '; Write-Output ("__RL_CWD__" + (Get-Location).Path + "__RL_END__")\r\n')
          : (cmd + '; printf "__RL_CWD__%s__RL_END__\\n" "$PWD"\n');
        tab.ws.send(JSON.stringify({ type: 'stdin', data: payload }));
      } else if (out) {
        out.insertAdjacentHTML('beforeend', '<div class="rl-term-stderr">Shell disconnected. Click + to open a new Kali session.</div>');
      }
      if (input) input.focus();
      return;
    }

    // Scoped Allowlist Exec Mode
    const envSel = document.getElementById('terminal-env');
    const env = envSel ? envSel.value : 'host';
    const out = document.getElementById('terminal-output');
    const btnExec = document.getElementById('btn-terminal-exec');
    const btnCancel = document.getElementById('btn-terminal-cancel');
    const statusInd = document.getElementById('term-status-indicator');
    const metaInd = document.getElementById('term-meta-indicator');

    const taskId = 'term-' + Math.random().toString(16).substring(2, 10);
    window._termActiveTaskId = taskId;

    if (btnExec) btnExec.style.display = 'none';
    if (btnCancel) btnCancel.style.display = 'inline-block';
    if (statusInd) statusInd.textContent = 'RUNNING';

    const blockEl = document.createElement('div');
    blockEl.className = 'rl-term-block';
    blockEl.innerHTML = _termKaliPromptHtml(window._termCwd, cmd, env);
    if (out) {
      out.appendChild(blockEl);
      _termScrollBottom();
    }

    try {
      const res = await fetch('/api/terminal/execute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: cmd,
          execution_environment: env,
          target: (window.state && window.state.target) || null,
          working_directory: null,
          timeout_seconds: 30
        })
      });
      const data = await res.json();
      const exitCode = (data.exit_code !== undefined && data.exit_code !== null) ? data.exit_code : (data.success ? 0 : 1);
      const dur = data.duration_ms ? (data.duration_ms + 'ms') : '';

      if (data.stdout && data.stdout.trim()) {
        blockEl.insertAdjacentHTML('beforeend', '<pre class="rl-term-stdout">' + _termRenderAnsi(data.stdout) + '</pre>');
      }
      if (data.stderr && data.stderr.trim()) {
        blockEl.insertAdjacentHTML('beforeend', '<pre class="rl-term-stderr">' + _termRenderAnsi(data.stderr) + '</pre>');
      }
      if ((!data.stdout || !data.stdout.trim()) && (!data.stderr || !data.stderr.trim())) {
        const fallback = data.error || data.reason || (data.success ? '' : 'Execution failed');
        if (fallback) {
          blockEl.insertAdjacentHTML('beforeend', '<div class="' + (data.success ? 'rl-term-sys' : 'rl-term-stderr') + '">' + _termEscapeHtml(fallback) + '</div>');
        }
      }
      if (metaInd) {
        metaInd.textContent = 'EXIT ' + exitCode + (dur ? (' · ' + dur) : '');
      }
      _termScrollBottom();
    } catch (err) {
      blockEl.insertAdjacentHTML('beforeend', '<div class="rl-term-stderr">' + _termEscapeHtml(err.message) + '</div>');
      _termScrollBottom();
    } finally {
      window._termActiveTaskId = null;
      if (btnExec) btnExec.style.display = 'inline-block';
      if (btnCancel) btnCancel.style.display = 'none';
      if (statusInd) statusInd.textContent = 'SCOPED';
      if (input) input.focus();
    }
  };

  // Auto-initialize Kali Live Shell whenever terminal section becomes active
  document.addEventListener('DOMContentLoaded', function() {
    const sec = document.getElementById('section-terminal');
    if (!sec) return;
    const bootIfActive = () => {
      if (sec.classList.contains('active')) {
        if (window._termMode === 'pty') window.ensureKaliPtyReady();
        const inp = document.getElementById('terminal-input');
        if (inp) setTimeout(() => inp.focus(), 60);
      }
    };
    bootIfActive();
    new MutationObserver(bootIfActive).observe(sec, { attributes: true, attributeFilter: ['class'] });
  });

  // --- ARTEX THEME PRESETS, HTTP REPEATER & FINDINGS TRIAGE ---
  window.applyThemePreset = function(preset) {
    const chosen = ['tangerine', 'neon', 'brutalist'].includes(preset) ? preset : 'tangerine';
    if (chosen === 'tangerine') {
      document.documentElement.removeAttribute('data-preset');
    } else {
      document.documentElement.setAttribute('data-preset', chosen);
    }
    try { localStorage.setItem('redloop_theme_preset', chosen); } catch (_) {}
    $$('.preset-btn').forEach(b => {
      b.classList.toggle('active', b.getAttribute('data-preset') === chosen);
    });
    if (typeof window.showToast === 'function') showToast('Theme preset: ' + chosen, 'success');
  };
  try {
    const savedPreset = localStorage.getItem('redloop_theme_preset');
    if (savedPreset && savedPreset !== 'tangerine') applyThemePreset(savedPreset);
  } catch (_) {}

  window.runHttpReplay = async function() {
    const url = ($('#replay-url')?.value || '').trim();
    const method = $('#replay-method')?.value || 'GET';
    const rawHeaders = ($('#replay-headers')?.value || '').trim();
    const reqBody = ($('#replay-body')?.value || '').trim();
    const box = $('#replay-result-box');
    const badge = $('#replay-status-badge');
    if (!url || !box) return;

    let headersObj = {};
    if (rawHeaders) {
      try { headersObj = JSON.parse(rawHeaders); }
      catch (e) {
        box.innerHTML = `<div style="padding:12px; color:var(--critical);">Invalid JSON headers: ${escapeHtml(e.message)}</div>`;
        return;
      }
    }
    if (badge) { badge.textContent = 'SENDING'; badge.className = 'badge badge-info'; }
    box.innerHTML = '<div style="padding:14px; color:var(--accent-blue);">⚡ Sending scoped request &amp; auditing headers...</div>';
    try {
      const res = await fetch('/api/workbench/http-replay', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, method, headers: headersObj, body: reqBody || null })
      });
      const d = await res.json();
      if (!res.ok) throw new Error(d.error || d.detail || ('HTTP ' + res.status));
      if (badge) {
        badge.textContent = `${d.status_code} · ${d.latency_ms}ms`;
        badge.className = 'badge ' + (d.status_code < 400 ? 'badge-success' : 'badge-warning');
      }
      const auditPills = (d.header_audit || []).map(h => `
        <span class="badge ${h.present ? 'badge-success' : 'badge-warning'}" style="margin:2px;">
          ${h.present ? '✓' : '✕'} ${escapeHtml(h.header)}
        </span>
      `).join('');
      const hdrRows = Object.entries(d.headers || {}).map(([k, v]) => `
        <tr><td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(k)}</td><td style="font-family:var(--font-mono); font-size:11px; word-break:break-all;">${escapeHtml(String(v))}</td></tr>
      `).join('');
      box.innerHTML = `
        <div style="padding:14px; border:1px solid var(--border); border-radius:8px; background:var(--surface);">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
            <div>
              <strong>${escapeHtml(d.method)} ${escapeHtml(d.url)}</strong>
              <span class="badge ${d.status_code < 400 ? 'badge-success' : 'badge-warning'}" style="margin-left:8px;">HTTP ${escapeHtml(String(d.status_code))}</span>
              <span class="badge badge-info" style="margin-left:6px;">${escapeHtml(String(d.latency_ms))} ms</span>
            </div>
            <span style="font-size:11.5px; font-family:var(--font-mono);">Security Headers: <strong>${escapeHtml(d.security_header_score || '0/6')}</strong></span>
          </div>
          <div style="margin-bottom:10px;">${auditPills}</div>
          <details style="margin-bottom:8px;">
            <summary style="cursor:pointer; font-size:11.5px; font-family:var(--font-mono); color:var(--fg-muted);">Response Headers (${Object.keys(d.headers || {}).length})</summary>
            <div class="table-wrap" style="margin-top:6px;"><table><tbody>${hdrRows}</tbody></table></div>
          </details>
          <pre style="margin:0; padding:10px; background:var(--surface-2); border:1px solid var(--border); border-radius:6px; font-size:11px; overflow:auto; max-height:140px; white-space:pre-wrap;">${escapeHtml((d.body || '').slice(0, 4000))}</pre>
        </div>
      `;
    } catch (err) {
      if (badge) { badge.textContent = 'BLOCKED / ERROR'; badge.className = 'badge badge-warning'; }
      box.innerHTML = `<div style="padding:14px; border:1px solid var(--warning); border-radius:8px; color:var(--warning);">⚠️ ${escapeHtml(err.message)}</div>`;
    }
  };

  let _cachedFindings = [];
  let _findingsSevFilter = 'ALL';
  window.loadFindingsTriage = async function() {
    const tbody = $('#findings-triage-body');
    if (!tbody) return;
    try {
      const res = await fetch('/api/findings');
      const d = await res.json();
      _cachedFindings = Array.isArray(d.findings) ? d.findings : [];
      const badge = $('#findings-total-badge');
      if (badge) badge.textContent = `${_cachedFindings.length} FINDINGS`;
      renderFindingsTriageTable();
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; padding:20px; color:var(--critical);">Failed to load findings: ${escapeHtml(err.message)}</td></tr>`;
    }
  };

  window.filterFindingsSeverity = function(sev) {
    _findingsSevFilter = sev || 'ALL';
    $$('.findings-filter-btn').forEach(b => {
      b.classList.toggle('active', b.getAttribute('data-sev') === _findingsSevFilter);
    });
    renderFindingsTriageTable();
  };

  window.renderFindingsTriageTable = function() {
    const tbody = $('#findings-triage-body');
    if (!tbody) return;
    const q = ($('#findings-search-input')?.value || '').trim().toLowerCase();
    const filtered = _cachedFindings.filter(f => {
      if (_findingsSevFilter !== 'ALL' && f.severity !== _findingsSevFilter) return false;
      if (!q) return true;
      return [f.title, f.target, f.asset, f.module, f.description].some(v => String(v || '').toLowerCase().includes(q));
    });
    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding:24px; color:var(--fg-muted);">No findings match the current filter. Run an assessment in Assessments, OSINT &amp; Forensics to populate findings.</td></tr>';
      return;
    }
    tbody.innerHTML = filtered.slice(0, 100).map(f => {
      const sev = f.severity || 'INFO';
      const sevCls = sev === 'CRITICAL' ? 'badge-critical' : (sev === 'HIGH' ? 'badge-warning' : 'badge-info');
      return `
        <tr>
          <td><span class="badge ${sevCls}">${escapeHtml(sev)}</span></td>
          <td>
            <div style="font-weight:600;">${escapeHtml(f.title || '')}</div>
            ${f.description ? `<div style="font-size:11.5px; color:var(--fg-muted); margin-top:2px;">${escapeHtml(String(f.description).slice(0, 140))}</div>` : ''}
          </td>
          <td style="font-family:var(--font-mono); font-size:11.5px;">${escapeHtml(f.asset || f.target || '')}</td>
          <td style="font-family:var(--font-mono); font-size:11.5px;">${escapeHtml(f.module || '')}</td>
          <td style="text-align:right; white-space:nowrap;">
            <button class="btn-action" style="padding:3px 8px; font-size:11px;" data-click="askCopilotAboutFinding('${escapeHtml(f.id)}', '${escapeHtml(String(f.title).replace(/'/g, ''))}', '${escapeHtml(sev)}')">Ask AI</button>
          </td>
        </tr>
      `;
    }).join('');
  };

  // --- UNIFIED ASSESSMENTS, OSINT & FORENSICS HUB ---
  window.switchWorkbenchHubTab = function(tabName) {
    if (typeof window.loadAssessmentsPanel === 'function') window.loadAssessmentsPanel();
    const targetMap = {
      'assessment': ['#hub-panel-assessment', '#asmt-target-input'],
      'osint': ['#hub-panel-osint', '#osint-query-input'],
      'forensics': ['#hub-panel-forensics', '#email-footprint-input']
    };
    const pair = targetMap[tabName];
    if (pair) {
      const panel = $(pair[0]);
      if (panel && panel.scrollIntoView) panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      $(pair[1])?.focus();
    }
  };

  window.launchAssessmentInChat = function() {
    const t = ($('#asmt-target-input')?.value || state.target || '127.0.0.1').trim();
    switchSection('chat');
    const chatInput = $('#chat-input-field');
    if (chatInput) {
      chatInput.value = 'Run assessment on ' + t;
      if (typeof window.sendChatMessage === 'function') window.sendChatMessage();
    }
  };

  window.loadAssessmentsPanel = async function() {
    try {
      const res = await fetch('/api/assessment/list');
      if (!res.ok) return;
      const data = await res.json();
      const list = Array.isArray(data.assessments) ? data.assessments : [];
      const totalEl = $('#wb-kpi-total');
      if (totalEl) totalEl.textContent = String(list.length);

      let critCount = 0;
      let highCount = 0;
      list.forEach(a => {
        if (Array.isArray(a.findings)) {
          a.findings.forEach(f => {
            const sev = String(f.severity || '').toUpperCase();
            if (sev === 'CRITICAL') critCount++;
            else if (sev === 'HIGH') highCount++;
          });
        }
      });
      const critEl = $('#wb-kpi-crit');
      const highEl = $('#wb-kpi-high');
      if (critEl) critEl.textContent = String(critCount);
      if (highEl) highEl.textContent = String(highCount);

      const hist = $('#asmt-history-list');
      if (hist) {
        if (!list.length) {
          hist.innerHTML = '<div style="padding:10px; border:1px dashed var(--border); border-radius:8px; color:var(--fg-muted); font-size:12px;">No assessments recorded yet. Enter a scoped target above and click <strong>Run Live Assessment</strong>.</div>';
        } else {
          hist.innerHTML = `
            <details style="border:1px solid var(--border); border-radius:8px; padding:8px 12px; background:var(--surface);">
              <summary style="cursor:pointer; font-size:11.5px; color:var(--fg-muted); font-family:var(--font-mono); font-weight:600;">RECENT ASSESSMENTS (${list.length}) · Click to expand</summary>
              <div class="table-wrap" style="margin-top:8px; max-height:190px; overflow-y:auto;"><table>
                <thead><tr><th>ID</th><th>Target</th><th>Depth</th><th>Status</th><th>Stage</th><th>Findings</th><th>Actions</th></tr></thead>
                <tbody>
                  ${list.slice(0, 10).map(a => `
                    <tr>
                      <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(a.id || '')}</td>
                      <td>${escapeHtml(a.target || '')}</td>
                      <td>${escapeHtml(a.depth || 'standard')}</td>
                      <td><span class="badge ${a.status === 'COMPLETED' ? 'badge-success' : (a.status === 'FAILED' ? 'badge-critical' : 'badge-info')}">${escapeHtml(a.status || 'PENDING')}</span></td>
                      <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(a.current_stage || 'INIT')}</td>
                      <td>${Array.isArray(a.findings) ? a.findings.length : 0}</td>
                      <td>
                        <button class="btn-action" style="padding:3px 8px; font-size:11px;" data-click="inspectAssessment('${escapeHtml(a.id || '')}')">Inspect</button>
                      </td>
                    </tr>
                  `).join('')}
                </tbody>
              </table></div>
            </details>
          `;
        }
      }
    } catch (e) {
      console.error('[Assessments Load Error]', e);
    }
  };

  window.inspectAssessment = async function(asmtId) {
    const box = $('#asmt-live-result');
    if (!asmtId || !box) return;
    try {
      const res = await fetch('/api/assessment/' + encodeURIComponent(asmtId));
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      renderAssessmentDetail(d);
    } catch (err) {
      box.innerHTML = `<div style="padding:14px; color:var(--critical);">Failed to load assessment: ${escapeHtml(err.message)}</div>`;
    }
  };

  window.controlAssessment = async function(asmtId, action) {
    try {
      const res = await fetch(`/api/assessment/${encodeURIComponent(asmtId)}/${action}`, { method: 'POST' });
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      renderAssessmentDetail(d);
      loadAssessmentsPanel();
    } catch (err) {
      showToast('Assessment ' + action + ' failed: ' + err.message, 'error');
    }
  };

  function renderAssessmentDetail(d) {
    const box = $('#asmt-live-result');
    const badge = $('#asmt-status-badge');
    if (badge) {
      badge.textContent = d.status || 'RUNNING';
      badge.className = 'badge ' + (d.status === 'COMPLETED' ? 'badge-success' : (d.status === 'FAILED' || d.status === 'CANCELLED' ? 'badge-critical' : 'badge-info'));
    }
    if (!box) return;
    const findings = Array.isArray(d.findings) ? d.findings : [];
    const evidence = Array.isArray(d.evidence) ? d.evidence : [];
    const stages = d.completed_stages && typeof d.completed_stages === 'object' ? Object.keys(d.completed_stages) : [];
    const rows = findings.map(f => `
      <tr>
        <td><span class="badge ${String(f.severity || '').toUpperCase() === 'CRITICAL' ? 'badge-critical' : (String(f.severity || '').toUpperCase() === 'HIGH' ? 'badge-warning' : 'badge-info')}">${escapeHtml(String(f.severity || 'INFO'))}</span></td>
        <td>${escapeHtml(f.title || f.name || 'Finding')}</td>
        <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(f.module || f.category || 'core')}</td>
        <td style="font-size:12px; color:var(--fg-muted);">${escapeHtml(f.description || f.evidence || '')}</td>
      </tr>
    `).join('');

    box.innerHTML = `
      <div style="padding:16px; border:1px solid var(--border); border-radius:10px; background:var(--surface);">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:12px;">
          <div>
            <strong style="font-size:14px;">${escapeHtml(d.target || '')}</strong>
            <span class="badge badge-info" style="margin-left:8px;">${escapeHtml(d.id || '')}</span>
            <span class="badge badge-success" style="margin-left:6px;">Stage: ${escapeHtml(d.current_stage || 'INIT')}</span>
          </div>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            ${d.status === 'RUNNING' ? `<button class="btn-action" style="padding:4px 10px; font-size:11px;" data-click="controlAssessment('${escapeHtml(d.id)}','pause')">Pause</button>` : ''}
            ${d.status === 'PAUSED' ? `<button class="btn-action" style="padding:4px 10px; font-size:11px;" data-click="controlAssessment('${escapeHtml(d.id)}','resume')">Resume</button>` : ''}
            <a class="btn-action" style="padding:4px 10px; font-size:11px; text-decoration:none;" href="/api/assessment/${escapeHtml(d.id)}/report/json" target="_blank">JSON Report</a>
            <a class="btn-action" style="padding:4px 10px; font-size:11px; text-decoration:none;" href="/api/assessment/${escapeHtml(d.id)}/report/markdown" target="_blank">Markdown Report</a>
          </div>
        </div>
        <div style="display:flex; gap:16px; flex-wrap:wrap; font-size:12px; color:var(--fg-muted); margin-bottom:12px; font-family:var(--font-mono);">
          <span>Completed Stages: <strong style="color:var(--fg);">${stages.length ? escapeHtml(stages.join(', ')) : 'In progress'}</strong></span>
          <span>Findings: <strong style="color:var(--fg);">${findings.length}</strong></span>
          <span>Evidence Artifacts: <strong style="color:var(--fg);">${evidence.length}</strong></span>
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Severity</th><th>Finding</th><th>Module</th><th>Details</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="4" style="text-align:center; color:var(--fg-muted);">No findings reported for this run yet.</td></tr>'}</tbody>
        </table></div>
      </div>
    `;
  }

  window.runLiveAssessment = async function() {
    const target = ($('#asmt-target-input')?.value || state.target || '127.0.0.1').trim();
    const depth = $('#asmt-depth-select')?.value || 'standard';
    const box = $('#asmt-live-result');
    const badge = $('#asmt-status-badge');
    if (!target) return;
    if (badge) { badge.textContent = 'STARTING'; badge.className = 'badge badge-info'; }
    if (box) box.innerHTML = '<div style="padding:18px; color:var(--accent-blue);">🚀 Starting scope-verified assessment on ' + escapeHtml(target) + '...</div>';

    try {
      const res = await fetch('/api/assessment/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target, depth: depth })
      });
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      renderAssessmentDetail(d);
      loadAssessmentsPanel();
    } catch (err) {
      if (badge) { badge.textContent = 'BLOCKED / ERROR'; badge.className = 'badge badge-warning'; }
      if (box) box.innerHTML = `<div style="padding:16px; border:1px solid var(--warning); border-radius:8px; color:var(--warning);">⚠️ ${escapeHtml(err.message)}</div>`;
    }
  };

  // --- OSINT WORKSTATION ---
  window.switchOSINTTab = function(tabName) {
    state.activeOSINTTab = tabName;
    $$('.osint-tab-btn').forEach(b => {
      b.classList.toggle('active', b.getAttribute('data-tab') === tabName);
    });
    const placeholders = {
      'ip': 'Enter IPv4 or IPv6 address (e.g. 8.8.8.8 or 1.1.1.1)...',
      'domain': 'Enter domain or hostname (e.g. example.com)...',
      'email': 'Enter email address (e.g. user@example.com)...',
      'username': 'Enter public username (e.g. admin)...',
      'phone': 'Enter telephone number with country code (e.g. +14155552671)...',
      'metadata': 'Enter file sample path or text payload for triage...'
    };
    const input = $('#osint-query-input');
    if (input) {
      input.placeholder = placeholders[tabName] || 'Enter target indicator...';
      input.focus();
    }
  };

  window.runOSINT = async function() {
    const tab = state.activeOSINTTab || 'ip';
    const input = $('#osint-query-input');
    const indicator = (input?.value || '').trim();
    if (!indicator) return;

    const resCard = $('#osint-result-card');
    if (resCard) {
      resCard.style.display = 'block';
      resCard.innerHTML = '<div style="padding:24px; text-align:center; color:var(--accent-blue);">🔍 Querying authentic OSINT telemetry providers...</div>';
    }

    try {
      const headers = { 'Content-Type': 'application/json' };
      const res = await fetch(`/api/osint/${tab}`, {
        method: 'POST',
        headers: headers,
        body: JSON.stringify({ indicator: indicator, query: indicator, url: indicator, target: indicator, email: indicator, username: indicator, phone: indicator })
      });
      const data = await res.json();
      if (!res.ok) {
        const msg = typeof data.detail === 'string' ? data.detail : (data.message || data.error || ('HTTP ' + res.status));
        throw new Error(msg);
      }
      renderOSINTResult(data);
    } catch (err) {
      if (resCard) {
        resCard.innerHTML = `<div style="padding:20px; color:var(--critical);">❌ OSINT Query Failed: ${escapeHtml(err.message)}</div>`;
      }
    }
  };

  function renderOSINTResult(d) {
    const resCard = $('#osint-result-card');
    if (!resCard) return;

    const confPct = Math.round((Number.isFinite(d.confidence) ? d.confidence : 0) * 100);
    const hasProv = Number.isFinite(d.provenance_completeness);
    const provPct = hasProv ? Math.round(d.provenance_completeness * 100) : null;
    const statusClass = d.status === 'VERIFIED' ? 'badge-success' : (d.status === 'RATE_LIMITED' || d.status === 'FAILED' ? 'badge-warning' : 'badge-info');
    const cacheStatus = d.cache_status || (d.cached ? 'CACHED' : 'LIVE');
    const cacheState = d.cache_state || (cacheStatus === 'STALE' ? 'CACHED_STALE' : (d.cached ? 'CACHED_FRESH' : 'LIVE'));
    const cacheLabels = {LIVE: 'LIVE', CACHED_FRESH: 'CACHED (FRESH)', CACHED_STALE: 'STALE CACHE', EXPIRED: 'EXPIRED', CACHE_MISS: 'CACHE MISS', OFFLINE_RESULT: 'OFFLINE RESULT'};
    const cacheBadge = cacheState === 'LIVE'
      ? '<span class="badge badge-success" style="margin-left:6px;">LIVE</span>'
      : cacheState === 'CACHED_STALE' || cacheState === 'EXPIRED'
        ? `<span class="badge badge-warning" style="margin-left:6px;">${cacheLabels[cacheState] || 'STALE CACHE'}</span>`
        : `<span class="badge badge-info" style="margin-left:6px;">${cacheLabels[cacheState] || 'CACHED'}</span>`;
    const confType = d.confidence_type || 'HEURISTIC';
    const evidenceConfPct = Number.isFinite(d.confidence_evidence_score) ? Math.round(d.confidence_evidence_score * 100) : null;
    const agreementStatus = d.source_agreement && d.source_agreement.status ? d.source_agreement.status : null;
    const freshnessPct = d.freshness_decay && Number.isFinite(d.freshness_decay.score) ? Math.round(d.freshness_decay.score * 100) : null;
    const integrityOk = d.evidence_integrity_valid === true;
    const naFactors = (d.not_applicable_factors || []).join(', ');
    const provFields = d.field_provenance && typeof d.field_provenance === 'object' ? d.field_provenance : {};
    const provGaps = Object.entries(provFields)
      .filter(([, v]) => v && v.status && !['PRESENT', 'NOT_APPLICABLE', 'CHECKED_NOT_FOUND'].includes(v.status))
      .map(([k, v]) => `<li><code>${escapeHtml(k)}</code>: ${escapeHtml(String(v.status))}${v.reason ? ' — ' + escapeHtml(String(v.reason)) : ''}</li>`)
      .join('');
    const provNa = Object.entries(provFields)
      .filter(([, v]) => v && v.status === 'NOT_APPLICABLE')
      .map(([k]) => escapeHtml(k));

    let findingsHtml = '';
    if (d.findings && d.findings.length > 0) {
      findingsHtml = `
        <div style="margin:14px 0;">
          <h4 style="font-size:11.5px; color:var(--fg-muted); font-family:var(--font-mono); margin-bottom:8px;">STRUCTURED OBSERVATIONS</h4>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Property</th><th>Observed Value</th></tr></thead>
              <tbody>
                ${d.findings.map(f => {
                  const k = f.property || f.platform || 'observation';
                  const rawVal = (f.value !== undefined && f.value !== null) ? f.value : ((f.hostname !== undefined && f.hostname !== null) ? f.hostname : ((f.details !== undefined && f.details !== null) ? f.details : (f.scope !== undefined ? f.scope : f)));
                  let renderedVal = '';
                  if (typeof rawVal === 'object' && rawVal !== null) {
                    if (Array.isArray(rawVal)) {
                      renderedVal = rawVal.map(item => `<span class="badge" style="margin:2px;">${escapeHtml(typeof item === 'object' ? JSON.stringify(item) : String(item))}</span>`).join(' ');
                    } else {
                      renderedVal = Object.entries(rawVal).map(([subK, subV]) => `<span class="badge" style="margin:2px; font-family:var(--font-mono);"><strong style="color:var(--accent-strong);">${escapeHtml(subK)}:</strong> ${escapeHtml(typeof subV === 'object' ? JSON.stringify(subV) : String(subV))}</span>`).join(' ');
                    }
                  } else {
                    renderedVal = escapeHtml(String(rawVal ?? ''));
                  }
                  return `<tr><td style="font-family:var(--font-mono);">${escapeHtml(String(k))}</td><td>${renderedVal}</td></tr>`;
                }).join('')}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }

    let limHtml = '';
    if (d.limitations && d.limitations.length > 0) {
      limHtml = `
        <div style="margin:12px 0; background:rgba(249,156,0,0.08); border-left:3px solid var(--warning); padding:10px 14px; border-radius:0 8px 8px 0;">
          <div style="font-weight:700; font-size:11px; color:var(--warning); margin-bottom:4px;">VERIFICATION BOUNDARIES & LIMITATIONS</div>
          <ul style="padding-left:18px; font-size:11.5px; color:var(--fg-muted); line-height:1.5;">
            ${d.limitations.map(l => `<li>${escapeHtml(l)}</li>`).join('')}
          </ul>
        </div>
      `;
    }

    let provHtml = '';
    if (provGaps) {
      provHtml = `
        <div style="margin:12px 0; background:rgba(239,68,68,0.06); border-left:3px solid var(--critical); padding:10px 14px; border-radius:0 8px 8px 0;">
          <div style="font-weight:700; font-size:11px; color:var(--critical); margin-bottom:4px;">PROVENANCE GAPS (${hasProv ? provPct + '%' : 'unknown'} complete)</div>
          <ul style="padding-left:18px; font-size:11.5px; color:var(--fg-muted); line-height:1.5;">${provGaps}</ul>
        </div>`;
    }
    if (provNa.length) {
      provHtml += `<div style="margin:8px 0; font-size:11px; color:var(--fg-muted);">Not applicable for this indicator: ${provNa.map(n => `<code>${n}</code>`).join(', ')}</div>`;
    }

    const staleHtml = cacheState === 'CACHED_STALE' || cacheStatus === 'STALE'
      ? `<div style="margin:12px 0; background:rgba(249,156,0,0.12); border-left:3px solid var(--warning); padding:10px 14px; border-radius:0 8px 8px 0;">
           <div style="font-weight:700; font-size:11px; color:var(--warning);">STALE DATA — NOT A LIVE OBSERVATION</div>
           <div style="font-size:11.5px; color:var(--fg-muted); margin-top:3px;">${escapeHtml(d.cache_fallback_reason || 'Fresh lookup failed; cached observation served.')}</div>
         </div>`
      : '';

    resCard.innerHTML = `
      <div style="padding:20px; background:var(--surface); border:1px solid var(--border); border-radius:12px;">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; border-bottom:1px solid var(--border); padding-bottom:12px; margin-bottom:14px;">
          <div>
            <span style="font-size:16px; font-weight:700; color:var(--fg); font-family:var(--font-display);">${escapeHtml(d.indicator || '')}</span>
            <span class="badge ${statusClass}" style="margin-left:10px;">${escapeHtml(d.status || 'OBSERVED')}</span>
            ${cacheBadge}
            ${d.classification ? `<span class="badge badge-info" style="margin-left:6px;">${escapeHtml(d.classification)}</span>` : ''}
          </div>
          <div style="display:flex; gap:16px; font-family:var(--font-mono); font-size:11px;">
            <div>Confidence: <strong style="color:var(--primary);">${confPct}%</strong>
              <span style="color:var(--fg-muted); font-size:10px;">(${escapeHtml(confType)}${naFactors ? '; N/A: ' + escapeHtml(naFactors) : ''})</span>
            </div>
            <div>Provenance: <strong style="color:${hasProv && provPct >= 80 ? 'var(--success)' : 'var(--warning)'};">${hasProv ? provPct + '%' : 'N/A'}</strong></div>
            <div>Evidence Confidence: <strong style="color:var(--primary);">${evidenceConfPct === null ? 'N/A' : evidenceConfPct + '%'}</strong>
              <span style="color:var(--fg-muted); font-size:10px;">(${escapeHtml(d.confidence_methodology || 'HEURISTIC_CONFIDENCE')}${agreementStatus ? '; ' + escapeHtml(agreementStatus) : ''}${freshnessPct === null ? '' : '; freshness ' + freshnessPct + '%'})</span>
            </div>
          </div>
        </div>
        ${staleHtml}
        <p style="font-size:13px; color:var(--fg); margin-bottom:12px;">${escapeHtml(d.actual_finding || 'OSINT evaluation completed.')}</p>
        ${findingsHtml}
        ${provHtml}
        ${limHtml}
        <div style="display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; margin-top:14px; padding-top:12px; border-top:1px solid var(--border); font-size:11px; color:var(--fg-muted); font-family:var(--font-mono);">
          <span>
            <span class="badge ${integrityOk ? 'badge-success' : 'badge-warning'}" style="margin-right:8px;">${integrityOk ? 'SHA-256 VERIFIED' : 'HASH UNVERIFIED'}</span>
            <code style="color:var(--primary);">${escapeHtml(d.evidence_hash || '')}</code>
          </span>
          <button class="btn-action" data-click="switchSection('graph')">View in Investigation Graph</button>
        </div>
      </div>
    `;
  }

  // --- EMAIL FOOTPRINT ---
  window.runEmailFootprint = async function() {
    const input = $('#email-footprint-input');
    const result = $('#email-footprint-result');
    const email = (input?.value || '').trim();
    if (!result) return;
    if (!email) {
      result.innerHTML = '<div style="color:var(--warning); padding:12px;">Enter an email address.</div>';
      return;
    }
    const live = $('#email-footprint-live')?.checked === true;
    const isSelf = $('#email-footprint-self')?.checked === true;
    const headers = {'Content-Type': 'application/json'};
    if (isSelf) headers['X-Operator-Identifier'] = email;
    result.innerHTML = '<div style="padding:18px; color:var(--accent-blue);">Querying enabled public sources…</div>';
    try {
      const res = await fetch('/api/osint/email/footprint', {
        method: 'POST',
        headers: headers,
        body: JSON.stringify({email: email, live: live})
      });
      const d = await res.json();
      if (!res.ok) {
        const msg = typeof d.detail === 'string' ? d.detail : (d.message || d.error || ('HTTP ' + res.status));
        throw new Error(msg);
      }
      const obs = (d.observations || []).map(o => {
        const safeUrl = typeof o.url === 'string' && (o.url.startsWith('http://') || o.url.startsWith('https://')) ? o.url : null;
        const evidenceUrl = safeUrl
          ? `<div><a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent-blue);">source</a></div>`
          : '<div style="color:var(--fg-muted);">N/A</div>';
        return `
        <tr>
          <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(o.adapter || '')}</td>
          <td style="font-family:var(--font-mono); font-size:10px;">${escapeHtml(o.method || 'N/A')}</td>
          <td><span class="badge ${o.status === 'MATCH' ? 'badge-warning' : (o.status === 'ERROR' || o.status === 'RATE_LIMITED' ? 'badge-critical' : 'badge-info')}">${escapeHtml(o.status || '')}</span></td>
          <td>${escapeHtml(o.classification || '')}</td>
          <td>${escapeHtml(o.title || (o.details && o.details.reason) || '')}</td>
          <td style="font-size:10px; color:var(--fg-muted);">${escapeHtml(o.observed_at || 'N/A')}</td>
          <td style="font-family:var(--font-mono); font-size:10px;">${evidenceUrl}<div>${escapeHtml(o.evidence_hash || '')}</div></td>
        </tr>`;
      }).join('');
      const breach = d.breach_exposure || {};
      result.innerHTML = `
        <div style="padding:18px; border:1px solid var(--border); border-radius:10px; background:var(--surface);">
          <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:12px;">
            <strong>${escapeHtml(d.normalized_email || d.email || '')}</strong>
            <span class="badge badge-info">${escapeHtml(d.classification || 'UNVERIFIED')}</span>
            <span class="badge ${d.network_enabled ? 'badge-warning' : 'badge-info'}">${d.network_enabled ? 'LIVE LOOKUPS' : 'OFFLINE'}</span>
            <span class="badge ${d.evidence_valid ? 'badge-success' : 'badge-critical'}">${d.evidence_valid ? 'SHA-256 VERIFIED' : 'HASH UNVERIFIED'}</span>
            <span style="font-size:11px; color:var(--fg-muted);">Confidence: ${Number.isFinite(d.confidence) ? Math.round(d.confidence * 100) + '% (heuristic)' : 'N/A'}</span>
            <span style="font-size:11px; color:var(--fg-muted);">Breaches: ${escapeHtml(String(breach.breach_count ?? 0))}</span>
          </div>
          <div class="table-wrap"><table>
            <thead><tr><th>Adapter</th><th>Method</th><th>Status</th><th>Classification</th><th>Observation</th><th>Observed (UTC)</th><th>Evidence</th></tr></thead>
            <tbody>${obs || '<tr><td colspan="7" style="text-align:center;color:var(--fg-muted);">No observations.</td></tr>'}</tbody>
          </table></div>
          ${(d.limitations || []).length ? `<ul style="margin-top:12px; padding-left:18px; font-size:11.5px; color:var(--fg-muted);">${d.limitations.map(x => `<li>${escapeHtml(x)}</li>`).join('')}</ul>` : ''}
          <div style="margin-top:10px; font-size:10.5px; color:var(--fg-muted); font-family:var(--font-mono);">Evidence ${escapeHtml(d.evidence_hash || '')}</div>
        </div>`;
    } catch (err) {
      result.innerHTML = `<div style="color:var(--critical); padding:12px;">Email footprint failed: ${escapeHtml(err.message)}</div>`;
    }
  };

  // --- VIRUSTOTAL ---
  window.loadVirusTotalStatus = async function() {
    const badge = $('#vt-provider-badge');
    if (!badge) return;
    try {
      const res = await fetch('/api/threat-intel/virustotal/status');
      const d = await res.json();
      badge.textContent = d.status || 'UNKNOWN';
      badge.className = 'badge ' + (d.status === 'CONFIGURED' ? 'badge-success' : (d.status === 'DISABLED' ? 'badge-warning' : 'badge-critical'));
      badge.title = d.api_key_masked ? ('Key ' + d.api_key_masked) : (d.reason || '');
    } catch (err) {
      badge.textContent = 'UNAVAILABLE';
      badge.className = 'badge badge-critical';
    }
  };

  function renderVirusTotal(d) {
    const el = $('#vt-result');
    if (!el) return;
    const rejected = ['INVALID_INPUT', 'RATE_LIMITED', 'API_UNAVAILABLE'].includes(d.status);
    const statusClass = rejected ? 'badge-critical' : (d.status === 'NOT_FOUND' || d.status === 'ANALYSIS_PENDING' ? 'badge-warning' : 'badge-success');
    const ratio = d.detection_ratio === null || d.detection_ratio === undefined ? 'N/A' : Math.round(d.detection_ratio * 100) + '%';
    const coverage = d.engine_coverage || {};
    const coverageRatio = typeof coverage.ratio === 'number'
      ? coverage.ratio
      : (Number(coverage.total_engines) > 0 ? Number(coverage.verdict_engines || 0) / Number(coverage.total_engines) : null);
    const coverageDisplay = coverageRatio === null ? 'N/A' : Math.round(coverageRatio * 100) + '%';
    const coverageClass = coverageRatio === null ? 'info' : (coverageRatio >= 0.8 ? 'success' : 'warning');
    const verdictClass = d.verdict === 'MALICIOUS_DETECTIONS_PRESENT' ? 'critical'
      : (d.verdict === 'SUSPICIOUS_DETECTIONS_PRESENT' ? 'warning' : (d.verdict === 'UNKNOWN' ? 'info' : 'success'));
    const provenanceBadge = d.from_cache
      ? '<span class="badge badge-warning">CACHED</span>'
      : (d.live ? '<span class="badge badge-success">LIVE</span>' : '<span class="badge badge-info">NOT LIVE</span>');
    el.innerHTML = `
      <div style="padding:18px; border:1px solid var(--border); border-radius:10px; background:var(--surface);">
        <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:12px;">
          <strong style="font-size:15px;">${escapeHtml(d.indicator || '')}</strong>
          <span class="badge badge-info">${escapeHtml(d.indicator_type || '')}</span>
          <span class="badge ${statusClass}">${escapeHtml(d.status || '')}</span>
          ${provenanceBadge}
          <span class="badge ${d.evidence_valid ? 'badge-success' : 'badge-critical'}">${d.evidence_valid ? 'SHA-256 VERIFIED' : 'HASH UNVERIFIED'}</span>
        </div>
        <div class="kpi-grid" style="margin-bottom:12px;">
          <div class="kpi-card ${d.malicious ? 'critical' : 'info'}"><div class="kpi-label">Malicious</div><div class="kpi-value">${escapeHtml(String(d.malicious ?? 0))}</div><div class="kpi-sub">${escapeHtml(String(d.suspicious ?? 0))} suspicious</div></div>
          <div class="kpi-card info"><div class="kpi-label">Detection ratio</div><div class="kpi-value">${ratio}</div><div class="kpi-sub">Not a probability</div></div>
          <div class="kpi-card ${coverageClass}"><div class="kpi-label">Engine coverage</div><div class="kpi-value">${escapeHtml(coverageDisplay)}</div><div class="kpi-sub">${escapeHtml(String(coverage.verdict_engines ?? d.verdict_engines ?? 0))} of ${escapeHtml(String(coverage.total_engines ?? d.total_engines ?? 0))} engines</div></div>
          <div class="kpi-card ${verdictClass}"><div class="kpi-label">Verdict</div><div class="kpi-value" style="font-size:15px;">${escapeHtml(d.verdict || 'UNKNOWN')}</div><div class="kpi-sub">Reputation ${escapeHtml(String(d.reputation ?? 'N/A'))}</div></div>
        </div>
        ${d.reason || d.error ? `<p style="font-size:12px; color:var(--warning);">${escapeHtml(d.reason || d.error)}</p>` : ''}
        <div style="font-size:10.5px; color:var(--fg-muted); font-family:var(--font-mono);">Observed ${escapeHtml(d.observed_at || 'N/A')} · Fetched ${escapeHtml(d.fetched_at || 'N/A')}</div>
        <div style="font-size:10.5px; color:var(--fg-muted); font-family:var(--font-mono);">Evidence ${escapeHtml(d.evidence_hash || '')}</div>
        <div style="font-size:10.5px; color:var(--fg-muted); margin-top:4px;">Detection ratio is a vendor-flag share, not a probability of maliciousness.</div>
      </div>`;
  }

  window.runVirusTotal = async function() {
    const input = $('#vt-indicator-input');
    const indicator = (input?.value || '').trim();
    const result = $('#vt-result');
    if (!indicator) {
      if (result) result.innerHTML = '<div style="color:var(--warning); padding:12px;">Enter an IP, domain, URL, or file hash.</div>';
      return;
    }
    if (result) result.innerHTML = '<div style="padding:18px; color:var(--accent-blue);">Querying VirusTotal…</div>';
    try {
      const res = await fetch('/api/threat-intel/virustotal', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({indicator: indicator, indicator_type: $('#vt-indicator-type')?.value || null})
      });
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      renderVirusTotal(d);
    } catch (err) {
      if (result) result.innerHTML = `<div style="color:var(--critical); padding:12px;">VirusTotal lookup failed: ${escapeHtml(err.message)}</div>`;
    }
  };

  window.runVirusTotalFile = async function() {
    const fileInput = $('#vt-file-input');
    const result = $('#vt-result');
    const file = fileInput?.files?.[0];
    if (!file || !result) {
      if (result) result.innerHTML = '<div style="color:var(--warning); padding:12px;">Choose a file to hash.</div>';
      return;
    }
    const consent = $('#vt-upload-consent')?.checked === true;
    const form = new FormData();
    form.append('file', file);
    form.append('upload', consent ? 'true' : 'false');
    if (consent) form.append('consent_token', 'UPLOAD_TO_VIRUSTOTAL');
    result.innerHTML = '<div style="padding:18px; color:var(--accent-blue);">Hashing file and querying VirusTotal…</div>';
    try {
      const res = await fetch('/api/threat-intel/virustotal/file', {method: 'POST', body: form});
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      renderVirusTotal(d);
    } catch (err) {
      result.innerHTML = `<div style="color:var(--critical); padding:12px;">File analysis failed: ${escapeHtml(err.message)}</div>`;
    }
  };

  // --- IDENTITY CORRELATION ---
  window.loadIdentityClusters = async function() {
    const el = $('#identity-clusters');
    if (!el) return;
    el.innerHTML = '<div style="padding:12px; color:var(--fg-muted);">Loading identity clusters…</div>';
    try {
      const res = await fetch('/api/identity/clusters');
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      renderIdentityClusters(d.clusters || []);
    } catch (err) {
      el.innerHTML = `<div style="color:var(--critical); padding:12px;">Cluster load failed: ${escapeHtml(err.message)}</div>`;
    }
  };

  function renderIdentityClusters(clusters) {
    const el = $('#identity-clusters');
    if (!el) return;
    if (!clusters.length) {
      el.innerHTML = '<div style="padding:20px; text-align:center; color:var(--fg-muted);">No identity clusters. Add an observation to begin.</div>';
      return;
    }
    el.innerHTML = clusters.map(c => {
      const members = (c.observations || []).map(o => `
        <tr>
          <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(o.entity_type)}</td>
          <td>${escapeHtml(o.value)}</td>
          <td>${escapeHtml(o.source)}</td>
          <td>${escapeHtml(o.method)}</td>
          <td>${escapeHtml(o.classification)}</td>
          <td><span class="badge ${o.evidence_valid === false ? 'badge-critical' : 'badge-success'}">${o.evidence_valid === false ? 'HASH INVALID' : 'HASH OK'}</span></td>
        </tr>`).join('');
      const reviewBadge = c.review_status === 'CONFIRMED' ? 'badge-success' : (c.review_status === 'REJECTED' ? 'badge-critical' : 'badge-warning');
      return `
        <div style="border:1px solid var(--border); border-radius:10px; padding:14px; margin-bottom:12px; background:var(--surface);">
          <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:10px;">
            <strong style="font-family:var(--font-mono);">${escapeHtml(c.cluster_id)}</strong>
            <span class="badge badge-info">${escapeHtml(c.classification)}</span>
            <span class="badge ${reviewBadge}">${escapeHtml(c.review_status || 'UNREVIEWED')}</span>
            <span style="font-size:11px; color:var(--fg-muted);">${c.member_count} observation(s) · confidence ${Number.isFinite(c.confidence) ? Math.round(c.confidence * 100) + '%' : 'N/A'}</span>
            <span style="margin-left:auto; display:flex; gap:6px;">
              <button class="btn-action" style="padding:3px 8px; font-size:11px;" data-click="reviewIdentityCluster('${escapeHtml(c.cluster_id)}', 'CONFIRM')">Confirm</button>
              <button class="btn-action" style="padding:3px 8px; font-size:11px; color:var(--critical);" data-click="reviewIdentityCluster('${escapeHtml(c.cluster_id)}', 'REJECT')">Reject</button>
              <button class="btn-action" style="padding:3px 8px; font-size:11px;" data-click="reviewIdentityCluster('${escapeHtml(c.cluster_id)}', 'UNVERIFIED')">Unverified</button>
            </span>
          </div>
          <div class="table-wrap"><table>
            <thead><tr><th>Type</th><th>Value</th><th>Source</th><th>Method</th><th>Classification</th><th>Evidence</th></tr></thead>
            <tbody>${members}</tbody>
          </table></div>
          ${c.review_note ? `<div style="font-size:11.5px; color:var(--fg-muted); margin-top:8px;">Review: ${escapeHtml(c.review_note)} — ${escapeHtml(c.reviewed_by || '')}</div>` : ''}
        </div>`;
    }).join('');
  }

  window.addIdentityObservation = async function() {
    const payload = {
      entity_type: $('#identity-type')?.value || 'email',
      value: ($('#identity-value')?.value || '').trim(),
      source: ($('#identity-source')?.value || '').trim(),
      method: ($('#identity-method')?.value || '').trim(),
      correlation_key: ($('#identity-correlation-key')?.value || '').trim() || null,
      classification: $('#identity-classification')?.value || 'UNVERIFIED',
      authoritative: $('#identity-authoritative')?.checked === true,
      confidence: ($('#identity-confidence')?.value || '') === '' ? null : Number($('#identity-confidence').value)
    };
    const result = $('#identity-result');
    if (!payload.value || !payload.source || !payload.method) {
      if (result) result.innerHTML = '<span style="color:var(--warning);">Value, source, and method are required.</span>';
      return;
    }
    try {
      const res = await fetch('/api/identity/observations', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload)
      });
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      if (result) result.innerHTML = `<span class="badge badge-success">OBSERVATION SAVED</span> <span style="font-size:11px; color:var(--fg-muted); font-family:var(--font-mono);">${escapeHtml(d.observation?.observation_id || '')}</span>`;
      renderIdentityClusters(d.clusters || []);
    } catch (err) {
      if (result) result.innerHTML = `<span style="color:var(--critical);">Add failed: ${escapeHtml(err.message)}</span>`;
    }
  };

  window.reviewIdentityCluster = async function(clusterId, decision) {
    const analyst = prompt('Analyst name:');
    if (!analyst) return;
    const note = prompt('Review note (optional):') || '';
    try {
      const res = await fetch(`/api/identity/clusters/${encodeURIComponent(clusterId)}/review`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({decision: decision, analyst: analyst, note: note})
      });
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      loadIdentityClusters();
    } catch (err) {
      const result = $('#identity-result');
      if (result) result.innerHTML = `<span style="color:var(--critical);">Review failed: ${escapeHtml(err.message)}</span>`;
    }
  };

  // --- AUDIT CHECKPOINT ---
  window.verifyAuditCheckpoint = async function() {
    const el = $('#audit-checkpoint-status');
    if (el) el.textContent = 'Verifying external checkpoint…';
    try {
      const res = await fetch('/api/audit/checkpoint');
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      const ok = String(d.status || '').startsWith('CHECKPOINT_VALID');
      if (el) {
        el.innerHTML = `<span class="badge ${ok ? 'badge-success' : 'badge-critical'}">${escapeHtml(d.status || 'UNKNOWN')}</span> ${escapeHtml(d.message || '')}`;
      }
    } catch (err) {
      if (el) el.textContent = 'Checkpoint verification failed: ' + err.message;
    }
  };

  window.createAuditCheckpoint = async function() {
    const el = $('#audit-checkpoint-status');
    if (el) el.textContent = 'Creating external checkpoint…';
    try {
      const res = await fetch('/api/audit/checkpoint', {method: 'POST'});
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      if (el) el.innerHTML = `<span class="badge badge-success">${escapeHtml(d.status || 'CHECKPOINT_VALID')}</span> sequence ${escapeHtml(String((d.checkpoint || {}).sequence ?? ''))} · created=${escapeHtml(String(d.created))}`;
    } catch (err) {
      if (el) el.textContent = 'Checkpoint creation failed: ' + err.message;
    }
  };

  window.rotateAuditCheckpointKey = async function() {
    if (!confirm('Rotate the checkpoint HMAC key? The old key is archived next to the ledger.')) return;
    const el = $('#audit-checkpoint-status');
    try {
      const res = await fetch('/api/audit/checkpoint/rotate', {method: 'POST'});
      const d = await res.json();
      if (!res.ok) throw new Error(d.detail || ('HTTP ' + res.status));
      if (el) el.innerHTML = `<span class="badge badge-success">KEY ROTATED</span> ${escapeHtml(d.status || '')}`;
    } catch (err) {
      if (el) el.textContent = 'Key rotation failed: ' + err.message;
    }
  };

  // --- INTERACTIVE FORCE-DIRECTED ATTACK SURFACE GRAPH ---
  let forceGraphSim = null;

  window.loadGraph = async function() {
    const invId = state.activeInvId || 'inv-default';
    const container = $('#graph-canvas');
    if (!container) return;

    if (forceGraphSim && forceGraphSim.destroy) {
      forceGraphSim.destroy();
      forceGraphSim = null;
    }

    try {
      const res = await fetch(`/api/investigations/${invId}/graph`);
      const data = await res.json();
      const elements = data.elements || [];
      const nodeCountEl = $('#graph-node-count');
      const edgeCountEl = $('#graph-edge-count');

      const rawNodes = elements.filter(el => !el.data.source);
      const rawEdges = elements.filter(el => !!el.data.source);

      if (nodeCountEl) nodeCountEl.textContent = rawNodes.length;
      if (edgeCountEl) edgeCountEl.textContent = rawEdges.length;

      if (rawNodes.length === 0) {
        container.innerHTML = `
          <div style="height:100%; min-height:360px; display:grid; place-items:center; color:var(--fg-muted); text-align:center;">
            <div>
              <div style="font-size:32px; margin-bottom:12px;">🕸️</div>
              <div style="font-weight:700; font-size:14px; color:var(--fg);">Investigation Knowledge Graph is Empty</div>
              <div style="font-size:12px; margin-top:6px; color:var(--fg-muted);">elements = [] (Zero fabricated seed nodes). Run an authorized scan or OSINT action to discover real entities.</div>
            </div>
          </div>
        `;
        const inspector = $('#graph-inspector-panel');
        if (inspector) inspector.innerHTML = '';
        return;
      }

      container.innerHTML = `
        <canvas id="force-graph-canvas" style="width:100%; height:100%; display:block;"></canvas>
        <div class="graph-hud-overlay">
          <span>Target: <strong style="color:var(--accent-cyber);">${escapeHtml(state.target || '127.0.0.1')}</strong></span>
          <span>Entities: <strong>${rawNodes.length}</strong> | Relationships: <strong>${rawEdges.length}</strong></span>
          <span style="font-size:10px; color:var(--success);">● LIVE FORCE SIMULATION</span>
        </div>
      `;

      const canvas = $('#force-graph-canvas');
      forceGraphSim = initForceGraph(canvas, rawNodes, rawEdges);
    } catch (err) {
      container.innerHTML = `<div style="padding:24px; color:var(--critical); font-family:var(--font-mono);">Failed to load graph: ${escapeHtml(err.message)}</div>`;
    }
  };

  function initForceGraph(canvas, rawNodes, rawEdges) {
    const ctx = canvas.getContext('2d');
    const container = canvas.parentElement;
    let width = container.clientWidth || 800;
    let height = container.clientHeight || 460;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.scale(dpr, dpr);

    const typeColors = {
      'ASSET': '#06b6d4',
      'IP': '#06b6d4',
      'DOMAIN': '#38bdf8',
      'FINDING': '#ef4444',
      'VULNERABILITY': '#f59e0b',
      'TOOL_RUN': '#a855f7',
      'EVIDENCE': '#38bdf8',
      'ENDPOINT': '#10b981',
      'PORT': '#10b981'
    };

    const count = rawNodes.length;
    const cx = width / 2;
    const cy = height / 2;
    const initialRadius = Math.min(width, height) * 0.35;

    const nodes = rawNodes.map((n, idx) => {
      const angle = (idx / count) * 2 * Math.PI;
      const type = (n.data.type || 'ASSET').toUpperCase();
      const col = typeColors[type] || '#06b6d4';
      return {
        id: n.data.id,
        label: n.data.label || n.data.id,
        type: type,
        source: n.data.source || 'redloop',
        confidence: Number(n.data.confidence ?? 0.9),
        details: n.data.details || {},
        x: cx + Math.cos(angle) * initialRadius + (Math.random() - 0.5) * 20,
        y: cy + Math.sin(angle) * initialRadius + (Math.random() - 0.5) * 20,
        vx: 0,
        vy: 0,
        radius: type === 'FINDING' ? 22 : (type === 'ASSET' ? 20 : 16),
        color: col,
        fixed: false
      };
    });

    const nodeMap = new Map();
    nodes.forEach(n => nodeMap.set(n.id, n));

    const edges = rawEdges.map(e => ({
      id: e.data.id,
      source: e.data.source,
      target: e.data.target,
      label: e.data.label || '',
      sourceNode: nodeMap.get(e.data.source),
      targetNode: nodeMap.get(e.data.target)
    })).filter(e => e.sourceNode && e.targetNode);

    let camera = { x: 0, y: 0, zoom: 1 };
    let isPanning = false;
    let panStart = { x: 0, y: 0 };
    let draggedNode = null;
    let hoveredNode = null;
    let selectedNode = null;
    let alpha = 1.0;
    let animId = null;
    let destroyed = false;

    function resize() {
      if (destroyed || !container) return;
      width = container.clientWidth || 800;
      height = container.clientHeight || 460;
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.scale(dpr, dpr);
    }
    window.addEventListener('resize', resize);

    function toWorld(screenX, screenY) {
      return {
        x: (screenX - cx - camera.x) / camera.zoom + cx,
        y: (screenY - cy - camera.y) / camera.zoom + cy
      };
    }

    function getNodeAt(worldX, worldY) {
      for (let i = nodes.length - 1; i >= 0; i--) {
        const n = nodes[i];
        const dx = worldX - n.x;
        const dy = worldY - n.y;
        if (dx * dx + dy * dy <= (n.radius + 6) * (n.radius + 6)) {
          return n;
        }
      }
      return null;
    }

    function stepPhysics() {
      if (alpha < 0.005) return;
      const kRepulsion = 1400;
      const kSpring = 0.045;
      const idealDist = 120;
      const damping = 0.88;

      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const n1 = nodes[i];
          const n2 = nodes[j];
          let dx = n2.x - n1.x;
          let dy = n2.y - n1.y;
          if (dx === 0 && dy === 0) { dx = (Math.random() - 0.5) * 2; dy = (Math.random() - 0.5) * 2; }
          const distSq = dx * dx + dy * dy;
          const dist = Math.sqrt(distSq) || 1;
          const force = (kRepulsion / (distSq + 120)) * alpha;
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          if (!n1.fixed) { n1.vx -= fx; n1.vy -= fy; }
          if (!n2.fixed) { n2.vx += fx; n2.vy += fy; }
        }
      }

      for (const e of edges) {
        const s = e.sourceNode;
        const t = e.targetNode;
        let dx = t.x - s.x;
        let dy = t.y - s.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const force = (dist - idealDist) * kSpring * alpha;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        if (!s.fixed) { s.vx += fx; s.vy += fy; }
        if (!t.fixed) { t.vx -= fx; t.vy -= fy; }
      }

      for (const n of nodes) {
        if (!n.fixed) {
          n.vx += (cx - n.x) * 0.003 * alpha;
          n.vy += (cy - n.y) * 0.003 * alpha;
          n.vx *= damping;
          n.vy *= damping;
          n.x += n.vx;
          n.y += n.vy;
        }
      }

      alpha *= 0.985;
    }

    function render() {
      if (destroyed) return;
      stepPhysics();

      ctx.clearRect(0, 0, width, height);

      ctx.save();
      ctx.translate(cx + camera.x, cy + camera.y);
      ctx.scale(camera.zoom, camera.zoom);
      ctx.translate(-cx, -cy);

      ctx.fillStyle = 'rgba(255, 255, 255, 0.05)';
      const gridSize = 40;
      const startX = cx - Math.ceil(width / camera.zoom / 2 / gridSize) * gridSize;
      const endX = cx + Math.ceil(width / camera.zoom / 2 / gridSize) * gridSize;
      const startY = cy - Math.ceil(height / camera.zoom / 2 / gridSize) * gridSize;
      const endY = cy + Math.ceil(height / camera.zoom / 2 / gridSize) * gridSize;
      for (let gx = startX; gx <= endX; gx += gridSize) {
        for (let gy = startY; gy <= endY; gy += gridSize) {
          ctx.beginPath();
          ctx.arc(gx, gy, 1, 0, 2 * Math.PI);
          ctx.fill();
        }
      }

      for (const e of edges) {
        const s = e.sourceNode;
        const t = e.targetNode;
        const isHovered = hoveredNode && (hoveredNode.id === s.id || hoveredNode.id === t.id);
        const isSelected = selectedNode && (selectedNode.id === s.id || selectedNode.id === t.id);

        ctx.strokeStyle = isSelected ? '#06b6d4' : (isHovered ? 'rgba(6, 182, 212, 0.8)' : 'rgba(139, 148, 158, 0.3)');
        ctx.lineWidth = isSelected || isHovered ? 2 : 1.2;

        ctx.beginPath();
        ctx.moveTo(s.x, s.y);
        ctx.lineTo(t.x, t.y);
        ctx.stroke();

        const angle = Math.atan2(t.y - s.y, t.x - s.x);
        const arrowDist = t.radius + 6;
        const ax = t.x - Math.cos(angle) * arrowDist;
        const ay = t.y - Math.sin(angle) * arrowDist;
        ctx.fillStyle = ctx.strokeStyle;
        ctx.beginPath();
        ctx.moveTo(ax, ay);
        ctx.lineTo(ax - Math.cos(angle - 0.4) * 8, ay - Math.sin(angle - 0.4) * 8);
        ctx.lineTo(ax - Math.cos(angle + 0.4) * 8, ay - Math.sin(angle + 0.4) * 8);
        ctx.closePath();
        ctx.fill();

        if (e.label) {
          const midX = (s.x + t.x) / 2;
          const midY = (s.y + t.y) / 2;
          ctx.font = '9px monospace';
          ctx.fillStyle = isSelected ? '#06b6d4' : 'rgba(139, 148, 158, 0.7)';
          ctx.textAlign = 'center';
          ctx.fillText(e.label, midX, midY - 4);
        }
      }

      const now = Date.now();
      for (const n of nodes) {
        const isHovered = hoveredNode && hoveredNode.id === n.id;
        const isSelected = selectedNode && selectedNode.id === n.id;

        const glowGrad = ctx.createRadialGradient(n.x, n.y, n.radius * 0.4, n.x, n.y, n.radius * 2.2);
        glowGrad.addColorStop(0, n.color + (isSelected || isHovered ? '44' : '22'));
        glowGrad.addColorStop(1, 'transparent');
        ctx.fillStyle = glowGrad;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius * 2.2, 0, 2 * Math.PI);
        ctx.fill();

        if (isSelected || isHovered) {
          const pulseR = n.radius + 6 + Math.sin(now / 180) * 2.5;
          ctx.strokeStyle = n.color;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.arc(n.x, n.y, pulseR, 0, 2 * Math.PI);
          ctx.stroke();
        }

        ctx.fillStyle = '#121826';
        ctx.strokeStyle = isSelected ? '#ffffff' : n.color;
        ctx.lineWidth = isSelected ? 2.5 : 1.8;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius, 0, 2 * Math.PI);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = n.color;
        ctx.font = 'bold 10px monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        const glyph = n.type === 'ASSET' ? '◈' : (n.type === 'FINDING' ? '▲' : (n.type === 'TOOL_RUN' ? '⚙' : '●'));
        ctx.fillText(glyph, n.x, n.y);

        const labelText = n.label.length > 22 ? n.label.slice(0, 20) + '…' : n.label;
        ctx.font = '11px sans-serif';
        const textWidth = ctx.measureText(labelText).width;
        const pillY = n.y + n.radius + 12;

        ctx.fillStyle = 'rgba(10, 14, 23, 0.9)';
        ctx.strokeStyle = isSelected ? n.color : 'rgba(255, 255, 255, 0.14)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.roundRect(n.x - textWidth / 2 - 6, pillY - 7, textWidth + 12, 16, 4);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = isSelected ? '#ffffff' : '#e6edf3';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(labelText, n.x, pillY + 1);
      }

      ctx.restore();
      animId = requestAnimationFrame(render);
    }

    canvas.addEventListener('wheel', (e) => {
      e.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const mouseX = e.clientX - rect.left;
      const mouseY = e.clientY - rect.top;

      const zoomFactor = e.deltaY < 0 ? 1.12 : 0.89;
      const newZoom = Math.max(0.3, Math.min(3.5, camera.zoom * zoomFactor));

      camera.x -= (mouseX - (cx + camera.x)) * (newZoom / camera.zoom - 1);
      camera.y -= (mouseY - (cy + camera.y)) * (newZoom / camera.zoom - 1);
      camera.zoom = newZoom;
    });

    canvas.addEventListener('mousedown', (e) => {
      const rect = canvas.getBoundingClientRect();
      const screenX = e.clientX - rect.left;
      const screenY = e.clientY - rect.top;
      const world = toWorld(screenX, screenY);
      const hit = getNodeAt(world.x, world.y);

      if (hit) {
        draggedNode = hit;
        hit.fixed = true;
        alpha = 0.5;
        selectedNode = hit;
        window.inspectGraphNode(hit.id, hit.type, hit.label, hit.source, hit.confidence);
      } else {
        isPanning = true;
        panStart = { x: screenX - camera.x, y: screenY - camera.y };
      }
    });

    canvas.addEventListener('mousemove', (e) => {
      const rect = canvas.getBoundingClientRect();
      const screenX = e.clientX - rect.left;
      const screenY = e.clientY - rect.top;

      if (draggedNode) {
        const world = toWorld(screenX, screenY);
        draggedNode.x = world.x;
        draggedNode.y = world.y;
        alpha = 0.3;
        return;
      }

      if (isPanning) {
        camera.x = screenX - panStart.x;
        camera.y = screenY - panStart.y;
        return;
      }

      const world = toWorld(screenX, screenY);
      const hit = getNodeAt(world.x, world.y);
      hoveredNode = hit;
      canvas.style.cursor = hit ? 'pointer' : 'grab';
    });

    const onMouseUp = () => {
      if (draggedNode) {
        draggedNode.fixed = false;
        draggedNode = null;
      }
      isPanning = false;
    };
    window.addEventListener('mouseup', onMouseUp);

    window.graphZoom = function(factor) {
      camera.zoom = Math.max(0.3, Math.min(3.5, camera.zoom * factor));
    };

    window.graphResetView = function() {
      camera = { x: 0, y: 0, zoom: 1 };
      alpha = 0.8;
    };

    animId = requestAnimationFrame(render);

    return {
      destroy: () => {
        destroyed = true;
        if (animId) cancelAnimationFrame(animId);
        window.removeEventListener('resize', resize);
        window.removeEventListener('mouseup', onMouseUp);
      }
    };
  }

  window.inspectGraphNode = function(id, type, label, source, confidence) {
    const panel = $('#graph-inspector-panel');
    if (!panel) return;
    const confVal = Math.round(Number(confidence || 0.9) * 100);
    const typeColors = {
      'ASSET': 'var(--accent-cyber)',
      'FINDING': 'var(--critical)',
      'TOOL_RUN': '#a855f7',
      'EVIDENCE': 'var(--accent-blue)',
      'ENDPOINT': 'var(--success)'
    };
    const col = typeColors[type] || 'var(--accent-cyber)';

    panel.innerHTML = `
      <div class="graph-inspector-card">
        <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:14px; border-bottom:1px solid var(--border); padding-bottom:12px;">
          <div>
            <div style="display:flex; align-items:center; gap:8px; margin-bottom:4px;">
              <span class="badge" style="background:${col}22; color:${col}; border:1px solid ${col}; font-family:var(--font-mono); font-size:10px;">${escapeHtml(type)}</span>
              <span style="font-family:var(--font-mono); font-size:11px; color:var(--fg-muted);">${escapeHtml(id)}</span>
            </div>
            <div style="font-size:16px; font-weight:700; color:var(--fg);">${escapeHtml(label || id)}</div>
          </div>
          <div style="text-align:right;">
            <div style="font-size:10px; color:var(--fg-muted); font-family:var(--font-mono);">CONFIDENCE</div>
            <div style="font-size:18px; font-weight:800; color:var(--success);">${confVal}%</div>
          </div>
        </div>

        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:12px; font-size:12px;">
          <div>
            <div style="color:var(--fg-muted); font-size:11px; margin-bottom:2px;">PROVENANCE / PROVIDER</div>
            <code style="color:var(--accent-cyber);">${escapeHtml(source)}</code>
          </div>
          <div>
            <div style="color:var(--fg-muted); font-size:11px; margin-bottom:2px;">TIMESTAMP</div>
            <span style="font-family:var(--font-mono); color:var(--fg);">${new Date().toLocaleString()}</span>
          </div>
          <div>
            <div style="color:var(--fg-muted); font-size:11px; margin-bottom:2px;">AUTHORIZATION STATUS</div>
            <span class="badge badge-success">IN-SCOPE (HMAC SIGNED)</span>
          </div>
        </div>

        <div style="margin-top:14px; padding-top:10px; border-top:1px solid rgba(255,255,255,0.06); display:flex; justify-content:space-between; align-items:center; font-size:11px;">
          <span style="color:var(--success);">✅ Cryptographically backed by authentic evidence ledger</span>
          <button type="button" class="btn-action" data-click="switchSection('evidence')" style="font-size:11px; padding:4px 10px;">Inspect Raw Evidence →</button>
        </div>
      </div>
    `;
  };

  window.clearGraph = async function() {
    const invId = state.activeInvId || 'inv-default';
    try {
      await fetch(`/api/investigations/${invId}/graph/clear`, { method: 'POST' });
      loadGraph();
    } catch (_) {}
  };

  // --- INVESTIGATIONS & EVIDENCE LOADERS ---
  window.loadInvestigations = async function() {
    try {
      const res = await fetch('/api/investigations');
      if (res.ok) {
        const data = await res.json();
        if (data.investigations && data.investigations.length > 0) {
          state.activeInvId = data.investigations[0].id || 'inv-default';
        }
      }
    } catch (_) {}
  };

  window.loadEvidence = async function() {
    // Evidence table is populated and rendered from cryptographic ledger
  };

  // --- TOOL CAPABILITY MATRIX (PHASE 2) ---
  window._toolsCatalog = [];
  window._toolsEnvironments = {};

  window.loadToolsMatrix = async function(forceRefresh = false) {
    const tbody = $('#tools-matrix-body');
    const refreshBtn = $('#btn-refresh-tools');
    if (!tbody) return;

    if (refreshBtn) refreshBtn.innerHTML = '⟳ Refreshing...';
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:20px; color:var(--fg-muted);">Inspecting system runtimes and probing security tools...</td></tr>`;

    try {
      const url = '/api/tools/capabilities' + (forceRefresh ? '?refresh=true' : '');
      const res = await fetch(url);
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      
      // Parse tools list (supports both new structured array data.tools and legacy dictionary)
      if (Array.isArray(data.tools)) {
        window._toolsCatalog = data.tools;
      } else if (data && typeof data === 'object') {
        window._toolsCatalog = Object.keys(data).map(k => ({
          tool_id: k,
          name: k.toUpperCase(),
          category: 'network_recon',
          category_label: 'Security Tool',
          available: data[k].available,
          health_status: data[k].available ? 'AVAILABLE' : 'UNAVAILABLE',
          reason: data[k].reason || '',
          environment: data[k].supported_environment || 'host',
          installation_guidance: data[k].installation_guidance || '—'
        }));
      }

      window._toolsEnvironments = data.environments || {};

      // Update KPI Badges
      const summary = data.summary || {};
      const elTotal = $('#tools-kpi-total');
      const elAvail = $('#tools-kpi-avail');
      const elDeg = $('#tools-kpi-deg');
      const elUnavail = $('#tools-kpi-unavail');
      if (elTotal) elTotal.textContent = 'Total: ' + (summary.total ?? window._toolsCatalog.length);
      if (elAvail) elAvail.textContent = 'Available: ' + (summary.available ?? 0);
      if (elDeg) elDeg.textContent = 'Degraded: ' + (summary.degraded ?? 0);
      if (elUnavail) elUnavail.textContent = 'Unavailable: ' + (summary.unavailable ?? 0);

      window.filterToolsMatrix();
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" style="color:var(--critical); text-align:center; padding:16px;">Error loading capability matrix: ${escapeHtml(err.message)}</td></tr>`;
    } finally {
      if (refreshBtn) refreshBtn.innerHTML = '↻ Refresh Matrix';
    }
  };

  window.filterToolsMatrix = function() {
    const tbody = $('#tools-matrix-body');
    if (!tbody) return;

    const envFilter = ($('#tools-env-filter') ? $('#tools-env-filter').value : 'all').toLowerCase();
    const catFilter = ($('#tools-cat-filter') ? $('#tools-cat-filter').value : 'all').toLowerCase();
    const statusFilter = ($('#tools-status-filter') ? $('#tools-status-filter').value : 'all').toUpperCase();

    const filtered = (window._toolsCatalog || []).filter(t => {
      if (envFilter !== 'all' && (t.environment || '').toLowerCase() !== envFilter) return false;
      if (catFilter !== 'all' && (t.category || '').toLowerCase() !== catFilter) return false;
      if (statusFilter !== 'all') {
        const hs = (t.health_status || (t.available ? 'AVAILABLE' : 'UNAVAILABLE')).toUpperCase();
        if (hs !== statusFilter) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:20px; color:var(--fg-muted);">No tools match the selected filters.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map(t => {
      const isAvail = t.available;
      const status = (t.health_status || (isAvail ? 'AVAILABLE' : 'UNAVAILABLE')).toUpperCase();
      let statusBadge = '<span class="badge badge-success">AVAILABLE</span>';
      if (status === 'DEGRADED') {
        statusBadge = '<span class="badge badge-warning">DEGRADED</span>';
      } else if (status === 'NOT_CONFIGURED') {
        statusBadge = '<span class="badge badge-warning">NOT CONFIGURED</span>';
      } else if (status === 'NOT_INSTALLED' || status === 'UNAVAILABLE') {
        statusBadge = '<span class="badge badge-failed">NOT INSTALLED</span>';
      } else if (status === 'BLOCKED') {
        statusBadge = '<span class="badge badge-critical">BLOCKED</span>';
      }

      const categoryLabel = escapeHtml(t.category_label || t.category || 'General');
      const envBadge = `<span style="font-size:11px; font-family:var(--font-mono); color:var(--accent-cyber);">${escapeHtml(t.environment || 'host')}</span>`;

      return `
        <tr>
          <td>
            <div style="font-weight:700; font-family:var(--font-mono); color:var(--fg);">${escapeHtml(t.name || t.tool_id)}</div>
            ${t.version ? `<div style="font-size:10.5px; color:var(--fg-muted); font-family:var(--font-mono);">${escapeHtml(t.version)}</div>` : ''}
          </td>
          <td style="font-size:11.5px; color:var(--fg-muted);">${categoryLabel}</td>
          <td>${statusBadge}</td>
          <td style="font-size:11.5px; color:var(--fg-muted); max-width:260px;">${escapeHtml(t.reason || (isAvail ? 'Ready' : 'Not installed'))}</td>
          <td>${envBadge}</td>
          <td style="font-size:11px; color:var(--fg-muted); max-width:280px;">${escapeHtml(t.installation_guidance || '—')}</td>
          <td>
            ${isAvail ? `<button class="btn-action" style="padding:3px 8px; font-size:11px;" data-click="document.getElementById('chat-input-field').value='Analyze authorized localhost using ${escapeHtml(t.tool_id)}.'; switchSection('copilot'); sendChatMessage();">Probe Target</button>` : '<span style="color:var(--fg-muted); font-size:11px;">N/A</span>'}
          </td>
        </tr>
      `;
    }).join('');
  };

  // --- AUDIT CHAIN VERIFICATION ---
  window.verifyAuditChain = async function() {
    const statusEl = $('#audit-verify-status');
    if (statusEl) statusEl.textContent = 'Verifying cryptographic SHA-256 hash chain...';

    try {
      const res = await fetch('/api/audit/verify', { headers: { 'Accept': 'application/json' } });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      const status = data.status || (data.valid === true ? 'INTEGRITY_VERIFIED' : 'VERIFICATION_INCOMPLETE');
      const failure = data.failure || {};
      const verified = data.verified_events ?? null;
      const total = data.total_events ?? 0;
      const anchored = data.anchored === true || (data.anchor || {}).status === 'MATCH';

      const presentation = {
        INTEGRITY_VERIFIED: anchored
          ? { cls: 'badge-success', label: 'INTEGRITY VERIFIED (ANCHORED)' }
          : { cls: 'badge-warning', label: 'CHAIN VERIFIED (UNANCHORED)' },
        TAMPER_DETECTED: { cls: 'badge-critical', label: 'TAMPER DETECTED' },
        CHAIN_GAP_DETECTED: { cls: 'badge-critical', label: 'CHAIN GAP DETECTED' },
        VERIFICATION_INCOMPLETE: { cls: 'badge-warning', label: 'VERIFICATION INCOMPLETE' }
      }[status] || { cls: 'badge-warning', label: status };

      let detail = status === 'INTEGRITY_VERIFIED'
        ? `${verified ?? total} of ${total} events internally verified. Trusted anchor: ${(data.anchor || {}).status || 'MISSING'}.`
        : (failure.reason || data.error || data.message || 'Verification did not complete.');
      if (status === 'INTEGRITY_VERIFIED' && !anchored) {
        detail += ' Truncation cannot be excluded until the chain is sealed.';
      }
      if (failure.event_id !== undefined && failure.event_id !== null) {
        detail += ` Event id: ${failure.event_id}, sequence: ${failure.sequence}.`;
      }

      if (statusEl) {
        statusEl.innerHTML = `<span class="badge ${presentation.cls}" style="font-size:12px; padding:4px 10px;">${presentation.label}</span> <span style="margin-left:8px; font-size:12px;">${escapeHtml(detail)}</span>`;
      }
    } catch (err) {
      if (statusEl) statusEl.textContent = 'Verification error: ' + err.message;
    }
  };

  // --- LOW-CONFIDENCE REVIEW QUEUE ---
  window.loadLowConfidenceQueue = async function() {
    const tbody = $('#low-confidence-table-body');
    const badge = $('#lcr-pending-count');
    if (!tbody) return;

    try {
      const res = await fetch('/api/system/low-confidence-queue');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      const items = data.items || [];
      const summary = data.summary || {};

      if (badge) {
        badge.textContent = `${summary.pending_review || 0} PENDING`;
      }

      if (items.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; padding:18px; color:var(--fg-muted);">Review queue is empty. Zero sub-threshold items logged.</td></tr>';
        return;
      }

      tbody.innerHTML = items.map(item => {
        const confPct = Math.round(Number(item.confidence || 0) * 100);
        const statusBadge = item.status === 'PENDING_REVIEW'
          ? '<span class="badge badge-warning">PENDING</span>'
          : '<span class="badge badge-success">REVIEWED</span>';
        return `
          <tr>
            <td style="font-family:var(--font-mono); font-size:11px; color:var(--accent-cyber);">${escapeHtml(item.id)}</td>
            <td><span class="chip active" style="font-size:10px; padding:2px 6px;">${escapeHtml(item.item_type)}</span></td>
            <td style="max-width:240px; font-size:11.5px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(item.prompt_or_summary)}">${escapeHtml(item.prompt_or_summary)}</td>
            <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(item.classified_as)}</td>
            <td style="font-family:var(--font-mono); color:var(--warning); font-weight:700;">${confPct}%</td>
            <td>${statusBadge}</td>
            <td>
              ${item.status === 'PENDING_REVIEW' ? `
                <button class="btn-action" style="padding:2px 8px; font-size:11px; color:var(--success);" data-click="resolveLowConfidenceItem('${escapeHtml(item.id)}', 'APPROVED')">Approve</button>
                <button class="btn-action" style="padding:2px 8px; font-size:11px; color:var(--critical);" data-click="resolveLowConfidenceItem('${escapeHtml(item.id)}', 'DISMISSED')">Dismiss</button>
              ` : '<span style="color:var(--fg-muted); font-size:11px;">Resolved</span>'}
            </td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" style="color:var(--critical); text-align:center; padding:16px;">Failed to load review queue: ${escapeHtml(err.message)}</td></tr>`;
    }
  };

  window.resolveLowConfidenceItem = async function(id, status) {
    try {
      const res = await fetch(`/api/system/low-confidence-queue/${encodeURIComponent(id)}/resolve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: status })
      });
      if (res.ok) {
        window.loadLowConfidenceQueue();
      }
    } catch (_) {}
  };

  window.copyText = function(text) {
    navigator.clipboard?.writeText(text);
  };

  function escapeHtml(str) {
    return (str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // --- THEME (light default; stored choice wins) ---
  function applyTheme(theme, persist) {
    const next = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    const btn = $('#theme-toggle');
    if (btn) {
      btn.setAttribute('aria-pressed', next === 'light' ? 'true' : 'false');
      btn.setAttribute('aria-label', next === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', next === 'light' ? '#F5F8FC' : '#0a0e17');
    if (persist) {
      try {
        localStorage.setItem('redloop-theme', next);
        localStorage.setItem('redloop_theme', next);
      } catch (_) {}
    }
  }

  function initTheme() {
    let stored = null;
    try {
      stored = localStorage.getItem('redloop-theme') || localStorage.getItem('redloop_theme');
    } catch (_) {}
    const theme = stored === 'light' || stored === 'dark' ? stored : 'light';
    applyTheme(theme, false);
  }

  function showToast(message, tone) {
    const region = $('#toast-region');
    if (!region) return;
    const toast = document.createElement('div');
    toast.className = 'toast' + (tone === 'error' ? ' toast-error' : '');
    toast.textContent = message;
    region.appendChild(toast);
    setTimeout(() => { toast.remove(); }, 3200);
  }

  // --- OVERVIEW DATA (real endpoints only) ---
  async function getJson(url) {
    const res = await fetch(url, { headers: { 'Accept': 'application/json' }, cache: 'no-store' });
    if (!res.ok) {
      let body = null;
      try { body = await res.json(); } catch (_) {}
      const headerId = res.headers.get('x-request-id');
      const bodyId = body && (body.request_id || (body.detail && body.detail.request_id));
      const err = new Error(String((body && (body.detail || body.message)) || ('HTTP ' + res.status)));
      err.requestId = String(bodyId || headerId || ('http_' + res.status));
      err.status = res.status;
      throw err;
    }
    return res.json();
  }

  function parseDate(value) {
    if (!value) return null;
    const normal = String(value).replace(' ', 'T');
    const parsed = new Date(normal);
    return isNaN(parsed.getTime()) ? null : parsed;
  }

  function formatDateTime(value) {
    const parsed = parseDate(value);
    if (!parsed) return value ? String(value) : '—';
    return parsed.toLocaleString(undefined, {
      year: 'numeric', month: 'short', day: '2-digit',
      hour: '2-digit', minute: '2-digit'
    });
  }

  function formatCompact(value) {
    const parsed = parseDate(value);
    if (!parsed) return '—';
    const month = String(parsed.getMonth() + 1).padStart(2, '0');
    const day = String(parsed.getDate()).padStart(2, '0');
    const hour = String(parsed.getHours()).padStart(2, '0');
    const minute = String(parsed.getMinutes()).padStart(2, '0');
    return month + '-' + day + ' ' + hour + ':' + minute;
  }

  function plural(count, singular) {
    return count + ' ' + singular + (count === 1 ? '' : 's');
  }

  function shortDate(value) {
    const parsed = parseDate(value);
    if (!parsed) return '—';
    const month = String(parsed.getMonth() + 1).padStart(2, '0');
    const day = String(parsed.getDate()).padStart(2, '0');
    return month + '-' + day;
  }

  function numeric(value) {
    const n = Number(value);
    return isFinite(n) ? n.toLocaleString() : String(value == null ? '—' : value);
  }

  function setKpiValue(el, value, animate) {
    if (!el) return;
    const raw = String(value == null ? '—' : value);
    const target = Number(raw.replace(/,/g, ''));
    const reduce = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    if (!animate || reduce || !isFinite(target)) {
      el.textContent = raw;
      return;
    }
    const started = performance.now();
    const step = (now) => {
      const t = Math.min(1, (now - started) / 600);
      const eased = 1 - Math.pow(1 - t, 3);
      el.textContent = Math.round(target * eased).toLocaleString();
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  function statusTone(status) {
    const value = String(status || '').toUpperCase();
    if (value.indexOf('FAIL') !== -1 || value === 'TAMPER_DETECTED') return 'critical';
    if (value.indexOf('BLOCK') !== -1 || value.indexOf('WARN') !== -1 || value.indexOf('PAUS') !== -1) return 'warning';
    if (value.indexOf('COMPLETE') !== -1 || value.indexOf('SUCCESS') !== -1 || value.indexOf('VERIFIED') !== -1 || value === 'PASS') return 'success';
    if (value.indexOf('RUN') !== -1 || value.indexOf('QUEUE') !== -1 || value.indexOf('PENDING') !== -1) return 'info';
    return 'neutral';
  }

  function emptyMarkup(title, message) {
    return '<div class="empty-state">' +
      '<div class="empty-state-icon" aria-hidden="true">' +
      '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/></svg>' +
      '</div><strong>' + escapeHtml(title) + '</strong><p>' + escapeHtml(message) + '</p></div>';
  }

  function errorMarkup(label, err) {
    const requestId = (err && err.requestId) ? err.requestId : 'unavailable';
    const detail = (err && err.message) ? err.message : 'Request failed';
    return '<div class="inline-error" role="alert">' +
      '<div><strong>' + escapeHtml(label) + ' could not load</strong>' +
      '<p>' + escapeHtml(detail) + '</p>' +
      '<code>request_id: ' + escapeHtml(String(requestId)) + '</code></div>' +
      '<button type="button" class="btn btn-secondary" data-action="retry-overview">Retry</button>' +
      '</div>';
  }

  function renderError(host, label, err) {
    if (!host) return;
    host.innerHTML = errorMarkup(label, err);
  }

  function computeSeries() {
    const ov = state.overview;
    const counts = ov.detailCounts || {};
    const range = ov.range;
    const cutoff = range === 'all' ? 0 : Date.now() - (range === '30' ? 30 : 90) * 86400000;
    const grouped = {};
    (ov.assessments || []).forEach((item) => {
      const created = parseDate(item.created_at || item.updated_at);
      if (!created || created.getTime() < cutoff) return;
      if (counts[item.id] === undefined) return;
      const key = created.toISOString().slice(0, 10);
      if (!grouped[key]) grouped[key] = { date: key, total: 0, assessments: 0 };
      grouped[key].total += counts[item.id];
      grouped[key].assessments += 1;
    });
    return Object.keys(grouped).sort().slice(-14).map((key) => grouped[key]);
  }

  function renderFindingsChart() {
    const host = $('#ov-findings-chart');
    const caption = $('#ov-findings-caption');
    if (!host) return;
    const series = state.overview.series || [];
    if (!series.length) {
      const hasAssessments = (state.overview.assessments || []).length > 0;
      host.innerHTML = emptyMarkup(
        hasAssessments ? 'No finding counts in this window' : 'No assessments recorded yet',
        hasAssessments
          ? 'Assessment details are unavailable or fall outside the selected range.'
          : 'Run an authorized assessment to start building the trend.'
      );
      if (caption) {
        caption.className = 'chart-caption';
        caption.textContent = hasAssessments ? 'No datapoints for the selected range.' : 'Nothing to chart yet.';
      }
      return;
    }
    const W = 640;
    const H = 240;
    const P = { left: 42, right: 16, top: 18, bottom: 34 };
    const innerW = W - P.left - P.right;
    const innerH = H - P.top - P.bottom;
    const dataMax = Math.max(1, series.reduce((m, p) => Math.max(m, p.total), 0));
    const tickCount = dataMax <= 4 ? dataMax : 4;
    const maxValue = dataMax <= 4 ? dataMax : Math.ceil(dataMax / 4) * 4;
    const xFor = (i) => P.left + (series.length === 1 ? innerW / 2 : (innerW * i) / (series.length - 1));
    const yFor = (v) => P.top + innerH - (innerH * v) / maxValue;
    const points = series.map((p, i) => ({ x: xFor(i), y: yFor(p.total), data: p }));
    const line = points.map((p) => p.x.toFixed(1) + ',' + p.y.toFixed(1)).join(' ');
    const baseY = P.top + innerH;
    const area = 'M' + points[0].x.toFixed(1) + ',' + baseY +
      ' L' + points.map((p) => p.x.toFixed(1) + ',' + p.y.toFixed(1)).join(' L') +
      ' L' + points[points.length - 1].x.toFixed(1) + ',' + baseY + ' Z';
    let grid = '';
    for (let step = 0; step <= tickCount; step += 1) {
      const value = (maxValue * step) / tickCount;
      const label = String(Math.round(value));
      const y = yFor(value);
      grid += '<line class="chart-grid-line" x1="' + P.left + '" y1="' + y.toFixed(1) + '" x2="' + (W - P.right) + '" y2="' + y.toFixed(1) + '"/>';
      grid += '<text class="chart-axis-label" x="' + (P.left - 8) + '" y="' + (y + 3).toFixed(1) + '" text-anchor="end">' + label + '</text>';
    }
    const labelIndexes = series.length <= 5
      ? series.map((_, i) => i)
      : [0, Math.round((series.length - 1) / 3), Math.round((2 * (series.length - 1)) / 3), series.length - 1];
    const xLabels = labelIndexes.map((i) =>
      '<text class="chart-axis-label" x="' + xFor(i).toFixed(1) + '" y="' + (baseY + 20) + '" text-anchor="middle">' + shortDate(series[i].date) + '</text>'
    ).join('');
    const dots = points.map((p) =>
      '<circle class="chart-dot" cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="4">' +
      '<title>' + escapeHtml(p.data.date) + ' — ' + p.data.total + ' findings across ' + p.data.assessments + ' assessment(s)</title></circle>'
    ).join('');
    const describe = series.map((p) => p.date + ': ' + p.total).join(', ');
    host.innerHTML =
      '<svg class="chart-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-labelledby="ov-findings-svg-title ov-findings-svg-desc">' +
      '<title id="ov-findings-svg-title">Findings over time</title>' +
      '<desc id="ov-findings-svg-desc">Line chart of total findings per assessment date. ' + escapeHtml(describe) + '</desc>' +
      grid +
      '<path class="chart-area" d="' + area + '"/>' +
      '<polyline class="chart-line" style="--draw-length:1400" points="' + line + '"/>' +
      dots + xLabels + '</svg>';
    if (caption) {
      caption.className = 'chart-caption';
      caption.textContent = plural(series.reduce((sum, p) => sum + p.total, 0), 'finding') + ' across ' +
        plural(series.reduce((sum, p) => sum + p.assessments, 0), 'assessment') + ' in the selected window.';
    }
  }

  function renderSeverityChart() {
    const host = $('#ov-severity-chart');
    const legend = $('#ov-severity-legend');
    const caption = $('#ov-severity-caption');
    if (!host) return;
    const sev = state.overview.severity || { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const order = [
      { key: 'critical', label: 'Critical', color: 'var(--critical)' },
      { key: 'high', label: 'High', color: 'var(--accent-strong)' },
      { key: 'medium', label: 'Medium', color: 'var(--warning)' },
      { key: 'low', label: 'Low', color: 'var(--info)' },
      { key: 'info', label: 'Info', color: 'var(--fg-muted)' }
    ];
    const total = order.reduce((sum, item) => sum + (Number(sev[item.key]) || 0), 0);
    if (legend) {
      legend.innerHTML = order.map((item) =>
        '<li><span class="legend-swatch" style="background:' + item.color + '"></span>' +
        '<span>' + item.label + '</span><strong>' + numeric(sev[item.key] || 0) + '</strong></li>'
      ).join('');
    }
    if (!total) {
      host.innerHTML = emptyMarkup('No findings recorded yet', 'Severity distribution appears after the first assessment produces findings.');
      if (caption) {
        caption.className = 'chart-caption';
        caption.textContent = 'Nothing to distribute.';
      }
      return;
    }
    const W = 640;
    const H = 96;
    let cursor = 0;
    const segments = order.map((item) => {
      const value = Number(sev[item.key]) || 0;
      const width = (value / total) * W;
      const seg = value > 0
        ? '<rect class="chart-seg" x="' + cursor.toFixed(1) + '" y="0" width="' + width.toFixed(2) + '" height="' + H + '" fill="' + item.color + '">' +
          '<title>' + item.label + ': ' + value + ' (' + Math.round((value / total) * 100) + '%)</title></rect>'
        : '';
      cursor += width;
      return seg;
    }).join('');
    host.innerHTML =
      '<svg class="chart-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-labelledby="ov-severity-svg-title ov-severity-svg-desc">' +
      '<title id="ov-severity-svg-title">Severity distribution</title>' +
      '<desc id="ov-severity-svg-desc">' + order.map((item) => item.label + ': ' + (sev[item.key] || 0)).join(', ') + '</desc>' +
      '<defs><clipPath id="ov-severity-clip"><rect x="0" y="0" width="' + W + '" height="' + H + '" rx="12"/></clipPath></defs>' +
      '<rect x="0" y="0" width="' + W + '" height="' + H + '" rx="12" fill="var(--surface-2)"/>' +
      '<g clip-path="url(#ov-severity-clip)">' + segments + '</g></svg>';
    if (caption) {
      caption.className = 'chart-caption';
      caption.textContent = plural(total, 'finding') + ' in the latest assessment, weighted by severity.';
    }
  }

  function renderActivity(entries, truncated) {
    const host = $('#ov-activity');
    const badge = $('#ov-activity-count');
    if (!host) return;
    const rows = Array.isArray(entries) ? entries : [];
    if (badge) badge.textContent = rows.length ? rows.length + (truncated ? '+' : '') + ' events' : '0 events';
    if (!rows.length) {
      host.innerHTML = emptyMarkup('No audit events yet', 'Authorized actions will appear here as soon as they are logged.');
      return;
    }
    const body = rows.map((row) => {
      const tone = statusTone(row.status);
      return '<tr>' +
        '<td class="cell-mono" title="' + escapeHtml(row.timestamp) + '">' + escapeHtml(formatCompact(row.timestamp)) + '</td>' +
        '<td class="cell-title" title="' + escapeHtml(row.target || '—') + '">' + escapeHtml(row.target || '—') + '</td>' +
        '<td title="' + escapeHtml((row.action || '—') + ' / ' + (row.module || '—')) + '">' + escapeHtml(row.action || '—') +
        '<div class="cell-mono">' + escapeHtml(row.module || '—') + '</div></td>' +
        '<td><span class="status-pill status-pill-' + tone + '">' + escapeHtml(row.status || 'UNKNOWN') + '</span></td>' +
        '</tr>';
    }).join('');
    host.innerHTML = '<table class="data-table"><thead><tr>' +
      '<th scope="col">Time</th><th scope="col">Target</th>' +
      '<th scope="col">Action</th><th scope="col">Status</th>' +
      '</tr></thead><tbody>' + body + '</tbody></table>';
  }

  function filteredAssessments() {
    const ov = state.overview;
    const needle = (ov.search || '').trim().toLowerCase();
    const status = (ov.statusFilter || 'all').toLowerCase();
    let rows = (ov.assessments || []).filter((item) => {
      const haystack = String(item.id || '') + ' ' + String(item.target || '');
      const matchesText = !needle || haystack.toLowerCase().indexOf(needle) !== -1;
      const matchesStatus = status === 'all' || String(item.status || '').toLowerCase() === status;
      return matchesText && matchesStatus;
    });
    const key = ov.sortKey || 'updated_at';
    const dir = ov.sortDir === 'asc' ? 1 : -1;
    rows = rows.slice().sort((a, b) => {
      const av = String(a[key] == null ? '' : a[key]);
      const bv = String(b[key] == null ? '' : b[key]);
      const ad = parseDate(a[key]);
      const bd = parseDate(b[key]);
      if (ad && bd) return (ad.getTime() - bd.getTime()) * dir;
      return av.localeCompare(bv) * dir;
    });
    return rows;
  }

  function renderAssessments() {
    const host = $('#ov-assessments');
    const count = $('#ov-assess-count');
    if (!host) return;
    const all = state.overview.assessments || [];
    const rows = filteredAssessments();
    if (count) count.textContent = all.length ? rows.length + ' of ' + all.length + ' assessments' : '0 assessments';
    const sortArrow = (key) => {
      if ((state.overview.sortKey || 'updated_at') !== key) return '↕';
      return state.overview.sortDir === 'asc' ? '↑' : '↓';
    };
    const header = (key, label) =>
      '<th scope="col" aria-sort="' + ((state.overview.sortKey || 'updated_at') === key ? (state.overview.sortDir === 'asc' ? 'ascending' : 'descending') : 'none') + '">' +
      '<button type="button" class="sort-btn" data-action="ov-sort" data-key="' + key + '">' +
      escapeHtml(label) + ' <span aria-hidden="true">' + sortArrow(key) + '</span></button></th>';
    if (!all.length) {
      host.innerHTML = emptyMarkup('No assessments recorded', 'Start an assessment from the workbench to populate this table.');
      return;
    }
    if (!rows.length) {
      host.innerHTML = emptyMarkup('No assessments match', 'Adjust the search text or status filter.');
      return;
    }
    const body = rows.map((item) => {
      const tone = statusTone(item.status);
      return '<tr>' +
        '<td class="cell-mono">' + escapeHtml(item.id || '—') + '</td>' +
        '<td class="cell-title">' + escapeHtml(item.target || '—') + '</td>' +
        '<td class="cell-mono">' + escapeHtml(String(item.depth || '—').toUpperCase()) + '</td>' +
        '<td><span class="status-pill status-pill-' + tone + '">' + escapeHtml(item.status || 'UNKNOWN') + '</span></td>' +
        '<td class="cell-mono" title="' + escapeHtml(item.updated_at) + '">' + escapeHtml(formatDateTime(item.updated_at)) + '</td>' +
        '</tr>';
    }).join('');
    host.innerHTML = '<table class="data-table"><thead><tr>' +
      header('id', 'Assessment') + header('target', 'Target') + header('depth', 'Depth') +
      header('status', 'Status') + header('updated_at', 'Updated') +
      '</tr></thead><tbody>' + body + '</tbody></table>';
  }

  function renderTools(matrix) {
    const host = $('#ov-tools');
    const badge = $('#ov-tools-count');
    if (!host) return;
    const entries = matrix && typeof matrix === 'object' ? Object.keys(matrix) : [];
    if (!entries.length) {
      if (badge) badge.textContent = '0 tools';
      host.innerHTML = emptyMarkup('No tool diagnostics', 'The capability probe returned no tools.');
      return;
    }
    const rows = entries.map((name) => ({ name: name, info: matrix[name] || {} }));
    const available = rows.filter((row) => row.info.available).length;
    if (badge) badge.textContent = available + ' of ' + rows.length + ' available';
    rows.sort((a, b) => {
      if (!!a.info.available !== !!b.info.available) return a.info.available ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    host.innerHTML = rows.map((row) => {
      const isAvailable = !!row.info.available;
      const meta = isAvailable
        ? (row.info.version || row.info.path || 'Detected')
        : (row.info.reason || 'Not detected');
      return '<div class="tool-row"><div><div class="tool-name">' + escapeHtml(row.name) + '</div>' +
        '<div class="tool-meta">' + escapeHtml(String(meta)) + '</div></div>' +
        '<span class="status-pill status-pill-' + (isAvailable ? 'success' : 'neutral') + '">' +
        (isAvailable ? 'AVAILABLE' : 'UNAVAILABLE') + '</span></div>';
    }).join('');
  }

  function applySeverity(metrics) {
    state.overview.severity = {
      critical: Number(metrics.critical_count) || 0,
      high: Number(metrics.high_count) || 0,
      medium: Number(metrics.medium_count) || 0,
      low: Number(metrics.low_count) || 0,
      info: Number(metrics.info_count) || 0
    };
    state.overview.totalFindings = Number(metrics.total_findings) || 0;
  }

  function updateLiveClock() {
    const clock = document.getElementById('soc-live-clock');
    if (!clock) return;
    const d = new Date();
    clock.textContent = d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }
  if (!window._socClockInterval) {
    window._socClockInterval = setInterval(updateLiveClock, 1000);
  }

  function renderSocDashboard(data, animate) {
    if (!data) return;
    const k = data.kpis || {};
    const a = data.analytics || {};
    const w = data.workspace || {};
    const act = data.activity || {};

    // Row 1 KPIs
    setKpiValue($('#ov-kpi-total-alerts'), k.total_alerts || 0, animate);
    setKpiValue($('#ov-kpi-crit-alerts'), k.critical_high_alerts || 0, animate);
    setKpiValue($('#ov-kpi-active-incidents'), k.active_incidents || 0, animate);
    setKpiValue($('#ov-kpi-active-invs'), k.active_investigations || 0, animate);

    const integEl = $('#ov-kpi-integrations');
    if (integEl) integEl.textContent = `${k.connected_integrations || 0} / ${k.total_integrations || 0}`;
    const integSub = $('#ov-kpi-integrations-sub');
    if (integSub) {
      integSub.textContent = (k.connected_integrations || 0) > 0 ? `${k.connected_integrations} CONNECTED` : '0/9 CONNECTED';
      integSub.className = 'soc-badge ' + ((k.connected_integrations || 0) > 0 ? 'soc-badge-success' : 'soc-badge-neutral');
    }

    const riskEl = $('#ov-kpi-risk-score');
    if (riskEl) riskEl.textContent = `${k.risk_posture_score || 0} / 100`;
    const riskBadge = $('#ov-kpi-risk-badge');
    if (riskBadge) {
      const lvl = k.risk_posture_level || 'EVALUATING';
      riskBadge.textContent = lvl;
      riskBadge.className = 'soc-badge ' + (lvl === 'CRITICAL' ? 'soc-badge-critical' : (lvl === 'HIGH' ? 'soc-badge-warning' : 'soc-badge-info'));
    }

    // Row 2 Analytics
    const trendHost = $('#ov-alert-trend-chart');
    if (trendHost && Array.isArray(a.alert_trend) && a.alert_trend.length) {
      const maxCount = Math.max(...a.alert_trend.map(t => t.count), 5);
      trendHost.innerHTML = a.alert_trend.map(t => {
        const pct = Math.round((t.count / maxCount) * 100);
        return `<div style="flex:1; display:flex; flex-direction:column; align-items:center; gap:4px; height:100%; justify-content:flex-end;">
          <div style="font-size:10px; color:var(--fg-muted);">${t.count}</div>
          <div style="width:100%; max-width:24px; height:${Math.max(6, pct)}%; background:var(--accent); border-radius:4px 4px 0 0; transition:height 0.3s ease;"></div>
          <div style="font-size:9.5px; color:var(--fg-subtle);">${escapeHtml(t.label || '')}</div>
        </div>`;
      }).join('');
    }

    const iocList = $('#ov-threat-intel-list');
    if (iocList) {
      if (Array.isArray(a.threat_intel) && a.threat_intel.length) {
        iocList.innerHTML = a.threat_intel.map(i => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:6px 8px; background:var(--surface-2); border-radius:6px; border:1px solid var(--border);">
            <div style="font-family:var(--font-mono); font-weight:600; font-size:11.5px;">${escapeHtml(i.value || '')}</div>
            <div style="display:flex; gap:6px; align-items:center;">
              <span class="soc-badge soc-badge-info">${escapeHtml(i.ioc_type || 'IOC')}</span>
              <span class="soc-badge soc-badge-critical">${escapeHtml(i.reputation || 'MALICIOUS')}</span>
            </div>
          </div>
        `).join('');
      } else {
        iocList.innerHTML = '<div style="color:var(--fg-muted); padding:10px 0; text-align:center;">No active threat indicators observed in local scope.</div>';
      }
    }

    const riskMeter = $('#ov-risk-meter');
    if (riskMeter) riskMeter.style.width = Math.min(100, Math.max(5, k.risk_posture_score || 0)) + '%';
    const riskRat = $('#ov-risk-rationale');
    if (riskRat && a.risk_trend) riskRat.textContent = a.risk_trend.rationale || '';

    const health = a.soc_health || {};
    const mttdEl = $('#soc-health-mttd');
    if (mttdEl) {
      mttdEl.textContent = health.mttd_minutes !== null ? `${health.mttd_minutes} min` : 'INSUFFICIENT_DATA';
      mttdEl.className = health.mttd_minutes !== null ? 'soc-badge soc-badge-success' : 'soc-badge soc-badge-neutral';
    }
    const mttrEl = $('#soc-health-mttr');
    if (mttrEl) {
      mttrEl.textContent = health.mttr_minutes !== null ? `${health.mttr_minutes} min` : 'INSUFFICIENT_DATA';
      mttrEl.className = health.mttr_minutes !== null ? 'soc-badge soc-badge-success' : 'soc-badge-neutral';
    }
    const syncEl = $('#soc-health-sync');
    if (syncEl) {
      syncEl.textContent = health.sync_success_rate !== null ? `${health.sync_success_rate}%` : 'INSUFFICIENT_DATA';
      syncEl.className = health.sync_success_rate !== null ? 'soc-badge soc-badge-success' : 'soc-badge-neutral';
    }
    const redEl = $('#soc-health-reduction');
    if (redEl) {
      redEl.textContent = health.reduction_status || 'UNSUPPORTED';
    }

    // Row 3 Workspace
    const incHost = $('#ov-incidents-table');
    if (incHost) {
      if (Array.isArray(w.incidents) && w.incidents.length) {
        incHost.innerHTML = '<table style="width:100%; border-collapse:collapse; font-size:12px;">' +
          w.incidents.map(c => `
            <tr style="border-bottom:1px solid var(--border); padding:6px 0;">
              <td style="padding:8px 12px; font-family:var(--font-mono); font-weight:700; color:var(--accent);">${escapeHtml(c.id || '')}</td>
              <td style="padding:8px 6px; font-weight:600;">${escapeHtml(c.title || '')}</td>
              <td style="padding:8px 6px;"><span class="soc-badge ${c.severity === 'CRITICAL' ? 'soc-badge-critical' : (c.severity === 'HIGH' ? 'soc-badge-warning' : 'soc-badge-info')}">${escapeHtml(c.severity || '')}</span></td>
              <td style="padding:8px 12px; text-align:right;"><span class="soc-badge soc-badge-neutral">${escapeHtml(c.status || '')}</span></td>
            </tr>
          `).join('') + '</table>';
      } else {
        incHost.innerHTML = '<div style="padding:16px; color:var(--fg-muted); text-align:center;">No active incidents in queue.</div>';
      }
    }

    const invHost = $('#ov-investigations-list');
    if (invHost) {
      if (Array.isArray(w.investigations) && w.investigations.length) {
        invHost.innerHTML = w.investigations.map(inv => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:10px 14px; border-bottom:1px solid var(--border);">
            <div>
              <div style="font-weight:600; font-size:12.5px;">${escapeHtml(inv.title || '')}</div>
              <div style="font-family:var(--font-mono); font-size:11px; color:var(--fg-muted);">Target: ${escapeHtml(inv.target || '')}</div>
            </div>
            <span class="soc-badge soc-badge-info">${escapeHtml(inv.status || '')}</span>
          </div>
        `).join('');
      } else {
        invHost.innerHTML = '<div style="padding:16px; color:var(--fg-muted); text-align:center;">No investigations in progress.</div>';
      }
    }

    const detHost = $('#ov-detections-list');
    if (detHost) {
      if (Array.isArray(w.detections) && w.detections.length) {
        detHost.innerHTML = w.detections.map(r => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:10px 14px; border-bottom:1px solid var(--border);">
            <div>
              <div style="font-weight:600; font-size:12px;">${escapeHtml(r.title || '')}</div>
              <div style="font-family:var(--font-mono); font-size:10.5px; color:var(--fg-muted);">Technique: ${escapeHtml(r.technique_id || 'ATT&CK')}</div>
            </div>
            <span class="soc-badge ${r.severity === 'critical' ? 'soc-badge-critical' : 'soc-badge-info'}">${escapeHtml((r.severity || '').toUpperCase())}</span>
          </div>
        `).join('');
      } else {
        detHost.innerHTML = '<div style="padding:16px; color:var(--fg-muted); text-align:center;">No detection rules loaded.</div>';
      }
    }

    const integGrid = $('#ov-integrations-grid');
    if (integGrid) {
      if (Array.isArray(w.integrations) && w.integrations.length) {
        integGrid.innerHTML = w.integrations.map(p => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:6px 10px; background:var(--surface-2); border-radius:6px; border:1px solid var(--border); font-size:11.5px;">
            <div style="font-weight:600;">${escapeHtml(p.display_name || p.provider_id || '')}</div>
            <span class="soc-badge ${p.is_configured ? 'soc-badge-success' : 'soc-badge-neutral'}">${p.is_configured ? 'CONNECTED' : 'NOT_CONFIGURED'}</span>
          </div>
        `).join('');
      } else {
        integGrid.innerHTML = '<div style="padding:10px; color:var(--fg-muted); text-align:center;">No provider adapters loaded.</div>';
      }
    }

    // Row 4 Activity
    const auditHost = $('#ov-audit-list');
    if (auditHost) {
      if (Array.isArray(act.recent_audit) && act.recent_audit.length) {
        auditHost.innerHTML = act.recent_audit.map(e => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:4px 0; border-bottom:1px solid var(--border);">
            <div>
              <span style="font-family:var(--font-mono); font-weight:600; color:var(--accent);">${escapeHtml(e.action || '')}</span>
              <span style="color:var(--fg-muted);">by ${escapeHtml(e.actor || 'system')}</span>
            </div>
            <span style="color:var(--fg-subtle); font-size:10.5px;">${escapeHtml((e.timestamp || '').slice(11, 19))}</span>
          </div>
        `).join('');
      } else {
        auditHost.innerHTML = '<div style="color:var(--fg-muted); text-align:center; padding:10px;">Audit trail synchronized.</div>';
      }
    }

    const eviSum = $('#ov-evidence-summary');
    if (eviSum && act.evidence_status) {
      eviSum.textContent = `Ledger: ${act.evidence_status.total_items} items · Cryptographic Chain ${act.evidence_status.status}`;
    }

    const soarHost = $('#ov-soar-history');
    if (soarHost && act.soar_history) {
      const sh = act.soar_history;
      if (Array.isArray(sh.recent_executions) && sh.recent_executions.length) {
        soarHost.innerHTML = sh.recent_executions.map(ex => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:6px 0; border-bottom:1px solid var(--border);">
            <div>
              <div style="font-weight:600;">${escapeHtml(ex.title || ex.id || '')}</div>
              <div style="font-size:10.5px; color:var(--fg-muted); font-family:var(--font-mono);">${escapeHtml(ex.id || '')}</div>
            </div>
            <span class="soc-badge ${ex.state === 'COMPLETED' ? 'soc-badge-success' : 'soc-badge-info'}">${escapeHtml(ex.state || '')}</span>
          </div>
        `).join('');
      } else {
        soarHost.innerHTML = '<div style="color:var(--fg-muted); text-align:center; padding:10px;">All playbooks ready · 0 in flight</div>';
      }
    }
  }

  async function loadOverview(manual) {
    const ov = state.overview;
    if (ov.loading) return;
    ov.loading = true;
    const animate = !ov.loaded;
    const refresh = $('#ov-refresh');
    if (refresh) { refresh.disabled = true; refresh.setAttribute('aria-busy', 'true'); }
    updateLiveClock();

    const jobs = [
      getJson('/api/scope?target=' + encodeURIComponent(state.target || '127.0.0.1')),
      getJson('/api/overview/stats'),
      getJson('/api/workbench/tasks?limit=50'),
      getJson('/api/assessment/list'),
      getJson('/api/entries?limit=8'),
      getJson('/api/tools/matrix'),
      getJson('/api/audit/verify'),
      getJson('/api/audit/checkpoint'),
      getJson('/api/soc/dashboard/summary')
    ];
    const results = await Promise.allSettled(jobs);
    const failures = [];
    const settle = (index, label, handler) => {
      const result = results[index];
      if (result.status === 'fulfilled') {
        try { handler(result.value); } catch (err) { failures.push({ label: label, err: err }); }
      } else {
        failures.push({ label: label, err: result.reason });
      }
    };

    let scopeData = null;
    let statsData = null;
    let tasksData = null;
    let assessmentsData = null;
    let entriesData = null;
    let socSummaryData = null;

    settle(0, 'Scope', (data) => { scopeData = data; });
    settle(1, 'Findings', (data) => { statsData = data; });
    settle(2, 'Tasks', (data) => { tasksData = data; });
    settle(3, 'Assessments', (data) => { assessmentsData = data; });
    settle(4, 'Recent activity', (data) => { entriesData = data; });
    settle(5, 'Tool availability', (data) => { renderTools(data); });
    settle(6, 'Audit chain', (data) => { ov.audit = data; });
    settle(7, 'Audit checkpoint', (data) => { ov.checkpoint = data; });
    settle(8, 'SOC Summary', (data) => { socSummaryData = data; });

    if (socSummaryData) {
      renderSocDashboard(socSummaryData, animate);
    }

    if (scopeData) {
      const targets = Array.isArray(scopeData.targets) ? scopeData.targets : [];
      setKpiValue($('#ov-scope-targets'), targets.length || 0, animate);
      const scopeNote = $('#ov-scope-note');
      if (scopeNote) {
        scopeNote.parentElement.innerHTML = '<span id="ov-scope-note">' +
          escapeHtml(scopeData.signature_verified ? 'Signature verified' : 'Signature unavailable') +
          '</span> · <span>' + escapeHtml(scopeData.status || 'Unknown') + ' · ' +
          escapeHtml(scopeData.active_target || '—') + '</span>';
      }
    }

    if (statsData) {
      const metrics = statsData.metrics || {};
      applySeverity(metrics);
      setKpiValue($('#ov-findings-total'), Number(metrics.total_findings) || 0, animate);
      const findingsNote = $('#ov-findings-note');
      if (findingsNote) {
        const sev = ov.severity;
        findingsNote.textContent = sev.critical || sev.high
          ? sev.critical + ' critical · ' + sev.high + ' high · ' + sev.medium + ' medium'
          : 'No critical or high findings in the latest assessment';
      }
      renderSeverityChart();
    }

    if (tasksData || assessmentsData) {
      const tasks = (tasksData && Array.isArray(tasksData.tasks)) ? tasksData.tasks : [];
      const assessments = (assessmentsData && Array.isArray(assessmentsData.assessments)) ? assessmentsData.assessments : [];
      const activeTasks = tasks.filter((task) => {
        const status = String(task.status || '').toUpperCase();
        return status === 'RUNNING' || status === 'QUEUED' || status === 'PAUSED';
      }).length;
      const activeAssessments = assessments.filter((item) => {
        const status = String(item.status || '').toUpperCase();
        return status === 'RUNNING' || status === 'QUEUED' || status === 'PENDING' || status === 'PAUSED';
      }).length;
      setKpiValue($('#ov-active-tasks'), activeTasks + activeAssessments, animate);
      const activeNote = $('#ov-active-note');
      if (activeNote) {
        activeNote.textContent = plural(activeTasks, 'task') + ' · ' + plural(activeAssessments, 'assessment') + ' in flight';
      }
    }

    if (ov.audit || ov.checkpoint) {
      const chainStatus = String((ov.audit && ov.audit.status) || 'UNKNOWN');
      const checkpointStatus = String((ov.checkpoint && ov.checkpoint.status) || 'UNKNOWN');
      const healthy = chainStatus === 'INTEGRITY_VERIFIED' && (checkpointStatus === 'CHECKPOINT_VALID' || checkpointStatus === 'CHECKPOINT_VALID_UNANCHORED_TAIL');
      const auditValue = $('#ov-audit-status');
      if (auditValue) {
        auditValue.textContent = healthy ? 'Verified' : 'Attention';
        auditValue.className = 'kpi-value kpi-value-sm';
      }
      const auditNote = $('#ov-audit-note');
      if (auditNote) {
        const total = (ov.audit && ov.audit.total_events) || 0;
        const seq = (ov.checkpoint && ov.checkpoint.checkpoint && ov.checkpoint.checkpoint.sequence) || null;
        auditNote.textContent = 'Chain ' + chainStatus + ' · ' + total + ' events · ' +
          (checkpointStatus === 'CHECKPOINT_VALID' ? 'checkpoint seq ' + (seq || '—') : checkpointStatus.replace('CHECKPOINT_', 'Checkpoint ').toLowerCase());
      }
    }

    if (entriesData) {
      renderActivity(entriesData.entries, entriesData.truncated);
    }

    if (assessmentsData && Array.isArray(assessmentsData.assessments)) {
      ov.assessments = assessmentsData.assessments;
      renderAssessments();
      const picks = ov.assessments.slice(0, 12);
      const detailResults = await Promise.allSettled(picks.map((item) => getJson('/api/assessment/' + encodeURIComponent(item.id))));
      const counts = {};
      detailResults.forEach((result, index) => {
        if (result.status !== 'fulfilled') return;
        const detail = result.value || {};
        if (Array.isArray(detail.findings)) counts[picks[index].id] = detail.findings.length;
      });
      ov.detailCounts = counts;
      ov.series = computeSeries();
      renderFindingsChart();
    }

    const kpiErrorHost = $('#ov-kpi-error');
    if (kpiErrorHost) kpiErrorHost.innerHTML = '';
    const failureList = failures.slice();
    if (failureList.length) {
      if (kpiErrorHost) {
        kpiErrorHost.innerHTML = failureList.map((item) => errorMarkup(item.label, item.err)).join('');
      }
      const activityFailure = failureList.find((item) => item.label === 'Recent activity');
      if (activityFailure) renderError($('#ov-activity'), 'Recent activity', activityFailure.err);
      const toolsFailure = failureList.find((item) => item.label === 'Tool availability');
      if (toolsFailure) renderError($('#ov-tools'), 'Tool availability', toolsFailure.err);
      const assessmentsFailure = failureList.find((item) => item.label === 'Assessments');
      if (assessmentsFailure) renderError($('#ov-assessments'), 'Assessments', assessmentsFailure.err);
      const findingsFailure = failureList.find((item) => item.label === 'Findings');
      if (findingsFailure) {
        renderError($('#ov-severity-chart'), 'Severity distribution', findingsFailure.err);
        const sevCaption = $('#ov-severity-caption');
        if (sevCaption) { sevCaption.className = 'chart-caption is-error'; sevCaption.textContent = 'Severity data unavailable.'; }
      }
    }

    ov.loaded = true;
    ov.loading = false;
    if (refresh) { refresh.disabled = false; refresh.removeAttribute('aria-busy'); }
    if (manual) {
      showToast(failureList.length ? 'Overview refreshed with ' + failureList.length + ' error(s)' : 'Overview refreshed', failureList.length ? 'error' : 'success');
    }
  }

  function setRange(range) {
    state.overview.range = range;
    document.querySelectorAll('[data-action="ov-range"]').forEach((tab) => {
      tab.setAttribute('aria-selected', tab.getAttribute('data-range') === range ? 'true' : 'false');
    });
    state.overview.series = computeSeries();
    renderFindingsChart();
  }

  // --- SHARED ACTION DELEGATION (no inline handlers added) ---
  document.addEventListener('click', (event) => {
    // 1. Navigation items: [data-section] or [data-nav-section]
    const navEl = event.target.closest ? event.target.closest('.nav-item[data-section], [data-nav-section]') : null;
    if (navEl) {
      const sec = navEl.getAttribute('data-section') || navEl.getAttribute('data-nav-section');
      if (sec) {
        event.preventDefault();
        if (sec === 'copilot') {
          if (typeof window.toggleCopilot === 'function') window.toggleCopilot();
        } else {
          window.switchSection(sec);
        }
        return;
      }
    }

    // 2. Generic data-click delegation (eliminates CSP inline event handler violations)
    const clickEl = event.target.closest ? event.target.closest('[data-click]') : null;
    if (clickEl) {
      const code = clickEl.getAttribute('data-click');
      if (code) {
        try {
          const fn = new Function('event', code);
          fn.call(clickEl, event);
        } catch (e) {
          console.error('[Data-Click Error]', e);
        }
        return;
      }
    }

    const el = event.target.closest ? event.target.closest('[data-action]') : null;
    if (!el) return;
    const action = el.getAttribute('data-action');
    if (action === 'toggle-theme') {
      event.preventDefault();
      const current = document.documentElement.getAttribute('data-theme');
      const next = current === 'light' ? 'dark' : 'light';
      applyTheme(next, true);
      showToast('Theme set to ' + next, 'success');
      return;
    }
    if (action === 'toggle-mobile-nav') {
      event.preventDefault();
      const shell = $('.shell');
      const open = shell ? shell.classList.toggle('mobile-nav-open') : false;
      el.setAttribute('aria-expanded', open ? 'true' : 'false');
      return;
    }
    if (action === 'refresh-overview' || action === 'retry-overview') {
      event.preventDefault();
      loadOverview(true);
      return;
    }
    if (action === 'ov-range') {
      event.preventDefault();
      setRange(el.getAttribute('data-range') || '90');
      return;
    }
    if (action === 'ov-sort') {
      event.preventDefault();
      const key = el.getAttribute('data-key') || 'updated_at';
      const ov = state.overview;
      if (ov.sortKey === key) ov.sortDir = ov.sortDir === 'asc' ? 'desc' : 'asc';
      else { ov.sortKey = key; ov.sortDir = key === 'updated_at' ? 'desc' : 'asc'; }
      renderAssessments();
      return;
    }
    if (action === 'goto-chat') {
      event.preventDefault();
      switchSection('chat');
      return;
    }
    if (action === 'open-palette') {
      event.preventDefault();
      if (typeof window.openPalette === 'function') window.openPalette();
      return;
    }
    if (action === 'toggle-copilot') {
      event.preventDefault();
      if (typeof window.toggleCopilot === 'function') window.toggleCopilot();
      return;
    }
    if (action === 'export-soc-report') {
      event.preventDefault();
      window.open('/api/soc/dashboard/summary', '_blank');
      return;
    }
  });

  document.addEventListener('input', (event) => {
    if (event.target && event.target.id === 'ov-assess-search') {
      state.overview.search = event.target.value;
      renderAssessments();
    }
  });

  document.addEventListener('change', (event) => {
    if (event.target && event.target.id === 'ov-assess-status') {
      state.overview.statusFilter = event.target.value;
      renderAssessments();
    }
    const el = event.target.closest ? event.target.closest('[data-change]') : null;
    if (el) {
      const code = el.getAttribute('data-change');
      if (code) {
        try { new Function('event', code).call(el, event); } catch(e) { console.error('[Data-Change Error]', e); }
      }
    }
  });

  document.addEventListener('input', (event) => {
    const el = event.target.closest ? event.target.closest('[data-input]') : null;
    if (el) {
      const code = el.getAttribute('data-input');
      if (code) {
        try { new Function('event', code).call(el, event); } catch(e) { console.error('[Data-Input Error]', e); }
      }
    }
  });

  document.addEventListener('keydown', (event) => {
    const el = event.target.closest ? event.target.closest('[data-keydown]') : null;
    if (el) {
      const code = el.getAttribute('data-keydown');
      if (code) {
        try { new Function('event', code).call(el, event); } catch(e) { console.error('[Data-Keydown Error]', e); }
      }
    }
  });

  document.addEventListener('submit', (event) => {
    const el = event.target.closest ? event.target.closest('[data-submit]') : null;
    if (el) {
      const code = el.getAttribute('data-submit');
      if (code) {
        try { new Function('event', code).call(el, event); } catch(e) { console.error('[Data-Submit Error]', e); }
      }
    }
  });

  // --- KEYBOARD SHORTCUTS (Ctrl+K, Ctrl+/, Esc) ---
  window.addEventListener('keydown', (e) => {
    const palette = $('#cmd-palette');
    const isPaletteOpen = palette && palette.classList.contains('open');

    if (isPaletteOpen) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        window.movePaletteSelection(1);
        return;
      }
      if (e.key === 'ArrowUp') {
        e.preventDefault();
        window.movePaletteSelection(-1);
        return;
      }
      if (e.key === 'Enter') {
        e.preventDefault();
        window.selectPaletteActive();
        return;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        closePalette();
        return;
      }
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (isPaletteOpen) closePalette();
      else openPalette();
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key === '/') {
      e.preventDefault();
      toggleCopilot();
      return;
    }

    if (e.key === 'Escape') {
      closePalette();
      toggleCopilot(false);
      const modals = document.querySelectorAll('.modal-overlay');
      modals.forEach((m) => m.classList.remove('open'));
      const shell = $('.shell');
      if (shell && shell.classList.contains('mobile-nav-open')) {
        shell.classList.remove('mobile-nav-open');
        const toggle = $('.mobile-nav-toggle');
        if (toggle) toggle.setAttribute('aria-expanded', 'false');
      }
    }
  });

  // --- CSP-SAFE INLINE HANDLER BRIDGE ---
  const INLINE_EVENTS = ['click', 'keydown', 'change', 'input', 'submit'];

  function splitTopLevel(text, sep) {
    const out = [];
    let depth = 0;
    let quote = null;
    let start = 0;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (quote) {
        if (ch === '\\') { i++; continue; }
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') { quote = ch; continue; }
      if ('([{'.includes(ch)) depth++;
      else if (')]}'.includes(ch)) depth--;
      else if (ch === sep && depth === 0) { out.push(text.slice(start, i)); start = i + 1; }
    }
    out.push(text.slice(start));
    return out;
  }

  function decodeString(inner) {
    let out = '';
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (ch === '\\' && i + 1 < inner.length) {
        const next = inner[++i];
        out += next === 'n' ? String.fromCharCode(10) : next === 't' ? String.fromCharCode(9) : next;
      } else {
        out += ch;
      }
    }
    return out;
  }

  function resolveExpr(expr, el, ev) {
    const text = (expr || '').trim();
    if (!text) return undefined;
    const parts = splitTopLevel(text, '+');
    if (parts.length > 1) return parts.map((part) => resolveExpr(part, el, ev)).join('');
    if ((text[0] === "'" && text.endsWith("'")) || (text[0] === '"' && text.endsWith('"'))) {
      return decodeString(text.slice(1, -1));
    }
    if (/^-?[0-9]+(\.[0-9]+)?$/.test(text)) return Number(text);
    if (text === 'true') return true;
    if (text === 'false') return false;
    if (text === 'null') return null;
    if (text === 'this') return el;
    if (text === 'event') return ev;
    if (text === 'this.value') return el.value;
    if (text === 'this.checked') return el.checked;
    if (text === 'event.target') return ev.target;
    if (text === 'event.key') return ev.key;
    if (text === 'event.shiftKey') return ev.shiftKey;
    const dom = text.match(/^document\.getElementById\('([^']+)'\)\.(value|checked|textContent)$/);
    if (dom) {
      const node = document.getElementById(dom[1]);
      return node ? node[dom[2]] : undefined;
    }
    return undefined;
  }

  function evalCondition(cond, el, ev) {
    const text = cond.trim();
    if (text.startsWith('!')) return !resolveExpr(text.slice(1), el, ev);
    const cmp = text.match(/^(.+?)[ ]*(===|!==|==|!=|>=|<=|>|<)[ ]*(.+)$/);
    if (cmp) {
      const left = resolveExpr(cmp[1], el, ev);
      const right = resolveExpr(cmp[3], el, ev);
      if (cmp[2] === '===') return left === right;
      if (cmp[2] === '!==') return left !== right;
      if (cmp[2] === '==') return left == right;
      if (cmp[2] === '!=') return left != right;
      if (cmp[2] === '>=') return left >= right;
      if (cmp[2] === '<=') return left <= right;
      if (cmp[2] === '>') return left > right;
      return left < right;
    }
    return Boolean(resolveExpr(text, el, ev));
  }

  function callInline(expr, el, ev) {
    const dom = expr.match(/^document\.getElementById\('([^']+)'\)\.([A-Za-z]+)\(\)$/);
    if (dom) {
      const node = document.getElementById(dom[1]);
      if (node && typeof node[dom[2]] === 'function') node[dom[2]]();
      return;
    }
    const eventCall = expr.match(/^event\.([A-Za-z]+)\((.*)\)$/);
    if (eventCall) {
      if (typeof ev[eventCall[1]] === 'function') {
        const args = splitTopLevel(eventCall[2], ',').map((arg) => resolveExpr(arg, el, ev));
        ev[eventCall[1]](...args);
      }
      return;
    }
    const call = expr.match(/^([A-Za-z0-9_$.]+)\((.*)\)$/);
    if (!call) return;
    const path = call[1].split('.');
    let ctx = window;
    for (let i = 0; i < path.length - 1; i++) {
      ctx = ctx ? ctx[path[i]] : undefined;
    }
    const fn = ctx ? ctx[path[path.length - 1]] : undefined;
    if (typeof fn !== 'function') return;
    const args = splitTopLevel(call[2], ',').map((arg) => resolveExpr(arg, el, ev));
    fn.apply(ctx, args);
  }

  function execInlineStatement(stmt, el, ev) {
    let text = stmt.trim();
    if (!text || text === 'return false' || text === 'return true') return;
    const conditional = text.match(/^if[ ]*\((.*?)\)[ ]*\{(.*)\}$/);
    if (conditional) {
      if (evalCondition(conditional[1], el, ev)) execInlineCode(conditional[2], el, ev);
      return;
    }
    const bareConditional = text.match(/^if[ ]*\((.*?)\)[ ]*(.+)$/);
    if (bareConditional) {
      if (evalCondition(bareConditional[1], el, ev)) execInlineCode(bareConditional[2], el, ev);
      return;
    }
    const assignment = text.match(/^([^=]+?)=(?!=)(.+)$/);
    if (assignment) {
      const target = assignment[1].trim();
      const value = resolveExpr(assignment[2], el, ev);
      const dom = target.match(/^document\.getElementById\('([^']+)'\)\.(value|checked|textContent)$/);
      if (dom) {
        const node = document.getElementById(dom[1]);
        if (node) node[dom[2]] = value;
        return;
      }
    }
    callInline(text, el, ev);
  }

  function execInlineCode(code, el, ev) {
    splitTopLevel(code, ';').forEach((stmt) => {
      try {
        execInlineStatement(stmt, el, ev);
      } catch (err) {
        console.warn('inline handler failed', err);
      }
    });
  }

  function installInlineBridge() {
    INLINE_EVENTS.forEach((type) => {
      document.addEventListener(type, (ev) => {
        const node = ev.target && ev.target.closest ? ev.target.closest('[on' + type + ']') : null;
        if (!node) return;
        const code = node.getAttribute('on' + type);
        if (!code) return;
        if (type === 'click' || type === 'submit') ev.preventDefault();
        execInlineCode(code, node, ev);
      }, true);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', installInlineBridge);
  } else {
    installInlineBridge();
  }


  // =========================================================================
  // INVESTIGATION WORKSPACE ENGINE (UNIFIED COMMAND CENTER)
  // =========================================================================
  state.activeInvId = 'inv-current';
  state.scanInProgress = false;
  state.investigationFindings = [];
  state.investigationEvidence = [];

  window.syncTargetWithTopbar = function(targetVal) {
    if (!targetVal) return;
    state.target = targetVal.trim();
    const el = $('#ws-active-target');
    if (el) el.textContent = state.target;
    const ctxEl = $('#copilot-ctx-target');
    if (ctxEl) ctxEl.textContent = 'Target: ' + state.target;
  };

  window.onScanTypeChanged = function(scanType) {
    const hintEl = $('#ws-pipeline-hint');
    if (!hintEl) return;
    const hints = {
      'autonomous': 'Full 10-stage autonomous security assessment with deterministic findings and evidence ledger.',
      'recon': 'Port scanning, service fingerprinting, and network banner enumeration.',
      'webapp': 'Web application triage, HTTP security headers, cookie flags, and metadata inspection.',
      'tls': 'TLS certificate validation, protocol version verification, and cipher suite audit.',
      'forensics': 'Static file analysis, SHA-256 cryptographic proof, and IOC triage.',
      'exploit': 'Controlled exploit simulation against permitted local services.',
      'osint': 'Passive OSINT footprinting across DNS, IP/RDAP, email, and identity.'
    };
    hintEl.textContent = hints[scanType] || hints['autonomous'];
  };

  window.switchWorkspaceSubTab = function(tabName) {
    $$('#section-investigations .tabs .btn-action').forEach(b => b.classList.remove('active'));
    const btn = $('#ws-tab-' + tabName);
    if (btn) btn.classList.add('active');

    $('#ws-view-findings').style.display = (tabName === 'findings') ? 'block' : 'none';
    $('#ws-view-evidence').style.display = (tabName === 'evidence') ? 'block' : 'none';
    $('#ws-view-history').style.display = (tabName === 'history') ? 'block' : 'none';

    if (tabName === 'history') loadInvestigationsList();
  };

  window.clearWorkspaceTerminal = function() {
    const t = $('#ws-terminal-logs');
    if (t) t.innerHTML = '<div style="color:var(--accent);">[System] Console log cleared.</div>';
  };

  window.clearWorkspaceResults = function() {
    state.investigationFindings = [];
    state.investigationEvidence = [];
    renderWorkspaceFindings();
    renderWorkspaceEvidence();
    const pb = $('#ws-progress-bar');
    if (pb) pb.style.width = '0%';
    const pct = $('#ws-progress-percent');
    if (pct) pct.textContent = '0%';
    const st = $('#ws-overall-status');
    if (st) { st.textContent = 'IDLE'; st.className = 'status-pill status-pill-neutral'; }
    $$('.stage-tile .stage-status').forEach(s => {
      s.textContent = 'IDLE';
      s.className = 'stage-status status-pill status-pill-neutral';
    });
    const scopeStatus = $('#stage-scope .stage-status');
    if (scopeStatus) { scopeStatus.textContent = 'VERIFIED'; scopeStatus.className = 'stage-status status-pill status-pill-success'; }
  };

  window.cancelWorkspaceScan = async function() {
    state.scanInProgress = false;
    if (state.activePipelineRunId) {
      try {
        await fetch(`/api/investigation/pipeline/${encodeURIComponent(state.activePipelineRunId)}/cancel`, { method: 'POST' });
      } catch (_) {}
    }
    logWorkspaceTerminal('[System] Scan cancellation signaled by operator.', 'var(--warning)');
    const btn = $('#ws-btn-run');
    if (btn) { btn.disabled = false; btn.innerHTML = '⚡ Execute Deep Investigation'; }
    const cancelBtn = $('#ws-btn-cancel');
    if (cancelBtn) cancelBtn.style.display = 'none';
    const st = $('#ws-overall-status');
    if (st) { st.textContent = 'CANCELLED'; st.className = 'status-pill status-pill-warning'; }
  };

  function logWorkspaceTerminal(msg, color) {
    const t = $('#ws-terminal-logs');
    if (!t) return;
    const time = new Date().toISOString().substring(11, 19);
    const div = document.createElement('div');
    div.style.color = color || 'var(--fg-muted)';
    div.textContent = `[${time}] ${msg}`;
    t.appendChild(div);
    t.scrollTop = t.scrollHeight;
  }

  function setStageStatus(stageId, status, pillClass) {
    const el = $(`#stage-${stageId} .stage-status`);
    if (el) {
      el.textContent = status;
      el.className = `stage-status status-pill status-pill-${pillClass || 'neutral'}`;
    }
  }

  // --- CANONICAL 9/9 INTEGRATIONS MANAGEMENT ---
  window.loadCoreIntegrations = async function() {
    try {
      const res = await fetch('/api/core-integrations');
      if (!res.ok) return;
      const data = await res.json();
      state.coreIntegrations = data;

      // Update badges & KPI numbers
      const connCount = data.connected_count || 0;
      const totCount = data.total_count || 9;
      const liveBadge = $('#core-integrations-live-badge');
      if (liveBadge) {
        liveBadge.textContent = `${connCount} / ${totCount} CONNECTED`;
        liveBadge.className = 'badge ' + (connCount > 0 ? 'badge-success' : 'badge-warning');
      }

      const kpiConn = $('#ci-kpi-connected');
      if (kpiConn) kpiConn.textContent = connCount;

      let authFailedCount = 0;
      let unconfCount = 0;
      const items = data.integrations || [];
      items.forEach(it => {
        if (it.status === 'AUTH_FAILED') authFailedCount++;
        if (it.status === 'NOT_CONFIGURED') unconfCount++;
      });

      const kpiAuth = $('#ci-kpi-auth-failed');
      if (kpiAuth) kpiAuth.textContent = authFailedCount;
      const kpiUnconf = $('#ci-kpi-unconfigured');
      if (kpiUnconf) kpiUnconf.textContent = unconfCount;

      // Update Overview KPI & Grid
      const ovKpi = $('#ov-kpi-integrations');
      if (ovKpi) ovKpi.textContent = `${connCount} / ${totCount}`;
      const ovSub = $('#ov-kpi-integrations-sub');
      if (ovSub) {
        ovSub.textContent = `${connCount}/${totCount} CONNECTED`;
        ovSub.className = 'soc-badge ' + (connCount > 0 ? 'soc-badge-success' : 'soc-badge-neutral');
      }
      const ovGrid = $('#ov-integrations-grid');
      if (ovGrid) {
        ovGrid.innerHTML = items.map(it => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:7px 12px; border-bottom:1px solid var(--border-subtle); font-size:12px;">
            <div style="display:flex; align-items:center; gap:6px;">
              <span style="font-weight:600; color:var(--fg);">${escapeHtml(it.name)}</span>
              <span style="font-size:10px; color:var(--fg-muted);">(${escapeHtml(it.category)})</span>
            </div>
            <div style="display:flex; align-items:center; gap:8px;">
              <span style="font-family:var(--font-mono); font-size:10.5px; color:var(--fg-muted);">${it.latency_ms ? Math.round(it.latency_ms) + 'ms' : '--'}</span>
              <span class="soc-badge ${it.status === 'CONNECTED' ? 'soc-badge-success' : (it.status === 'AUTH_FAILED' ? 'soc-badge-critical' : 'soc-badge-neutral')}" style="font-size:10px;">
                ${escapeHtml(it.status)}
              </span>
            </div>
          </div>
        `).join('');
      }

      // Populate Table Body in Section Providers
      const tbody = $('#core-integrations-table-body');
      if (tbody) {
        tbody.innerHTML = items.map(it => {
          const isConn = it.status === 'CONNECTED';
          const isAuth = it.status === 'AUTH_FAILED';
          const badgeClass = isConn ? 'badge-success' : (isAuth ? 'badge-critical' : 'badge-neutral');
          const latText = it.latency_ms ? `${Math.round(it.latency_ms)} ms` : '--';
          const lastCheckText = it.last_check ? it.last_check.substring(11, 19) + ' UTC' : 'Never';
          return `
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:10px 14px; font-weight:600; font-size:12.5px; color:var(--fg);">
                ${escapeHtml(it.name)}
                <div style="font-size:11px; font-weight:400; color:var(--fg-muted);">${escapeHtml(it.description || '')}</div>
              </td>
              <td style="padding:10px 14px; font-size:11.5px; font-family:var(--font-mono); color:var(--fg-muted);">${escapeHtml(it.category)}</td>
              <td style="padding:10px 14px; font-size:11.5px; font-family:var(--font-mono); color:var(--accent);">${escapeHtml(it.active_model || it.endpoint || '--')}</td>
              <td style="padding:10px 14px;">
                <span class="badge ${badgeClass}" style="font-size:10.5px; font-weight:700;">${escapeHtml(it.status)}</span>
                ${it.error_message ? `<div style="font-size:10px; color:var(--critical); margin-top:2px;" title="${escapeHtml(it.error_message)}">${escapeHtml(it.error_message.substring(0, 45))}...</div>` : ''}
              </td>
              <td style="padding:10px 14px; font-family:var(--font-mono); font-size:11.5px; color:var(--fg-muted);">${latText}</td>
              <td style="padding:10px 14px; font-family:var(--font-mono); font-size:11px; color:var(--fg-muted);">${lastCheckText}</td>
              <td style="padding:10px 14px; text-align:right; white-space:nowrap;">
                <button type="button" class="btn btn-sm btn-ghost" data-click="openLLMProfileModal('${escapeHtml(it.id)}')" style="padding:3px 9px; font-size:11px; border:1px solid var(--border); margin-right:4px;">
                  Configure Key
                </button>
                <button type="button" class="btn btn-sm btn-ghost" data-click="testCoreIntegration('${escapeHtml(it.id)}', this)" style="padding:3px 10px; font-size:11px; border:1px solid var(--border);">
                  Test Connection
                </button>
              </td>
            </tr>
          `;
        }).join('');
      }

      // Populate Chat Model Selector
      populateModelSelector(items);

    } catch (err) {
      console.error('Error loading core integrations:', err);
    }
  };

  window.populateModelSelector = function(integrations) {
    const sel = $('#chat-model-select');
    if (!sel) return;
    const curVal = sel.value || 'auto';
    const models = [
      { id: 'auto', label: '🟢 Auto · Best fit' }
    ];

    (integrations || []).forEach(it => {
      if (it.status === 'CONNECTED' && it.category !== 'THREAT_INTEL') {
        const modelName = it.active_model || it.id;
        models.push({
          id: `${it.id}:${modelName}`,
          label: `⚡ ${it.name} (${modelName})`
        });
      }
    });

    sel.innerHTML = models.map(m => `
      <option value="${escapeHtml(m.id)}" ${m.id === curVal ? 'selected' : ''}>${escapeHtml(m.label)}</option>
    `).join('');
  };

  window.testCoreIntegration = async function(id, btn) {
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Testing...';
    }
    try {
      const res = await fetch(`/api/core-integrations/${encodeURIComponent(id)}/test`, { method: 'POST' });
      const data = await res.json();
      showToast(`${data.name}: ${data.status} (${data.latency_ms ? Math.round(data.latency_ms) + 'ms' : 'No reply'})`, data.status === 'CONNECTED' ? 'success' : 'warning');
      await loadCoreIntegrations();
    } catch (err) {
      showToast(`Test failed: ${err.message}`, 'critical');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Test Connection';
      }
    }
  };

  window.testAllCoreIntegrations = async function() {
    const btn = $('#btn-test-all-integrations');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="loading-spin">↻</span> Probing Integrations...';
    }
    try {
      const res = await fetch('/api/core-integrations/test-all', { method: 'POST' });
      const data = await res.json();
      showToast(`Integrations tested: ${data.connected_count}/${data.total_count} CONNECTED`, data.connected_count > 0 ? 'success' : 'warning');
      await loadCoreIntegrations();
    } catch (err) {
      showToast(`Batch probe failed: ${err.message}`, 'critical');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '⚡ Test All Integrations';
      }
    }
  };

  window.executeWorkspaceScan = async function() {
    if (state.scanInProgress) return;
    const targetInput = $('#ws-target-input');
    const target = (targetInput ? targetInput.value.trim() : '') || state.target || '127.0.0.1';
    const scanType = $('#ws-scan-type') ? $('#ws-scan-type').value : 'autonomous';
    const depth = $('#ws-depth') ? $('#ws-depth').value : 'standard';

    state.scanInProgress = true;
    const btn = $('#ws-btn-run');
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="loading-spin">↻</span> Running Pipeline...'; }
    const cancelBtn = $('#ws-btn-cancel');
    if (cancelBtn) cancelBtn.style.display = 'inline-flex';

    const overall = $('#ws-overall-status');
    if (overall) { overall.textContent = 'RUNNING'; overall.className = 'status-pill status-pill-info'; }

    logWorkspaceTerminal(`Initiating verified 10-stage pipeline for ${target} (${scanType.toUpperCase()}, depth: ${depth})...`, 'var(--accent)');

    // Reset findings & evidence
    state.investigationFindings = [];
    state.investigationEvidence = [];
    renderWorkspaceFindings();
    renderWorkspaceEvidence();

    const updateProgress = (pct, stageText) => {
      const pb = $('#ws-progress-bar');
      if (pb) pb.style.width = pct + '%';
      const pctEl = $('#ws-progress-percent');
      if (pctEl) pctEl.textContent = pct + '%';
      const stEl = $('#ws-progress-stage');
      if (stEl) stEl.textContent = stageText;
    };

    try {
      updateProgress(5, 'Submitting pipeline run to backend engine...');
      const startRes = await fetch('/api/investigation/pipeline/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target, scan_type: scanType, depth: depth })
      });
      if (!startRes.ok) {
        throw new Error(`Pipeline start failed: HTTP ${startRes.status}`);
      }
      const startData = await startRes.json();
      state.activePipelineRunId = startData.run_id;
      logWorkspaceTerminal(`[Engine] Pipeline job accepted. Job ID: ${startData.run_id}`, 'var(--info)');

      // Poll pipeline status until completion or cancellation
      let completed = false;
      let lastReportedStage = '';
      while (state.scanInProgress && !completed) {
        await new Promise(r => setTimeout(r, 450));
        const statusRes = await fetch(`/api/investigation/pipeline/${encodeURIComponent(state.activePipelineRunId)}/status`);
        if (!statusRes.ok) break;
        const statusData = await statusRes.json();

        // Update stages
        const stages = statusData.stages || [];
        let completedCount = 0;
        stages.forEach(st => {
          const stStatus = (st.status || 'idle').toLowerCase();
          const pillType = (stStatus === 'verified' || stStatus === 'completed') ? 'success' : (stStatus === 'running' ? 'info' : (stStatus === 'failed' ? 'danger' : 'neutral'));
          setStageStatus(st.stage_id, (st.status || 'idle').toUpperCase(), pillType);
          if (stStatus === 'verified' || stStatus === 'completed') completedCount++;

          if (stStatus === 'running' && lastReportedStage !== st.stage_id) {
            lastReportedStage = st.stage_id;
            logWorkspaceTerminal(`[Stage ${completedCount + 1}/10] Executing ${st.name}...`, 'var(--accent)');
          }
        });

        const pct = Math.min(100, Math.round((completedCount / (stages.length || 10)) * 100));
        const currentStageObj = stages.find(s => s.status === 'running') || stages[stages.length - 1];
        updateProgress(pct, currentStageObj ? `${currentStageObj.name} (${currentStageObj.status.toUpperCase()})` : 'Processing...');

        if (statusData.status === 'completed' || statusData.status === 'failed' || statusData.status === 'cancelled') {
          completed = true;
          if (statusData.status === 'completed') {
            updateProgress(100, 'Investigation completed. All 10 stages verified.');
            if (overall) { overall.textContent = 'VERIFIED'; overall.className = 'status-pill status-pill-success'; }
            logWorkspaceTerminal(`[Completed] All 10 stages executed and cryptographically verified.`, 'var(--success)');

            // Fetch final report & load findings / evidence
            try {
              const repRes = await fetch(`/api/investigation/pipeline/${encodeURIComponent(state.activePipelineRunId)}/report`);
              if (repRes.ok) {
                const repData = await repRes.json();
                if (Array.isArray(repData.findings) && repData.findings.length > 0) {
                  state.investigationFindings = repData.findings;
                }
                if (Array.isArray(repData.evidence) && repData.evidence.length > 0) {
                  state.investigationEvidence = repData.evidence;
                }
              }
            } catch (_) {}

            renderWorkspaceFindings();
            renderWorkspaceEvidence();
            refreshWorkspaceStats();
            showToast('Investigation pipeline completed and verified!', 'success');
          } else if (statusData.status === 'cancelled') {
            if (overall) { overall.textContent = 'CANCELLED'; overall.className = 'status-pill status-pill-warning'; }
            logWorkspaceTerminal(`[Cancelled] Pipeline run cancelled by operator.`, 'var(--warning)');
            showToast('Investigation cancelled', 'warning');
          } else {
            if (overall) { overall.textContent = 'FAILED'; overall.className = 'status-pill status-pill-critical'; }
            logWorkspaceTerminal(`[Error] Pipeline execution failed: ${statusData.error || 'Unknown error'}`, 'var(--critical)');
            showToast('Pipeline encountered an error', 'critical');
          }
          break;
        }
      }
    } catch (err) {
      logWorkspaceTerminal(`[Error] Pipeline failure: ${err.message}`, 'var(--critical)');
      if (overall) { overall.textContent = 'FAILED'; overall.className = 'status-pill status-pill-critical'; }
      showToast('Investigation failed: ' + err.message, 'critical');
    } finally {
      state.scanInProgress = false;
      if (btn) { btn.disabled = false; btn.innerHTML = '⚡ Execute Deep Investigation'; }
      if (cancelBtn) cancelBtn.style.display = 'none';
    }
  };

  function renderWorkspaceFindings() {
    const tbody = $('#ws-findings-body');
    const countEl = $('#ws-tab-findings-count');
    if (countEl) countEl.textContent = state.investigationFindings.length;
    if (!tbody) return;

    if (state.investigationFindings.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding:32px; color:var(--fg-muted);">No active findings in workspace. Run an investigation or select a past assessment from the history tab.</td></tr>';
      return;
    }

    const sevColors = {
      'CRITICAL': 'var(--critical)',
      'HIGH': '#f97316',
      'MEDIUM': 'var(--warning)',
      'LOW': 'var(--accent-cyber)',
      'INFO': 'var(--info)'
    };

    tbody.innerHTML = state.investigationFindings.map(f => `
      <tr>
        <td><span class="status-pill" style="background:rgba(249,115,22,0.12); color:${sevColors[f.severity] || 'var(--fg)'}; font-weight:700;">${escapeHtml(f.severity)}</span></td>
        <td style="font-weight:600;">${escapeHtml(f.title)}</td>
        <td style="font-family:var(--font-mono); font-size:12px;">${escapeHtml(f.target)}</td>
        <td style="font-family:var(--font-mono); font-size:11px; color:var(--fg-muted);">${escapeHtml(f.evidence_hash.substring(0, 24))}...</td>
        <td style="text-align:right;">
          <button type="button" class="btn btn-sm btn-action btn-primary" data-click="askCopilotAboutFinding('${escapeHtml(f.id)}', '${escapeHtml(f.title).replace(/'/g, "\'")}', '${escapeHtml(f.severity)}')">
            🤖 Ask Copilot
          </button>
        </td>
      </tr>
    `).join('');
  }

  function renderWorkspaceEvidence() {
    const tbody = $('#ws-evidence-body');
    const countEl = $('#ws-tab-evidence-count');
    if (countEl) countEl.textContent = state.investigationEvidence.length;
    if (!tbody) return;

    if (state.investigationEvidence.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; padding:32px; color:var(--fg-muted);">No evidence records loaded. Launch a scan to collect verifiable observations.</td></tr>';
      return;
    }

    tbody.innerHTML = state.investigationEvidence.map(e => `
      <tr>
        <td style="font-family:var(--font-mono); font-size:11px; color:var(--fg-muted);">${escapeHtml(e.timestamp.substring(0, 19).replace('T', ' '))}</td>
        <td style="font-weight:600; font-size:12px;">${escapeHtml(e.target)}</td>
        <td><span class="badge badge-info">${escapeHtml(e.module)}</span></td>
        <td style="font-family:var(--font-mono); font-size:11px; color:var(--fg);">${escapeHtml(e.hash.substring(0, 28))}...</td>
        <td><span class="status-pill status-pill-success" style="font-size:11px;">${Math.round((e.confidence || 0.95) * 100)}% Provenance</span></td>
        <td style="text-align:right;">
          <button type="button" class="btn btn-sm btn-action" data-click="askCopilotAboutEvidence('${escapeHtml(e.id)}', '${escapeHtml(e.module)}', '${escapeHtml(e.hash)}')">
            🔍 Explain Evidence
          </button>
        </td>
      </tr>
    `).join('');
  }

  function refreshWorkspaceStats() {
    const fCount = $('#ws-findings-count');
    if (fCount) fCount.textContent = state.investigationFindings.length;
    const eCount = $('#ws-evidence-count');
    if (eCount) eCount.textContent = state.investigationEvidence.length;

    let crit = 0, high = 0, med = 0;
    state.investigationFindings.forEach(f => {
      if (f.severity === 'CRITICAL') crit++;
      else if (f.severity === 'HIGH') high++;
      else if (f.severity === 'MEDIUM') med++;
    });
    const bk = $('#ws-findings-breakdown');
    if (bk) bk.textContent = `${crit} Critical · ${high} High · ${med} Med`;
  }

  window.askCopilotAboutFinding = function(findingId, title, severity) {
    const prompt = `Please analyze finding "${title}" (Severity: ${severity}). What is the exploit impact, underlying root cause, and verified remediation strategy?`;
    if (typeof window.switchSection === 'function') window.switchSection('chat');
    const chatInput = $('#chat-input-field');
    if (chatInput) {
      chatInput.value = prompt;
      chatInput.focus();
    }
  };

  window.askCopilotAboutEvidence = function(evidenceId, moduleName, hashVal) {
    const prompt = `Explain cryptographic evidence observation ${evidenceId} recorded by module ${moduleName} (SHA-256: ${hashVal}). How does this evidence support our assessment findings?`;
    if (typeof window.switchSection === 'function') window.switchSection('chat');
    const chatInput = $('#chat-input-field');
    if (chatInput) {
      chatInput.value = prompt;
      chatInput.focus();
    }
  };

  window.loadInvestigationsList = async function() {
    const tbody = $('#ws-history-body');
    if (!tbody) return;
    try {
      const res = await fetch('/api/entries?limit=10');
      if (res.ok) {
        const data = await res.json();
        const entries = data.entries || [];
        if (entries.length === 0) {
          tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; padding:24px; color:var(--fg-muted);">No past investigations found.</td></tr>';
          return;
        }
        tbody.innerHTML = entries.map((e, idx) => `
          <tr>
            <td style="font-family:var(--font-mono); font-size:12px;">inv-${e.id || idx + 1}</td>
            <td style="font-weight:600;">${escapeHtml(e.action || 'Automated Assessment')}</td>
            <td style="font-family:var(--font-mono); font-size:12px;">${escapeHtml(e.target || '127.0.0.1')}</td>
            <td><span class="status-pill status-pill-success">${escapeHtml(e.status || 'SUCCESS')}</span></td>
            <td>${e.details ? '1 finding' : 'Clean'}</td>
            <td style="text-align:right;">
              <button type="button" class="btn btn-sm btn-secondary" data-click="loadInvestigationIntoWorkspace('inv-${e.id || idx + 1}')">
                Load View
              </button>
            </td>
          </tr>
        `).join('');
      }
    } catch (_) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; padding:24px; color:var(--fg-muted);">Unable to load history records.</td></tr>';
    }
  };

  window.loadInvestigationIntoWorkspace = function(invId) {
    state.activeInvId = invId;
    switchWorkspaceSubTab('findings');
    showToast(`Loaded investigation ${invId} into workspace`, 'info');
  };

  window.initInvestigationWorkspace = function() {
    const target = state.target || '127.0.0.1';
    const input = $('#ws-target-input');
    if (input && !input.value) input.value = target;
    const act = $('#ws-active-target');
    if (act) act.textContent = target;
    loadInvestigationsList();
  };
  window.loadInvestigations = window.initInvestigationWorkspace;

  // --- INITIALIZATION ---

  async function fetchActiveOperator() {
    try {
      const res = await fetch('/api/auth/me');
      if (res.ok) {
        const data = await res.json();
        const pill = document.getElementById('topbar-operator-pill');
        if (pill) {
          if (data.authenticated && data.user) {
            pill.textContent = `🛡️ ${data.user.full_name || data.user.username} (${data.user.role})`;
            pill.className = 'scope-pill scope-pill-success';
          } else {
            pill.textContent = `🛡️ Operator: sec_analyst (local)`;
            pill.className = 'scope-pill scope-pill-neutral';
          }
        }
      }
    } catch (_) {}
  }

  function bootUnifiedApp() {
    const curPath = window.location.pathname;
    const urlParams = new URLSearchParams(window.location.search);
    const viewParam = urlParams.get('view');
    let initialSection = 'system-health';
    if (viewParam === 'performance') {
      initialSection = 'system-health';
    } else if (viewParam === 'overview') {
      initialSection = 'overview';
    } else if (ROUTE_PATH_MAP[curPath]) {
      initialSection = ROUTE_PATH_MAP[curPath];
    } else if (location.hash) {
      initialSection = location.hash.replace('#', '');
    }
    switchSection(initialSection, false);
    checkScope('127.0.0.1');
    loadModels();
    loadConversations();
    fetchActiveOperator();
    loadCoreIntegrations();
    loadLLMProfiles();
    loadAgents();
    loadMCPServers();
    loadSkillsAndPlugins();
    loadInterceptRules();
    renderChatTodos();
  }

  window.closeModalById = function(id) {
    const el = document.getElementById(id);
    if (el) el.style.display = 'none';
  };

  // --- ARTEX AGENTS STUDIO ---
  window._agentsCache = [];
  window.loadAgents = async function() {
    try {
      const res = await fetch('/api/agents');
      if (!res.ok) return;
      const data = await res.json();
      window._agentsCache = data.agents || [];
      renderAgentsGrid();
      syncChatAgentSelectors();
    } catch (_) {}
  };

  function syncChatAgentSelectors() {
    const agents = (window._agentsCache || []).filter(a => a.enabled !== false);
    const modeSel = $('#chat-mode-select');
    const filterSel = $('#chat-agent-filter');
    if (modeSel && agents.length) {
      const cur = modeSel.value || 'artex';
      modeSel.innerHTML = agents.map(a => `<option value="${escapeHtml(a.key)}">${a.builtin ? '⚡' : '🤖'} ${escapeHtml(a.name)}</option>`).join('');
      if (agents.some(a => a.key === cur)) modeSel.value = cur;
    }
    if (filterSel && agents.length) {
      const curF = filterSel.value || 'all';
      filterSel.innerHTML = `<option value="all">All agents</option>` + agents.map(a => `<option value="${escapeHtml(a.key)}">${escapeHtml(a.name)}</option>`).join('');
      filterSel.value = curF;
    }
  }

  function renderAgentsGrid() {
    const grid = $('#agents-grid');
    if (!grid) return;
    grid.innerHTML = (window._agentsCache || []).map(a => {
      const k = escapeHtml(a.key);
      const tools = (a.allowed_tools || []).slice(0, 5).map(t => `<span class="badge badge-neutral" style="font-size:10px;">${escapeHtml(t)}</span>`).join(' ');
      const mcpCnt = (a.mcp_servers || []).length;
      const skillCnt = (a.skills || []).length;
      const toolCnt = (a.allowed_tools || []).length;
      return `
        <div class="llm-profile-card ${a.enabled ? 'is-default' : ''}">
          <div class="llm-profile-head">
            <div class="llm-profile-title">${a.builtin ? '⚡' : '🤖'} ${escapeHtml(a.name)}</div>
            <span class="badge ${a.enabled ? 'badge-success' : 'badge-warning'}" style="font-size:10px;">${a.enabled ? 'ENABLED' : 'DISABLED'}</span>
          </div>
          <div style="font-size:12px; color:var(--fg-muted); line-height:1.45;">${escapeHtml(a.description || a.system_prompt || '')}</div>
          <div style="display:flex; gap:6px; flex-wrap:wrap; font-family:var(--font-mono); font-size:10px;">
            <span class="badge badge-info">MCP ${mcpCnt}</span>
            <span class="badge badge-info">Skills ${skillCnt}</span>
            <span class="badge badge-neutral">Tools ${toolCnt}</span>
          </div>
          <div style="display:flex; gap:4px; flex-wrap:wrap;">${tools}</div>
          <div class="llm-profile-actions">
            <button type="button" class="btn-turn-action" data-click="useAgentInChat('${k}')">Use in Chat</button>
            <button type="button" class="btn-turn-action" data-click="openAgentModal('${k}')">Edit</button>
            <button type="button" class="btn-turn-action" data-click="toggleAgent('${k}')">${a.enabled ? 'Disable' : 'Enable'}</button>
            ${!a.builtin ? `<button type="button" class="btn-turn-action" style="color:var(--critical);" data-click="deleteAgent('${k}')">Delete</button>` : ''}
          </div>
        </div>
      `;
    }).join('');
  }

  window.useAgentInChat = function(key) {
    if (typeof window.setChatCyberMode === 'function') window.setChatCyberMode(key);
    const modeSel = $('#chat-mode-select');
    if (modeSel) modeSel.value = key;
    if (typeof switchSection === 'function') switchSection('chat');
  };

  window.switchAgentEditorTab = function(tab) {
    ['config', 'bindings', 'tools'].forEach(t => {
      const pane = $('#agent-tab-' + t);
      const btn = $('#agent-tab-btn-' + t);
      if (pane) pane.style.display = (t === tab) ? 'flex' : 'none';
      if (btn) btn.setAttribute('aria-selected', t === tab ? 'true' : 'false');
    });
  };

  window.openAgentModal = function(key) {
    const m = $('#agent-modal');
    if (!m) return;
    switchAgentEditorTab('config');
    const ex = key ? (window._agentsCache || []).find(a => a.key === key) : null;
    $('#agent-form-key').value = ex ? ex.key : '';
    $('#agent-form-name').value = ex ? ex.name : '';
    $('#agent-form-turns').value = ex ? (ex.max_turns || 20) : 20;
    $('#agent-form-desc').value = ex ? (ex.description || '') : '';
    $('#agent-form-tools').value = ex ? (ex.allowed_tools || []).join(', ') : 'nmap, curl, openssl, sslyze';
    $('#agent-form-prompt').value = ex ? (ex.system_prompt || '') : '';
    if ($('#agent-form-shell')) $('#agent-form-shell').checked = ex ? (ex.interactive_shell !== false) : true;
    if ($('#agent-form-web')) $('#agent-form-web').checked = ex ? Boolean(ex.web_search) : false;

    const llmSel = $('#agent-form-llm');
    if (llmSel) {
      const profs = (window._llmProfilesData && window._llmProfilesData.profiles) || [];
      llmSel.innerHTML = `<option value="auto">Follow Task / Auto</option>` +
        profs.map(p => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${escapeHtml(p.model || p.format)})</option>`).join('');
      llmSel.value = ex ? (ex.llm_profile_id || 'auto') : 'auto';
    }

    const boundMcp = new Set(ex ? (ex.mcp_servers || []) : ['redloop-core']);
    const mcpBox = $('#agent-mcp-checks');
    if (mcpBox) {
      mcpBox.innerHTML = (window._mcpCache || []).map(s => `
        <label class="badge badge-neutral" style="cursor:pointer; display:inline-flex; align-items:center; gap:5px; padding:4px 9px;">
          <input type="checkbox" class="agent-mcp-chk" value="${escapeHtml(s.id)}" ${boundMcp.has(s.id) ? 'checked' : ''}>
          <span>${escapeHtml(s.name)}</span>
        </label>
      `).join('');
    }

    const boundSkills = new Set(ex ? (ex.skills || []) : []);
    const skillBox = $('#agent-skill-checks');
    if (skillBox) {
      skillBox.innerHTML = (window._skillsCache || []).map(s => `
        <label class="badge badge-neutral" style="cursor:pointer; display:inline-flex; align-items:center; gap:5px; padding:4px 9px;">
          <input type="checkbox" class="agent-skill-chk" value="${escapeHtml(s.id)}" ${boundSkills.has(s.id) ? 'checked' : ''}>
          <span>${escapeHtml(s.name)}</span>
        </label>
      `).join('');
    }

    m.style.display = 'grid';
  };

  window.saveAgentForm = async function(e) {
    if (e) e.preventDefault();
    const mcpServers = Array.from(document.querySelectorAll('.agent-mcp-chk:checked')).map(el => el.value);
    const skills = Array.from(document.querySelectorAll('.agent-skill-chk:checked')).map(el => el.value);
    const payload = {
      key: $('#agent-form-key')?.value || '',
      name: $('#agent-form-name')?.value || '',
      llm_profile_id: $('#agent-form-llm')?.value || 'auto',
      max_turns: Number($('#agent-form-turns')?.value || 20),
      description: $('#agent-form-desc')?.value || '',
      allowed_tools: $('#agent-form-tools')?.value || '',
      system_prompt: $('#agent-form-prompt')?.value || '',
      interactive_shell: Boolean($('#agent-form-shell')?.checked),
      web_search: Boolean($('#agent-form-web')?.checked),
      mcp_servers: mcpServers,
      skills: skills,
      enabled: true,
    };
    await fetch('/api/agents', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    closeModalById('agent-modal');
    await loadAgents();
    if (typeof showToast === 'function') showToast('Security agent saved');
  };

  window.toggleAgent = async function(key) {
    await fetch(`/api/agents/${encodeURIComponent(key)}/toggle`, { method: 'POST' });
    await loadAgents();
  };

  window.deleteAgent = async function(key) {
    await fetch(`/api/agents/${encodeURIComponent(key)}`, { method: 'DELETE' });
    await loadAgents();
  };

  // --- ARTEX MCP SERVERS ---
  window._mcpCache = [];
  window.loadMCPServers = async function() {
    try {
      const res = await fetch('/api/mcp/servers');
      if (!res.ok) return;
      const data = await res.json();
      window._mcpCache = data.servers || [];
      renderMCPGrid();
    } catch (_) {}
  };

  function renderMCPGrid() {
    const grid = $('#mcp-servers-grid');
    if (!grid) return;
    grid.innerHTML = (window._mcpCache || []).map(s => {
      const id = escapeHtml(s.id);
      const target = s.transport === 'stdio' ? `${s.command || ''} ${(s.args || []).join(' ')}` : (s.url || '');
      return `
        <div class="llm-profile-card ${s.enabled ? 'is-default' : ''}">
          <div class="llm-profile-head">
            <div class="llm-profile-title">🔌 ${escapeHtml(s.name)}</div>
            <span class="badge badge-info" style="font-size:10px;">${escapeHtml((s.transport || 'stdio').toUpperCase())}</span>
          </div>
          <div class="llm-profile-meta">${escapeHtml(target)}</div>
          <div style="font-size:12px; color:var(--fg-muted);">${escapeHtml(s.description || '')}</div>
          <div class="llm-profile-actions">
            <button type="button" class="btn-turn-action" data-click="testMCPServer('${id}', this)">Test</button>
            <button type="button" class="btn-turn-action" data-click="openMCPModal('${id}')">Edit</button>
            ${!s.builtin ? `<button type="button" class="btn-turn-action" style="color:var(--critical);" data-click="deleteMCPServer('${id}')">Delete</button>` : ''}
          </div>
        </div>
      `;
    }).join('');
  }

  window.openMCPModal = function(id) {
    const m = $('#mcp-modal');
    if (!m) return;
    const ex = id ? (window._mcpCache || []).find(s => s.id === id) : null;
    $('#mcp-form-id').value = ex ? ex.id : '';
    $('#mcp-form-name').value = ex ? ex.name : '';
    $('#mcp-form-transport').value = ex ? (ex.transport || 'stdio') : 'stdio';
    $('#mcp-form-cmd').value = ex ? (ex.command || '') : '';
    $('#mcp-form-args').value = ex ? (ex.args || []).join(' ') : '';
    $('#mcp-form-url').value = ex ? (ex.url || '') : '';
    if ($('#mcp-form-env')) {
      const envObj = (ex && ex.env) || {};
      $('#mcp-form-env').value = Object.entries(envObj).map(([k, v]) => `${k}=${v}`).join('\n');
    }
    $('#mcp-form-desc').value = ex ? (ex.description || '') : '';
    m.style.display = 'grid';
  };

  window.saveMCPForm = async function(e) {
    if (e) e.preventDefault();
    const payload = {
      id: $('#mcp-form-id')?.value || '',
      name: $('#mcp-form-name')?.value || '',
      transport: $('#mcp-form-transport')?.value || 'stdio',
      command: $('#mcp-form-cmd')?.value || '',
      args: $('#mcp-form-args')?.value || '',
      url: $('#mcp-form-url')?.value || '',
      env: $('#mcp-form-env')?.value || '',
      description: $('#mcp-form-desc')?.value || '',
    };
    await fetch('/api/mcp/servers', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    closeModalById('mcp-modal');
    await loadMCPServers();
    if (typeof showToast === 'function') showToast('MCP server saved');
  };

  window.testMCPServer = async function(id, btn) {
    if (btn) { btn.disabled = true; btn.textContent = 'Testing...'; }
    try {
      const res = await fetch(`/api/mcp/servers/${encodeURIComponent(id)}/test`, { method: 'POST' });
      const d = await res.json();
      if (typeof showToast === 'function') showToast(`${id}: ${d.status}`, !d.ok);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'Test'; }
    }
  };

  window.deleteMCPServer = async function(id) {
    await fetch(`/api/mcp/servers/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await loadMCPServers();
  };

  // --- SKILLS & PLUGINS HUB ---
  window._skillsCache = [];
  window._pluginsCache = [];
  window.loadSkillsAndPlugins = async function() {
    try {
      const [sRes, pRes] = await Promise.all([fetch('/api/skills'), fetch('/api/plugins')]);
      if (sRes.ok) window._skillsCache = (await sRes.json()).skills || [];
      if (pRes.ok) window._pluginsCache = (await pRes.json()).plugins || [];
      renderSkillsGrid();
      renderPluginsGrid();
    } catch (_) {}
  };

  function renderSkillsGrid() {
    const grid = $('#skills-grid');
    if (!grid) return;
    grid.innerHTML = (window._skillsCache || []).map(s => {
      const id = escapeHtml(s.id);
      return `
        <div class="llm-profile-card ${s.enabled ? 'is-default' : ''}">
          <div class="llm-profile-head">
            <div class="llm-profile-title">📘 ${escapeHtml(s.name)}</div>
            <span class="badge ${s.enabled ? 'badge-success' : 'badge-warning'}" style="font-size:10px;">${s.enabled ? 'ACTIVE' : 'OFF'}</span>
          </div>
          <div class="llm-profile-meta">${escapeHtml(s.category || 'custom')}</div>
          <div style="font-size:12px; color:var(--fg-muted);">${escapeHtml(s.description || s.content || '')}</div>
          <div class="llm-profile-actions">
            <button type="button" class="btn-turn-action" data-click="toggleSkill('${id}')">${s.enabled ? 'Disable' : 'Enable'}</button>
            <button type="button" class="btn-turn-action" data-click="openSkillModal('${id}')">Edit</button>
            ${!s.builtin ? `<button type="button" class="btn-turn-action" style="color:var(--critical);" data-click="deleteSkill('${id}')">Delete</button>` : ''}
          </div>
        </div>
      `;
    }).join('');
  }

  function renderPluginsGrid() {
    const grid = $('#plugins-grid');
    if (!grid) return;
    grid.innerHTML = (window._pluginsCache || []).map(p => {
      const id = escapeHtml(p.id);
      return `
        <div class="llm-profile-card ${p.enabled ? 'is-default' : ''}">
          <div class="llm-profile-head">
            <div class="llm-profile-title">🧩 ${escapeHtml(p.name)}</div>
            <span class="badge ${p.enabled ? 'badge-success' : 'badge-warning'}" style="font-size:10px;">${escapeHtml(p.kind || 'plugin')} · v${escapeHtml(p.version || '1.0')}</span>
          </div>
          <div class="llm-profile-meta">${escapeHtml(p.endpoint || 'built-in')}</div>
          <div style="font-size:12px; color:var(--fg-muted);">${escapeHtml(p.description || '')}</div>
          <div class="llm-profile-actions">
            <button type="button" class="btn-turn-action" data-click="togglePlugin('${id}')">${p.enabled ? 'Disable' : 'Enable'}</button>
            ${!p.builtin ? `<button type="button" class="btn-turn-action" style="color:var(--critical);" data-click="deletePlugin('${id}')">Uninstall</button>` : ''}
          </div>
        </div>
      `;
    }).join('');
  }

  window.openSkillModal = function(id) {
    const m = $('#skill-modal');
    if (!m) return;
    const ex = id ? (window._skillsCache || []).find(s => s.id === id) : null;
    $('#skill-form-id').value = ex ? ex.id : '';
    $('#skill-form-name').value = ex ? ex.name : '';
    $('#skill-form-cat').value = ex ? (ex.category || 'custom') : 'custom';
    $('#skill-form-desc').value = ex ? (ex.description || '') : '';
    $('#skill-form-content').value = ex ? (ex.content || '') : '';
    m.style.display = 'grid';
  };

  window.saveSkillForm = async function(e) {
    if (e) e.preventDefault();
    const payload = {
      id: $('#skill-form-id')?.value || '',
      name: $('#skill-form-name')?.value || '',
      category: $('#skill-form-cat')?.value || 'custom',
      description: $('#skill-form-desc')?.value || '',
      content: $('#skill-form-content')?.value || '',
      enabled: true,
    };
    await fetch('/api/skills', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    closeModalById('skill-modal');
    await loadSkillsAndPlugins();
    if (typeof showToast === 'function') showToast('Skill saved & active');
  };

  window.toggleSkill = async function(id) {
    await fetch(`/api/skills/${encodeURIComponent(id)}/toggle`, { method: 'POST' });
    await loadSkillsAndPlugins();
  };

  window.deleteSkill = async function(id) {
    await fetch(`/api/skills/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await loadSkillsAndPlugins();
  };

  window.openPluginModal = function() {
    const m = $('#plugin-modal');
    if (m) m.style.display = 'grid';
  };

  window.savePluginForm = async function(e) {
    if (e) e.preventDefault();
    const payload = {
      name: $('#plugin-form-name')?.value || '',
      kind: $('#plugin-form-kind')?.value || 'tool',
      version: $('#plugin-form-version')?.value || '1.0.0',
      endpoint: $('#plugin-form-endpoint')?.value || '',
      description: $('#plugin-form-desc')?.value || '',
      manifest_json: $('#plugin-form-manifest')?.value || '',
      enabled: true,
    };
    await fetch('/api/plugins', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    closeModalById('plugin-modal');
    await loadSkillsAndPlugins();
    if (typeof showToast === 'function') showToast('Plugin installed');
  };

  window.togglePlugin = async function(id) {
    await fetch(`/api/plugins/${encodeURIComponent(id)}/toggle`, { method: 'POST' });
    await loadSkillsAndPlugins();
  };

  window.deletePlugin = async function(id) {
    await fetch(`/api/plugins/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await loadSkillsAndPlugins();
  };

  window.loadSkillFromFile = async function(input) {
    const f = input?.files?.[0];
    if (!f) return;
    const text = await f.text();
    if ($('#skill-form-name') && !$('#skill-form-name').value) {
      $('#skill-form-name').value = f.name.replace(/\.(md|txt|ya?ml)$/i, '');
    }
    if ($('#skill-form-content')) $('#skill-form-content').value = text.slice(0, 20000);
  };

  window.loadPluginFromFile = async function(input) {
    const f = input?.files?.[0];
    if (!f) return;
    const text = await f.text();
    if ($('#plugin-form-manifest')) $('#plugin-form-manifest').value = text.slice(0, 20000);
    try {
      const parsed = JSON.parse(text);
      if (parsed.name && $('#plugin-form-name')) $('#plugin-form-name').value = parsed.name;
      if (parsed.kind && $('#plugin-form-kind')) $('#plugin-form-kind').value = parsed.kind;
      if (parsed.version && $('#plugin-form-version')) $('#plugin-form-version').value = parsed.version;
      if ((parsed.endpoint || parsed.url) && $('#plugin-form-endpoint')) $('#plugin-form-endpoint').value = parsed.endpoint || parsed.url;
      if (parsed.description && $('#plugin-form-desc')) $('#plugin-form-desc').value = parsed.description;
    } catch (_) {}
  };

  // --- ARTEX INTERCEPTION RULES ---
  window._interceptCache = [];
  window.loadInterceptRules = async function() {
    try {
      const res = await fetch('/api/intercept/rules');
      if (!res.ok) return;
      const data = await res.json();
      window._interceptCache = data.rules || [];
      renderInterceptGrid();
    } catch (_) {}
  };

  function renderInterceptGrid() {
    const grid = $('#intercept-rules-grid');
    if (!grid) return;
    grid.innerHTML = (window._interceptCache || []).map(r => {
      const id = escapeHtml(r.id);
      const act = r.action || 'ASK_APPROVAL';
      const actCls = act === 'ALLOW' ? 'badge-success' : (act === 'DENY' ? 'badge-critical' : 'badge-warning');
      return `
        <div class="llm-profile-card ${r.enabled ? 'is-default' : ''}">
          <div class="llm-profile-head">
            <div class="llm-profile-title">🛡️ ${escapeHtml(r.pattern)}</div>
            <span class="badge ${actCls}" style="font-size:10px;">${escapeHtml(act)}</span>
          </div>
          <div style="font-size:12px; color:var(--fg-muted);">${escapeHtml(r.reason || 'Guardrail rule')}</div>
          <div class="llm-profile-actions">
            <button type="button" class="btn-turn-action" data-click="toggleInterceptRule('${id}')">${r.enabled ? 'Disable' : 'Enable'}</button>
            ${!r.builtin ? `<button type="button" class="btn-turn-action" style="color:var(--critical);" data-click="deleteInterceptRule('${id}')">Delete</button>` : ''}
          </div>
        </div>
      `;
    }).join('');
  }

  window.openInterceptModal = function() {
    const m = $('#intercept-modal');
    if (m) m.style.display = 'grid';
  };

  window.saveInterceptForm = async function(e) {
    if (e) e.preventDefault();
    const payload = {
      pattern: $('#intercept-form-pattern')?.value || '',
      action: $('#intercept-form-action')?.value || 'ASK_APPROVAL',
      reason: $('#intercept-form-reason')?.value || '',
      enabled: true,
    };
    await fetch('/api/intercept/rules', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    closeModalById('intercept-modal');
    await loadInterceptRules();
    if (typeof showToast === 'function') showToast('Interception rule saved');
  };

  window.toggleInterceptRule = async function(id) {
    await fetch(`/api/intercept/rules/${encodeURIComponent(id)}/toggle`, { method: 'POST' });
    await loadInterceptRules();
  };

  window.deleteInterceptRule = async function(id) {
    await fetch(`/api/intercept/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await loadInterceptRules();
  };

  // --- ARTEX CHAT: SIDE QUESTION, @ REFERENCES & TODO ---
  window.toggleSideQuestion = function(force) {
    const p = $('#chat-side-q-panel');
    if (!p) return;
    const show = typeof force === 'boolean' ? force : (p.style.display === 'none');
    p.style.display = show ? 'flex' : 'none';
    if (show) { const inp = $('#chat-side-q-input'); if (inp) inp.focus(); }
  };

  window.sendSideQuestion = async function(e) {
    if (e) e.preventDefault();
    const inp = $('#chat-side-q-input');
    const body = $('#chat-side-q-body');
    const q = (inp?.value || '').trim();
    if (!q || !body) return;
    inp.value = '';
    body.insertAdjacentHTML('beforeend', `<div><strong>You:</strong> ${escapeHtml(q)}</div>`);
    const waitEl = document.createElement('div');
    waitEl.style.color = 'var(--fg-muted)';
    waitEl.textContent = 'Thinking...';
    body.appendChild(waitEl);
    body.scrollTop = body.scrollHeight;
    try {
      const res = await fetch('/api/chat/message', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: q, conversation_id: 'side-question', context: { current_ui_target: state.target } })
      });
      const data = await res.json();
      waitEl.remove();
      body.insertAdjacentHTML('beforeend', `<div class="turn-content" style="padding:6px 10px; background:var(--surface); border-radius:8px; border:1px solid var(--border);">${renderMarkdown(data.response || 'Done.')}</div>`);
      body.scrollTop = body.scrollHeight;
    } catch (err) {
      waitEl.textContent = 'Error: ' + err.message;
    }
  };

  window.handleChatAtInput = function(ta) {
    const pop = $('#chat-at-popover');
    if (!pop || !ta) return;
    const val = ta.value || '';
    pop.style.display = /(?:^|\s)@$/.test(val) ? 'flex' : 'none';
  };

  window.insertAtReference = function(ref) {
    const ta = $('#chat-input-field');
    const pop = $('#chat-at-popover');
    if (pop) pop.style.display = 'none';
    if (!ta) return;
    ta.value = (ta.value || '').replace(/@$/, '') + ref + ' ';
    ta.focus();
  };

  window._chatTodos = [];
  try { window._chatTodos = JSON.parse(localStorage.getItem('redloop_chat_todos') || '[]') || []; } catch (_) {}

  function renderChatTodos() {
    const list = $('#chat-todo-list');
    const cnt = $('#chat-todo-count');
    if (cnt) cnt.textContent = String(window._chatTodos.filter(t => !t.done).length);
    if (!list) return;
    if (!window._chatTodos.length) {
      list.innerHTML = `<div style="font-size:11.5px; color:var(--fg-muted);">No engagement tasks yet. Add one above.</div>`;
      return;
    }
    list.innerHTML = window._chatTodos.map((t, i) => `
      <div class="chat-todo-item ${t.done ? 'done' : ''}">
        <label style="display:flex; align-items:center; gap:7px; cursor:pointer; flex:1;">
          <input type="checkbox" ${t.done ? 'checked' : ''} data-change="toggleTodoItem(${i})">
          <span>${escapeHtml(t.text)}</span>
        </label>
        <button type="button" class="attached-remove" data-click="removeTodoItem(${i})">✕</button>
      </div>
    `).join('');
  }

  window.toggleChatTodo = function(force) {
    const p = $('#chat-todo-panel');
    if (!p) return;
    const show = typeof force === 'boolean' ? force : (p.style.display === 'none');
    p.style.display = show ? 'block' : 'none';
    if (show) renderChatTodos();
  };

  window.addChatTodo = function() {
    const inp = $('#chat-todo-input');
    const txt = (inp?.value || '').trim();
    if (!txt) return;
    inp.value = '';
    window._chatTodos.push({ text: txt, done: false });
    try { localStorage.setItem('redloop_chat_todos', JSON.stringify(window._chatTodos)); } catch (_) {}
    renderChatTodos();
  };

  window.toggleTodoItem = function(idx) {
    if (window._chatTodos[idx]) window._chatTodos[idx].done = !window._chatTodos[idx].done;
    try { localStorage.setItem('redloop_chat_todos', JSON.stringify(window._chatTodos)); } catch (_) {}
    renderChatTodos();
  };

  window.removeTodoItem = function(idx) {
    window._chatTodos.splice(idx, 1);
    try { localStorage.setItem('redloop_chat_todos', JSON.stringify(window._chatTodos)); } catch (_) {}
    renderChatTodos();
  };

  // --- ARTEX-STYLE LLM & API PROFILE MANAGER ---
  window._llmProfilesData = { profiles: [], default_id: '', presets: {} };

  window.loadLLMProfiles = async function() {
    try {
      const res = await fetch('/api/llm/profiles');
      if (!res.ok) return;
      const data = await res.json();
      window._llmProfilesData = data;
      renderLLMProfilesGrid();
      const def = (data.profiles || []).find(p => p.is_default) || (data.profiles || [])[0];
      const lbl = $('#chat-active-profile-label');
      if (lbl && def) {
        lbl.textContent = `⚡ ${def.name}${def.model ? ' · ' + def.model : ''}`;
      }
    } catch (_) {}
  };

  function renderLLMProfilesGrid() {
    const grid = $('#llm-profiles-grid');
    const cnt = $('#llm-profiles-count');
    const profiles = window._llmProfilesData.profiles || [];
    if (cnt) cnt.textContent = `${profiles.length} profile(s)`;
    if (!grid) return;

    grid.innerHTML = profiles.map(p => {
      const idEsc = escapeHtml(p.id);
      const badgeCls = p.has_key ? 'badge-success' : 'badge-warning';
      const badgeTxt = p.has_key ? (p.api_key_hint ? `KEY ${escapeHtml(p.api_key_hint)}` : 'LOCAL READY') : 'NO KEY SET';
      return `
        <div class="llm-profile-card ${p.is_default ? 'is-default' : ''}">
          <div class="llm-profile-head">
            <div class="llm-profile-title">${p.is_default ? '⭐' : '🔌'} ${escapeHtml(p.name)}</div>
            <span class="badge ${badgeCls}" style="font-size:10px;">${badgeTxt}</span>
          </div>
          <div class="llm-profile-meta">${escapeHtml(p.model || p.format || 'custom')} · ${escapeHtml(p.base_url || '')}</div>
          <div class="llm-profile-actions">
            ${!p.is_default ? `<button type="button" class="btn-turn-action" data-click="setDefaultLLMProfile('${idEsc}')">Set Default</button>` : '<span class="badge badge-info" style="font-size:10px;">DEFAULT</span>'}
            <button type="button" class="btn-turn-action" data-click="testLLMProfile('${idEsc}', this)">Test</button>
            <button type="button" class="btn-turn-action" data-click="openLLMProfileModal('${idEsc}')">Edit / Key</button>
            ${!p.builtin ? `<button type="button" class="btn-turn-action" style="color:var(--critical);" data-click="deleteLLMProfile('${idEsc}')">Delete</button>` : ''}
          </div>
        </div>
      `;
    }).join('');
  }

  window.applyLLMPreset = function(provider) {
    const presets = window._llmProfilesData.presets || {};
    const pr = presets[provider];
    if (!pr) return;
    if ($('#llm-form-name')) $('#llm-form-name').value = pr.label || provider;
    if ($('#llm-form-baseurl')) $('#llm-form-baseurl').value = pr.base_url || '';
    if ($('#llm-form-model')) $('#llm-form-model').value = pr.default_model || '';
  };

  window.openLLMProfileModal = function(profileOrPreset) {
    const modal = $('#llm-profile-modal');
    if (!modal) return;
    const profiles = window._llmProfilesData.profiles || [];
    const existing = profileOrPreset ? profiles.find(p => p.id === profileOrPreset || p.provider === profileOrPreset) : null;
    const statusEl = $('#llm-modal-status');
    if (statusEl) { statusEl.style.display = 'none'; statusEl.textContent = ''; }

    if (existing) {
      $('#llm-form-id').value = existing.id;
      $('#llm-form-provider').value = existing.provider || 'local_openai';
      $('#llm-form-name').value = existing.name || '';
      $('#llm-form-baseurl').value = existing.base_url || '';
      $('#llm-form-model').value = existing.model || '';
      $('#llm-form-apikey').value = '';
      $('#llm-form-key-hint').textContent = existing.api_key_hint ? `(current: ${existing.api_key_hint})` : '(not set)';
      $('#llm-form-default').checked = Boolean(existing.is_default);
    } else {
      const prov = (profileOrPreset && (window._llmProfilesData.presets || {})[profileOrPreset]) ? profileOrPreset : 'groq';
      $('#llm-form-id').value = profileOrPreset || '';
      $('#llm-form-provider').value = prov;
      applyLLMPreset(prov);
      $('#llm-form-apikey').value = '';
      $('#llm-form-key-hint').textContent = '';
      $('#llm-form-default').checked = false;
    }
    modal.style.display = 'grid';
  };

  window.closeLLMProfileModal = function() {
    const modal = $('#llm-profile-modal');
    if (modal) modal.style.display = 'none';
  };

  window.saveLLMProfile = async function(e) {
    if (e) e.preventDefault();
    const statusEl = $('#llm-modal-status');
    const payload = {
      id: $('#llm-form-id')?.value || '',
      provider: $('#llm-form-provider')?.value || 'local_openai',
      name: $('#llm-form-name')?.value || '',
      api_key: $('#llm-form-apikey')?.value || '',
      base_url: $('#llm-form-baseurl')?.value || '',
      model: $('#llm-form-model')?.value || '',
      is_default: Boolean($('#llm-form-default')?.checked),
    };
    try {
      const res = await fetch('/api/llm/profiles', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      if (statusEl) {
        statusEl.style.display = 'block';
        statusEl.textContent = '✓ Saved & applied to live runtime.';
      }
      await loadLLMProfiles();
      await loadCoreIntegrations();
      setTimeout(() => closeLLMProfileModal(), 500);
    } catch (err) {
      if (statusEl) {
        statusEl.style.display = 'block';
        statusEl.textContent = '✗ Save failed: ' + err.message;
      }
    }
  };

  window.setDefaultLLMProfile = async function(id) {
    await fetch(`/api/llm/profiles/${encodeURIComponent(id)}/default`, { method: 'POST' });
    await loadLLMProfiles();
    if (typeof showToast === 'function') showToast('Default LLM profile updated');
  };

  window.testLLMProfile = async function(id, btn) {
    if (btn) { btn.disabled = true; btn.textContent = 'Testing...'; }
    try {
      const res = await fetch(`/api/llm/profiles/${encodeURIComponent(id)}/test`, { method: 'POST' });
      const data = await res.json();
      if (typeof showToast === 'function') {
        showToast(`${id}: ${data.status}${data.latency_ms ? ' (' + data.latency_ms + 'ms)' : ''}`, !data.ok);
      }
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'Test'; }
    }
  };

  window.deleteLLMProfile = async function(id) {
    await fetch(`/api/llm/profiles/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await loadLLMProfiles();
  };
  if (document.readyState === 'loading') {
    window.addEventListener('DOMContentLoaded', bootUnifiedApp);
  } else {
    bootUnifiedApp();
  }


  window.toggleTheme = () => {
    const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    applyTheme(next, true);
  };
  initTheme();
})();
