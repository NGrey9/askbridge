export const APP_CSS = `
:root {
  --brand: #4F46E5;
  --bg: #0F172A;
  --surface: #1E293B;
  --surface-2: #111827;
  --border: #334155;
  --text: #F8FAFC;
  --muted: #94A3B8;
  --ok: #10B981;
  --warn: #F59E0B;
  --danger: #EF4444;
  --radius: 10px;
}

* { box-sizing: border-box; }

body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}

.ab-container {
  max-width: 1120px;
  margin: 0 auto;
  padding: 28px 20px 60px;
}

.ab-form-container {
  max-width: 620px;
  margin: 36px auto;
  padding: 0 16px;
}

.ab-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  margin-bottom: 24px;
  padding-bottom: 18px;
  border-bottom: 1px solid var(--border);
}

.ab-brand {
  display: flex;
  align-items: center;
  gap: 12px;
}

.ab-logo {
  width: 36px;
  height: 36px;
  border-radius: 9px;
  background: var(--brand);
  display: grid;
  place-items: center;
  font-weight: 800;
  font-size: 16px;
  color: #FFFFFF;
}

.ab-title {
  margin: 0;
  font-size: 22px;
  font-weight: 700;
}

.ab-subtitle {
  margin: 2px 0 0;
  color: var(--muted);
  font-size: 13px;
}

.ab-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px;
  margin-bottom: 20px;
}

.ab-card h2 {
  margin: 0 0 12px;
  font-size: 16px;
  font-weight: 600;
}

.ab-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 14px;
  margin-bottom: 20px;
}

.ab-stat {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
}

.ab-stat-label {
  font-size: 12px;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.ab-stat-value {
  font-size: 24px;
  font-weight: 700;
  margin-top: 6px;
}

.ab-field {
  margin-bottom: 14px;
}

.ab-field label {
  display: block;
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 6px;
  color: #E2E8F0;
}

.ab-input, .ab-select, .ab-textarea {
  width: 100%;
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text);
  font-size: 14px;
  font-family: inherit;
}

.ab-textarea {
  min-height: 110px;
  resize: vertical;
}

.ab-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}

.ab-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 10px 16px;
  border-radius: 8px;
  border: 1px solid transparent;
  background: var(--brand);
  color: #FFFFFF;
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
}

.ab-btn:hover { opacity: 0.92; }

.ab-btn-secondary {
  background: transparent;
  border-color: var(--border);
  color: var(--text);
}

.ab-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  background: #312E81;
  color: #C7D2FE;
}

.ab-badge-ok { background: #064E3B; color: #6EE7B7; }
.ab-badge-warn { background: #78350F; color: #FDE68A; }
.ab-badge-danger { background: #7F1D1D; color: #FCA5A5; }

.ab-table-wrap { overflow-x: auto; }

.ab-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.ab-table th, .ab-table td {
  padding: 10px 12px;
  text-align: left;
  border-bottom: 1px solid var(--border);
}

.ab-table th {
  color: var(--muted);
  font-weight: 600;
  font-size: 12px;
  text-transform: uppercase;
}

.ab-alert {
  padding: 12px 14px;
  border-radius: 8px;
  margin-bottom: 14px;
  font-size: 14px;
  border: 1px solid var(--border);
  background: var(--surface-2);
}

.ab-alert-ok { border-color: var(--ok); color: #A7F3D0; }
.ab-alert-err { border-color: var(--danger); color: #FECACA; }

.ab-hidden { display: none; }

/* Off-screen honeypot field for bot deterrence */
.ab-hp {
  position: absolute;
  left: -9999px;
  width: 1px;
  height: 1px;
  opacity: 0;
  pointer-events: none;
}

a { color: #818CF8; text-decoration: none; }
a:hover { text-decoration: underline; }
`.trim();

/**
 * External client-side script for the Workspace Admin Dashboard.
 * Security invariant: ZERO innerHTML / outerHTML / eval / inline event handlers.
 */
export const DASHBOARD_JS = `
'use strict';

(function initDashboard() {
  const STORAGE_KEY = 'askbridge_workspace_api_key';
  const authForm = document.getElementById('ab-auth-form');
  const apiKeyInput = document.getElementById('ab-api-key');
  const logoutBtn = document.getElementById('ab-logout-btn');
  const refreshBtn = document.getElementById('ab-refresh-btn');
  const slaCheckBtn = document.getElementById('ab-sla-check-btn');
  const exportCsvBtn = document.getElementById('ab-export-csv-btn');
  const configForm = document.getElementById('ab-config-form');
  const statusBanner = document.getElementById('ab-status-banner');
  const workspaceSection = document.getElementById('ab-workspace-section');
  const ticketsBody = document.getElementById('ab-tickets-body');

  function showStatus(message, isError) {
    if (!statusBanner) return;
    statusBanner.textContent = message;
    statusBanner.classList.remove('ab-hidden', 'ab-alert-ok', 'ab-alert-err');
    statusBanner.classList.add(isError ? 'ab-alert-err' : 'ab-alert-ok');
  }

  function getApiKey() {
    return window.sessionStorage.getItem(STORAGE_KEY) || '';
  }

  async function apiFetch(path, options) {
    const key = getApiKey();
    const headers = Object.assign(
      { 'Authorization': 'Bearer ' + key, 'Accept': 'application/json' },
      options && options.headers ? options.headers : {},
    );
    const res = await window.fetch(path, Object.assign({}, options || {}, { headers }));
    return res;
  }

  function setText(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = String(value);
  }

  function renderTickets(tickets) {
    if (!ticketsBody) return;
    while (ticketsBody.firstChild) {
      ticketsBody.removeChild(ticketsBody.firstChild);
    }

    if (!Array.isArray(tickets) || tickets.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 7;
      td.textContent = 'No synced tickets yet. Use /ask, react with :ticket:, or submit via the Web Form.';
      tr.appendChild(td);
      ticketsBody.appendChild(tr);
      return;
    }

    for (const t of tickets) {
      const tr = document.createElement('tr');

      const idCell = document.createElement('td');
      if (t.linearUrl && /^https?:\\/\\//i.test(t.linearUrl)) {
        const link = document.createElement('a');
        link.href = t.linearUrl;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = t.linearIdentifier || t.id;
        idCell.appendChild(link);
      } else {
        idCell.textContent = t.linearIdentifier || t.id;
      }
      tr.appendChild(idCell);

      const titleCell = document.createElement('td');
      titleCell.textContent = t.title || '';
      tr.appendChild(titleCell);

      const sourceCell = document.createElement('td');
      const sourceBadge = document.createElement('span');
      sourceBadge.className = 'ab-badge';
      sourceBadge.textContent = (t.source || '') + ' (' + (t.channelType || '') + ')';
      sourceCell.appendChild(sourceBadge);
      tr.appendChild(sourceCell);

      const statusCell = document.createElement('td');
      const statusBadge = document.createElement('span');
      statusBadge.className =
        t.statusType === 'completed'
          ? 'ab-badge ab-badge-ok'
          : t.slaFirstResponseBreached || t.slaResolutionBreached
            ? 'ab-badge ab-badge-danger'
            : 'ab-badge';
      statusBadge.textContent = t.status || 'Triage';
      statusCell.appendChild(statusBadge);
      tr.appendChild(statusCell);

      const requesterCell = document.createElement('td');
      requesterCell.textContent = t.requesterName || 'Unknown';
      tr.appendChild(requesterCell);

      const slaCell = document.createElement('td');
      slaCell.textContent =
        t.slaFirstResponseBreached || t.slaResolutionBreached ? 'BREACHED' : 'ON TRACK';
      tr.appendChild(slaCell);

      const createdCell = document.createElement('td');
      createdCell.textContent = (t.createdAt || '').slice(0, 19).replace('T', ' ');
      tr.appendChild(createdCell);

      ticketsBody.appendChild(tr);
    }
  }

  async function loadAll() {
    if (!getApiKey()) return false;

    const [wsRes, tktRes, slaRes] = await Promise.all([
      apiFetch('/api/workspace'),
      apiFetch('/api/tickets'),
      apiFetch('/api/sla/metrics'),
    ]);

    if (wsRes.status === 401) {
      window.sessionStorage.removeItem(STORAGE_KEY);
      showStatus('Invalid workspace API key. Please check your credentials.', true);
      if (workspaceSection) workspaceSection.classList.add('ab-hidden');
      return false;
    }

    if (!wsRes.ok || !tktRes.ok || !slaRes.ok) {
      showStatus('Unable to load workspace data. Please try again.', true);
      if (workspaceSection) workspaceSection.classList.add('ab-hidden');
      return false;
    }

    const wsData = await wsRes.json();
    const tktData = await tktRes.json();
    const slaData = await slaRes.json();

    const ws = wsData.workspace;
    if (workspaceSection) workspaceSection.classList.remove('ab-hidden');

    setText('ab-ws-name', ws.name + ' (' + ws.slug + ')');
    setText('ab-ws-plan', ws.plan.toUpperCase() + ' · ' + ws.billingStatus);
    setText(
      'ab-ws-quota',
      ws.monthlyTicketLimit < 0
        ? ws.monthlyTicketsUsed + ' / Unlimited'
        : ws.monthlyTicketsUsed + ' / ' + ws.monthlyTicketLimit,
    );
    setText('ab-sla-open', slaData.metrics.openTickets);
    setText(
      'ab-sla-frt',
      slaData.metrics.avgFirstResponseMinutes === null
        ? 'N/A'
        : slaData.metrics.avgFirstResponseMinutes + ' min',
    );
    setText(
      'ab-sla-breaches',
      slaData.metrics.firstResponseBreaches + slaData.metrics.resolutionBreaches,
    );

    const formLink = document.getElementById('ab-public-form-link');
    if (formLink) {
      const path = '/form/' + encodeURIComponent(ws.slug);
      formLink.setAttribute('href', path);
      formLink.textContent = window.location.origin + path;
    }

    const emojisInput = document.getElementById('ab-cfg-emojis');
    const triageInput = document.getElementById('ab-cfg-triage');
    const frtInput = document.getElementById('ab-cfg-frt');
    const resInput = document.getElementById('ab-cfg-res');
    const filterInput = document.getElementById('ab-cfg-filter-internal');

    if (emojisInput) emojisInput.value = (ws.triggerEmojis || []).join(', ');
    if (triageInput) triageInput.value = ws.triageChannelId || '';
    if (frtInput) frtInput.value = String(ws.slaFirstResponseMinutes || 60);
    if (resInput) resInput.value = String(ws.slaResolutionMinutes || 1440);
    if (filterInput) filterInput.checked = Boolean(ws.filterInternalNotes);

    renderTickets(tktData.tickets || []);
    return true;
  }

  if (authForm) {
    authForm.addEventListener('submit', async function onAuth(e) {
      e.preventDefault();
      const val = apiKeyInput ? apiKeyInput.value.trim() : '';
      if (!val) {
        showStatus('Please enter a workspace API key.', true);
        return;
      }
      window.sessionStorage.setItem(STORAGE_KEY, val);
      const authenticated = await loadAll();
      if (authenticated) {
        showStatus('Workspace authenticated.', false);
      }
    });
  }

  if (logoutBtn) {
    logoutBtn.addEventListener('click', function onLogout() {
      window.sessionStorage.removeItem(STORAGE_KEY);
      if (apiKeyInput) apiKeyInput.value = '';
      if (workspaceSection) workspaceSection.classList.add('ab-hidden');
      showStatus('Signed out.', false);
    });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', function onRefresh() {
      loadAll().catch(function onErr() {
        showStatus('Failed to refresh workspace data.', true);
      });
    });
  }

  if (slaCheckBtn) {
    slaCheckBtn.addEventListener('click', async function onSlaCheck() {
      const res = await apiFetch('/api/sla/check', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        showStatus(data.error || 'SLA check failed.', true);
        return;
      }
      showStatus('SLA check complete: ' + data.alertsSent.length + ' alert(s) dispatched.', false);
      await loadAll();
    });
  }

  if (exportCsvBtn) {
    exportCsvBtn.addEventListener('click', async function onCsvExport() {
      const res = await apiFetch('/api/sla/export.csv', { headers: { Accept: 'text/csv' } });
      if (!res.ok) {
        showStatus('CSV export failed.', true);
        return;
      }
      const csvText = await res.text();
      const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'askbridge-sla-metrics.csv';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    });
  }

  if (configForm) {
    configForm.addEventListener('submit', async function onSaveConfig(e) {
      e.preventDefault();
      const emojisRaw = document.getElementById('ab-cfg-emojis')?.value || '';
      const triageChannelId = document.getElementById('ab-cfg-triage')?.value?.trim() || null;
      const slaFirstResponseMinutes = Number.parseInt(
        document.getElementById('ab-cfg-frt')?.value || '60',
        10,
      );
      const slaResolutionMinutes = Number.parseInt(
        document.getElementById('ab-cfg-res')?.value || '1440',
        10,
      );
      const filterInternalNotes = Boolean(
        document.getElementById('ab-cfg-filter-internal')?.checked,
      );

      const triggerEmojis = emojisRaw
        .split(',')
        .map(function trimEmoji(s) {
          return s.trim();
        })
        .filter(Boolean);

      const res = await apiFetch('/api/workspace', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          triggerEmojis,
          triageChannelId,
          slaFirstResponseMinutes,
          slaResolutionMinutes,
          filterInternalNotes,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showStatus('Update failed: ' + (data.error || res.status), true);
        return;
      }
      showStatus('Workspace triage settings saved.', false);
      await loadAll();
    });
  }

  if (getApiKey()) {
    loadAll().catch(function ignore() {});
  }
})();
`.trim();

/**
 * External client-side script for the Embeddable Zero-Auth Web Intake Form.
 * Security invariant: ZERO innerHTML / outerHTML / eval / inline event handlers.
 */
export const WEB_FORM_JS = `
'use strict';

(function initWebIntakeForm() {
  const form = document.getElementById('ab-intake-form');
  const feedback = document.getElementById('ab-form-feedback');
  const submitBtn = document.getElementById('ab-submit-btn');

  if (!form) return;

  const brandColor = form.getAttribute('data-brand-color');
  if (brandColor && /^#[0-9a-fA-F]{6}$/.test(brandColor)) {
    document.documentElement.style.setProperty('--brand', brandColor);
  }

  const slug = form.getAttribute('data-workspace-slug') || '';

  function showFeedback(text, isError) {
    if (!feedback) return;
    feedback.textContent = text;
    feedback.classList.remove('ab-hidden', 'ab-alert-ok', 'ab-alert-err');
    feedback.classList.add(isError ? 'ab-alert-err' : 'ab-alert-ok');
  }

  form.addEventListener('submit', async function onSubmit(e) {
    e.preventDefault();
    if (submitBtn) submitBtn.disabled = true;

    const payload = {
      requesterName: (document.getElementById('ab-name')?.value || '').trim(),
      requesterEmail: (document.getElementById('ab-email')?.value || '').trim(),
      title: (document.getElementById('ab-title')?.value || '').trim(),
      description: (document.getElementById('ab-desc')?.value || '').trim(),
      priority: Number.parseInt(document.getElementById('ab-priority')?.value || '3', 10),
      category: (document.getElementById('ab-category')?.value || '').trim(),
      honeypot: document.getElementById('ab-website')?.value || '',
    };

    try {
      const res = await window.fetch('/form/' + encodeURIComponent(slug) + '/submit', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        showFeedback(data.message || data.error || 'Could not submit request.', true);
      } else {
        showFeedback(
          'Request received! Tracked in Linear as ' + (data.linearIdentifier || 'ticket') + '.',
          false,
        );
        form.reset();
      }
    } catch (_err) {
      showFeedback('Network error while submitting request. Please try again.', true);
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
})();
`.trim();
