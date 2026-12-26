import { escapeHtml } from './html-escape.js';

export interface DashboardRenderParams {
  appVersion: string;
  defaultWorkspaceSlug?: string;
}

/**
 * Renders the Workspace Admin Dashboard HTML.
 * Zero inline scripts, zero inline event handlers, zero innerHTML — compliant with strict CSP.
 */
export function renderAdminDashboardHtml(params: DashboardRenderParams): string {
  const version = escapeHtml(params.appVersion);
  const sampleSlug = escapeHtml(params.defaultWorkspaceSlug ?? 'acme-eng');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>AskBridge — Slack &amp; Web Form to Linear Triage Dashboard</title>
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <div class="ab-container">
    <header class="ab-header">
      <div class="ab-brand">
        <div class="ab-logo">AB</div>
        <div>
          <h1 class="ab-title">AskBridge Control Plane</h1>
          <p class="ab-subtitle">Flat-Rate 2-Way Slack (Public, Private &amp; Slack Connect) + Web Form &rarr; Linear Triage · v${version}</p>
        </div>
      </div>
      <div class="ab-row">
        <a class="ab-btn ab-btn-secondary" href="/form/${sampleSlug}">Preview Web Intake Form</a>
        <button type="button" id="ab-logout-btn" class="ab-btn ab-btn-secondary">Sign Out</button>
      </div>
    </header>

    <div id="ab-status-banner" class="ab-alert ab-hidden" role="status"></div>

    <section class="ab-card">
      <h2>Workspace Authentication (Multi-Tenant Isolation)</h2>
      <form id="ab-auth-form" class="ab-row">
        <input
          id="ab-api-key"
          class="ab-input"
          type="password"
          placeholder="Enter Workspace API Key (askb_...)"
          autocomplete="off"
          required
        >
        <button type="submit" class="ab-btn">Connect Workspace</button>
      </form>
    </section>

    <main id="ab-workspace-section" class="ab-hidden">
      <section class="ab-grid">
        <div class="ab-stat">
          <div class="ab-stat-label">Workspace</div>
          <div id="ab-ws-name" class="ab-stat-value">-</div>
        </div>
        <div class="ab-stat">
          <div class="ab-stat-label">Plan (Polar.sh Flat-Rate)</div>
          <div id="ab-ws-plan" class="ab-stat-value">-</div>
        </div>
        <div class="ab-stat">
          <div class="ab-stat-label">Monthly Tickets</div>
          <div id="ab-ws-quota" class="ab-stat-value">-</div>
        </div>
        <div class="ab-stat">
          <div class="ab-stat-label">Open Tickets</div>
          <div id="ab-sla-open" class="ab-stat-value">0</div>
        </div>
        <div class="ab-stat">
          <div class="ab-stat-label">Avg First Response</div>
          <div id="ab-sla-frt" class="ab-stat-value">N/A</div>
        </div>
        <div class="ab-stat">
          <div class="ab-stat-label">SLA Breaches</div>
          <div id="ab-sla-breaches" class="ab-stat-value">0</div>
        </div>
      </section>

      <section class="ab-card">
        <div class="ab-row">
          <h2>Synced Triage Queue</h2>
          <button type="button" id="ab-refresh-btn" class="ab-btn ab-btn-secondary">Refresh</button>
          <button type="button" id="ab-sla-check-btn" class="ab-btn ab-btn-secondary">Run SLA Check</button>
          <button type="button" id="ab-export-csv-btn" class="ab-btn">Export SLA CSV</button>
        </div>
        <p class="ab-subtitle">
          Embeddable Web Intake Form:
          <a id="ab-public-form-link" href="/form/${sampleSlug}" target="_blank" rel="noopener noreferrer">/form/${sampleSlug}</a>
        </p>
        <div class="ab-table-wrap">
          <table class="ab-table">
            <thead>
              <tr>
                <th>Linear ID</th>
                <th>Title</th>
                <th>Intake Source</th>
                <th>Status</th>
                <th>Requester</th>
                <th>SLA</th>
                <th>Created (UTC)</th>
              </tr>
            </thead>
            <tbody id="ab-tickets-body"></tbody>
          </table>
        </div>
      </section>

      <section class="ab-card">
        <h2>Triage &amp; Sync Settings</h2>
        <form id="ab-config-form">
          <div class="ab-field">
            <label for="ab-cfg-emojis">Trigger Emojis (comma-separated, e.g. ticket, sos)</label>
            <input id="ab-cfg-emojis" class="ab-input" type="text">
          </div>
          <div class="ab-field">
            <label for="ab-cfg-triage">Triage Alert Slack Channel ID (e.g. C01TRIAGE)</label>
            <input id="ab-cfg-triage" class="ab-input" type="text">
          </div>
          <div class="ab-row">
            <div class="ab-field">
              <label for="ab-cfg-frt">First-Response SLA (minutes)</label>
              <input id="ab-cfg-frt" class="ab-input" type="number" min="1" max="43200">
            </div>
            <div class="ab-field">
              <label for="ab-cfg-res">Resolution SLA (minutes)</label>
              <input id="ab-cfg-res" class="ab-input" type="number" min="5" max="129600">
            </div>
          </div>
          <div class="ab-field">
            <label>
              <input id="ab-cfg-filter-internal" type="checkbox">
              Filter Linear internal/private notes from syncing back to Slack threads
            </label>
          </div>
          <button type="submit" class="ab-btn">Save Settings</button>
        </form>
      </section>
    </main>
  </div>
  <script src="/assets/dashboard.js" defer></script>
</body>
</html>`;
}
