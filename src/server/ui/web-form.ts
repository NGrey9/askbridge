import type { WorkspaceRecord } from '../../types/domain.js';
import { escapeHtml, sanitizeHexColor } from './html-escape.js';

/**
 * Renders the Embeddable Zero-Auth Web Intake Form for a workspace slug.
 * 100% HTML-escaped, zero inline scripts/styles, honeypot anti-spam field included.
 */
export function renderWebIntakeFormHtml(workspace: WorkspaceRecord): string {
  const safeSlug = escapeHtml(workspace.slug);
  const safeName = escapeHtml(workspace.name);
  const safeTitle = escapeHtml(workspace.webFormTitle);
  const safeColor = sanitizeHexColor(workspace.webFormBrandColor, '#4F46E5');
  const formAction = `/form/${encodeURIComponent(workspace.slug)}/submit`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${safeTitle} — ${safeName}</title>
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <main class="ab-form-container">
    <div class="ab-card">
      <div class="ab-brand">
        <div class="ab-logo">AB</div>
        <div>
          <h1 class="ab-title">${safeTitle}</h1>
          <p class="ab-subtitle">${safeName} · Powered by AskBridge &rarr; Linear Triage</p>
        </div>
      </div>

      <div id="ab-form-feedback" class="ab-alert ab-hidden" role="status"></div>

      <form
        id="ab-intake-form"
        method="POST"
        action="${escapeHtml(formAction)}"
        data-workspace-slug="${safeSlug}"
        data-brand-color="${escapeHtml(safeColor)}"
      >
        <div class="ab-hp" aria-hidden="true">
          <label for="ab-website">Website (leave blank)</label>
          <input id="ab-website" name="honeypot" type="text" tabindex="-1" autocomplete="off">
        </div>

        <div class="ab-field">
          <label for="ab-name">Your Name</label>
          <input id="ab-name" name="requesterName" class="ab-input" type="text" maxlength="120" required>
        </div>

        <div class="ab-field">
          <label for="ab-email">Work Email</label>
          <input id="ab-email" name="requesterEmail" class="ab-input" type="email" maxlength="254" required>
        </div>

        <div class="ab-field">
          <label for="ab-title">Summary / Title</label>
          <input id="ab-title" name="title" class="ab-input" type="text" minlength="3" maxlength="200" required>
        </div>

        <div class="ab-row">
          <div class="ab-field">
            <label for="ab-priority">Urgency</label>
            <select id="ab-priority" name="priority" class="ab-select">
              <option value="1">Urgent (P0)</option>
              <option value="2">High (P1)</option>
              <option value="3" selected>Medium (P2)</option>
              <option value="4">Low (P3)</option>
            </select>
          </div>
          <div class="ab-field">
            <label for="ab-category">Category</label>
            <select id="ab-category" name="category" class="ab-select">
              <option value="support">Support</option>
              <option value="bug">Bug Report</option>
              <option value="billing">Billing</option>
              <option value="feature">Feature Request</option>
            </select>
          </div>
        </div>

        <div class="ab-field">
          <label for="ab-desc">Details</label>
          <textarea id="ab-desc" name="description" class="ab-textarea" minlength="5" maxlength="10000" required></textarea>
        </div>

        <button id="ab-submit-btn" type="submit" class="ab-btn">Submit Ticket to Engineering</button>
      </form>
    </div>
  </main>
  <script src="/assets/form.js" defer></script>
</body>
</html>`;
}
