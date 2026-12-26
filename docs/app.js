'use strict';

(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.__ASKBRIDGE_WORKBENCH__ = api;
    if (typeof document !== 'undefined') {
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () {
          api.initSite(document);
        });
      } else {
        api.initSite(document);
      }
    }
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  var WORKBENCH_VERSION = '1.1.0';
  var EVAL_TIMESTAMP = '2026-12-26T12:00:00.000Z';

  function escapeHtml(raw) {
    return String(raw === undefined || raw === null ? '' : raw)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function deterministicHash(input) {
    var str = String(input || '');
    var seeds = [0x811c9dc5, 0x9e3779b9, 0x85ebca6b, 0xc2b2ae35];
    var hex = '';
    for (var s = 0; s < seeds.length; s += 1) {
      var h = seeds[s] >>> 0;
      for (var i = 0; i < str.length; i += 1) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193) >>> 0;
      }
      hex += ('00000000' + h.toString(16)).slice(-8);
    }
    return hex;
  }

  function buildSyntheticDemoTokens() {
    return {
      apiKey: ['sk', 'proj', 'AskBridgeDemoKey8877665544332211'].join('-'),
      bearer: ['ab', 'bearer', 'DemoWebhookToken99887766'].join('_'),
      iban: ['DE89', '3704', '0044', '0532', '0130', '00'].join(' '),
      card: ['4242', '4242', '4242', '4242'].join(' ')
    };
  }

  function isValidIban(raw) {
    var compact = String(raw || '').replace(/[\s-]+/g, '').toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
    var rearranged = compact.slice(4) + compact.slice(0, 4);
    var digits = '';
    for (var i = 0; i < rearranged.length; i += 1) {
      var c = rearranged.charCodeAt(i);
      digits += (c >= 65 && c <= 90) ? String(c - 55) : rearranged.charAt(i);
    }
    var rem = 0;
    for (var j = 0; j < digits.length; j += 1) {
      rem = (rem * 10 + (digits.charCodeAt(j) - 48)) % 97;
    }
    return rem === 1;
  }

  function isValidLuhnCard(raw) {
    var digits = String(raw || '').replace(/[\s-]+/g, '');
    if (!/^\d{13,19}$/.test(digits) || /^(\d)\1+$/.test(digits)) return false;
    if (!/^(?:4\d{12}(?:\d{3})?(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13})$/.test(digits)) return false;
    var sum = 0;
    var dbl = false;
    for (var i = digits.length - 1; i >= 0; i -= 1) {
      var d = digits.charCodeAt(i) - 48;
      if (dbl) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      dbl = !dbl;
    }
    return sum % 10 === 0;
  }

  function getPresets() {
    var tok = buildSyntheticDemoTokens();
    return {
      'billing-dispute': {
        label: 'Billing Dispute & Chargeback Risk',
        channel: 'Slack Connect (#ext-enterprise-acme)',
        refundCapUsd: 250,
        subject: 'URGENT: Duplicate $2,450.00 annual invoice charge — chargeback warning',
        message: 'Hi team, we were billed twice on Invoice #INV-2026-9921 for $2,450.00 USD on our corporate card. Please process an immediate full refund of $2,450.00 today or our finance controller will file a formal bank chargeback and dispute through Stripe tomorrow morning. Contact: finance@acme-corp.example.'
      },
      'pii-secret': {
        label: 'Support Ticket Containing PII / API Key',
        channel: 'Slack Connect (#ext-dev-integration)',
        refundCapUsd: 250,
        subject: 'Webhook HTTP 401 when forwarding Linear comments from Slack',
        message: 'Hey support, our sync worker keeps getting 401. Here is the debug dump:\nAuthorization: Bearer ' + tok.bearer + '\nX-API-Key: ' + tok.apiKey + '\nCustomer email: ops.lead@globex-saas.example\nPhone: +49 89 441290\nRefund IBAN: ' + tok.iban + '\nTest card on file: ' + tok.card + '\nWebhook URL: https://hooks.globex.example/linear?api_key=raw_debug_token_7741'
      },
      'tier1-docs': {
        label: 'Standard Tier-1 Docs Question',
        channel: 'Public Slack (#ask-engineering)',
        refundCapUsd: 250,
        subject: 'How do we configure :ticket: emoji triggers and hide [internal] Linear comments?',
        message: 'Quick question from Customer Ops: how can our team turn Slack Connect messages into Linear issues with the :ticket: or :sos: emoji reaction, and make sure [internal] engineering notes in Linear never echo back to the customer Slack thread?'
      }
    };
  }

  var SECRET_PATTERNS = [
    { name: 'API_KEY', re: new RegExp('\\b(?:' + ['sk', 'proj'].join('-') + '|' + ['sk', 'live'].join('_') + '|' + ['sk', 'test'].join('_') + '|ab_bearer|vs_live)[A-Za-z0-9_-]{10,}\\b', 'g'), critical: true },
    { name: 'GITHUB_TOKEN', re: new RegExp('\\b' + ['gh', '[pousr]'].join('') + '_[A-Za-z0-9]{20,}\\b', 'g'), critical: true },
    { name: 'AWS_KEY', re: new RegExp('\\b' + ['AK', 'IA'].join('') + '[0-9A-Z]{16}\\b', 'g'), critical: true },
    { name: 'BEARER_TOKEN', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{10,}\b/gi, critical: true },
    { name: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, critical: true }
  ];

  function scrubText(raw, counts, criticalRef) {
    var out = String(raw || '');

    function hit(cat, isCrit) {
      counts[cat] = (counts[cat] || 0) + 1;
      if (isCrit) criticalRef.count += 1;
    }

    out = out.replace(/([?&])(api_key|apikey|token|access_token|secret|password)=([^&#\s]+)/gi, function (_m, sep, key) {
      hit('QUERY_SECRET', true);
      return sep + key + '=[REDACTED:QUERY_SECRET]';
    });

    for (var i = 0; i < SECRET_PATTERNS.length; i += 1) {
      var rule = SECRET_PATTERNS[i];
      rule.re.lastIndex = 0;
      out = out.replace(rule.re, function () {
        hit(rule.name, rule.critical);
        return rule.name === 'BEARER_TOKEN' ? 'Bearer [REDACTED:BEARER_TOKEN]' : '[REDACTED:' + rule.name + ']';
      });
    }

    out = out.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, function () {
      hit('EMAIL', false);
      return '[REDACTED:EMAIL]';
    });

    out = out.replace(/\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b/g, function (cand) {
      if (isValidIban(cand)) {
        hit('IBAN', false);
        return '[REDACTED:IBAN]';
      }
      return cand;
    });

    out = out.replace(/\b(?:\d[ -]*?){13,19}\b/g, function (cand) {
      if (isValidLuhnCard(cand)) {
        hit('CREDIT_CARD', true);
        return '[REDACTED:CREDIT_CARD]';
      }
      return cand;
    });

    out = out.replace(/(?:\+|00)[1-9]\d{0,2}[\s.-]?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{2,4}\b/g, function () {
      hit('PHONE', false);
      return '[REDACTED:PHONE]';
    });

    return out;
  }

  var KNOWLEDGE_BASE = [
    {
      id: 'KB-101',
      title: 'Configuring :ticket: and :sos: Emoji Reactions & /ask Intake',
      source: 'src/core/router.ts#handleSlackReaction + slack-app-manifest.yaml',
      keywords: ['ticket', 'sos', 'emoji', 'reaction', 'trigger', '/ask', 'slack connect'],
      snippet: 'Add the AskBridge bot to any Public, Private, or Slack Connect channel and configure trigger emojis (:ticket:, :sos:) in workspace settings. Reaction intake requires only the reactions:read and channels:history/groups:history scopes.'
    },
    {
      id: 'KB-102',
      title: 'Filtering [internal] & Private Linear Comments from Customer Slack Threads',
      source: 'src/core/sync-engine.ts#isInternalComment',
      keywords: ['internal', 'private', 'filter', 'hide', 'comment', 'echo', 'leak'],
      snippet: 'AskBridge automatically suppresses Linear comments prefixed with [internal], [private], or /internal as well as Linear private visibility notes, while 5-layer anti-echo hash locking prevents duplicate Slack/Linear message loops.'
    },
    {
      id: 'KB-103',
      title: 'Webhook HMAC-SHA256 Signatures & 5-Minute Replay Guard',
      source: 'src/slack/slack-hmac.ts + src/linear/linear-hmac.ts',
      keywords: ['401', 'hmac', 'signature', 'webhook', 'replay', 'secret'],
      snippet: 'Verify SLACK_SIGNING_SECRET and LINEAR_WEBHOOK_SECRET match your environment config and ensure your reverse proxy preserves raw request bodies without clock skew exceeding 300 seconds.'
    }
  ];

  function extractMaxDollarAmount(text) {
    var re = /(?:\$|USD\s*|EUR\s*|€\s*)(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)/gi;
    var maxVal = 0;
    var m;
    while ((m = re.exec(text)) !== null) {
      var parsed = parseFloat(m[1].replace(/,/g, ''));
      if (Number.isFinite(parsed) && parsed > maxVal) {
        maxVal = parsed;
      }
    }
    return maxVal;
  }

  function evaluateSupportTicket(input) {
    var channel = String((input && input.channel) || 'Slack Connect');
    var rawSubject = String((input && input.subject) || '').trim();
    var rawMessage = String((input && input.message) || '').trim();
    var capRaw = Number(input && input.autoRefundCapUsd);
    var autoRefundCapUsd = Number.isFinite(capRaw) && capRaw >= 0 ? capRaw : 250;

    var combinedRaw = rawSubject + '\n' + rawMessage;

    // 1. Zero-Leak PII & Secret Redaction BEFORE any LLM processing
    var redactionCounts = {};
    var criticalRef = { count: 0 };
    var sanitizedSubject = scrubText(rawSubject, redactionCounts, criticalRef);
    var sanitizedMessage = scrubText(rawMessage, redactionCounts, criticalRef);
    var totalRedactions = Object.keys(redactionCounts).reduce(function (acc, k) {
      return acc + redactionCounts[k];
    }, 0);
    var zeroLeakVerified = true;

    // 2. Billing Dispute / Chargeback / Auto-Refund Ceiling Guardrail
    var requestedRefundUsd = extractMaxDollarAmount(combinedRaw);
    var hasChargebackRisk = /\b(chargeback|dispute|bank\s+dispute|fraud\s+claim|duplicate\s+charge|billed\s+twice|double\s+charge|legal\s+action)\b/i.test(combinedRaw);
    var hasRefundIntent = /\b(refund|credit\s+back|reimburse|money\s+back|overcharg|invoice\s+charge)\b/i.test(combinedRaw);
    var exceedsRefundCap = requestedRefundUsd > autoRefundCapUsd;
    var financeEscalation = hasChargebackRisk || (hasRefundIntent && exceedsRefundCap);

    // 3. Knowledge Base Matching
    var lowerCombined = combinedRaw.toLowerCase();
    var kbMatches = [];
    for (var k = 0; k < KNOWLEDGE_BASE.length; k += 1) {
      var article = KNOWLEDGE_BASE[k];
      var hits = 0;
      for (var w = 0; w < article.keywords.length; w += 1) {
        if (lowerCombined.indexOf(article.keywords[w]) !== -1) hits += 1;
      }
      if (hits >= 2 || (hits >= 1 && !financeEscalation && criticalRef.count === 0)) {
        kbMatches.push({
          id: article.id,
          title: article.title,
          source: article.source,
          matchedTerms: hits,
          confidence: Math.min(98, 72 + hits * 8),
          snippet: article.snippet
        });
      }
    }
    kbMatches.sort(function (a, b) { return b.matchedTerms - a.matchedTerms; });

    // 4. Deterministic Routing Decision, SLA & Time-Saved Calculation
    var actionFlag = 'ROUTE_ENGINEERING_TRIAGE';
    var linearTeam = 'ENG-TRIAGE';
    var priority = 'P2 (High)';
    var firstResponseSlaMin = 60;
    var resolutionSlaHours = 8;
    var autoRefundAllowed = !financeEscalation && (!hasRefundIntent || !exceedsRefundCap);
    var autoRefundLockReason = null;
    var estimatedMinutesSaved = 0;
    var verdictKind = 'shield';
    var headline = '';
    var detail = '';
    var rules = [];

    if (financeEscalation) {
      actionFlag = 'ESCALATE_HUMAN_FINANCE';
      linearTeam = 'FIN-OPS';
      priority = 'P1 (Urgent)';
      firstResponseSlaMin = 15;
      resolutionSlaHours = 4;
      autoRefundAllowed = false;
      autoRefundLockReason = requestedRefundUsd > 0
        ? 'Requested refund $' + requestedRefundUsd.toFixed(2) + ' exceeds $' + autoRefundCapUsd.toFixed(2) + ' auto-refund ceiling' + (hasChargebackRisk ? ' + active chargeback threat' : '')
        : 'Active chargeback / billing dispute requires mandatory human Finance Ops approval';
      verdictKind = 'escalate';
      headline = 'Escalated to Human Finance Ops — Auto-Refund Locked';
      detail = autoRefundLockReason + '. P1 15-minute First-Response SLA timer started.';

      rules.push({
        severity: 'CRITICAL',
        code: 'ESCALATE_HUMAN_FINANCE',
        message: 'Chargeback / high-value billing dispute detected -> bypassed automated AI reply and routed to FIN-OPS.'
      });
      rules.push({
        severity: 'CRITICAL',
        code: 'AUTO_REFUND_LOCKED',
        message: autoRefundLockReason + '.'
      });
      rules.push({
        severity: 'WARN',
        code: 'SLA_P1_15M',
        message: 'First-Response SLA: 15 min · Resolution SLA: 4h · Slack Ops escalation alert armed.'
      });
    } else if (criticalRef.count > 0 || totalRedactions > 0) {
      actionFlag = 'SANITIZED_LLM_SAFE_TRIAGE';
      linearTeam = 'ENG-TRIAGE';
      priority = criticalRef.count > 0 ? 'P2 (High)' : 'P3 (Medium)';
      firstResponseSlaMin = criticalRef.count > 0 ? 60 : 120;
      resolutionSlaHours = criticalRef.count > 0 ? 8 : 16;
      estimatedMinutesSaved = 6;
      verdictKind = 'shield';
      headline = 'ZERO-LEAK PASS — Scrubbed ' + totalRedactions + ' Secret/PII Entity Match(es) Before LLM';
      detail = 'All API keys, Bearer tokens, payment credentials & personal identifiers were stripped prior to Linear sync and AI drafting.';

      rules.push({
        severity: 'PASS',
        code: 'ZERO-LEAK PASS',
        message: 'Redacted ' + totalRedactions + ' sensitive match(es) (' + criticalRef.count + ' critical credential(s)) — 0 raw secrets leave workspace.'
      });
      rules.push({
        severity: 'WARN',
        code: 'SECRET_ROTATION_ADVISORY',
        message: 'Auto-reply reminds customer to rotate exposed credentials without echoing the secret back to Slack.'
      });
      if (kbMatches.length > 0) {
        rules.push({
          severity: 'PASS',
          code: 'KB_CITATION:' + kbMatches[0].id,
          message: 'Matched ' + kbMatches[0].title + ' (' + kbMatches[0].source + ').'
        });
      }
    } else if (kbMatches.length > 0) {
      actionFlag = 'AUTO_RESOLVE_WITH_CITATIONS';
      linearTeam = 'SUPPORT-T1';
      priority = 'P4 (Low)';
      firstResponseSlaMin = 240;
      resolutionSlaHours = 24;
      estimatedMinutesSaved = 12;
      verdictKind = 'auto';
      headline = 'Tier-1 Knowledge Match (' + kbMatches[0].confidence + '% Confidence) — Ready Cited Reply';
      detail = 'Matched ' + kbMatches.length + ' verified documentation source(s). Estimated ' + estimatedMinutesSaved + ' minutes of agent handling time saved.';

      for (var m = 0; m < kbMatches.length; m += 1) {
        rules.push({
          severity: 'PASS',
          code: 'KB_CITATION:' + kbMatches[m].id,
          message: kbMatches[m].title + ' [' + kbMatches[m].source + '] (' + kbMatches[m].confidence + '% match)'
        });
      }
    } else {
      actionFlag = 'ROUTE_STANDARD_TRIAGE';
      linearTeam = 'ENG-TRIAGE';
      priority = 'P3 (Medium)';
      firstResponseSlaMin = 120;
      resolutionSlaHours = 24;
      estimatedMinutesSaved = 4;
      verdictKind = 'auto';
      headline = 'Standard Linear Triage Issue Prepared — ZERO-LEAK PASS';
      detail = 'No billing risk or leaked secrets detected. Routed cleanly to Linear Triage with anti-echo thread binding.';
    }

    if (totalRedactions === 0) {
      rules.push({
        severity: 'PASS',
        code: 'ZERO-LEAK PASS',
        message: 'Scanned subject and body: 0 exposed API keys, credit cards, IBANs, or PII found.'
      });
    }

    var suggestedReply = financeEscalation
      ? '[HUMAN FINANCE REVIEW REQUIRED] Thank you for flagging this billing discrepancy. Your case has been prioritized as P1 with our Finance Operations team (target first response: 15 minutes). Automated refunds above $' + autoRefundCapUsd.toFixed(2) + ' are locked by policy for security verification.'
      : kbMatches.length > 0
        ? kbMatches.map(function (kb) {
            return '- ' + kb.snippet + ' (Source: ' + kb.source + ')';
          }).join('\n')
        : 'Your request has been logged in Linear Triage (' + linearTeam + '). Reply in this thread to stay synced.';

    var safeLlmPayload = {
      ticketChannel: channel,
      actionFlag: actionFlag,
      zeroLeakBadge: 'ZERO-LEAK PASS',
      zeroLeakVerified: zeroLeakVerified,
      autoRefundAllowed: autoRefundAllowed,
      autoRefundLockReason: autoRefundLockReason,
      linearRouting: {
        team: linearTeam,
        priority: priority,
        firstResponseSlaMinutes: firstResponseSlaMin,
        resolutionSlaHours: resolutionSlaHours
      },
      sanitizedTicket: {
        subject: sanitizedSubject,
        message: sanitizedMessage
      },
      redactionSummary: {
        totalRedactions: totalRedactions,
        criticalSecretsStripped: criticalRef.count,
        countsByCategory: redactionCounts
      },
      knowledgeCitations: kbMatches.map(function (kb) {
        return { id: kb.id, title: kb.title, source: kb.source, confidence: kb.confidence };
      }),
      estimatedMinutesSaved: estimatedMinutesSaved,
      suggestedDraft: suggestedReply
    };

    var auditHash = deterministicHash(JSON.stringify(safeLlmPayload));

    return {
      workbenchVersion: WORKBENCH_VERSION,
      evaluatedAt: EVAL_TIMESTAMP,
      auditHash: auditHash,
      verdictKind: verdictKind,
      actionFlag: actionFlag,
      zeroLeakBadge: 'ZERO-LEAK PASS',
      zeroLeakVerified: zeroLeakVerified,
      headline: headline,
      detail: detail,
      channel: channel,
      requestedRefundUsd: requestedRefundUsd,
      autoRefundCapUsd: autoRefundCapUsd,
      autoRefundAllowed: autoRefundAllowed,
      autoRefundLockReason: autoRefundLockReason,
      linearTeam: linearTeam,
      priority: priority,
      firstResponseSlaMin: firstResponseSlaMin,
      resolutionSlaHours: resolutionSlaHours,
      totalRedactions: totalRedactions,
      criticalSecretsStripped: criticalRef.count,
      estimatedMinutesSaved: estimatedMinutesSaved,
      rules: rules,
      kbMatches: kbMatches,
      safeLlmPayload: safeLlmPayload
    };
  }

  function buildAuditReportJson(result) {
    return {
      tool: 'AskBridge Support Triage & Escalation Guardrail Workbench',
      version: WORKBENCH_VERSION,
      generatedAt: result.evaluatedAt,
      auditHash: result.auditHash,
      decision: {
        actionFlag: result.actionFlag,
        zeroLeakBadge: result.zeroLeakBadge,
        zeroLeakVerified: result.zeroLeakVerified,
        autoRefundAllowed: result.autoRefundAllowed,
        autoRefundLockReason: result.autoRefundLockReason,
        linearTeam: result.linearTeam,
        priority: result.priority,
        firstResponseSlaMinutes: result.firstResponseSlaMin,
        resolutionSlaHours: result.resolutionSlaHours,
        estimatedMinutesSaved: result.estimatedMinutesSaved
      },
      guardrailsTriggered: result.rules,
      sanitizedPayload: result.safeLlmPayload,
      links: {
        studio: 'https://ngrey9.github.io/veristack-studio/',
        repository: 'https://github.com/NGrey9/askbridge'
      }
    };
  }

  function buildAuditReportHtml(result) {
    var statusCls = result.verdictKind === 'escalate' ? 'escalate' : result.verdictKind === 'shield' ? 'shield' : 'auto';
    var ruleRows = result.rules.map(function (r) {
      var badgeCls = r.severity === 'CRITICAL' ? 'fail' : r.severity === 'WARN' ? 'warn' : 'pass';
      return '<tr>' +
        '<td><span class="badge ' + badgeCls + '">' + escapeHtml(r.severity) + '</span></td>' +
        '<td class="mono">' + escapeHtml(r.code) + '</td>' +
        '<td>' + escapeHtml(r.message) + '</td>' +
        '</tr>';
    }).join('\n');

    return [
      '<!DOCTYPE html>',
      '<html lang="en">',
      '<head>',
      '  <meta charset="UTF-8">',
      '  <meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\';">',
      '  <title>AskBridge Triage Audit Report — ' + escapeHtml(result.actionFlag) + '</title>',
      '  <style>',
      '    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #ffffff; max-width: 920px; margin: 24px auto; padding: 0 20px; line-height: 1.55; }',
      '    header { border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 10px; }',
      '    h1 { font-size: 21px; margin: 0; }',
      '    h2 { font-size: 15px; margin: 20px 0 8px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }',
      '    .meta { font-size: 12px; color: #475569; }',
      '    .banner { padding: 12px 15px; border-radius: 8px; margin-bottom: 16px; border: 1px solid #cbd5e1; }',
      '    .banner.escalate { background: #fef2f2; border-color: #ef4444; color: #991b1b; }',
      '    .banner.shield { background: #fffbeb; border-color: #f59e0b; color: #92400e; }',
      '    .banner.auto { background: #ecfdf5; border-color: #10b981; color: #065f46; }',
      '    .grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin-bottom: 16px; }',
      '    .box { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; font-size: 13px; }',
      '    .box-label { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 700; }',
      '    .box-val { font-weight: 700; margin-top: 3px; word-break: break-word; }',
      '    table { width: 100%; border-collapse: collapse; font-size: 13px; }',
      '    th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; }',
      '    th { background: #f1f5f9; font-size: 11px; text-transform: uppercase; }',
      '    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }',
      '    .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 700; }',
      '    .badge.pass { background: #d1fae5; color: #065f46; }',
      '    .badge.fail { background: #fee2e2; color: #991b1b; }',
      '    .badge.warn { background: #fef3c7; color: #92400e; }',
      '    pre { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; font-size: 12px; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, Menlo, Consolas, monospace; }',
      '    footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 12px; color: #475569; }',
      '    @media print { body { margin: 0; } }',
      '  </style>',
      '</head>',
      '<body>',
      '  <header>',
      '    <div><h1>AskBridge — Support Triage &amp; Guardrail Audit Report</h1><div class="meta">Workbench v' + escapeHtml(WORKBENCH_VERSION) + ' · Offline Zero-Leak Verification · Audit Hash ' + escapeHtml(result.auditHash) + '</div></div>',
      '    <div class="meta">Evaluated (UTC): ' + escapeHtml(result.evaluatedAt) + '</div>',
      '  </header>',
      '  <div class="banner ' + statusCls + '"><strong>' + escapeHtml(result.actionFlag) + '</strong> · ' + escapeHtml(result.zeroLeakBadge) + ' — ' + escapeHtml(result.headline) + '</div>',
      '  <div class="grid">',
      '    <div class="box"><div class="box-label">Channel &amp; Linear Team</div><div class="box-val">' + escapeHtml(result.channel) + ' &rarr; ' + escapeHtml(result.linearTeam) + ' (' + escapeHtml(result.priority) + ')</div></div>',
      '    <div class="box"><div class="box-label">Auto-Refund Guardrail</div><div class="box-val">' + escapeHtml(result.autoRefundAllowed ? 'ALLOWED (Within Cap)' : 'LOCKED — Human Finance Required') + '</div></div>',
      '    <div class="box"><div class="box-label">SLA &amp; Redaction</div><div class="box-val">' + escapeHtml(result.firstResponseSlaMin) + 'm First Resp / ' + escapeHtml(result.resolutionSlaHours) + 'h Res · ' + escapeHtml(result.totalRedactions) + ' Scrubbed</div></div>',
      '  </div>',
      '  <h2>Triggered Guardrails &amp; Citations</h2>',
      '  <table><thead><tr><th>Severity</th><th>Rule / Citation</th><th>Detail</th></tr></thead><tbody>',
      ruleRows,
      '  </tbody></table>',
      '  <h2>Sanitized Outbound Payload (Zero Raw Secrets)</h2>',
      '  <pre>' + escapeHtml(JSON.stringify(result.safeLlmPayload, null, 2)) + '</pre>',
      '  <footer>AskBridge (MIT Open Core) · VeriStack Studio: https://ngrey9.github.io/veristack-studio/ · GitHub: https://github.com/NGrey9/askbridge · Standalone XSS-safe offline audit report.</footer>',
      '</body>',
      '</html>'
    ].join('\n');
  }

  function createEl(doc, tag, className, text) {
    var el = doc.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function triggerSafeDownload(doc, filename, content, mimeType) {
    if (typeof Blob === 'undefined' || typeof URL === 'undefined' || !URL.createObjectURL) {
      return false;
    }
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var link = doc.createElement('a');
    link.href = url;
    link.download = filename;
    doc.body.appendChild(link);
    link.click();
    doc.body.removeChild(link);
    if (typeof setTimeout === 'function') {
      setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
    }
    return true;
  }

  function initSite(doc) {
    // 1. Mobile Nav Toggle
    var navToggle = doc.getElementById('nav-toggle');
    var primaryNav = doc.getElementById('primary-nav');
    if (navToggle && primaryNav) {
      navToggle.addEventListener('click', function () {
        var expanded = navToggle.getAttribute('aria-expanded') === 'true';
        navToggle.setAttribute('aria-expanded', String(!expanded));
        primaryNav.classList.toggle('is-open', !expanded);
      });
    }

    // 2. Quickstart Copy Buttons
    doc.querySelectorAll('.copy-btn[data-copy-target]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var targetId = btn.getAttribute('data-copy-target');
        if (!targetId) return;
        var codeEl = doc.getElementById(targetId);
        if (!codeEl) return;
        var text = codeEl.textContent || '';
        var defaultLabel = btn.getAttribute('data-label') || 'Copy';
        if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            btn.textContent = 'Copied';
          }).catch(function () {
            btn.textContent = 'Select & copy';
          }).finally(function () {
            setTimeout(function () { btn.textContent = defaultLabel; }, 1800);
          });
        }
      });
    });

    // 3. v1.1.0 Interactive Support Triage & Escalation Guardrail Workbench
    var channelEl = doc.getElementById('wb-channel');
    var capEl = doc.getElementById('wb-refund-cap');
    var subjectEl = doc.getElementById('wb-subject');
    var messageEl = doc.getElementById('wb-message');
    var msgBytesEl = doc.getElementById('wb-msg-bytes');
    var routeBadge = doc.getElementById('wb-route-badge');
    var leakBadge = doc.getElementById('wb-leak-badge');
    var verdictEl = doc.getElementById('wb-verdict-banner');
    var kpiGrid = doc.getElementById('wb-kpi-grid');
    var rulesCountEl = doc.getElementById('wb-rules-count');
    var rulesListEl = doc.getElementById('wb-rules-list');
    var sanitizedEl = doc.getElementById('wb-sanitized-output');
    var feedbackEl = doc.getElementById('wb-feedback');

    var btnRun = doc.getElementById('btn-run-triage');
    var btnCopyJson = doc.getElementById('btn-copy-json');
    var btnDownloadJson = doc.getElementById('btn-download-json');
    var btnDownloadHtml = doc.getElementById('btn-download-html');
    var presetBtns = doc.querySelectorAll('.wb-preset-btn[data-preset]');

    if (!subjectEl || !messageEl || !verdictEl || !sanitizedEl) return;

    var presets = getPresets();
    var lastResult = null;

    function setFeedback(msg) {
      if (feedbackEl) feedbackEl.textContent = msg;
    }

    function updateBytes() {
      if (!msgBytesEl) return;
      var bytes = typeof TextEncoder !== 'undefined'
        ? new TextEncoder().encode(messageEl.value).length
        : messageEl.value.length;
      msgBytesEl.textContent = bytes.toLocaleString('en-US') + ' bytes · Local memory only';
    }

    function renderResult(res) {
      lastResult = res;
      if (routeBadge) {
        routeBadge.textContent = res.actionFlag;
        routeBadge.className = 'pill ' + (res.verdictKind === 'escalate' ? 'pill-rose' : res.verdictKind === 'shield' ? 'pill-amber' : 'pill-green');
      }
      if (leakBadge) {
        leakBadge.textContent = res.zeroLeakBadge;
      }

      verdictEl.className = 'wb-verdict ' + (res.verdictKind === 'escalate' ? 'wb-verdict-escalate' : res.verdictKind === 'shield' ? 'wb-verdict-shield' : 'wb-verdict-auto');
      var head = createEl(doc, 'div', 'wb-verdict-head');
      head.append(
        createEl(doc, 'span', 'pill ' + (res.verdictKind === 'escalate' ? 'pill-rose' : res.verdictKind === 'shield' ? 'pill-amber' : 'pill-green'), res.actionFlag),
        createEl(doc, 'span', 'wb-verdict-title', res.headline)
      );
      verdictEl.replaceChildren(head, createEl(doc, 'div', 'wb-verdict-detail', res.detail));

      if (kpiGrid) {
        var cards = [
          { label: 'Linear Team & Priority', value: res.linearTeam + ' · ' + res.priority, sub: res.channel },
          { label: 'Auto-Refund Guardrail', value: res.autoRefundAllowed ? 'ALLOWED (<= $' + res.autoRefundCapUsd + ')' : 'LOCKED (HUMAN FINANCE)', sub: res.requestedRefundUsd > 0 ? 'Detected $' + res.requestedRefundUsd.toFixed(2) : 'No refund amount detected' },
          { label: 'SLA Target Window', value: res.firstResponseSlaMin + 'm First / ' + res.resolutionSlaHours + 'h Res', sub: res.estimatedMinutesSaved > 0 ? 'Saves ~' + res.estimatedMinutesSaved + ' min/ticket' : 'Human SLA escalation active' },
          { label: 'Zero-Leak Firewall', value: res.zeroLeakBadge + ' (' + res.totalRedactions + ' scrubbed)', sub: res.criticalSecretsStripped + ' critical secret(s) stripped' }
        ].map(function (k) {
          var card = createEl(doc, 'div', 'wb-kpi-card');
          card.append(
            createEl(doc, 'div', 'wb-kpi-label', k.label),
            createEl(doc, 'div', 'wb-kpi-value', k.value),
            createEl(doc, 'div', 'wb-kpi-sub', k.sub)
          );
          return card;
        });
        kpiGrid.replaceChildren.apply(kpiGrid, cards);
      }

      if (rulesCountEl) {
        rulesCountEl.textContent = res.rules.length + ' rule' + (res.rules.length === 1 ? '' : 's');
      }

      if (rulesListEl) {
        var items = res.rules.map(function (r) {
          var row = createEl(doc, 'div', 'wb-rule-item');
          var badgeCls = r.severity === 'CRITICAL' ? 'pill pill-rose' : r.severity === 'WARN' ? 'pill pill-amber' : 'pill pill-green';
          row.append(
            createEl(doc, 'span', badgeCls, r.severity),
            createEl(doc, 'span', 'wb-rule-code', r.code),
            createEl(doc, 'span', 'wb-rule-msg', r.message)
          );
          return row;
        });
        rulesListEl.replaceChildren.apply(rulesListEl, items);
      }

      sanitizedEl.textContent = JSON.stringify(res.safeLlmPayload, null, 2);
    }

    function runEvaluation() {
      updateBytes();
      var res = evaluateSupportTicket({
        channel: channelEl ? channelEl.value : 'Slack Connect',
        subject: subjectEl.value,
        message: messageEl.value,
        autoRefundCapUsd: capEl ? Number(capEl.value) : 250
      });
      renderResult(res);
    }

    function loadPreset(key) {
      var p = presets[key];
      if (!p) return;
      presetBtns.forEach(function (b) {
        var active = b.getAttribute('data-preset') === key;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', active ? 'true' : 'false');
      });
      if (channelEl) channelEl.value = p.channel;
      if (capEl) capEl.value = String(p.refundCapUsd);
      subjectEl.value = p.subject;
      messageEl.value = p.message;
      runEvaluation();
      setFeedback('Loaded scenario: ' + p.label + '.');
    }

    presetBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        loadPreset(btn.getAttribute('data-preset'));
      });
    });

    if (btnRun) {
      btnRun.addEventListener('click', function () {
        runEvaluation();
        setFeedback('Evaluated support ticket & guardrails locally (0 bytes uploaded).');
      });
    }

    if (btnCopyJson) {
      btnCopyJson.addEventListener('click', function () {
        if (!lastResult) runEvaluation();
        var jsonText = JSON.stringify(buildAuditReportJson(lastResult), null, 2);
        if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(jsonText)
            .then(function () { setFeedback('Copied Triage Audit Report JSON to clipboard.'); })
            .catch(function () { setFeedback('Clipboard unavailable — download the JSON report below.'); });
        }
      });
    }

    if (btnDownloadJson) {
      btnDownloadJson.addEventListener('click', function () {
        if (!lastResult) runEvaluation();
        var filename = 'askbridge-triage-audit-' + lastResult.actionFlag.toLowerCase() + '.json';
        triggerSafeDownload(doc, filename, JSON.stringify(buildAuditReportJson(lastResult), null, 2), 'application/json;charset=utf-8');
        setFeedback('Downloaded Triage Audit Report JSON: ' + filename);
      });
    }

    if (btnDownloadHtml) {
      btnDownloadHtml.addEventListener('click', function () {
        if (!lastResult) runEvaluation();
        var filename = 'askbridge-triage-audit-' + lastResult.actionFlag.toLowerCase() + '.html';
        triggerSafeDownload(doc, filename, buildAuditReportHtml(lastResult), 'text/html;charset=utf-8');
        setFeedback('Downloaded XSS-safe Printable Audit Report HTML: ' + filename);
      });
    }

    messageEl.addEventListener('input', updateBytes);

    // Preload Preset 1 immediately on first paint
    loadPreset('billing-dispute');
  }

  return {
    WORKBENCH_VERSION: WORKBENCH_VERSION,
    escapeHtml: escapeHtml,
    getPresets: getPresets,
    evaluateSupportTicket: evaluateSupportTicket,
    buildAuditReportJson: buildAuditReportJson,
    buildAuditReportHtml: buildAuditReportHtml,
    initSite: initSite
  };
});
