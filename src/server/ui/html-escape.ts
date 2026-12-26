/**
 * Strict HTML entity escaping to eliminate Stored & Reflected XSS across all templates.
 */
export function escapeHtml(input: unknown): string {
  return String(input ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/`/g, '&#96;');
}

/**
 * Validates a CSS hex color strictly (`#RRGGBB`) to eliminate CSS injection.
 */
export function sanitizeHexColor(input: unknown, fallback = '#4F46E5'): string {
  if (typeof input !== 'string') return fallback;
  const trimmed = input.trim();
  return /^#[0-9a-fA-F]{6}$/.test(trimmed) ? trimmed : fallback;
}

/**
 * Validates that a URL uses only http: or https: before rendering in href attributes.
 */
export function sanitizeSafeHttpUrl(input: unknown): string | null {
  if (typeof input !== 'string') return null;
  try {
    const parsed = new URL(input.trim());
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}
