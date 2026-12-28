/**
 * Strict domain parser & validator for mail-doctor (RFC 1035 / 1123).
 * Accepts bare domains, email addresses (extracts domain part), or URLs;
 * rejects IP literals, localhost, invalid labels, and injection characters.
 */

import net from 'node:net';

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const BLOCKED_DOMAINS = new Set(['localhost', 'localdomain', 'local', 'internal', 'example', 'home.arpa']);

export function normalizeDomain(rawInput) {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    throw new Error('Domain name is required (e.g. example.com)');
  }

  let s = rawInput.trim().toLowerCase();

  // Accept email input (alice@domain.com -> domain.com)
  if (s.includes('@') && !s.includes('://')) {
    const parts = s.split('@');
    if (parts.length !== 2 || !parts[1]) {
      throw new Error(`Invalid email or domain: ${rawInput}`);
    }
    s = parts[1];
  }

  // Accept URL input (https://sub.domain.com/path -> sub.domain.com)
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      const parsed = new URL(s);
      s = parsed.hostname.toLowerCase();
    } catch {
      throw new Error(`Malformed URL: ${rawInput}`);
    }
  }

  // Strip trailing dot, path, or port if pasted carelessly
  s = s.split('/')[0].split(':')[0].replace(/\.+$/, '');

  if (!s || s.length > 253) {
    throw new Error(`Invalid domain length: ${rawInput}`);
  }
  if (net.isIP(s.replace(/^\[|\]$/g, ''))) {
    throw new Error(`IP addresses are not valid email domains: ${s}`);
  }
  if (
    BLOCKED_DOMAINS.has(s) ||
    s.endsWith('.localhost') ||
    s.endsWith('.local') ||
    s.endsWith('.localdomain') ||
    s.endsWith('.internal') ||
    s.endsWith('.home.arpa')
  ) {
    throw new Error(`Local or internal hostname cannot be checked publicly: ${s}`);
  }

  const labels = s.split('.');
  if (labels.length < 2) {
    throw new Error(`Domain must include a valid TLD (e.g. example.com): ${s}`);
  }
  for (const label of labels) {
    if (!LABEL_RE.test(label)) {
      throw new Error(`Invalid DNS label "${label}" in domain "${s}"`);
    }
  }
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld) || tld.length < 2) {
    throw new Error(`Invalid top-level domain "${tld}" in "${s}"`);
  }

  return s;
}
