/**
 * mail-doctor — 12-point email deliverability & DNS health diagnostic engine.
 * Zero runtime dependencies. Pure RFC-aligned analysis with:
 *   - Recursive RFC 7208 SPF DNS lookup counter (<= 10 limit + cycle guard)
 *   - Concurrent Top-25 DKIM selector discovery + custom --selector support
 *   - DMARC uniqueness, policy strength, and aggregate reporting checks
 *   - MTA-STS, SMTP TLS-RPT, BIMI, and CAA validation
 *   - Spamhaus ZEN IP reputation check with 127.255.255.* public-resolver immunity
 *   - Ready-to-paste Cloudflare / generic DNS fix generator
 */

import net from 'node:net';
import { normalizeDomain } from './domain.js';
import { createNodeDnsResolver } from './dns-adapter.js';

export const TOP_DKIM_SELECTORS = Object.freeze([
  'default',
  'google',
  'selector1',
  'selector2',
  'k1',
  'k2',
  'k3',
  's1',
  's2',
  'mail',
  'dkim',
  'brevo1',
  'brevo2',
  'resend',
  'pm',
  'mailgun',
  'mg',
  'mandrill',
  'postmark',
  'zoho',
  'protonmail',
  'protonmail2',
  'protonmail3',
  'cf2024-1',
  'smtp',
]);

const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/i;

const SPAMHAUS_CODES = Object.freeze({
  '127.0.0.2': 'SBL (Spamhaus Block List)',
  '127.0.0.3': 'CSS (Spamhaus Snowshoe)',
  '127.0.0.4': 'XBL (Exploits Block List)',
  '127.0.0.9': 'DROP/EDROP (Hijacked/Botnet)',
  '127.0.0.10': 'PBL (ISP Policy Block List)',
  '127.0.0.11': 'PBL (Spamhaus Policy Block List)',
});

const PROVIDER_PATTERNS = [
  { name: 'Google Workspace', re: /(?:^|\.)(?:google\.com|googlemail\.com|smtp\.google\.com)$/, spf: 'include:_spf.google.com', haSingle: true },
  { name: 'Microsoft 365', re: /(?:^|\.)mail\.protection\.outlook\.com$/, spf: 'include:spf.protection.outlook.com', haSingle: true },
  { name: 'Cloudflare Email Routing', re: /(?:^|\.)mx\.cloudflare\.net$/, spf: 'include:_spf.mx.cloudflare.net', haSingle: false },
  { name: 'Cloudflare Email Security', re: /(?:^|\.)cf-emailsecurity\.net$/, spf: 'include:_spf.mx.cloudflare.net', haSingle: false },
  { name: 'Proton Mail', re: /(?:^|\.)protonmail\.ch$/, spf: 'include:_spf.protonmail.ch', haSingle: false },
  { name: 'Fastmail', re: /(?:^|\.)messagingengine\.com$/, spf: 'include:spf.messagingengine.com', haSingle: false },
  { name: 'Zoho Mail', re: /(?:^|\.)zoho(?:\.eu|\.in|\.com\.au|\.com)$/, spf: 'include:zoho.com', haSingle: false },
  { name: 'Amazon SES', re: /(?:^|\.)inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/, spf: 'include:amazonses.com', haSingle: true },
  { name: 'Mailgun', re: /(?:^|\.)mailgun\.org$/, spf: 'include:mailgun.org', haSingle: false },
  { name: 'Mimecast', re: /(?:^|\.)mimecast\.com$/, spf: 'include:_netblocks.mimecast.com', haSingle: false },
  { name: 'Proofpoint', re: /(?:^|\.)pphosted\.com$/, spf: 'include:_spf.pphosted.com', haSingle: false },
  { name: 'Brevo', re: /(?:^|\.)(?:sendinblue|brevo)\.com$/, spf: 'include:spf.brevo.com', haSingle: false },
  { name: 'Resend', re: /(?:^|\.)resend\.com$/, spf: 'include:amazonses.com', haSingle: false },
  { name: 'iCloud Custom Domain', re: /(?:^|\.)mail\.icloud\.com$/, spf: 'include:icloud.com', haSingle: false },
];

export function detectMailProvider(mxRecords) {
  for (const r of mxRecords) {
    const host = (r.exchange || '').toLowerCase().replace(/\.$/, '');
    for (const p of PROVIDER_PATTERNS) {
      if (p.re.test(host)) return p;
    }
  }
  return { name: 'Custom / Self-hosted', spf: 'include:your-esp.example', haSingle: false };
}

export function isPublicIpv4(ip) {
  if (net.isIP(ip) !== 4) return false;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a >= 224) return false;
  return true;
}

export function isFakeIpBenchmarkRange(ip) {
  if (net.isIP(ip) !== 4) return false;
  const parts = ip.split('.').map(Number);
  return parts[0] === 198 && (parts[1] === 18 || parts[1] === 19);
}

export function isPublicIpv6(rawIp) {
  if (typeof rawIp !== 'string') return false;
  const ip = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (net.isIP(ip) !== 6) return false;

  let norm = ip;
  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.includes('.')) {
    const v4 = ip.slice(lastColon + 1);
    if (net.isIP(v4) !== 4) return false;
    const p = v4.split('.').map(Number);
    norm = `${ip.slice(0, lastColon)}:${((p[0] << 8) | p[1]).toString(16)}:${((p[2] << 8) | p[3]).toString(16)}`;
  }

  const halves = norm.split('::');
  if (halves.length > 2) return false;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return false;

  const g = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right].map((x) => parseInt(x, 16));
  if (g.length !== 8 || g.some((n) => Number.isNaN(n))) return false;

  const zero5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
  // :: and ::1
  if (zero5 && g[5] === 0 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) return false;
  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (zero5 && g[5] === 0xffff) {
    const v4Str = `${(g[6] >> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >> 8) & 0xff}.${g[7] & 0xff}`;
    return isPublicIpv4(v4Str);
  }
  // 100::/64 Discard-Only
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return false;
  // fc00::/7 Unique Local (ULA)
  if ((g[0] & 0xfe00) === 0xfc00) return false;
  // fe80::/10 Link-Local & fec0::/10 deprecated Site-Local
  if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return false;
  // ff00::/8 Multicast
  if ((g[0] & 0xff00) === 0xff00) return false;
  return true;
}

export function isSpamhausResolverBlocked(ip) {
  return typeof ip === 'string' && ip.startsWith('127.255.255.');
}

export function reverseIpv4(ip) {
  return ip.split('.').reverse().join('.');
}

function parseTagValueList(record) {
  const tags = Object.create(null);
  const parts = String(record || '').split(';');
  for (const raw of parts) {
    const seg = raw.trim();
    if (!seg) continue;
    const eq = seg.indexOf('=');
    if (eq <= 0) continue;
    const key = seg.slice(0, eq).trim().toLowerCase();
    const val = seg.slice(eq + 1).trim();
    if (key && key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
      tags[key] = val;
    }
  }
  return tags;
}

function estimateRsaBits(base64Key) {
  const clean = String(base64Key || '').replace(/\s+/g, '');
  if (!clean) return 0;
  const byteLen = Math.floor((clean.length * 3) / 4);
  if (byteLen >= 500) return 4096;
  if (byteLen >= 250) return 2048;
  if (byteLen >= 120) return 1024;
  return 512;
}

async function mapWithConcurrency(items, concurrency, fn) {
  const results = new Array(items.length);
  let cursor = 0;
  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= items.length) break;
      results[idx] = await fn(items[idx], idx);
    }
  }
  const workers = [];
  const count = Math.min(Math.max(1, concurrency), items.length);
  for (let i = 0; i < count; i++) workers.push(worker());
  await Promise.all(workers);
  return results;
}

/**
 * Recursively evaluates SPF DNS lookup budget per RFC 7208 §4.6.4.
 * Counts: include, a, mx, ptr, exists, redirect.
 * Does NOT count: ip4, ip6, all, exp.
 */
export async function analyzeSpfTree(rootDomain, rootSpfRecord, resolver, options = {}) {
  const maxDepth = options.maxDepth ?? 10;
  const maxTotalQueries = options.maxTotalQueries ?? 40;

  let lookups = 0;
  let voidLookups = 0;
  let queriesIssued = 0;
  let truncated = false;
  const deprecatedPtr = [];
  const cycles = [];
  const breakdown = [];
  const terminalQualifiers = [];

  async function walk(domain, spfRecord, depth, pathStack, isRedirectChain) {
    if (depth > maxDepth) {
      truncated = true;
      return;
    }
    const tokens = spfRecord.trim().split(/\s+/).slice(1);
    let redirectTarget = null;
    let sawAll = false;

    for (const rawToken of tokens) {
      if (!rawToken) continue;

      if (/^redirect=/i.test(rawToken)) {
        redirectTarget = rawToken.slice('redirect='.length).trim().toLowerCase().replace(/\.$/, '');
        continue;
      }
      if (/^exp=/i.test(rawToken)) {
        continue;
      }

      let qualifier = '+';
      let body = rawToken;
      if (/^[+\-~?]/.test(body)) {
        qualifier = body[0];
        body = body.slice(1);
      }
      const lowerBody = body.toLowerCase();

      if (lowerBody === 'all') {
        sawAll = true;
        if (isRedirectChain) terminalQualifiers.push(qualifier);
        continue;
      }
      if (lowerBody.startsWith('ip4:') || lowerBody.startsWith('ip6:')) {
        continue;
      }

      if (lowerBody.startsWith('include:')) {
        const target = lowerBody.slice('include:'.length).replace(/\.$/, '');
        lookups += 1;
        breakdown.push({ depth, domain, mechanism: `include:${target}` });

        if (!target || target.includes('%')) {
          continue;
        }
        if (pathStack.includes(target)) {
          cycles.push(`${domain} -> ${target}`);
          continue;
        }
        if (queriesIssued >= maxTotalQueries) {
          truncated = true;
          continue;
        }
        queriesIssued += 1;
        const txts = await resolver.resolveTxt(target);
        const childSpfs = txts.filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
        if (childSpfs.length === 0) {
          voidLookups += 1;
        } else {
          await walk(target, childSpfs[0], depth + 1, [...pathStack, target], false);
        }
        continue;
      }

      if (lowerBody === 'a' || lowerBody.startsWith('a:') || lowerBody.startsWith('a/')) {
        lookups += 1;
        breakdown.push({ depth, domain, mechanism: body });
        continue;
      }
      if (lowerBody === 'mx' || lowerBody.startsWith('mx:') || lowerBody.startsWith('mx/')) {
        lookups += 1;
        breakdown.push({ depth, domain, mechanism: body });
        continue;
      }
      if (lowerBody.startsWith('exists:')) {
        lookups += 1;
        breakdown.push({ depth, domain, mechanism: body });
        continue;
      }
      if (lowerBody === 'ptr' || lowerBody.startsWith('ptr:')) {
        lookups += 1;
        deprecatedPtr.push(`${domain}: ${body}`);
        breakdown.push({ depth, domain, mechanism: body });
        continue;
      }
    }

    // RFC 7208 §6.1: redirect modifier is only evaluated when no "all" mechanism is present
    if (!sawAll && redirectTarget) {
      lookups += 1;
      breakdown.push({ depth, domain, mechanism: `redirect=${redirectTarget}` });
      if (!redirectTarget.includes('%')) {
        if (pathStack.includes(redirectTarget)) {
          cycles.push(`${domain} -> ${redirectTarget}`);
        } else if (queriesIssued < maxTotalQueries) {
          queriesIssued += 1;
          const txts = await resolver.resolveTxt(redirectTarget);
          const redirSpfs = txts.filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
          if (redirSpfs.length === 0) {
            voidLookups += 1;
          } else {
            await walk(redirectTarget, redirSpfs[0], depth + 1, [...pathStack, redirectTarget], isRedirectChain);
          }
        } else {
          truncated = true;
        }
      }
    }
  }

  await walk(rootDomain, rootSpfRecord, 0, [rootDomain], true);

  return {
    lookups,
    voidLookups,
    truncated,
    deprecatedPtr,
    cycles,
    breakdown,
    terminalQualifier: terminalQualifiers[0] || null,
  };
}

function letterGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 88) return 'A';
  if (score >= 80) return 'B';
  if (score >= 68) return 'C';
  if (score >= 52) return 'D';
  return 'F';
}

export function buildDnsFixes(domain, ctx) {
  const fixes = [];
  const providerSpf = ctx.provider?.spf || 'include:your-esp.example';

  if (ctx.spfRecords.length === 0) {
    fixes.push({
      id: 'spf_add',
      priority: 'high',
      title: 'Add an SPF TXT record',
      type: 'TXT',
      host: '@',
      fqdn: domain,
      value: `v=spf1 ${providerSpf} ~all`,
      cloudflareNote: 'DNS -> Records -> Add record -> Type: TXT, Name: @, TTL: Auto',
    });
  } else if (ctx.spfRecords.length > 1) {
    fixes.push({
      id: 'spf_merge',
      priority: 'critical',
      title: 'Merge duplicate SPF records into one single TXT record',
      type: 'TXT',
      host: '@',
      fqdn: domain,
      value: 'v=spf1 <merge all include: and ip4: tokens here> ~all',
      cloudflareNote: `Delete ${ctx.spfRecords.length - 1} duplicate v=spf1 record(s); RFC 7208 fails mail with PermError when >1 SPF TXT exists.`,
    });
  }

  if (ctx.spfTree && ctx.spfTree.lookups > 10) {
    const topIncludes = ctx.spfTree.breakdown
      .filter((b) => b.depth === 0 && b.mechanism.startsWith('include:'))
      .map((b) => b.mechanism)
      .join(', ');
    fixes.push({
      id: 'spf_flatten',
      priority: 'critical',
      title: `Reduce SPF DNS lookups from ${ctx.spfTree.lookups} to <= 10`,
      type: 'TXT',
      host: '@',
      fqdn: domain,
      value: 'Remove unused include: entries or replace static sender ranges with ip4:/ip6:',
      cloudflareNote: topIncludes
        ? `Audit top-level includes: ${topIncludes}`
        : 'Audit nested include:/mx/a/redirect mechanisms.',
    });
  }

  if (ctx.spfTree && ctx.spfTree.terminalQualifier === '+') {
    fixes.push({
      id: 'spf_strict_all',
      priority: 'critical',
      title: 'Replace dangerous "+all" with "~all" or "-all"',
      type: 'TXT',
      host: '@',
      fqdn: domain,
      value: (ctx.spfRecords[0] || '').replace(/\+all\b/i, '~all'),
      cloudflareNote: '"+all" authorizes every IP on the internet to spoof your domain.',
    });
  }

  if (ctx.activeDkimCount === 0) {
    fixes.push({
      id: 'dkim_enable',
      priority: 'high',
      title: `Enable DKIM signing in ${ctx.provider?.name || 'your email provider'}`,
      type: 'TXT / CNAME',
      host: '<selector>._domainkey',
      fqdn: `<selector>._domainkey.${domain}`,
      value: 'v=DKIM1; k=rsa; p=<2048-bit-public-key-from-esp>',
      cloudflareNote: 'In Cloudflare DNS, set DKIM CNAME records to "DNS only" (grey cloud), never Proxied.',
    });
  }

  if (ctx.dmarcRecords.length === 0) {
    fixes.push({
      id: 'dmarc_add',
      priority: 'high',
      title: 'Publish a DMARC TXT record (required by Google & Yahoo)',
      type: 'TXT',
      host: '_dmarc',
      fqdn: `_dmarc.${domain}`,
      value: `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@${domain}; adkim=r; aspf=r`,
      cloudflareNote: 'Start with p=none for 7 days if auditing unknown senders, then raise to p=quarantine or p=reject.',
    });
  } else if (ctx.dmarcRecords.length > 1) {
    fixes.push({
      id: 'dmarc_dedupe',
      priority: 'critical',
      title: 'Remove duplicate _dmarc TXT records',
      type: 'TXT',
      host: '_dmarc',
      fqdn: `_dmarc.${domain}`,
      value: ctx.dmarcRecords[0],
      cloudflareNote: 'Keep strictly one v=DMARC1 record at _dmarc.',
    });
  } else if (ctx.dmarcTags && (ctx.dmarcTags.p === 'none' || !ctx.dmarcTags.rua)) {
    const nextPolicy = ctx.dmarcTags.p === 'none' ? 'quarantine' : ctx.dmarcTags.p || 'quarantine';
    const nextRua = ctx.dmarcTags.rua || `mailto:dmarc@${domain}`;
    fixes.push({
      id: 'dmarc_harden',
      priority: 'medium',
      title: ctx.dmarcTags.p === 'none' ? 'Upgrade DMARC from p=none to enforcement' : 'Add DMARC aggregate reporting (rua)',
      type: 'TXT',
      host: '_dmarc',
      fqdn: `_dmarc.${domain}`,
      value: `v=DMARC1; p=${nextPolicy}; pct=100; rua=${nextRua}; adkim=r; aspf=r`,
      cloudflareNote: 'Enforcement stops domain spoofing and boosts inbox placement.',
    });
  }

  if (!ctx.hasMtaSts) {
    fixes.push({
      id: 'mta_sts_add',
      priority: 'low',
      title: 'Enable MTA-STS for TLS downgrade protection',
      type: 'TXT',
      host: '_mta-sts',
      fqdn: `_mta-sts.${domain}`,
      value: 'v=STSv1; id=2026122801',
      cloudflareNote: `Also serve policy text at https://mta-sts.${domain}/.well-known/mta-sts.txt`,
    });
  }

  if (!ctx.hasTlsRpt) {
    fixes.push({
      id: 'tls_rpt_add',
      priority: 'low',
      title: 'Add SMTP TLS-RPT reporting record',
      type: 'TXT',
      host: '_smtp._tls',
      fqdn: `_smtp._tls.${domain}`,
      value: `v=TLSRPTv1; rua=mailto:tls-rpt@${domain}`,
      cloudflareNote: 'Receives JSON alerts whenever inbound SMTP TLS fails.',
    });
  }

  if (!ctx.hasCaa) {
    fixes.push({
      id: 'caa_add',
      priority: 'low',
      title: 'Restrict SSL certificate issuance with CAA',
      type: 'CAA',
      host: '@',
      fqdn: domain,
      value: '0 issue "letsencrypt.org"',
      cloudflareNote: 'Add additional CAA records for any other CA your mail/web stack uses (e.g. pki.goog, digicert.com).',
    });
  }

  return fixes;
}

export async function runMailDoctor(rawDomain, options = {}) {
  const domain = normalizeDomain(rawDomain);
  const resolver = options.resolver || createNodeDnsResolver({ timeoutMs: options.timeoutMs ?? 4500 });
  const checkRbl = options.checkRbl !== false;
  const concurrency = options.concurrency ?? 8;

  const customSelectors = (options.selectors || [])
    .map((s) => String(s || '').trim().toLowerCase())
    .filter((s) => SELECTOR_RE.test(s));
  const selectorList = Array.from(new Set([...customSelectors, ...TOP_DKIM_SELECTORS]));

  // Parallel top-level DNS lookups
  const [mxRecords, apexTxt, dmarcTxt, mtaStsTxt, tlsRptTxt, bimiTxt, caaRecords, dkimResults] =
    await Promise.all([
      resolver.resolveMx(domain),
      resolver.resolveTxt(domain),
      resolver.resolveTxt(`_dmarc.${domain}`),
      resolver.resolveTxt(`_mta-sts.${domain}`),
      resolver.resolveTxt(`_smtp._tls.${domain}`),
      resolver.resolveTxt(`default._bimi.${domain}`),
      resolver.resolveCaa(domain),
      mapWithConcurrency(selectorList, concurrency, async (selector) => {
        const host = `${selector}._domainkey.${domain}`;
        const records = await resolver.resolveTxt(host);
        const match = records.find((r) => /\bv=dkim1\b/i.test(r) || /\bp=/.test(r));
        if (!match) return null;
        const tags = parseTagValueList(match);
        const keyType = (tags.k || 'rsa').toLowerCase();
        const pubKey = tags.p ?? '';
        const revoked = pubKey.trim() === '';
        const bits = revoked ? 0 : keyType === 'ed25519' ? 256 : estimateRsaBits(pubKey);
        return { selector, host, keyType, revoked, bits, record: match };
      }),
    ]);

  const foundDkim = dkimResults.filter(Boolean);
  const activeDkim = foundDkim.filter((d) => !d.revoked);

  const isNullMx = mxRecords.length === 1 && mxRecords[0].priority === 0 && !mxRecords[0].exchange;
  const validMx = mxRecords.filter((m) => Boolean(m.exchange));
  const provider = detectMailProvider(validMx);

  // MX Host A/AAAA resolution (top 4 MX hosts)
  const mxHostChecks = await mapWithConcurrency(validMx.slice(0, 4), 4, async (mx) => {
    const [a, aaaa] = await Promise.all([
      resolver.resolve4(mx.exchange),
      resolver.resolve6(mx.exchange),
    ]);
    return { exchange: mx.exchange, priority: mx.priority, a, aaaa };
  });

  // SPF analysis
  const spfRecords = apexTxt.filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
  let spfTree = null;
  if (spfRecords.length >= 1) {
    spfTree = await analyzeSpfTree(domain, spfRecords[0], resolver);
  }

  // Spamhaus ZEN RBL check on unique public IPv4s of primary MX hosts (up to 3)
  const uniqueMxIpv4s = Array.from(
    new Set(mxHostChecks.flatMap((m) => m.a).filter((ip) => isPublicIpv4(ip)))
  ).slice(0, 3);

  let rblProbe = { checked: false, ips: [], listed: [], resolverBlocked: [], clean: [] };
  if (checkRbl && uniqueMxIpv4s.length > 0) {
    rblProbe.checked = true;
    rblProbe.ips = uniqueMxIpv4s;
    const rblRows = await mapWithConcurrency(uniqueMxIpv4s, 3, async (ip) => {
      const q = `${reverseIpv4(ip)}.zen.spamhaus.org`;
      const answers = await resolver.resolve4(q);
      return { ip, query: q, answers };
    });
    for (const row of rblRows) {
      if (!row.answers.length) {
        rblProbe.clean.push(row.ip);
        continue;
      }
      const blockedCodes = row.answers.filter((a) => isSpamhausResolverBlocked(a));
      const realListings = row.answers.filter((a) => !isSpamhausResolverBlocked(a) && a.startsWith('127.0.0.'));
      if (realListings.length > 0) {
        rblProbe.listed.push({
          ip: row.ip,
          codes: realListings,
          labels: realListings.map((c) => SPAMHAUS_CODES[c] || c),
        });
      } else if (blockedCodes.length > 0) {
        rblProbe.resolverBlocked.push({ ip: row.ip, codes: blockedCodes });
      } else {
        rblProbe.clean.push(row.ip);
      }
    }
  }

  // Parse DMARC / MTA-STS / TLS-RPT / BIMI
  const dmarcRecords = dmarcTxt.filter((t) => /^v=dmarc1(?:\s*;|$)/i.test(t.trim()));
  const dmarcTags = dmarcRecords.length === 1 ? parseTagValueList(dmarcRecords[0]) : null;
  const mtaStsRec = mtaStsTxt.find((t) => /^v=stsv1(?:\s*;|$)/i.test(t.trim())) || null;
  const tlsRptRec = tlsRptTxt.find((t) => /^v=tlsrptv1(?:\s*;|$)/i.test(t.trim())) || null;
  const bimiRec = bimiTxt.find((t) => /^v=bimi1(?:\s*;|$)/i.test(t.trim())) || null;

  const checks = [];

  // 1. MX Records (10)
  if (isNullMx) {
    checks.push({
      id: 'mx',
      label: 'MX Records & Provider',
      weight: 10,
      earned: 2,
      status: 'warn',
      summary: 'Null MX (RFC 7505) published — domain explicitly rejects inbound email',
      details: { provider: 'Null MX', records: mxRecords },
    });
  } else if (validMx.length === 0) {
    checks.push({
      id: 'mx',
      label: 'MX Records & Provider',
      weight: 10,
      earned: 0,
      status: 'fail',
      summary: 'No MX records found — domain cannot reliably receive email or bounces',
      details: { provider: 'None', records: [] },
    });
  } else {
    checks.push({
      id: 'mx',
      label: 'MX Records & Provider',
      weight: 10,
      earned: 10,
      status: 'pass',
      summary: `${validMx.length} MX record(s) active (${provider.name}: ${validMx[0].exchange})`,
      details: { provider: provider.name, records: validMx },
    });
  }

  // 2. MX Host Resolution Hygiene (6)
  if (validMx.length === 0) {
    checks.push({
      id: 'mx_hygiene',
      label: 'MX Host IP Resolution',
      weight: 6,
      earned: 0,
      status: 'fail',
      summary: 'Skipped — no MX hosts to resolve',
      details: { hosts: [] },
    });
  } else {
    const unresolved = mxHostChecks.filter((h) => h.a.length === 0 && h.aaaa.length === 0);
    const nonPublicV4 = mxHostChecks.flatMap((h) => h.a.filter((ip) => !isPublicIpv4(ip)));
    const fakeIps = nonPublicV4.filter((ip) => isFakeIpBenchmarkRange(ip));
    const nonPublicV6 = mxHostChecks.flatMap((h) => h.aaaa.filter((ip) => !isPublicIpv6(ip)));
    const privateIps = [...nonPublicV4.filter((ip) => !isFakeIpBenchmarkRange(ip)), ...nonPublicV6];
    if (unresolved.length > 0 || privateIps.length > 0) {
      checks.push({
        id: 'mx_hygiene',
        label: 'MX Host IP Resolution',
        weight: 6,
        earned: 2,
        status: 'fail',
        summary:
          privateIps.length > 0
            ? `MX host points to non-public IP (${privateIps.join(', ')})`
            : `${unresolved.length} MX host(s) failed A/AAAA resolution (${unresolved.map((u) => u.exchange).join(', ')})`,
        details: { hosts: mxHostChecks, unresolved: unresolved.map((u) => u.exchange), privateIps },
      });
    } else if (fakeIps.length > 0) {
      checks.push({
        id: 'mx_hygiene',
        label: 'MX Host IP Resolution',
        weight: 6,
        earned: 6,
        status: 'info',
        summary: `Local resolver returned virtual Fake-IPs (${fakeIps.slice(0, 2).join(', ')}) — pass --doh to inspect raw public MX IPs`,
        details: { hosts: mxHostChecks, fakeIps },
      });
    } else {
      const totalIps = mxHostChecks.reduce((sum, h) => sum + h.a.length + h.aaaa.length, 0);
      checks.push({
        id: 'mx_hygiene',
        label: 'MX Host IP Resolution',
        weight: 6,
        earned: 6,
        status: 'pass',
        summary: `All ${mxHostChecks.length} checked MX host(s) resolve to public IPs (${totalIps} A/AAAA records)`,
        details: { hosts: mxHostChecks },
      });
    }
  }

  // 3. SPF Record Presence & Uniqueness (10)
  if (spfRecords.length === 0) {
    checks.push({
      id: 'spf_record',
      label: 'SPF Record Uniqueness',
      weight: 10,
      earned: 0,
      status: 'fail',
      summary: 'Missing SPF TXT record — receiving servers cannot verify authorized sender IPs',
      details: { count: 0, records: [] },
    });
  } else if (spfRecords.length > 1) {
    checks.push({
      id: 'spf_record',
      label: 'SPF Record Uniqueness',
      weight: 10,
      earned: 0,
      status: 'fail',
      summary: `RFC 7208 PermError: ${spfRecords.length} SPF records found (strictly 1 allowed)`,
      details: { count: spfRecords.length, records: spfRecords },
    });
  } else {
    checks.push({
      id: 'spf_record',
      label: 'SPF Record Uniqueness',
      weight: 10,
      earned: 10,
      status: 'pass',
      summary: 'Single valid v=spf1 TXT record published',
      details: { count: 1, records: spfRecords },
    });
  }

  // 4. SPF Recursive Lookup Budget (<= 10 RFC 7208) (14)
  if (!spfTree) {
    checks.push({
      id: 'spf_lookups',
      label: 'SPF Recursive Lookups (<=10)',
      weight: 14,
      earned: 0,
      status: 'fail',
      summary: 'Cannot evaluate lookup budget without an SPF record',
      details: { lookups: 0, limit: 10 },
    });
  } else if (spfTree.cycles.length > 0) {
    checks.push({
      id: 'spf_lookups',
      label: 'SPF Recursive Lookups (<=10)',
      weight: 14,
      earned: 0,
      status: 'fail',
      summary: `Circular SPF include loop detected (${spfTree.cycles[0]}) — causes PermError`,
      details: spfTree,
    });
  } else if (spfTree.lookups > 10) {
    checks.push({
      id: 'spf_lookups',
      label: 'SPF Recursive Lookups (<=10)',
      weight: 14,
      earned: 0,
      status: 'fail',
      summary: `${spfTree.lookups}/10 DNS lookups — exceeds RFC 7208 limit (causes SPF PermError!)`,
      details: spfTree,
    });
  } else if (spfTree.deprecatedPtr.length > 0 || spfTree.lookups >= 9 || spfTree.voidLookups > 2) {
    const reasons = [];
    if (spfTree.lookups >= 9) reasons.push(`near 10-lookup cliff (${spfTree.lookups}/10)`);
    if (spfTree.deprecatedPtr.length > 0) reasons.push('uses deprecated ptr mechanism');
    if (spfTree.voidLookups > 2) reasons.push(`${spfTree.voidLookups} void lookups (>2)`);
    checks.push({
      id: 'spf_lookups',
      label: 'SPF Recursive Lookups (<=10)',
      weight: 14,
      earned: 10,
      status: 'warn',
      summary: `${spfTree.lookups}/10 lookups (${reasons.join('; ')})`,
      details: spfTree,
    });
  } else {
    checks.push({
      id: 'spf_lookups',
      label: 'SPF Recursive Lookups (<=10)',
      weight: 14,
      earned: 14,
      status: 'pass',
      summary: `${spfTree.lookups}/10 recursive DNS lookups — safely within RFC 7208 budget`,
      details: spfTree,
    });
  }

  // 5. SPF Enforcement Policy (8)
  if (!spfTree) {
    checks.push({
      id: 'spf_policy',
      label: 'SPF Enforcement Policy',
      weight: 8,
      earned: 0,
      status: 'fail',
      summary: 'No SPF policy present',
      details: { qualifier: null },
    });
  } else if (spfTree.terminalQualifier === '+') {
    checks.push({
      id: 'spf_policy',
      label: 'SPF Enforcement Policy',
      weight: 8,
      earned: 0,
      status: 'fail',
      summary: 'Critical: "+all" permits any IP worldwide to spoof your domain',
      details: { qualifier: '+all' },
    });
  } else if (spfTree.terminalQualifier === '-' || spfTree.terminalQualifier === '~') {
    const label = spfTree.terminalQualifier === '-' ? '-all (HardFail)' : '~all (SoftFail)';
    checks.push({
      id: 'spf_policy',
      label: 'SPF Enforcement Policy',
      weight: 8,
      earned: 8,
      status: 'pass',
      summary: `Strict enforcement set: ${label}`,
      details: { qualifier: `${spfTree.terminalQualifier}all` },
    });
  } else {
    checks.push({
      id: 'spf_policy',
      label: 'SPF Enforcement Policy',
      weight: 8,
      earned: 4,
      status: 'warn',
      summary: spfTree.terminalQualifier === '?'
        ? 'Neutral policy (?all) offers no spoofing protection — switch to ~all or -all'
        : 'Missing explicit terminal "all" mechanism — recommend ending with ~all or -all',
      details: { qualifier: spfTree.terminalQualifier ? `${spfTree.terminalQualifier}all` : 'none' },
    });
  }

  // 6. DKIM Key Discovery (14)
  if (activeDkim.length > 0) {
    const weakKeys = activeDkim.filter((k) => k.keyType === 'rsa' && k.bits < 1024);
    if (weakKeys.length === activeDkim.length) {
      checks.push({
        id: 'dkim',
        label: `DKIM Keys (Top-${selectorList.length} Probe)`,
        weight: 14,
        earned: 8,
        status: 'warn',
        summary: `Active DKIM found (${activeDkim.map((d) => d.selector).join(', ')}) but key size <1024-bit — rotate to 2048-bit`,
        details: { probed: selectorList.length, found: foundDkim },
      });
    } else {
      const summaryItems = activeDkim.map((d) => `${d.selector} (${d.keyType.toUpperCase()} ~${d.bits}b)`);
      checks.push({
        id: 'dkim',
        label: `DKIM Keys (Top-${selectorList.length} Probe)`,
        weight: 14,
        earned: 14,
        status: 'pass',
        summary: `Found ${activeDkim.length} active DKIM selector(s): ${summaryItems.slice(0, 4).join(', ')}`,
        details: { probed: selectorList.length, found: foundDkim },
      });
    }
  } else if (foundDkim.length > 0) {
    checks.push({
      id: 'dkim',
      label: `DKIM Keys (Top-${selectorList.length} Probe)`,
      weight: 14,
      earned: 4,
      status: 'warn',
      summary: `Only revoked DKIM key(s) found (empty p= on ${foundDkim.map((d) => d.selector).join(', ')})`,
      details: { probed: selectorList.length, found: foundDkim },
    });
  } else {
    checks.push({
      id: 'dkim',
      label: `DKIM Keys (Top-${selectorList.length} Probe)`,
      weight: 14,
      earned: 0,
      status: 'fail',
      summary: `No active DKIM found across ${selectorList.length} common selectors (pass --selector if using a custom name)`,
      details: { probed: selectorList.length, found: [] },
    });
  }

  // 7. DMARC Policy & Reporting (16)
  if (dmarcRecords.length === 0) {
    checks.push({
      id: 'dmarc',
      label: 'DMARC Policy & Reporting',
      weight: 16,
      earned: 0,
      status: 'fail',
      summary: 'No _dmarc TXT record found — required for Google & Yahoo inbox placement',
      details: { records: [], tags: null },
    });
  } else if (dmarcRecords.length > 1) {
    checks.push({
      id: 'dmarc',
      label: 'DMARC Policy & Reporting',
      weight: 16,
      earned: 0,
      status: 'fail',
      summary: `${dmarcRecords.length} DMARC records found — receivers discard duplicate DMARC policies`,
      details: { records: dmarcRecords, tags: null },
    });
  } else {
    const p = (dmarcTags?.p || '').toLowerCase();
    const rua = dmarcTags?.rua || '';
    const rawPct = dmarcTags?.pct;
    const pctValid = rawPct === undefined || (/^\d+$/.test(rawPct) && Number(rawPct) >= 0 && Number(rawPct) <= 100);
    const pct = rawPct === undefined ? 100 : (pctValid ? Number(rawPct) : null);

    if (p !== 'reject' && p !== 'quarantine' && p !== 'none') {
      checks.push({
        id: 'dmarc',
        label: 'DMARC Policy & Reporting',
        weight: 16,
        earned: 2,
        status: 'fail',
        summary: `Invalid or missing DMARC p= policy ("${p || 'empty'}")`,
        details: { records: dmarcRecords, tags: dmarcTags },
      });
    } else if (!pctValid) {
      checks.push({
        id: 'dmarc',
        label: 'DMARC Policy & Reporting',
        weight: 16,
        earned: 8,
        status: 'warn',
        summary: `Invalid DMARC pct="${rawPct}" (RFC 7489 requires integer 0–100) — fix pct=100 for reliable enforcement`,
        details: { records: dmarcRecords, tags: dmarcTags },
      });
    } else if ((p === 'reject' || p === 'quarantine') && pct === 0) {
      checks.push({
        id: 'dmarc',
        label: 'DMARC Policy & Reporting',
        weight: 16,
        earned: rua ? 10 : 7,
        status: 'warn',
        summary: `DMARC p=${p} with pct=0 applies enforcement to 0% of mail (effectively monitor-only) — raise pct=100`,
        details: { records: dmarcRecords, tags: dmarcTags },
      });
    } else if ((p === 'reject' || p === 'quarantine') && pct === 100 && rua) {
      checks.push({
        id: 'dmarc',
        label: 'DMARC Policy & Reporting',
        weight: 16,
        earned: 16,
        status: 'pass',
        summary: `Enforcing p=${p} (pct=100%) with aggregate reporting (rua configured)`,
        details: { records: dmarcRecords, tags: dmarcTags },
      });
    } else if (p === 'reject' || p === 'quarantine') {
      checks.push({
        id: 'dmarc',
        label: 'DMARC Policy & Reporting',
        weight: 16,
        earned: 13,
        status: 'warn',
        summary: `Partial enforcement p=${p}${pct < 100 ? ` (pct=${pct}%)` : ''}${!rua ? ', missing rua= reporting address' : ''}`,
        details: { records: dmarcRecords, tags: dmarcTags },
      });
    } else {
      checks.push({
        id: 'dmarc',
        label: 'DMARC Policy & Reporting',
        weight: 16,
        earned: rua ? 10 : 7,
        status: 'warn',
        summary: rua
          ? 'DMARC is in monitor-only mode (p=none, rua active) — upgrade to quarantine/reject'
          : 'DMARC is p=none without rua= reporting — zero protection and zero visibility',
        details: { records: dmarcRecords, tags: dmarcTags },
      });
    }
  }

  // 8. MTA-STS (4)
  if (mtaStsRec) {
    const tags = parseTagValueList(mtaStsRec);
    checks.push({
      id: 'mta_sts',
      label: 'MTA-STS Transport Security',
      weight: 4,
      earned: tags.id ? 4 : 2,
      status: tags.id ? 'pass' : 'warn',
      summary: tags.id
        ? `MTA-STS enabled (id=${tags.id})`
        : 'MTA-STS record missing required id= tag',
      details: { record: mtaStsRec, tags },
    });
  } else {
    checks.push({
      id: 'mta_sts',
      label: 'MTA-STS Transport Security',
      weight: 4,
      earned: 1,
      status: 'warn',
      summary: 'Not configured (_mta-sts missing) — optional hardening against SMTP TLS downgrade',
      details: { record: null },
    });
  }

  // 9. SMTP TLS-RPT (3)
  if (tlsRptRec) {
    const tags = parseTagValueList(tlsRptRec);
    checks.push({
      id: 'tls_rpt',
      label: 'SMTP TLS-RPT Reporting',
      weight: 3,
      earned: tags.rua ? 3 : 1,
      status: tags.rua ? 'pass' : 'warn',
      summary: tags.rua
        ? `TLS-RPT active (${tags.rua})`
        : 'TLS-RPT record missing rua= destination',
      details: { record: tlsRptRec, tags },
    });
  } else {
    checks.push({
      id: 'tls_rpt',
      label: 'SMTP TLS-RPT Reporting',
      weight: 3,
      earned: 1,
      status: 'warn',
      summary: 'Not configured (_smtp._tls missing) — optional TLS failure diagnostics',
      details: { record: null },
    });
  }

  // 10. BIMI (3)
  if (bimiRec) {
    const tags = parseTagValueList(bimiRec);
    checks.push({
      id: 'bimi',
      label: 'BIMI Brand Indicator',
      weight: 3,
      earned: tags.l ? 3 : 2,
      status: tags.l ? 'pass' : 'info',
      summary: tags.l
        ? `BIMI SVG logo published${tags.a ? ' with VMC/CMC certificate' : ' (no VMC a= tag)'}`
        : 'BIMI record present with empty logo URL (l=)',
      details: { record: bimiRec, tags },
    });
  } else {
    checks.push({
      id: 'bimi',
      label: 'BIMI Brand Indicator',
      weight: 3,
      earned: 2,
      status: 'info',
      summary: 'Not configured (optional — displays verified brand logo in Gmail/Apple Mail)',
      details: { record: null },
    });
  }

  // 11. CAA (4)
  if (caaRecords.length > 0) {
    checks.push({
      id: 'caa',
      label: 'CAA Certificate Policy',
      weight: 4,
      earned: 4,
      status: 'pass',
      summary: `${caaRecords.length} CAA record(s) restrict unauthorized TLS certificate issuance`,
      details: { records: caaRecords },
    });
  } else {
    checks.push({
      id: 'caa',
      label: 'CAA Certificate Policy',
      weight: 4,
      earned: 2,
      status: 'info',
      summary: 'No CAA records found (optional defense-in-depth for domain TLS certificates)',
      details: { records: [] },
    });
  }

  // 12. Spamhaus ZEN RBL Reputation (8) — STRICT 127.255.255.* public-resolver immunity
  if (!checkRbl) {
    checks.push({
      id: 'rbl',
      label: 'Spamhaus ZEN RBL (Resolver-Safe)',
      weight: 8,
      earned: 8,
      status: 'skipped',
      summary: 'Skipped via --no-rbl flag (0 penalty)',
      details: rblProbe,
    });
  } else if (uniqueMxIpv4s.length === 0) {
    checks.push({
      id: 'rbl',
      label: 'Spamhaus ZEN RBL (Resolver-Safe)',
      weight: 8,
      earned: 8,
      status: 'skipped',
      summary: 'No public IPv4 MX addresses to query against Spamhaus ZEN',
      details: rblProbe,
    });
  } else if (rblProbe.listed.length > 0) {
    const first = rblProbe.listed[0];
    checks.push({
      id: 'rbl',
      label: 'Spamhaus ZEN RBL (Resolver-Safe)',
      weight: 8,
      earned: 0,
      status: 'fail',
      summary: `MX IP ${first.ip} listed on Spamhaus ZEN (${first.labels.join(', ')})`,
      details: rblProbe,
    });
  } else if (rblProbe.resolverBlocked.length > 0) {
    checks.push({
      id: 'rbl',
      label: 'Spamhaus ZEN RBL (Resolver-Safe)',
      weight: 8,
      earned: 8,
      status: 'skipped',
      summary: `Public DNS resolver blocked by Spamhaus (${rblProbe.resolverBlocked[0].codes[0]}) — NOT a blacklist listing (0 penalty)`,
      details: { ...rblProbe, skippedReason: 'resolver_blocked' },
    });
  } else {
    checks.push({
      id: 'rbl',
      label: 'Spamhaus ZEN RBL (Resolver-Safe)',
      weight: 8,
      earned: 8,
      status: 'pass',
      summary: `Clean — ${rblProbe.clean.length} MX IPv4 address(es) not listed on Spamhaus ZEN`,
      details: rblProbe,
    });
  }

  const score = Math.max(0, Math.min(100, checks.reduce((sum, c) => sum + c.earned, 0)));
  const grade = letterGrade(score);
  const counts = {
    pass: checks.filter((c) => c.status === 'pass').length,
    warn: checks.filter((c) => c.status === 'warn').length,
    fail: checks.filter((c) => c.status === 'fail').length,
    info: checks.filter((c) => c.status === 'info').length,
    skipped: checks.filter((c) => c.status === 'skipped').length,
  };

  const dnsFixes = buildDnsFixes(domain, {
    provider,
    spfRecords,
    spfTree,
    activeDkimCount: activeDkim.length,
    dmarcRecords,
    dmarcTags,
    hasMtaSts: Boolean(mtaStsRec),
    hasTlsRpt: Boolean(tlsRptRec),
    hasCaa: caaRecords.length > 0,
  });

  return {
    domain,
    checkedAt: new Date().toISOString(),
    provider: provider.name,
    score,
    grade,
    counts,
    checks,
    dnsFixes,
    selectorsProbed: selectorList.length,
    activeDkimSelectors: activeDkim.map((d) => d.selector),
  };
}
