/**
 * mail-doctor browser-local 12-point Email Deliverability & DNS Health Checker.
 * Queries public DNS-over-HTTPS (Cloudflare primary, Google fallback) with credentials omitted,
 * plus 3 built-in offline demo presets. Zero raw HTML injection (100% DOM API).
 */

(function () {
  'use strict';

  const TOP_DKIM_SELECTORS = [
    'default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'k3',
    's1', 's2', 'mail', 'dkim', 'brevo1', 'brevo2', 'resend', 'pm',
    'mailgun', 'mg', 'mandrill', 'postmark', 'zoho', 'protonmail',
    'protonmail2', 'protonmail3', 'cf2024-1', 'smtp',
  ];

  const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/i;
  const BLOCKED_DOMAINS = new Set(['localhost', 'localdomain', 'local', 'internal', 'example', 'home.arpa']);

  const SPAMHAUS_CODES = {
    '127.0.0.2': 'SBL (Spamhaus Block List)',
    '127.0.0.3': 'CSS (Spamhaus Snowshoe)',
    '127.0.0.4': 'XBL (Exploits Block List)',
    '127.0.0.9': 'DROP/EDROP (Hijacked/Botnet)',
    '127.0.0.10': 'PBL (ISP Policy Block List)',
    '127.0.0.11': 'PBL (Spamhaus Policy Block List)',
  };

  const PROVIDER_PATTERNS = [
    { name: 'Google Workspace', re: /(?:^|\.)(?:google\.com|googlemail\.com|smtp\.google\.com)$/, spf: 'include:_spf.google.com' },
    { name: 'Microsoft 365', re: /(?:^|\.)mail\.protection\.outlook\.com$/, spf: 'include:spf.protection.outlook.com' },
    { name: 'Cloudflare Email Routing', re: /(?:^|\.)mx\.cloudflare\.net$/, spf: 'include:_spf.mx.cloudflare.net' },
    { name: 'Cloudflare Email Security', re: /(?:^|\.)cf-emailsecurity\.net$/, spf: 'include:_spf.mx.cloudflare.net' },
    { name: 'Proton Mail', re: /(?:^|\.)protonmail\.ch$/, spf: 'include:_spf.protonmail.ch' },
    { name: 'Fastmail', re: /(?:^|\.)messagingengine\.com$/, spf: 'include:spf.messagingengine.com' },
    { name: 'Zoho Mail', re: /(?:^|\.)zoho(?:\.eu|\.in|\.com\.au|\.com)$/, spf: 'include:zoho.com' },
    { name: 'Amazon SES', re: /(?:^|\.)inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/, spf: 'include:amazonses.com' },
    { name: 'Mailgun', re: /(?:^|\.)mailgun\.org$/, spf: 'include:mailgun.org' },
    { name: 'Brevo', re: /(?:^|\.)(?:sendinblue|brevo)\.com$/, spf: 'include:spf.brevo.com' },
    { name: 'iCloud Custom Domain', re: /(?:^|\.)mail\.icloud\.com$/, spf: 'include:icloud.com' },
  ];

  // Offline demo DNS zone fixtures (zero network calls)
  const DEMO_ZONES = {
    healthy: {
      domain: 'clean-saas.example',
      label: 'Offline Demo Preset (Healthy A+)',
      mx: {
        'clean-saas.example': [
          { priority: 1, exchange: 'aspmx.l.google.com' },
          { priority: 5, exchange: 'alt1.aspmx.l.google.com' },
        ],
      },
      a: {
        'aspmx.l.google.com': ['142.250.27.26'],
        'alt1.aspmx.l.google.com': ['142.250.153.26'],
      },
      aaaa: {
        'aspmx.l.google.com': ['2607:f8b0:4023:c03::1a'],
      },
      txt: {
        'clean-saas.example': ['v=spf1 include:_spf.google.com include:spf.brevo.com -all'],
        '_spf.google.com': ['v=spf1 include:_netblocks.google.com include:_netblocks2.google.com ~all'],
        '_netblocks.google.com': ['v=spf1 ip4:35.190.247.0/24 ~all'],
        '_netblocks2.google.com': ['v=spf1 ip6:2001:4860:4000::/36 ~all'],
        'spf.brevo.com': ['v=spf1 ip4:185.107.232.0/24 ~all'],
        'google._domainkey.clean-saas.example': ['v=DKIM1; k=rsa; p=' + 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA'.repeat(9)],
        '_dmarc.clean-saas.example': ['v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@clean-saas.example; adkim=s; aspf=s'],
        '_mta-sts.clean-saas.example': ['v=STSv1; id=2026122801'],
        '_smtp._tls.clean-saas.example': ['v=TLSRPTv1; rua=mailto:tls-rpt@clean-saas.example'],
        'default._bimi.clean-saas.example': ['v=BIMI1; l=https://clean-saas.example/brand.svg; a=https://clean-saas.example/vmc.pem'],
      },
      caa: {
        'clean-saas.example': ['0 issue "letsencrypt.org"', '0 issue "pki.goog"'],
      },
    },
    broken: {
      domain: 'broken-outreach.example',
      label: 'Offline Demo Preset (SPF >10 + Missing DMARC + Resolver Blocked)',
      mx: {
        'broken-outreach.example': [
          { priority: 10, exchange: 'mail.protection.outlook.com' },
        ],
      },
      a: {
        'mail.protection.outlook.com': ['52.101.68.12'],
        '12.68.101.52.zen.spamhaus.org': ['127.255.255.254'],
      },
      aaaa: {},
      txt: {
        'broken-outreach.example': [
          'v=spf1 include:spf.protection.outlook.com include:spf.a.example include:spf.b.example include:spf.c.example include:spf.d.example include:spf.e.example ~all',
        ],
        'spf.protection.outlook.com': ['v=spf1 include:spfa.outlook.example include:spfb.outlook.example -all'],
        'spfa.outlook.example': ['v=spf1 ip4:40.92.0.0/15 -all'],
        'spfb.outlook.example': ['v=spf1 ip4:52.100.0.0/14 -all'],
        'spf.a.example': ['v=spf1 include:sub1.a.example include:sub2.a.example -all'],
        'sub1.a.example': ['v=spf1 ip4:198.51.100.1 -all'],
        'sub2.a.example': ['v=spf1 ip4:198.51.100.2 -all'],
        'spf.b.example': ['v=spf1 mx a -all'],
        'spf.c.example': ['v=spf1 ip4:203.0.113.10 -all'],
        'spf.d.example': ['v=spf1 ip4:203.0.113.11 -all'],
        'spf.e.example': ['v=spf1 ip4:203.0.113.12 -all'],
        'selector1._domainkey.broken-outreach.example': ['v=DKIM1; k=rsa; p='],
      },
      caa: {},
    },
    listed: {
      domain: 'compromised-relay.example',
      label: 'Offline Demo Preset (Spamhaus SBL Listed + +all Critical)',
      mx: {
        'compromised-relay.example': [
          { priority: 10, exchange: 'mx1.compromised-relay.example' },
        ],
      },
      a: {
        'mx1.compromised-relay.example': ['198.51.100.44'],
        '44.100.51.198.zen.spamhaus.org': ['127.0.0.2'],
      },
      aaaa: {},
      txt: {
        'compromised-relay.example': [
          'v=spf1 ip4:198.51.100.44 +all',
          'v=spf1 include:spf.brevo.com ~all',
        ],
        '_dmarc.compromised-relay.example': ['v=DMARC1; p=none'],
      },
      caa: {},
    },
  };

  function normalizeDomainInput(raw) {
    if (typeof raw !== 'string' || !raw.trim()) {
      throw new Error('Please enter a domain name (e.g. stripe.com)');
    }
    let s = raw.trim().toLowerCase();
    if (s.includes('@') && !s.includes('://')) {
      const parts = s.split('@');
      if (parts.length !== 2 || !parts[1]) throw new Error('Invalid email address format');
      s = parts[1];
    }
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
      try {
        s = new URL(s).hostname.toLowerCase();
      } catch {
        throw new Error('Malformed URL input');
      }
    }
    s = s.split('/')[0].split(':')[0].replace(/\.+$/, '');
    if (!s || s.length > 253) throw new Error('Invalid domain length');
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) || s.includes(':')) {
      throw new Error('IP addresses are not valid email domains');
    }
    if (
      BLOCKED_DOMAINS.has(s) ||
      s.endsWith('.localhost') ||
      s.endsWith('.local') ||
      s.endsWith('.localdomain') ||
      s.endsWith('.internal') ||
      s.endsWith('.home.arpa')
    ) {
      throw new Error('Local/internal hostnames cannot be audited publicly');
    }
    const labels = s.split('.');
    if (labels.length < 2) throw new Error('Domain must include a valid TLD (e.g. example.com)');
    for (const lb of labels) {
      if (!LABEL_RE.test(lb)) throw new Error(`Invalid DNS label "${lb}"`);
    }
    const tld = labels[labels.length - 1];
    if (/^\d+$/.test(tld) || tld.length < 2) throw new Error(`Invalid TLD "${tld}"`);
    return s;
  }

  function isPublicIpv4(ip) {
    const parts = String(ip || '').split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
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

  function isPublicIpv6(rawIp) {
    const ip = String(rawIp || '').trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
    if (!ip || !ip.includes(':')) return false;
    let norm = ip;
    const lastColon = ip.lastIndexOf(':');
    if (lastColon !== -1 && ip.includes('.')) {
      const v4 = ip.slice(lastColon + 1).split('.').map(Number);
      if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
      norm = `${ip.slice(0, lastColon)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
    }
    const halves = norm.split('::');
    if (halves.length > 2) return false;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return false;
    const groups = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
    if (groups.some((x) => !/^[0-9a-f]{1,4}$/.test(x))) return false;
    const g = groups.map((x) => parseInt(x, 16));
    const zero5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
    if (zero5 && g[5] === 0 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) return false;
    if (zero5 && g[5] === 0xffff) {
      return isPublicIpv4(`${(g[6] >> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >> 8) & 0xff}.${g[7] & 0xff}`);
    }
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return false;
    if ((g[0] & 0xfe00) === 0xfc00) return false;
    if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return false;
    if ((g[0] & 0xff00) === 0xff00) return false;
    return true;
  }

  function unquoteTxt(raw) {
    const s = String(raw || '').trim();
    if (s.startsWith('"') && s.endsWith('"')) {
      const chunks = [];
      const re = /"((?:\\.|[^"\\])*)"/g;
      let m;
      while ((m = re.exec(s)) !== null) {
        chunks.push(m[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\'));
      }
      if (chunks.length) return chunks.join('');
    }
    return s;
  }

  function parseTagValueList(record) {
    const tags = Object.create(null);
    for (const seg of String(record || '').split(';')) {
      const trimmed = seg.trim();
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const k = trimmed.slice(0, eq).trim().toLowerCase();
      const v = trimmed.slice(eq + 1).trim();
      if (k && k !== '__proto__' && k !== 'constructor' && k !== 'prototype') tags[k] = v;
    }
    return tags;
  }

  function estimateRsaBits(base64Key) {
    const clean = String(base64Key || '').replace(/\s+/g, '');
    if (!clean) return 0;
    const bytes = Math.floor((clean.length * 3) / 4);
    if (bytes >= 500) return 4096;
    if (bytes >= 250) return 2048;
    if (bytes >= 120) return 1024;
    return 512;
  }

  function detectProvider(mxRecords) {
    for (const m of mxRecords) {
      const host = (m.exchange || '').toLowerCase().replace(/\.$/, '');
      for (const p of PROVIDER_PATTERNS) {
        if (p.re.test(host)) return p;
      }
    }
    return { name: 'Custom / Self-hosted', spf: 'include:your-esp.example' };
  }

  async function mapWithConcurrency(items, limit, fn) {
    const out = new Array(items.length);
    let idx = 0;
    async function worker() {
      while (idx < items.length) {
        const cur = idx++;
        out[cur] = await fn(items[cur], cur);
      }
    }
    const workers = [];
    for (let i = 0; i < Math.min(limit, items.length); i++) workers.push(worker());
    await Promise.all(workers);
    return out;
  }

  function createDohResolver() {
    const cache = new Map();
    let cfFailed = false;

    async function queryDoh(name, type) {
      const key = `${type}:${name}`;
      if (cache.has(key)) return cache.get(key);

      const cfUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
      const googleUrl = `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
      const endpoints = cfFailed ? [googleUrl, cfUrl] : [cfUrl, googleUrl];

      let answers = [];
      for (const url of endpoints) {
        try {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), 5000);
          const res = await fetch(url, {
            method: 'GET',
            headers: { Accept: 'application/dns-json' },
            credentials: 'omit',
            signal: ctrl.signal,
          });
          clearTimeout(timer);
          if (!res.ok) {
            if (url === cfUrl) cfFailed = true;
            continue;
          }
          const json = await res.json();
          if (Array.isArray(json.Answer)) {
            answers = json.Answer;
          } else {
            answers = [];
          }
          break;
        } catch {
          if (url === cfUrl) cfFailed = true;
        }
      }

      cache.set(key, answers);
      return answers;
    }

    return {
      sourceLabel: 'Live Browser DoH (Cloudflare / Google fallback)',
      async resolveTxt(host) {
        const ans = await queryDoh(host, 'TXT');
        return ans.filter((r) => r.type === 16).map((r) => unquoteTxt(r.data));
      },
      async resolveMx(host) {
        const ans = await queryDoh(host, 'MX');
        return ans
          .filter((r) => r.type === 15)
          .map((r) => {
            const parts = String(r.data || '').trim().split(/\s+/);
            return {
              priority: Number(parts[0] || 0),
              exchange: String(parts[1] || '').toLowerCase().replace(/\.$/, ''),
            };
          })
          .sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange));
      },
      async resolve4(host) {
        const ans = await queryDoh(host, 'A');
        return ans.filter((r) => r.type === 1).map((r) => String(r.data || '').trim());
      },
      async resolve6(host) {
        const ans = await queryDoh(host, 'AAAA');
        return ans.filter((r) => r.type === 28).map((r) => String(r.data || '').trim());
      },
      async resolveCaa(host) {
        const ans = await queryDoh(host, 'CAA');
        return ans.filter((r) => r.type === 257).map((r) => String(r.data || '').trim());
      },
    };
  }

  function createFixtureResolver(zone) {
    return {
      sourceLabel: zone.label,
      async resolveTxt(host) { return zone.txt[host.toLowerCase()] || []; },
      async resolveMx(host) { return (zone.mx[host.toLowerCase()] || []).slice(); },
      async resolve4(host) { return zone.a[host.toLowerCase()] || []; },
      async resolve6(host) { return zone.aaaa[host.toLowerCase()] || []; },
      async resolveCaa(host) { return zone.caa[host.toLowerCase()] || []; },
    };
  }

  async function analyzeSpfTree(rootDomain, rootSpf, resolver) {
    let lookups = 0;
    let voidLookups = 0;
    let queries = 0;
    const cycles = [];
    const deprecatedPtr = [];
    const breakdown = [];
    const terminalQualifiers = [];

    async function walk(domain, record, depth, stack, isRedirectChain) {
      if (depth > 10) return;
      const tokens = record.trim().split(/\s+/).slice(1);
      let redirectTarget = null;
      let sawAll = false;

      for (const raw of tokens) {
        if (!raw) continue;
        if (/^redirect=/i.test(raw)) {
          redirectTarget = raw.slice('redirect='.length).trim().toLowerCase().replace(/\.$/, '');
          continue;
        }
        if (/^exp=/i.test(raw)) continue;

        let qual = '+';
        let body = raw;
        if (/^[+\-~?]/.test(body)) {
          qual = body[0];
          body = body.slice(1);
        }
        const lower = body.toLowerCase();
        if (lower === 'all') {
          sawAll = true;
          if (isRedirectChain) terminalQualifiers.push(qual);
          continue;
        }
        if (lower.startsWith('ip4:') || lower.startsWith('ip6:')) continue;

        if (lower.startsWith('include:')) {
          const target = lower.slice('include:'.length).replace(/\.$/, '');
          lookups += 1;
          breakdown.push({ depth, domain, mechanism: `include:${target}` });
          if (!target || target.includes('%')) continue;
          if (stack.includes(target)) {
            cycles.push(`${domain} -> ${target}`);
            continue;
          }
          if (queries >= 40) continue;
          queries += 1;
          const txts = await resolver.resolveTxt(target);
          const child = txts.filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
          if (!child.length) {
            voidLookups += 1;
          } else {
            await walk(target, child[0], depth + 1, [...stack, target], false);
          }
          continue;
        }

        if (lower === 'a' || lower.startsWith('a:') || lower.startsWith('a/')) {
          lookups += 1;
          breakdown.push({ depth, domain, mechanism: body });
        } else if (lower === 'mx' || lower.startsWith('mx:') || lower.startsWith('mx/')) {
          lookups += 1;
          breakdown.push({ depth, domain, mechanism: body });
        } else if (lower.startsWith('exists:')) {
          lookups += 1;
          breakdown.push({ depth, domain, mechanism: body });
        } else if (lower === 'ptr' || lower.startsWith('ptr:')) {
          lookups += 1;
          deprecatedPtr.push(`${domain}: ${body}`);
          breakdown.push({ depth, domain, mechanism: body });
        }
      }

      if (!sawAll && redirectTarget) {
        lookups += 1;
        breakdown.push({ depth, domain, mechanism: `redirect=${redirectTarget}` });
        if (!redirectTarget.includes('%')) {
          if (stack.includes(redirectTarget)) {
            cycles.push(`${domain} -> ${redirectTarget}`);
          } else if (queries < 40) {
            queries += 1;
            const txts = await resolver.resolveTxt(redirectTarget);
            const child = txts.filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
            if (!child.length) {
              voidLookups += 1;
            } else {
              await walk(redirectTarget, child[0], depth + 1, [...stack, redirectTarget], isRedirectChain);
            }
          }
        }
      }
    }

    await walk(rootDomain, rootSpf, 0, [rootDomain], true);
    return {
      lookups,
      voidLookups,
      cycles,
      deprecatedPtr,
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

  async function runBrowserAudit(domain, options) {
    const resolver = options.resolver;
    const customSelectors = (options.selectors || [])
      .map((s) => s.trim().toLowerCase())
      .filter((s) => SELECTOR_RE.test(s));
    const selectorList = Array.from(new Set([...customSelectors, ...TOP_DKIM_SELECTORS]));

    const [mxRecords, apexTxt, dmarcTxt, mtaStsTxt, tlsRptTxt, bimiTxt, caaRecords, dkimHits] =
      await Promise.all([
        resolver.resolveMx(domain),
        resolver.resolveTxt(domain),
        resolver.resolveTxt(`_dmarc.${domain}`),
        resolver.resolveTxt(`_mta-sts.${domain}`),
        resolver.resolveTxt(`_smtp._tls.${domain}`),
        resolver.resolveTxt(`default._bimi.${domain}`),
        resolver.resolveCaa(domain),
        mapWithConcurrency(selectorList, 8, async (selector) => {
          const host = `${selector}._domainkey.${domain}`;
          const rows = await resolver.resolveTxt(host);
          const match = rows.find((r) => /\bv=dkim1\b/i.test(r) || /\bp=/.test(r));
          if (!match) return null;
          const tags = parseTagValueList(match);
          const keyType = (tags.k || 'rsa').toLowerCase();
          const pubKey = tags.p ?? '';
          const revoked = pubKey.trim() === '';
          const bits = revoked ? 0 : keyType === 'ed25519' ? 256 : estimateRsaBits(pubKey);
          return { selector, host, keyType, revoked, bits, record: match };
        }),
      ]);

    const foundDkim = dkimHits.filter(Boolean);
    const activeDkim = foundDkim.filter((d) => !d.revoked);
    const isNullMx = mxRecords.length === 1 && mxRecords[0].priority === 0 && !mxRecords[0].exchange;
    const validMx = mxRecords.filter((m) => Boolean(m.exchange));
    const provider = detectProvider(validMx);

    const mxHostChecks = await mapWithConcurrency(validMx.slice(0, 4), 4, async (mx) => {
      const [a, aaaa] = await Promise.all([resolver.resolve4(mx.exchange), resolver.resolve6(mx.exchange)]);
      return { exchange: mx.exchange, priority: mx.priority, a, aaaa };
    });

    const spfRecords = apexTxt.filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
    const spfTree = spfRecords.length >= 1 ? await analyzeSpfTree(domain, spfRecords[0], resolver) : null;

    const uniqueMxIps = Array.from(new Set(mxHostChecks.flatMap((h) => h.a).filter(isPublicIpv4))).slice(0, 3);
    const rblProbe = { checked: false, ips: [], listed: [], resolverBlocked: [], clean: [] };

    if (options.checkRbl && uniqueMxIps.length > 0) {
      rblProbe.checked = true;
      rblProbe.ips = uniqueMxIps;
      const rows = await mapWithConcurrency(uniqueMxIps, 3, async (ip) => {
        const q = `${ip.split('.').reverse().join('.')}.zen.spamhaus.org`;
        const answers = await resolver.resolve4(q);
        return { ip, query: q, answers };
      });
      for (const row of rows) {
        if (!row.answers.length) {
          rblProbe.clean.push(row.ip);
          continue;
        }
        const blocked = row.answers.filter((a) => a.startsWith('127.255.255.'));
        const listed = row.answers.filter((a) => !a.startsWith('127.255.255.') && a.startsWith('127.0.0.'));
        if (listed.length) {
          rblProbe.listed.push({
            ip: row.ip,
            codes: listed,
            labels: listed.map((c) => SPAMHAUS_CODES[c] || c),
          });
        } else if (blocked.length) {
          rblProbe.resolverBlocked.push({ ip: row.ip, codes: blocked });
        } else {
          rblProbe.clean.push(row.ip);
        }
      }
    }

    const dmarcRecords = dmarcTxt.filter((t) => /^v=dmarc1(?:\s*;|$)/i.test(t.trim()));
    const dmarcTags = dmarcRecords.length === 1 ? parseTagValueList(dmarcRecords[0]) : null;
    const mtaStsRec = mtaStsTxt.find((t) => /^v=stsv1(?:\s*;|$)/i.test(t.trim())) || null;
    const tlsRptRec = tlsRptTxt.find((t) => /^v=tlsrptv1(?:\s*;|$)/i.test(t.trim())) || null;
    const bimiRec = bimiTxt.find((t) => /^v=bimi1(?:\s*;|$)/i.test(t.trim())) || null;

    const checks = [];

    // 1. MX
    if (isNullMx) {
      checks.push({
        id: 'mx', label: 'MX Records & Provider', weight: 10, earned: 2, status: 'warn',
        summary: 'Null MX (RFC 7505) published — domain explicitly rejects inbound mail',
        raw: JSON.stringify(mxRecords, null, 2),
      });
    } else if (!validMx.length) {
      checks.push({
        id: 'mx', label: 'MX Records & Provider', weight: 10, earned: 0, status: 'fail',
        summary: 'No MX records found — cannot receive email or bounces',
        raw: 'No MX records returned.',
      });
    } else {
      checks.push({
        id: 'mx', label: 'MX Records & Provider', weight: 10, earned: 10, status: 'pass',
        summary: `${validMx.length} MX record(s) active (${provider.name}: ${validMx[0].exchange})`,
        raw: validMx.map((m) => `${m.priority} ${m.exchange}`).join('\n'),
      });
    }

    // 2. MX Hygiene
    if (!validMx.length) {
      checks.push({
        id: 'mx_hygiene', label: 'MX Host IP Resolution', weight: 6, earned: 0, status: 'fail',
        summary: 'Skipped — no MX hosts to resolve',
        raw: 'No MX hosts.',
      });
    } else {
      const unresolved = mxHostChecks.filter((h) => !h.a.length && !h.aaaa.length);
      const priv = [
        ...mxHostChecks.flatMap((h) => h.a.filter((ip) => !isPublicIpv4(ip))),
        ...mxHostChecks.flatMap((h) => h.aaaa.filter((ip) => !isPublicIpv6(ip))),
      ];
      if (unresolved.length || priv.length) {
        checks.push({
          id: 'mx_hygiene', label: 'MX Host IP Resolution', weight: 6, earned: 2, status: 'fail',
          summary: priv.length
            ? `MX host points to non-public IP (${priv.join(', ')})`
            : `${unresolved.length} MX host(s) failed A/AAAA resolution`,
          raw: mxHostChecks.map((h) => `${h.exchange}: A=[${h.a.join(', ')}] AAAA=[${h.aaaa.join(', ')}]`).join('\n'),
        });
      } else {
        const ipCount = mxHostChecks.reduce((s, h) => s + h.a.length + h.aaaa.length, 0);
        checks.push({
          id: 'mx_hygiene', label: 'MX Host IP Resolution', weight: 6, earned: 6, status: 'pass',
          summary: `All ${mxHostChecks.length} MX host(s) resolve to public IPs (${ipCount} A/AAAA records)`,
          raw: mxHostChecks.map((h) => `${h.exchange}: A=[${h.a.join(', ')}] AAAA=[${h.aaaa.join(', ')}]`).join('\n'),
        });
      }
    }

    // 3. SPF Uniqueness
    if (!spfRecords.length) {
      checks.push({
        id: 'spf_record', label: 'SPF Record Uniqueness', weight: 10, earned: 0, status: 'fail',
        summary: 'Missing v=spf1 TXT record — receivers cannot verify authorized sender IPs',
        raw: 'No v=spf1 TXT record found on apex domain.',
      });
    } else if (spfRecords.length > 1) {
      checks.push({
        id: 'spf_record', label: 'SPF Record Uniqueness', weight: 10, earned: 0, status: 'fail',
        summary: `RFC 7208 PermError: ${spfRecords.length} SPF records found (strictly 1 allowed)`,
        raw: spfRecords.join('\n'),
      });
    } else {
      checks.push({
        id: 'spf_record', label: 'SPF Record Uniqueness', weight: 10, earned: 10, status: 'pass',
        summary: 'Single valid v=spf1 TXT record published',
        raw: spfRecords[0],
      });
    }

    // 4. SPF Lookups
    if (!spfTree) {
      checks.push({
        id: 'spf_lookups', label: 'SPF Recursive Lookups (<=10)', weight: 14, earned: 0, status: 'fail',
        summary: 'Cannot evaluate recursive lookup budget without an SPF record',
        raw: 'No SPF tree.',
      });
    } else if (spfTree.cycles.length) {
      checks.push({
        id: 'spf_lookups', label: 'SPF Recursive Lookups (<=10)', weight: 14, earned: 0, status: 'fail',
        summary: `Circular SPF include loop (${spfTree.cycles[0]}) — causes PermError`,
        raw: spfTree.breakdown.map((b) => `${'  '.repeat(b.depth)}${b.domain} -> ${b.mechanism}`).join('\n'),
      });
    } else if (spfTree.lookups > 10) {
      checks.push({
        id: 'spf_lookups', label: 'SPF Recursive Lookups (<=10)', weight: 14, earned: 0, status: 'fail',
        summary: `${spfTree.lookups}/10 recursive DNS lookups — exceeds RFC 7208 limit (SPF PermError!)`,
        raw: spfTree.breakdown.map((b, i) => `${i + 1}. ${'  '.repeat(b.depth)}${b.domain} -> ${b.mechanism}`).join('\n'),
      });
    } else if (spfTree.deprecatedPtr.length || spfTree.lookups >= 9 || spfTree.voidLookups > 2) {
      checks.push({
        id: 'spf_lookups', label: 'SPF Recursive Lookups (<=10)', weight: 14, earned: 10, status: 'warn',
        summary: `${spfTree.lookups}/10 lookups (approaching limit or deprecated ptr/void lookup warning)`,
        raw: spfTree.breakdown.map((b, i) => `${i + 1}. ${'  '.repeat(b.depth)}${b.domain} -> ${b.mechanism}`).join('\n') || '0 DNS lookups.',
      });
    } else {
      checks.push({
        id: 'spf_lookups', label: 'SPF Recursive Lookups (<=10)', weight: 14, earned: 14, status: 'pass',
        summary: `${spfTree.lookups}/10 recursive DNS lookups — safely within RFC 7208 budget`,
        raw: spfTree.breakdown.map((b, i) => `${i + 1}. ${'  '.repeat(b.depth)}${b.domain} -> ${b.mechanism}`).join('\n') || '0 DNS lookups (ip4/ip6 only).',
      });
    }

    // 5. SPF Policy
    if (!spfTree) {
      checks.push({
        id: 'spf_policy', label: 'SPF Enforcement Policy', weight: 8, earned: 0, status: 'fail',
        summary: 'No SPF policy present',
        raw: 'Missing SPF record.',
      });
    } else if (spfTree.terminalQualifier === '+') {
      checks.push({
        id: 'spf_policy', label: 'SPF Enforcement Policy', weight: 8, earned: 0, status: 'fail',
        summary: 'Critical: "+all" permits any IP on the internet to spoof your domain',
        raw: spfRecords[0],
      });
    } else if (spfTree.terminalQualifier === '-' || spfTree.terminalQualifier === '~') {
      const mode = spfTree.terminalQualifier === '-' ? '-all (HardFail)' : '~all (SoftFail)';
      checks.push({
        id: 'spf_policy', label: 'SPF Enforcement Policy', weight: 8, earned: 8, status: 'pass',
        summary: `Strict enforcement set: ${mode}`,
        raw: spfRecords[0],
      });
    } else {
      checks.push({
        id: 'spf_policy', label: 'SPF Enforcement Policy', weight: 8, earned: 4, status: 'warn',
        summary: spfTree.terminalQualifier === '?'
          ? 'Neutral (?all) offers no spoofing protection — switch to ~all or -all'
          : 'Missing explicit terminal "all" mechanism — recommend ~all or -all',
        raw: spfRecords[0],
      });
    }

    // 6. DKIM
    if (activeDkim.length) {
      const weak = activeDkim.filter((d) => d.keyType === 'rsa' && d.bits < 1024);
      if (weak.length === activeDkim.length) {
        checks.push({
          id: 'dkim', label: `DKIM Keys (Top-${selectorList.length} Probe)`, weight: 14, earned: 8, status: 'warn',
          summary: `Active DKIM found (${activeDkim.map((d) => d.selector).join(', ')}) but key <1024-bit`,
          raw: activeDkim.map((d) => `${d.host}\n${d.record}`).join('\n\n'),
        });
      } else {
        checks.push({
          id: 'dkim', label: `DKIM Keys (Top-${selectorList.length} Probe)`, weight: 14, earned: 14, status: 'pass',
          summary: `Found ${activeDkim.length} active DKIM selector(s): ${activeDkim.map((d) => `${d.selector} (${d.keyType.toUpperCase()} ~${d.bits}b)`).slice(0, 4).join(', ')}`,
          raw: activeDkim.map((d) => `${d.host} (${d.keyType.toUpperCase()} ~${d.bits}-bit)\n${d.record.slice(0, 140)}...`).join('\n\n'),
        });
      }
    } else if (foundDkim.length) {
      checks.push({
        id: 'dkim', label: `DKIM Keys (Top-${selectorList.length} Probe)`, weight: 14, earned: 4, status: 'warn',
        summary: `Only revoked DKIM key(s) found (empty p= on ${foundDkim.map((d) => d.selector).join(', ')})`,
        raw: foundDkim.map((d) => `${d.host}\n${d.record}`).join('\n\n'),
      });
    } else {
      checks.push({
        id: 'dkim', label: `DKIM Keys (Top-${selectorList.length} Probe)`, weight: 14, earned: 0, status: 'fail',
        summary: `No active DKIM found across ${selectorList.length} selectors (add custom selector above if used)`,
        raw: `Probed selectors: ${selectorList.join(', ')}`,
      });
    }

    // 7. DMARC
    if (!dmarcRecords.length) {
      checks.push({
        id: 'dmarc', label: 'DMARC Policy & Reporting', weight: 16, earned: 0, status: 'fail',
        summary: 'No _dmarc TXT record found — required by Google & Yahoo sender guidelines',
        raw: `Missing TXT record at _dmarc.${domain}`,
      });
    } else if (dmarcRecords.length > 1) {
      checks.push({
        id: 'dmarc', label: 'DMARC Policy & Reporting', weight: 16, earned: 0, status: 'fail',
        summary: `${dmarcRecords.length} DMARC records found — receivers discard duplicate DMARC records`,
        raw: dmarcRecords.join('\n'),
      });
    } else {
      const p = (dmarcTags?.p || '').toLowerCase();
      const rua = dmarcTags?.rua || '';
      const rawPct = dmarcTags?.pct;
      const pctValid = rawPct === undefined || (/^\d+$/.test(rawPct) && Number(rawPct) >= 0 && Number(rawPct) <= 100);
      const pct = rawPct === undefined ? 100 : (pctValid ? Number(rawPct) : null);

      if (p !== 'reject' && p !== 'quarantine' && p !== 'none') {
        checks.push({
          id: 'dmarc', label: 'DMARC Policy & Reporting', weight: 16, earned: 2, status: 'fail',
          summary: `Invalid or missing DMARC p= policy ("${p || 'empty'}")`,
          raw: dmarcRecords[0],
        });
      } else if (!pctValid) {
        checks.push({
          id: 'dmarc', label: 'DMARC Policy & Reporting', weight: 16, earned: 8, status: 'warn',
          summary: `Invalid DMARC pct="${rawPct}" (RFC 7489 requires integer 0–100) — fix pct=100`,
          raw: dmarcRecords[0],
        });
      } else if ((p === 'reject' || p === 'quarantine') && pct === 0) {
        checks.push({
          id: 'dmarc', label: 'DMARC Policy & Reporting', weight: 16, earned: rua ? 10 : 7, status: 'warn',
          summary: `DMARC p=${p} with pct=0 applies enforcement to 0% of mail (effectively monitor-only) — raise pct=100`,
          raw: dmarcRecords[0],
        });
      } else if ((p === 'reject' || p === 'quarantine') && pct === 100 && rua) {
        checks.push({
          id: 'dmarc', label: 'DMARC Policy & Reporting', weight: 16, earned: 16, status: 'pass',
          summary: `Enforcing p=${p} (pct=100%) with aggregate reporting (rua active)`,
          raw: dmarcRecords[0],
        });
      } else if (p === 'reject' || p === 'quarantine') {
        checks.push({
          id: 'dmarc', label: 'DMARC Policy & Reporting', weight: 16, earned: 13, status: 'warn',
          summary: `Partial enforcement p=${p}${pct < 100 ? ` (pct=${pct}%)` : ''}${!rua ? ', missing rua= aggregate reporting' : ''}`,
          raw: dmarcRecords[0],
        });
      } else {
        checks.push({
          id: 'dmarc', label: 'DMARC Policy & Reporting', weight: 16, earned: rua ? 10 : 7, status: 'warn',
          summary: rua
            ? 'DMARC is monitor-only (p=none, rua active) — upgrade to quarantine/reject'
            : 'DMARC is p=none without rua= reporting — zero enforcement and zero visibility',
          raw: dmarcRecords[0],
        });
      }
    }

    // 8. MTA-STS
    if (mtaStsRec) {
      const tags = parseTagValueList(mtaStsRec);
      checks.push({
        id: 'mta_sts', label: 'MTA-STS Transport Security', weight: 4, earned: tags.id ? 4 : 2, status: tags.id ? 'pass' : 'warn',
        summary: tags.id ? `MTA-STS enabled (id=${tags.id})` : 'MTA-STS record missing id= tag',
        raw: mtaStsRec,
      });
    } else {
      checks.push({
        id: 'mta_sts', label: 'MTA-STS Transport Security', weight: 4, earned: 1, status: 'warn',
        summary: 'Not configured (_mta-sts missing) — optional TLS downgrade protection',
        raw: `Missing TXT record at _mta-sts.${domain}`,
      });
    }

    // 9. TLS-RPT
    if (tlsRptRec) {
      const tags = parseTagValueList(tlsRptRec);
      checks.push({
        id: 'tls_rpt', label: 'SMTP TLS-RPT Reporting', weight: 3, earned: tags.rua ? 3 : 1, status: tags.rua ? 'pass' : 'warn',
        summary: tags.rua ? `TLS-RPT active (${tags.rua})` : 'TLS-RPT record missing rua= tag',
        raw: tlsRptRec,
      });
    } else {
      checks.push({
        id: 'tls_rpt', label: 'SMTP TLS-RPT Reporting', weight: 3, earned: 1, status: 'warn',
        summary: 'Not configured (_smtp._tls missing) — optional SMTP TLS diagnostics',
        raw: `Missing TXT record at _smtp._tls.${domain}`,
      });
    }

    // 10. BIMI
    if (bimiRec) {
      const tags = parseTagValueList(bimiRec);
      checks.push({
        id: 'bimi', label: 'BIMI Brand Indicator', weight: 3, earned: tags.l ? 3 : 2, status: tags.l ? 'pass' : 'info',
        summary: tags.l ? `BIMI SVG logo published${tags.a ? ' with VMC certificate' : ''}` : 'BIMI record missing l= logo URL',
        raw: bimiRec,
      });
    } else {
      checks.push({
        id: 'bimi', label: 'BIMI Brand Indicator', weight: 3, earned: 2, status: 'info',
        summary: 'Not configured (optional — displays verified brand logo in Gmail/Apple Mail)',
        raw: `No TXT record at default._bimi.${domain}`,
      });
    }

    // 11. CAA
    if (caaRecords.length) {
      checks.push({
        id: 'caa', label: 'CAA Certificate Policy', weight: 4, earned: 4, status: 'pass',
        summary: `${caaRecords.length} CAA record(s) restrict unauthorized TLS certificates`,
        raw: caaRecords.join('\n'),
      });
    } else {
      checks.push({
        id: 'caa', label: 'CAA Certificate Policy', weight: 4, earned: 2, status: 'info',
        summary: 'No CAA records found (optional defense-in-depth for domain TLS certificates)',
        raw: 'No CAA records returned.',
      });
    }

    // 12. Spamhaus ZEN RBL (strict 127.255.255.* immunity)
    if (!options.checkRbl) {
      checks.push({
        id: 'rbl', label: 'Spamhaus ZEN RBL (Resolver-Safe)', weight: 8, earned: 8, status: 'skipped',
        summary: 'Skipped by user toggle (0 penalty)',
        raw: 'Spamhaus RBL check disabled.',
      });
    } else if (!uniqueMxIps.length) {
      checks.push({
        id: 'rbl', label: 'Spamhaus ZEN RBL (Resolver-Safe)', weight: 8, earned: 8, status: 'skipped',
        summary: 'No public IPv4 MX addresses available for Spamhaus lookup',
        raw: 'No public IPv4 MX records.',
      });
    } else if (rblProbe.listed.length) {
      const first = rblProbe.listed[0];
      checks.push({
        id: 'rbl', label: 'Spamhaus ZEN RBL (Resolver-Safe)', weight: 8, earned: 0, status: 'fail',
        summary: `MX IP ${first.ip} listed on Spamhaus ZEN (${first.labels.join(', ')})`,
        raw: JSON.stringify(rblProbe.listed, null, 2),
      });
    } else if (rblProbe.resolverBlocked.length) {
      const first = rblProbe.resolverBlocked[0];
      checks.push({
        id: 'rbl', label: 'Spamhaus ZEN RBL (Resolver-Safe)', weight: 8, earned: 8, status: 'skipped',
        summary: `Public DNS resolver blocked by Spamhaus (${first.codes[0]}) — NOT a blacklist listing (0 penalty)`,
        raw: `Spamhaus returned ${first.codes.join(', ')} for public resolver query on ${first.ip}. This means Spamhaus rate-limits shared public resolvers (1.1.1.1/8.8.8.8), not that your IP is blacklisted.`,
      });
    } else {
      checks.push({
        id: 'rbl', label: 'Spamhaus ZEN RBL (Resolver-Safe)', weight: 8, earned: 8, status: 'pass',
        summary: `Clean — ${rblProbe.clean.length} MX IPv4 address(es) not listed on Spamhaus ZEN`,
        raw: `Checked IPs: ${rblProbe.clean.join(', ')}`,
      });
    }

    // Build copy-paste DNS fixes
    const fixes = [];
    if (!spfRecords.length) {
      fixes.push({
        priority: 'high',
        title: 'Add an SPF TXT record',
        type: 'TXT',
        host: '@',
        fqdn: domain,
        value: `v=spf1 ${provider.spf} ~all`,
        note: 'Cloudflare: DNS -> Records -> Add record -> Type TXT, Name @, TTL Auto.',
      });
    } else if (spfRecords.length > 1) {
      fixes.push({
        priority: 'critical',
        title: 'Merge duplicate SPF records into one TXT record',
        type: 'TXT',
        host: '@',
        fqdn: domain,
        value: 'v=spf1 <merge all authorized include: and ip4: tokens here> ~all',
        note: `Delete ${spfRecords.length - 1} duplicate v=spf1 record(s) to eliminate RFC 7208 PermError.`,
      });
    }
    if (spfTree && spfTree.lookups > 10) {
      fixes.push({
        priority: 'critical',
        title: `Reduce SPF DNS lookups from ${spfTree.lookups} to <= 10`,
        type: 'TXT',
        host: '@',
        fqdn: domain,
        value: 'Prune unused include: entries or replace static vendor ranges with ip4:/ip6:',
        note: 'Top-level includes: ' + (spfTree.breakdown.filter((b) => b.depth === 0).map((b) => b.mechanism).join(', ') || 'check nested tree'),
      });
    }
    if (spfTree && spfTree.terminalQualifier === '+') {
      fixes.push({
        priority: 'critical',
        title: 'Replace dangerous "+all" with "~all" or "-all"',
        type: 'TXT',
        host: '@',
        fqdn: domain,
        value: spfRecords[0].replace(/\+all\b/i, '~all'),
        note: '"+all" allows any server worldwide to forge email as your domain.',
      });
    }
    if (!activeDkim.length) {
      fixes.push({
        priority: 'high',
        title: `Enable DKIM signing in ${provider.name}`,
        type: 'TXT / CNAME',
        host: '<selector>._domainkey',
        fqdn: `<selector>._domainkey.${domain}`,
        value: 'v=DKIM1; k=rsa; p=<2048-bit-public-key-from-esp>',
        note: 'In Cloudflare, always set DKIM CNAME records to DNS-only (grey cloud), never Proxied.',
      });
    }
    if (!dmarcRecords.length) {
      fixes.push({
        priority: 'high',
        title: 'Publish a DMARC TXT record (Google & Yahoo requirement)',
        type: 'TXT',
        host: '_dmarc',
        fqdn: `_dmarc.${domain}`,
        value: `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@${domain}; adkim=r; aspf=r`,
        note: 'Use p=none for 7 days if auditing unknown senders, then switch to p=quarantine or p=reject.',
      });
    } else if (dmarcRecords.length > 1) {
      fixes.push({
        priority: 'critical',
        title: 'Remove duplicate _dmarc TXT records',
        type: 'TXT',
        host: '_dmarc',
        fqdn: `_dmarc.${domain}`,
        value: dmarcRecords[0],
        note: `Delete ${dmarcRecords.length - 1} duplicate v=DMARC1 record(s); keep strictly one DMARC record at _dmarc.`,
      });
    } else if (dmarcRecords.length === 1 && dmarcTags && (dmarcTags.p === 'none' || !dmarcTags.rua)) {
      const nextP = dmarcTags.p === 'none' ? 'quarantine' : dmarcTags.p || 'quarantine';
      const nextRua = dmarcTags.rua || `mailto:dmarc@${domain}`;
      fixes.push({
        priority: 'medium',
        title: dmarcTags.p === 'none' ? 'Upgrade DMARC from p=none to enforcement' : 'Add DMARC aggregate reporting (rua)',
        type: 'TXT',
        host: '_dmarc',
        fqdn: `_dmarc.${domain}`,
        value: `v=DMARC1; p=${nextP}; pct=100; rua=${nextRua}; adkim=r; aspf=r`,
        note: 'Enforcement blocks domain spoofing and strengthens inbox placement.',
      });
    }
    if (!mtaStsRec) {
      fixes.push({
        priority: 'low',
        title: 'Add MTA-STS record for SMTP TLS enforcement',
        type: 'TXT',
        host: '_mta-sts',
        fqdn: `_mta-sts.${domain}`,
        value: 'v=STSv1; id=2026122801',
        note: `Also host policy file at https://mta-sts.${domain}/.well-known/mta-sts.txt`,
      });
    }
    if (!tlsRptRec) {
      fixes.push({
        priority: 'low',
        title: 'Add SMTP TLS-RPT reporting record',
        type: 'TXT',
        host: '_smtp._tls',
        fqdn: `_smtp._tls.${domain}`,
        value: `v=TLSRPTv1; rua=mailto:tls-rpt@${domain}`,
        note: 'Collects automated JSON reports when inbound SMTP TLS handshakes fail.',
      });
    }
    if (!caaRecords.length) {
      fixes.push({
        priority: 'low',
        title: 'Add CAA certificate policy record',
        type: 'CAA',
        host: '@',
        fqdn: domain,
        value: '0 issue "letsencrypt.org"',
        note: 'Include any other CA your infrastructure uses (e.g. pki.goog, digicert.com).',
      });
    }

    const score = Math.max(0, Math.min(100, checks.reduce((sum, c) => sum + c.earned, 0)));
    const counts = {
      pass: checks.filter((c) => c.status === 'pass').length,
      warn: checks.filter((c) => c.status === 'warn').length,
      fail: checks.filter((c) => c.status === 'fail').length,
      info: checks.filter((c) => c.status === 'info').length,
      skipped: checks.filter((c) => c.status === 'skipped').length,
    };

    return {
      domain,
      sourceLabel: resolver.sourceLabel,
      provider: provider.name,
      score,
      grade: letterGrade(score),
      counts,
      checks,
      dnsFixes: fixes,
      selectorsProbed: selectorList.length,
      checkedAt: new Date().toISOString(),
    };
  }

  // DOM helpers (100% createElement + textContent)
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  async function copyText(text, btn, idleLabel) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    if (btn) {
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = idleLabel; }, 1600);
    }
  }

  let latestReport = null;

  const domainInput = document.getElementById('domainInput');
  const selectorInput = document.getElementById('selectorInput');
  const rblToggle = document.getElementById('rblToggle');
  const runAuditBtn = document.getElementById('runAuditBtn');
  const statusLine = document.getElementById('statusLine');
  const gradeStamp = document.getElementById('gradeStamp');
  const scoreValue = document.getElementById('scoreValue');
  const domainHeading = document.getElementById('domainHeading');
  const providerHeading = document.getElementById('providerHeading');
  const counterStrip = document.getElementById('counterStrip');
  const dkimMeta = document.getElementById('dkimMeta');
  const checksGrid = document.getElementById('checksGrid');
  const fixesSubtitle = document.getElementById('fixesSubtitle');
  const fixesList = document.getElementById('fixesList');
  const cliSnippet = document.getElementById('cliSnippet');
  const copyCliBtn = document.getElementById('copyCliBtn');
  const copyJsonBtn = document.getElementById('copyJsonBtn');
  const copyAllFixesBtn = document.getElementById('copyAllFixesBtn');
  const copyTerminalSnippetBtn = document.getElementById('copyTerminalSnippetBtn');

  function setStatus(msg, isError) {
    statusLine.textContent = msg;
    statusLine.classList.toggle('status-error', Boolean(isError));
  }

  function renderReport(report) {
    latestReport = report;
    scoreValue.textContent = String(report.score);
    gradeStamp.textContent = report.grade;
    gradeStamp.className = 'grade-stamp ' + (
      report.score >= 88 ? 'grade-a' :
      report.score >= 80 ? 'grade-b' :
      report.score >= 68 ? 'grade-c' : 'grade-f'
    );
    domainHeading.textContent = report.domain;
    providerHeading.textContent = `Provider: ${report.provider} · ${report.sourceLabel}`;
    dkimMeta.textContent = `Probed ${report.selectorsProbed} DKIM selectors`;

    // Counter chips
    counterStrip.replaceChildren();
    counterStrip.append(
      el('span', 'count-chip chip-pass', `${report.counts.pass} PASS`),
      el('span', 'count-chip chip-warn', `${report.counts.warn} WARN`),
      el('span', 'count-chip chip-fail', `${report.counts.fail} FAIL`),
      el('span', 'count-chip chip-skip', `${report.counts.info + report.counts.skipped} INFO/SKIP`)
    );

    // 12 Check cards
    checksGrid.replaceChildren();
    for (const chk of report.checks) {
      const card = el('article', `check-card st-${chk.status}`);
      card.dataset.checkId = chk.id;
      card.dataset.status = chk.status;

      const top = el('div', 'check-top');
      const left = el('div', 'check-title-wrap');
      const badgeLabel = chk.status === 'skipped' ? 'SKIP' : chk.status.toUpperCase();
      left.append(
        el('span', `status-pill pill-${chk.status}`, badgeLabel),
        el('h3', 'check-name', chk.label)
      );
      top.append(left, el('span', 'check-pts', `${chk.earned}/${chk.weight}`));

      const summary = el('p', 'check-summary', chk.summary);
      const details = el('details', 'check-details');
      details.append(
        el('summary', '', 'Inspect DNS evidence'),
        el('pre', 'check-raw', chk.raw)
      );

      card.append(top, summary, details);
      checksGrid.append(card);
    }

    // DNS Fixes
    fixesList.replaceChildren();
    if (!report.dnsFixes.length) {
      fixesSubtitle.textContent = '0 blocking fixes required';
      fixesList.append(el('p', 'fix-empty', 'All core email authentication records are healthy — no blocking DNS changes needed.'));
      copyAllFixesBtn.disabled = true;
    } else {
      fixesSubtitle.textContent = `${report.dnsFixes.length} recommended DNS record change(s) tailored to ${report.provider}`;
      copyAllFixesBtn.disabled = false;
      for (const fix of report.dnsFixes) {
        const card = el('article', 'fix-card');
        const head = el('div', 'fix-head');
        const titleRow = el('div', 'fix-title-row');
        titleRow.append(
          el('span', `prio-badge prio-${fix.priority}`, fix.priority),
          el('h3', 'fix-title', fix.title)
        );
        const copyBtn = el('button', 'btn-secondary', 'Copy Value');
        copyBtn.type = 'button';
        copyBtn.addEventListener('click', () => copyText(fix.value, copyBtn, 'Copy Value'));
        head.append(titleRow, copyBtn);

        const kv = el('p', 'fix-kv');
        kv.append('Type: ', el('code', '', fix.type), '  ·  Host: ', el('code', '', fix.host), ` (${fix.fqdn})`);

        const code = el('pre', 'code-block', fix.value);
        const note = el('p', 'fix-note', fix.note);
        card.append(head, kv, code, note);
        fixesList.append(card);
      }
    }

    // Update CLI command (strictly sanitize custom selectors via SELECTOR_RE)
    const safeSelectors = selectorInput.value
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter((s) => SELECTOR_RE.test(s));
    const cmdParts = ['npx mail-doctor', report.domain];
    if (safeSelectors.length) cmdParts.push(`--selector ${safeSelectors.join(',')}`);
    if (!rblToggle.checked) cmdParts.push('--no-rbl');
    cmdParts.push('--strict');
    cliSnippet.textContent = cmdParts.join(' ');
  }

  async function executeLiveAudit() {
    let domain;
    try {
      domain = normalizeDomainInput(domainInput.value);
    } catch (err) {
      setStatus(err.message, true);
      return;
    }

    runAuditBtn.disabled = true;
    setStatus(`Running 12-point browser DoH diagnostic for ${domain} (probing MX, recursive SPF, Top-25 DKIM, DMARC, RBL)...`, false);

    try {
      const customSelectors = selectorInput.value
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const report = await runBrowserAudit(domain, {
        resolver: createDohResolver(),
        selectors: customSelectors,
        checkRbl: rblToggle.checked,
      });
      renderReport(report);
      setStatus(`Completed live DoH audit for ${domain}: ${report.score}/100 (Grade ${report.grade}).`, false);
    } catch (err) {
      setStatus(`Audit failed: ${err instanceof Error ? err.message : String(err)}`, true);
    } finally {
      runAuditBtn.disabled = false;
    }
  }

  async function runDemoPreset(key) {
    const zone = DEMO_ZONES[key];
    if (!zone) return;
    domainInput.value = zone.domain;
    setStatus(`Loaded ${zone.label} (100% offline — zero network requests).`, false);
    const report = await runBrowserAudit(zone.domain, {
      resolver: createFixtureResolver(zone),
      selectors: [],
      checkRbl: rblToggle.checked,
    });
    renderReport(report);
  }

  document.getElementById('auditForm').addEventListener('submit', (e) => {
    e.preventDefault();
    executeLiveAudit();
  });

  for (const btn of document.querySelectorAll('.preset-btn')) {
    btn.addEventListener('click', () => runDemoPreset(btn.dataset.preset));
  }

  copyCliBtn.addEventListener('click', () => copyText(cliSnippet.textContent, copyCliBtn, 'Copy CLI Command'));
  copyTerminalSnippetBtn.addEventListener('click', () => copyText(cliSnippet.textContent, copyTerminalSnippetBtn, 'Copy Command'));
  copyJsonBtn.addEventListener('click', () => {
    if (latestReport) copyText(JSON.stringify(latestReport, null, 2), copyJsonBtn, 'Copy JSON');
  });
  copyAllFixesBtn.addEventListener('click', () => {
    if (!latestReport || !latestReport.dnsFixes.length) return;
    const bindLines = latestReport.dnsFixes.map((f) => {
      const recType = f.type.split(' ')[0];
      const formattedVal = recType === 'TXT' ? `"${f.value}"` : f.value;
      return `; ${f.title} [${f.priority.toUpperCase()}]\n${f.fqdn}. 300 IN ${recType} ${formattedVal}`;
    });
    copyText(bindLines.join('\n\n'), copyAllFixesBtn, 'Copy All (BIND Format)');
  });

  // Boot with Broken Cold-Email Demo preset so visitors immediately see SPF >10 + Resolver-Blocked RBL + DNS Fixes
  runDemoPreset('broken');
})();
