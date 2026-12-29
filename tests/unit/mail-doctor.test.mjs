import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeDomain } from '../../src/domain.js';
import { createDohResolver, unquoteTxtData } from '../../src/dns-adapter.js';
import {
  TOP_DKIM_SELECTORS,
  analyzeSpfTree,
  isPublicIpv4,
  isSpamhausResolverBlocked,
  runMailDoctor,
} from '../../src/checks.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.join(__dirname, '..', '..', 'bin', 'mail-doctor.js');

function makeMockResolver(zone) {
  return {
    async resolveTxt(host) {
      return zone.txt?.[host.toLowerCase()] || [];
    },
    async resolveMx(host) {
      return (zone.mx?.[host.toLowerCase()] || []).slice();
    },
    async resolve4(host) {
      return zone.a?.[host.toLowerCase()] || [];
    },
    async resolve6(host) {
      return zone.aaaa?.[host.toLowerCase()] || [];
    },
    async resolveCaa(host) {
      return zone.caa?.[host.toLowerCase()] || [];
    },
  };
}

test('normalizeDomain parses domains, emails, URLs, and rejects IPs/local/invalid inputs', () => {
  assert.equal(normalizeDomain('Stripe.COM.'), 'stripe.com');
  assert.equal(normalizeDomain('alice@Sub.Example.ORG'), 'sub.example.org');
  assert.equal(normalizeDomain('https://mail.clydetools.com/path?a=1'), 'mail.clydetools.com');

  for (const bad of ['', 'localhost', 'foo.local', '127.0.0.1', '1.1.1.1', 'no-tld', '-bad.com', 'a..b.com', 'bad_label.com']) {
    assert.throws(() => normalizeDomain(bad), `Expected rejection for "${bad}"`);
  }
});

test('isPublicIpv4 and isSpamhausResolverBlocked classify private IPs & 127.255.255.* codes accurately', () => {
  assert.equal(isPublicIpv4('142.250.27.26'), true);
  assert.equal(isPublicIpv4('1.1.1.1'), true);
  assert.equal(isPublicIpv4('10.0.0.1'), false);
  assert.equal(isPublicIpv4('127.0.0.1'), false);
  assert.equal(isPublicIpv4('192.168.1.5'), false);
  assert.equal(isPublicIpv4('172.16.5.4'), false);
  assert.equal(isPublicIpv4('169.254.169.254'), false);
  assert.equal(isPublicIpv4('100.64.0.1'), false);

  assert.equal(isSpamhausResolverBlocked('127.255.255.252'), true);
  assert.equal(isSpamhausResolverBlocked('127.255.255.254'), true);
  assert.equal(isSpamhausResolverBlocked('127.255.255.255'), true);
  assert.equal(isSpamhausResolverBlocked('127.0.0.2'), false);
  assert.equal(isSpamhausResolverBlocked('127.0.0.10'), false);
});

test('runMailDoctor awards 100/100 Grade A+ for a fully hardened domain with 0 blocking fixes', async () => {
  const resolver = makeMockResolver({
    mx: {
      'clean.example': [
        { priority: 1, exchange: 'aspmx.l.google.com' },
        { priority: 5, exchange: 'alt1.aspmx.l.google.com' },
      ],
    },
    a: {
      'aspmx.l.google.com': ['142.250.27.26'],
      'alt1.aspmx.l.google.com': ['142.250.153.26'],
    },
    aaaa: { 'aspmx.l.google.com': ['2607:f8b0:4023:c03::1a'] },
    txt: {
      'clean.example': ['v=spf1 include:_spf.google.com -all'],
      '_spf.google.com': ['v=spf1 include:_netblocks.google.com ~all'],
      '_netblocks.google.com': ['v=spf1 ip4:35.190.247.0/24 ~all'],
      'google._domainkey.clean.example': ['v=DKIM1; k=rsa; p=' + 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA'.repeat(9)],
      '_dmarc.clean.example': ['v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@clean.example'],
      '_mta-sts.clean.example': ['v=STSv1; id=2026122801'],
      '_smtp._tls.clean.example': ['v=TLSRPTv1; rua=mailto:tls@clean.example'],
      'default._bimi.clean.example': ['v=BIMI1; l=https://clean.example/logo.svg; a=https://clean.example/vmc.pem'],
    },
    caa: {
      'clean.example': [{ critical: 0, issue: 'letsencrypt.org' }],
    },
  });

  const report = await runMailDoctor('clean.example', { resolver });
  assert.equal(report.score, 100);
  assert.equal(report.grade, 'A+');
  assert.equal(report.checks.length, 12);
  assert.equal(report.counts.fail, 0);
  assert.equal(report.counts.warn, 0);
  assert.equal(report.provider, 'Google Workspace');
  assert.equal(report.dnsFixes.length, 0);
  assert.deepEqual(report.activeDkimSelectors, ['google']);
});

test('SPF recursive lookup counter flags >10 lookups (RFC 7208 PermError) and detects cycles safely', async () => {
  // 12 recursive lookups: 6 top includes + 2 nested under inc1 + 2 under inc2 + mx + a
  const resolver = makeMockResolver({
    txt: {
      'overflow.example': [
        'v=spf1 include:i1.example include:i2.example include:i3.example include:i4.example include:i5.example include:i6.example ~all',
      ],
      'i1.example': ['v=spf1 include:i1a.example include:i1b.example ~all'],
      'i1a.example': ['v=spf1 ip4:198.51.100.1 ~all'],
      'i1b.example': ['v=spf1 ip4:198.51.100.2 ~all'],
      'i2.example': ['v=spf1 mx a include:i2a.example ~all'],
      'i2a.example': ['v=spf1 ip4:198.51.100.3 ~all'],
      'i3.example': ['v=spf1 ip4:198.51.100.4 ~all'],
      'i4.example': ['v=spf1 ip4:198.51.100.5 ~all'],
      'i5.example': ['v=spf1 ip4:198.51.100.6 ~all'],
      'i6.example': ['v=spf1 ip4:198.51.100.7 ~all'],
    },
  });
  const tree = await analyzeSpfTree(
    'overflow.example',
    'v=spf1 include:i1.example include:i2.example include:i3.example include:i4.example include:i5.example include:i6.example ~all',
    resolver
  );
  assert.equal(tree.lookups, 11);
  assert.equal(tree.cycles.length, 0);

  // Circular SPF loop test
  const cycleResolver = makeMockResolver({
    txt: {
      'loop.example': ['v=spf1 include:b.example ~all'],
      'b.example': ['v=spf1 include:loop.example ~all'],
    },
  });
  const cycleTree = await analyzeSpfTree('loop.example', 'v=spf1 include:b.example ~all', cycleResolver);
  assert.equal(cycleTree.cycles.length, 1);
  assert.match(cycleTree.cycles[0], /b\.example -> loop\.example/);
});

test('Spamhaus 127.255.255.252/.254/.255 public-resolver block codes NEVER cause false-positive blacklist penalty', async () => {
  for (const blockCode of ['127.255.255.252', '127.255.255.254', '127.255.255.255']) {
    const resolver = makeMockResolver({
      mx: { 'safe.example': [{ priority: 10, exchange: 'mx.safe.example' }] },
      a: {
        'mx.safe.example': ['203.0.113.9'],
        '9.113.0.203.zen.spamhaus.org': [blockCode],
      },
      txt: {
        'safe.example': ['v=spf1 ip4:203.0.113.9 -all'],
        'resend._domainkey.safe.example': ['v=DKIM1; k=rsa; p=' + 'A'.repeat(380)],
        '_dmarc.safe.example': ['v=DMARC1; p=reject; rua=mailto:d@safe.example'],
      },
    });
    const report = await runMailDoctor('safe.example', { resolver });
    const rbl = report.checks.find((c) => c.id === 'rbl');
    assert.equal(rbl.status, 'skipped', `Block code ${blockCode} must map to skipped`);
    assert.equal(rbl.earned, rbl.weight, `Block code ${blockCode} must incur 0 penalty`);
    assert.equal(rbl.details.skippedReason, 'resolver_blocked');
  }
});

test('Real Spamhaus listing (127.0.0.2), duplicate SPF, +all, revoked DKIM, and custom --selector work properly', async () => {
  const resolver = makeMockResolver({
    mx: { 'bad.example': [{ priority: 10, exchange: 'mx.bad.example' }] },
    a: {
      'mx.bad.example': ['198.51.100.77'],
      '77.100.51.198.zen.spamhaus.org': ['127.0.0.2'],
    },
    txt: {
      'bad.example': [
        'v=spf1 ip4:198.51.100.77 +all',
        'v=spf1 include:spf.brevo.com ~all',
      ],
      'default._domainkey.bad.example': ['v=DKIM1; k=rsa; p='],
      'custom2026._domainkey.bad.example': ['v=DKIM1; k=ed25519; p=MCowBQYDK2VwAyEAb3x8dGhpcy1pcy1hLXZhbGlkLWVkMjU1MTktcHVibGljLWtleQ=='],
    },
  });

  // Without custom selector: only revoked default key found
  const reportDefault = await runMailDoctor('bad.example', { resolver });
  assert.equal(reportDefault.checks.find((c) => c.id === 'spf_record').status, 'fail');
  assert.equal(reportDefault.checks.find((c) => c.id === 'spf_policy').status, 'fail');
  assert.equal(reportDefault.checks.find((c) => c.id === 'dkim').status, 'warn');
  assert.equal(reportDefault.checks.find((c) => c.id === 'dmarc').status, 'fail');
  assert.equal(reportDefault.checks.find((c) => c.id === 'rbl').status, 'fail');
  assert.equal(reportDefault.checks.find((c) => c.id === 'rbl').earned, 0);
  assert.ok(reportDefault.dnsFixes.some((f) => f.id === 'spf_merge'));
  assert.ok(reportDefault.dnsFixes.some((f) => f.id === 'spf_strict_all'));
  assert.ok(reportDefault.dnsFixes.some((f) => f.id === 'dmarc_add'));

  // With custom selector: finds active Ed25519 key
  const reportCustom = await runMailDoctor('bad.example', { resolver, selectors: ['custom2026'] });
  assert.equal(reportCustom.checks.find((c) => c.id === 'dkim').status, 'pass');
  assert.deepEqual(reportCustom.activeDkimSelectors, ['custom2026']);
  assert.equal(reportCustom.selectorsProbed, TOP_DKIM_SELECTORS.length + 1);
});

test('SPF redirect= inherits terminal policy and counts lookup; --no-rbl skips RBL cleanly', async () => {
  const resolver = makeMockResolver({
    mx: { 'redir.example': [{ priority: 10, exchange: 'mx.redir.example' }] },
    a: { 'mx.redir.example': ['198.51.100.12'] },
    txt: {
      'redir.example': ['v=spf1 redirect=_spf.parent.example'],
      '_spf.parent.example': ['v=spf1 ip4:198.51.100.12 -all'],
    },
  });
  const report = await runMailDoctor('redir.example', { resolver, checkRbl: false });
  assert.equal(report.checks.find((c) => c.id === 'spf_lookups').details.lookups, 1);
  assert.equal(report.checks.find((c) => c.id === 'spf_policy').status, 'pass');
  assert.equal(report.checks.find((c) => c.id === 'rbl').status, 'skipped');
});

test('CLI supports --help, --version, and exits 2 on invalid domain', async () => {
  const helpRes = await execFileAsync(process.execPath, [BIN_PATH, '--help']);
  assert.match(helpRes.stdout, /mail-doctor v0\.2\.0/);
  assert.match(helpRes.stdout, /--mcp/);
  assert.match(helpRes.stdout, /--selector/);

  const verRes = await execFileAsync(process.execPath, [BIN_PATH, '--version']);
  assert.equal(verRes.stdout.trim(), '0.2.0');

  await assert.rejects(
    () => execFileAsync(process.execPath, [BIN_PATH, '127.0.0.1']),
    (err) => err.code === 2 && /IP addresses are not valid email domains/.test(err.stderr)
  );
});

test('createDohResolver unquotes multi-chunk TXT and fails over stickily from Cloudflare 503 to Google DoH', async () => {
  assert.equal(unquoteTxtData('"v=spf1 " "include:_spf.example -all"'), 'v=spf1 include:_spf.example -all');

  const seenUrls = [];
  const resolver = createDohResolver({
    fetchImpl: async (url) => {
      seenUrls.push(url);
      if (url.startsWith('https://cloudflare-dns.com/')) {
        return { ok: false, status: 503 };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          if (url.includes('type=MX')) {
            return { Answer: [{ type: 15, data: '10 mx.doh.test.' }] };
          }
          return { Answer: [{ type: 16, data: '"v=spf1 " "ip4:198.51.100.1 -all"' }] };
        },
      };
    },
  });

  const mx = await resolver.resolveMx('doh.test');
  const txt = await resolver.resolveTxt('doh.test');
  assert.deepEqual(mx, [{ priority: 10, exchange: 'mx.doh.test' }]);
  assert.deepEqual(txt, ['v=spf1 ip4:198.51.100.1 -all']);
  // First call tried Cloudflare (failed) -> Google; second call skipped Cloudflare stickily
  assert.equal(seenUrls.filter((u) => u.startsWith('https://cloudflare-dns.com/')).length, 1);
  assert.equal(seenUrls.filter((u) => u.startsWith('https://dns.google/')).length, 2);
});
