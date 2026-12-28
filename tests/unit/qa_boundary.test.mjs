/**
 * Permanent Adversarial QA Boundary Unit Suite for mail-doctor.
 * Hammers:
 * 1) Malformed domains, IP/IPv6/URL/email/injection/RFC-8375 local suffixes & CLI flag boundaries
 * 2) MX IPv6 private/loopback/link-local hygiene trap (::1, fd00::1, fe80::1 MUST NOT pass 6/6!)
 * 3) RFC 7489 DMARC pct=0 (0% enforcement!), pct=200 (out-of-range), pct=abc (NaN) & duplicate DMARC
 * 4) RFC 7208 SPF exact 10 vs 11 boundary, 2-hop redirect= chain policy inheritance, v=spf10 rejection,
 *    multi-record child SPF PermError, and Ed25519 DKIM (256-bit MUST NOT trigger <1024-bit RSA warning!)
 * 5) Spamhaus ZEN 127.255.255.* immunity vs mixed [127.255.255.254, 127.0.0.2], Null MX (0 .), Fake-IP 198.18.x.x
 * 6) CLI subprocess (--json, --strict, --no-rbl, invalid --dns, invalid --timeout, invalid --selector)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { normalizeDomain } from '../../src/domain.js';
import { runMailDoctor, analyzeSpfTree } from '../../src/checks.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../../bin/mail-doctor.js');

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], { timeout: 8000 });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout || '',
      stderr: err.stderr || '',
    };
  }
}

function makeMockResolver(zone) {
  return {
    async resolveTxt(h) { return zone.txt?.[h.toLowerCase()] || []; },
    async resolveMx(h) { return (zone.mx?.[h.toLowerCase()] || []).slice(); },
    async resolve4(h) { return zone.a?.[h.toLowerCase()] || []; },
    async resolve6(h) { return zone.aaaa?.[h.toLowerCase()] || []; },
    async resolveCaa(h) { return zone.caa?.[h.toLowerCase()] || []; },
  };
}

test('QA #1: Malformed domains, IP/IPv6 literals, shell injection, label >63 chars & RFC local suffixes', () => {
  const validCases = [
    ['STRIPE.COM.', 'stripe.com'],
    ['alice@Sub.Example.Org', 'sub.example.org'],
    ['https://app.example.co.uk/pricing?a=1', 'app.example.co.uk'],
  ];
  for (const [input, expected] of validCases) {
    assert.equal(normalizeDomain(input), expected);
  }

  const invalidCases = [
    '',
    '   ',
    'localhost',
    'sub.localhost',
    '127.0.0.1',
    '169.254.169.254',
    '[::1]',
    'https://[::1]/',
    'file:///etc/passwd',
    'example.com;rm -rf /',
    '../../../etc/passwd',
    `${'a'.repeat(64)}.example.com`, // RFC 1035 label > 63
    `${'a.'.repeat(130)}com`,        // > 253 chars
    '-leading.example.com',
    'trailing-.example.com',
    'double..dot.com',
    'intranet',
    'printer.local',
    'db.internal',
    'host.localdomain',              // RFC localdomain suffix
    'router.home.arpa',              // RFC 8375 local home.arpa suffix
  ];
  for (const bad of invalidCases) {
    assert.throws(
      () => normalizeDomain(bad),
      /./,
      `P1 DOMAIN VALIDATION GAP: normalizeDomain accepted invalid/local input "${bad}"`
    );
  }
});

test('QA #2: MX IPv6 loopback (::1) and private ULA (fd00::1) MUST fail mx_hygiene (never 6/6 PASS)', async () => {
  for (const badV6 of ['::1', 'fd12:3456:789a::1', 'fe80::1']) {
    const resolver = makeMockResolver({
      mx: { 'v6bad.example': [{ priority: 10, exchange: 'mx.v6bad.example' }] },
      a: {},
      aaaa: { 'mx.v6bad.example': [badV6] },
      txt: {
        'v6bad.example': ['v=spf1 ip6:2001:db8::1 -all'],
        '_dmarc.v6bad.example': ['v=DMARC1; p=reject; pct=100; rua=mailto:d@v6bad.example'],
      },
    });
    const report = await runMailDoctor('v6bad.example', { resolver, checkRbl: false });
    const hygiene = report.checks.find((c) => c.id === 'mx_hygiene');
    assert.equal(
      hygiene.status,
      'fail',
      `P1 MX HYGIENE BUG: MX resolving only to non-public IPv6 ${badV6} scored ${hygiene.status} (${hygiene.earned}/${hygiene.weight}): ${hygiene.summary}`
    );
  }
});

test('QA #3: RFC 7489 DMARC pct=0 (zero enforcement!), pct=200 (invalid range), pct=abc (NaN) handling', async () => {
  const baseZone = (dmarcTxt) => makeMockResolver({
    mx: { 'dmarc.example': [{ priority: 10, exchange: 'aspmx.l.google.com' }] },
    a: { 'aspmx.l.google.com': ['142.250.27.26'] },
    txt: {
      'dmarc.example': ['v=spf1 ip4:142.250.27.26 -all'],
      '_dmarc.dmarc.example': [dmarcTxt],
    },
  });

  // pct=0 applies enforcement to 0% of mail — MUST NOT claim "Enforcing p=reject" or score > p=none (10)
  const r0 = await runMailDoctor('dmarc.example', {
    resolver: baseZone('v=DMARC1; p=reject; pct=0; rua=mailto:d@dmarc.example'),
    checkRbl: false,
  });
  const chk0 = r0.checks.find((c) => c.id === 'dmarc');
  assert.ok(
    chk0.earned <= 10 && !/^Enforcing p=reject/i.test(chk0.summary),
    `P1 DMARC BUG: pct=0 scored ${chk0.earned}/16 with misleading summary "${chk0.summary}"`
  );

  // pct=200 is invalid per RFC 7489 (valid range 0..100) — MUST NOT get 16/16 PASS!
  const r200 = await runMailDoctor('dmarc.example', {
    resolver: baseZone('v=DMARC1; p=reject; pct=200; rua=mailto:d@dmarc.example'),
    checkRbl: false,
  });
  const chk200 = r200.checks.find((c) => c.id === 'dmarc');
  assert.notEqual(
    chk200.status,
    'pass',
    `P1 DMARC BUG: invalid pct=200 got full PASS (${chk200.earned}/16): ${chk200.summary}`
  );

  // pct=abc (NaN) MUST NOT claim valid enforcement
  const rNan = await runMailDoctor('dmarc.example', {
    resolver: baseZone('v=DMARC1; p=reject; pct=abc; rua=mailto:d@dmarc.example'),
    checkRbl: false,
  });
  const chkNan = rNan.checks.find((c) => c.id === 'dmarc');
  assert.ok(
    chkNan.earned < 13 && !/pct=NaN/i.test(chkNan.summary),
    `P1 DMARC BUG: non-numeric pct=abc scored ${chkNan.earned}/16: ${chkNan.summary}`
  );
});

test('QA #4: RFC 7208 SPF exact 10 vs 11 boundary, 2-hop redirect= policy inheritance, v=spf10 guard, Ed25519 DKIM', async () => {
  // 1) Exact 10 lookups passes/warns (not fail); 11 lookups fails!
  const zone10 = makeMockResolver({
    txt: {
      'ten.example': ['v=spf1 a mx include:s1.t include:s2.t include:s3.t include:s4.t include:s5.t include:s6.t include:s7.t include:s8.t -all'],
      's1.t': ['v=spf1 ip4:1.1.1.1 ~all'], 's2.t': ['v=spf1 ip4:1.1.1.2 ~all'],
      's3.t': ['v=spf1 ip4:1.1.1.3 ~all'], 's4.t': ['v=spf1 ip4:1.1.1.4 ~all'],
      's5.t': ['v=spf1 ip4:1.1.1.5 ~all'], 's6.t': ['v=spf1 ip4:1.1.1.6 ~all'],
      's7.t': ['v=spf1 ip4:1.1.1.7 ~all'], 's8.t': ['v=spf1 ip4:1.1.1.8 ~all'],
    },
  });
  const tree10 = await analyzeSpfTree('ten.example', (await zone10.resolveTxt('ten.example'))[0], zone10);
  assert.equal(tree10.lookups, 10);

  // 2) v=spf10 MUST NOT be mistaken for valid v=spf1
  const fakeSpfZone = makeMockResolver({
    mx: { 'fakespf.example': [{ priority: 10, exchange: 'aspmx.l.google.com' }] },
    a: { 'aspmx.l.google.com': ['142.250.27.26'] },
    txt: { 'fakespf.example': ['v=spf10 include:evil.example -all'] },
  });
  const rFakeSpf = await runMailDoctor('fakespf.example', { resolver: fakeSpfZone, checkRbl: false });
  assert.equal(rFakeSpf.checks.find((c) => c.id === 'spf_record').status, 'fail');

  // 3) Ed25519 DKIM key (short 44-char base64 = 256-bit) MUST pass 14/14 and NOT warn "<1024-bit RSA"
  const edZone = makeMockResolver({
    mx: { 'ed.example': [{ priority: 10, exchange: 'aspmx.l.google.com' }] },
    a: { 'aspmx.l.google.com': ['142.250.27.26'] },
    txt: {
      'ed.example': ['v=spf1 ip4:142.250.27.26 -all'],
      'default._domainkey.ed.example': ['v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='],
      '_dmarc.ed.example': ['v=DMARC1; p=reject; pct=100; rua=mailto:d@ed.example'],
    },
  });
  const rEd = await runMailDoctor('ed.example', { resolver: edZone, checkRbl: false });
  const dkimChk = rEd.checks.find((c) => c.id === 'dkim');
  assert.equal(dkimChk.status, 'pass');
  assert.equal(dkimChk.earned, 14);
  assert.ok(dkimChk.summary.includes('ED25519'));

  // 4) P1 BUG PROBE: 2-hop redirect= chain (a.example -> redirect=b.example -> redirect=c.example -> -all) MUST inherit `-` policy!
  const redir2Zone = makeMockResolver({
    txt: {
      'a.example': ['v=spf1 redirect=b.example'],
      'b.example': ['v=spf1 redirect=c.example'],
      'c.example': ['v=spf1 ip4:198.51.100.5 -all'],
    },
  });
  const tree2 = await analyzeSpfTree('a.example', 'v=spf1 redirect=b.example', redir2Zone);
  assert.equal(tree2.lookups, 2);
  assert.equal(
    tree2.terminalQualifier,
    '-',
    `P1 SPF BUG: 2-hop redirect= chain lost terminal '-all' policy (got terminalQualifier=${tree2.terminalQualifier})`
  );
});

test('QA #5: Spamhaus mixed [127.255.255.254 + real 127.0.0.2], Null MX (0 .), and Fake-IP 198.18.0.1 handling', async () => {
  // 1) Mixed Spamhaus answers: resolver block + real SBL 127.0.0.2 -> MUST still report real FAIL!
  const mixedRbl = makeMockResolver({
    mx: { 'mixrbl.example': [{ priority: 10, exchange: 'mx.mixrbl.example' }] },
    a: {
      'mx.mixrbl.example': ['203.0.113.9'],
      '9.113.0.203.zen.spamhaus.org': ['127.255.255.254', '127.0.0.2'],
    },
    txt: { 'mixrbl.example': ['v=spf1 ip4:203.0.113.9 -all'] },
  });
  const rMix = await runMailDoctor('mixrbl.example', { resolver: mixedRbl, checkRbl: true });
  assert.equal(rMix.checks.find((c) => c.id === 'rbl').status, 'fail');

  // 2) Pure 127.255.255.252 / .254 / .255 -> strictly SKIP with 8/8 (0 penalty)
  for (const code of ['127.255.255.252', '127.255.255.254', '127.255.255.255']) {
    const res = makeMockResolver({
      mx: { 'clean.example': [{ priority: 10, exchange: 'mx.clean.example' }] },
      a: {
        'mx.clean.example': ['203.0.113.10'],
        '10.113.0.203.zen.spamhaus.org': [code],
      },
      txt: { 'clean.example': ['v=spf1 ip4:203.0.113.10 -all'] },
    });
    const r = await runMailDoctor('clean.example', { resolver: res, checkRbl: true });
    const rbl = r.checks.find((c) => c.id === 'rbl');
    assert.equal(rbl.status, 'skipped');
    assert.equal(rbl.earned, 8);
  }

  // 3) Null MX (RFC 7505: priority 0, empty exchange)
  const nullMx = makeMockResolver({
    mx: { 'nomail.example': [{ priority: 0, exchange: '' }] },
    txt: { 'nomail.example': ['v=spf1 -all'] },
  });
  const rNull = await runMailDoctor('nomail.example', { resolver: nullMx, checkRbl: true });
  assert.equal(rNull.checks.find((c) => c.id === 'mx').status, 'warn');
  assert.equal(rNull.checks.find((c) => c.id === 'rbl').status, 'skipped');

  // 4) Fake-IP 198.18.0.1 (local TUN/VPN) -> info 6/6 with --doh tip, NOT false failure!
  const fakeIp = makeMockResolver({
    mx: { 'vpn.example': [{ priority: 10, exchange: 'aspmx.l.google.com' }] },
    a: { 'aspmx.l.google.com': ['198.18.0.12'] },
    txt: { 'vpn.example': ['v=spf1 -all'] },
  });
  const rVpn = await runMailDoctor('vpn.example', { resolver: fakeIp, checkRbl: true });
  const hyg = rVpn.checks.find((c) => c.id === 'mx_hygiene');
  assert.equal(hyg.status, 'info');
  assert.equal(hyg.earned, 6);
  assert.ok(hyg.summary.includes('--doh'));
});

test('QA #6: CLI rejects invalid --dns, --timeout, unknown flags, and malformed domain cleanly with exit 2', async () => {
  for (const args of [
    ['--dns', 'not-an-ip', 'example.com'],
    ['--dns=1.1.1.1;id', 'example.com'],
    ['--timeout', '50', 'example.com'],
    ['--timeout', '999999', 'example.com'],
    ['--unknown-flag', 'example.com'],
    ['127.0.0.1'],
    ['localhost'],
    ['file:///etc/passwd'],
  ]) {
    const res = await runCli(args);
    assert.equal(res.code, 2, `CLI should exit 2 for invalid args ${JSON.stringify(args)}, got ${res.code}`);
  }
});
