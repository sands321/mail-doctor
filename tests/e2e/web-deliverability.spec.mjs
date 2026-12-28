import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.join(__dirname, '..', '..', 'web');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function startStaticServer(dir) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const cleanPath = (req.url || '/').split('?')[0];
      const rel = cleanPath === '/' ? 'index.html' : cleanPath.replace(/^\/+/, '');
      if (rel.startsWith('favicon') || rel === 'apple-touch-icon.png') {
        res.writeHead(204);
        res.end();
        return;
      }
      const filePath = path.join(dir, rel);
      try {
        const data = await fs.readFile(filePath);
        const ext = path.extname(filePath);
        res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
        res.end(data);
      } catch {
        res.writeHead(404);
        res.end('Not found');
      }
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, url: `http://127.0.0.1:${port}/` });
    });
  });
}

function buildDohJson(name, type) {
  const n = name.toLowerCase();
  const t = type.toUpperCase();
  const ans = [];

  if (t === 'MX' && n === 'mocklive.test') {
    ans.push({ name: n, type: 15, TTL: 300, data: '10 mx.mocklive.test.' });
  } else if (t === 'A' && n === 'mx.mocklive.test') {
    ans.push({ name: n, type: 1, TTL: 300, data: '198.51.100.88' });
  } else if (t === 'A' && n === '88.100.51.198.zen.spamhaus.org') {
    // Public resolver block code -> MUST be skipped with 0 penalty!
    ans.push({ name: n, type: 1, TTL: 300, data: '127.255.255.254' });
  } else if (t === 'TXT' && n === 'mocklive.test') {
    ans.push({ name: n, type: 16, TTL: 300, data: '"v=spf1 include:_spf.mocklive.test -all"' });
  } else if (t === 'TXT' && n === '_spf.mocklive.test') {
    ans.push({ name: n, type: 16, TTL: 300, data: '"v=spf1 ip4:198.51.100.88 -all"' });
  } else if (t === 'TXT' && n === 'custom2026._domainkey.mocklive.test') {
    ans.push({ name: n, type: 16, TTL: 300, data: `"v=DKIM1; k=rsa; p=${'A'.repeat(380)}"` });
  } else if (t === 'TXT' && n === '_dmarc.mocklive.test') {
    ans.push({ name: n, type: 16, TTL: 300, data: '"v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@mocklive.test"' });
  } else if (t === 'TXT' && n === '_mta-sts.mocklive.test') {
    ans.push({ name: n, type: 16, TTL: 300, data: '"v=STSv1; id=2026122801"' });
  } else if (t === 'TXT' && n === '_smtp._tls.mocklive.test') {
    ans.push({ name: n, type: 16, TTL: 300, data: '"v=TLSRPTv1; rua=mailto:tls@mocklive.test"' });
  } else if (t === 'TXT' && n === 'default._bimi.mocklive.test') {
    ans.push({ name: n, type: 16, TTL: 300, data: '"v=BIMI1; l=https://mocklive.test/logo.svg"' });
  } else if (t === 'CAA' && n === 'mocklive.test') {
    ans.push({ name: n, type: 257, TTL: 300, data: '0 issue "letsencrypt.org"' });
  }

  return { Status: 0, Answer: ans };
}

async function run() {
  const { server, url } = await startStaticServer(WEB_DIR);
  const browser = await chromium.launch({ headless: true });

  try {
    // 1) Desktop 1440x900
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();

    const errors = [];
    const unexpectedExternal = [];
    let cfHits = 0;
    let googleFallbackHits = 0;
    let simulateCfOutage = false;

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const txt = msg.text();
        if (simulateCfOutage && txt.includes('503')) return;
        errors.push(`console.error: ${txt}`);
      }
    });
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));

    // Intercept DoH calls to test both Cloudflare primary (0 errors) AND sticky fallback -> Google DoH
    await page.route('**/*', async (route) => {
      const reqUrl = route.request().url();
      if (reqUrl.startsWith(url)) {
        return route.continue();
      }
      if (reqUrl.startsWith('https://cloudflare-dns.com/dns-query')) {
        cfHits += 1;
        if (simulateCfOutage) {
          return route.fulfill({ status: 503, contentType: 'text/plain', body: 'simulated cf doh outage' });
        }
        const parsed = new URL(reqUrl);
        const body = buildDohJson(parsed.searchParams.get('name') || '', parsed.searchParams.get('type') || 'A');
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
      }
      if (reqUrl.startsWith('https://dns.google/resolve')) {
        googleFallbackHits += 1;
        const parsed = new URL(reqUrl);
        const body = buildDohJson(parsed.searchParams.get('name') || '', parsed.searchParams.get('type') || 'A');
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
      }
      unexpectedExternal.push(reqUrl);
      return route.abort();
    });

    await page.goto(url, { waitUntil: 'networkidle' });

    // Initial boot preset ("broken") runs 100% offline with 0 external requests
    await page.waitForSelector('[data-check-id="spf_lookups"]');
    assert.equal(cfHits, 0, 'Boot preset must not make any external network requests');
    assert.equal(googleFallbackHits, 0, 'Boot preset must not make any external network requests');
    assert.equal(await page.locator('.check-card').count(), 12);
    assert.equal(await page.locator('[data-check-id="spf_lookups"]').getAttribute('data-status'), 'fail');
    assert.equal(await page.locator('[data-check-id="rbl"]').getAttribute('data-status'), 'skipped');
    const brokenFixCount = await page.locator('.fix-card').count();
    assert.ok(brokenFixCount >= 4, `Expected >=4 DNS fixes on broken preset, got ${brokenFixCount}`);

    // Anchor target exists
    assert.equal(await page.locator('#cli-section').count(), 1);

    // Switch to Healthy A+ offline preset
    await page.click('button[data-preset="healthy"]');
    await page.waitForFunction(() => document.getElementById('scoreValue').textContent === '100');
    assert.equal(await page.locator('#gradeStamp').textContent(), 'A+');
    assert.equal(await page.locator('.fix-empty').count(), 1);

    // Switch to Listed + +all offline preset
    await page.click('button[data-preset="listed"]');
    await page.waitForFunction(() => document.getElementById('domainHeading').textContent === 'compromised-relay.example');
    assert.equal(await page.locator('[data-check-id="rbl"]').getAttribute('data-status'), 'fail');
    assert.equal(await page.locator('[data-check-id="spf_policy"]').getAttribute('data-status'), 'fail');

    // Run mocked Live DoH audit via Cloudflare primary (0 console errors)
    await page.fill('#domainInput', 'alice@mocklive.test');
    await page.fill('#selectorInput', 'custom2026');
    await page.click('#runAuditBtn');
    await page.waitForFunction(() => document.getElementById('domainHeading').textContent === 'mocklive.test');
    assert.ok(cfHits > 5, 'Expected Cloudflare DoH primary queries');
    assert.equal(googleFallbackHits, 0, 'Google DoH should not be called when Cloudflare succeeds');
    assert.equal(await page.locator('#scoreValue').textContent(), '100');
    assert.equal(await page.locator('#gradeStamp').textContent(), 'A+');
    assert.equal(await page.locator('[data-check-id="dkim"]').getAttribute('data-status'), 'pass');
    assert.equal(await page.locator('[data-check-id="rbl"]').getAttribute('data-status'), 'skipped');
    assert.match(await page.locator('#cliSnippet').textContent(), /npx mail-doctor mocklive\.test --selector custom2026 --strict/);

    // Verify automatic sticky failover to Google DoH when Cloudflare DoH returns 503
    simulateCfOutage = true;
    await page.click('#runAuditBtn');
    await page.waitForFunction(() => !document.getElementById('runAuditBtn').disabled);
    assert.ok(googleFallbackHits > 5, 'Expected automatic fallback to Google DoH on Cloudflare 503');
    assert.equal(await page.locator('#scoreValue').textContent(), '100');
    simulateCfOutage = false;

    // Check desktop horizontal overflow
    const desktopOverflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    assert.equal(desktopOverflow, false, 'Desktop 1440x900 must have zero horizontal overflow');
    await ctx.close();

    // 2) Mobile 390x844
    const mobileCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const mPage = await mobileCtx.newPage();
    mPage.on('console', (msg) => {
      if (msg.type() === 'error') errors.push(`mobile console.error: ${msg.text()}`);
    });
    mPage.on('pageerror', (err) => errors.push(`mobile pageerror: ${err.message}`));
    await mPage.route('**/*', (route) => {
      if (route.request().url().startsWith(url)) return route.continue();
      unexpectedExternal.push(route.request().url());
      return route.abort();
    });
    await mPage.goto(url, { waitUntil: 'networkidle' });
    await mPage.waitForSelector('[data-check-id="rbl"]');
    const mobileOverflow = await mPage.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    assert.equal(mobileOverflow, false, 'Mobile 390x844 must have zero horizontal overflow');
    await mobileCtx.close();

    assert.deepEqual(unexpectedExternal, [], `Unexpected external requests: ${unexpectedExternal.join(', ')}`);
    assert.deepEqual(errors, [], `Browser errors: ${errors.join('; ')}`);

    console.log('MAIL_DOCTOR_WEB_E2E_PASS: Desktop (1440x900) + Mobile (390x844), offline presets + DoH fallback + Spamhaus 127.255.255.254 immunity, 0 errors, 0 overflow!');
  } finally {
    await browser.close();
    server.close();
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
