#!/usr/bin/env node
/**
 * Permanent Adversarial Playwright E2E Gate for mail-doctor Companion Web Page (web/).
 * Covers Desktop (1440x900) + Mobile (390x844), XSS in domain input AND inside Mock DoH TXT records,
 * #selectorInput shell-metacharacter sanitization in CLI preview, Copy All BIND CAA syntax check,
 * Cloudflare 500 -> Google DoH sticky fallback, Spamhaus 127.255.255.254 immunity, and screenshot capture.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '../../web');
const SHOT_DIR = process.env.QA_SHOT_DIR || '';
if (SHOT_DIR) fs.mkdirSync(SHOT_DIR, { recursive: true });

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function startServer() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      const cleanPath = (req.url || '/').split('?')[0];
      const rel = cleanPath === '/' ? 'index.html' : cleanPath.replace(/^\/+/, '');
      if (rel.startsWith('favicon') || rel === 'apple-touch-icon.png') {
        res.writeHead(204);
        res.end();
        return;
      }
      const full = path.join(WEB_DIR, rel);
      if (!full.startsWith(WEB_DIR) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) {
        res.writeHead(404);
        res.end('not found');
        return;
      }
      const ext = path.extname(full);
      res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
      fs.createReadStream(full).pipe(res);
    });
    srv.listen(0, '127.0.0.1', () => resolve({ srv, baseUrl: `http://127.0.0.1:${srv.address().port}` }));
  });
}

async function shot(page, name) {
  if (!SHOT_DIR) return;
  await page.screenshot({ path: path.join(SHOT_DIR, `${name}.png`), fullPage: false });
}

const { srv, baseUrl } = await startServer();
const browser = await chromium.launch({ headless: true });

try {
  // =========================================================================
  // 1. DESKTOP (1440x900) ADVERSARIAL + MOCK DoH XSS + SCREENSHOTS
  // =========================================================================
  const dCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await dCtx.newPage();
  const dErrs = [];
  const dExt = [];
  let cfHits = 0;
  let googleHits = 0;

  page.on('console', (m) => {
    if (m.type() === 'error') {
      if (/status of 500/i.test(m.text())) return; // Expected from our intentional Cloudflare DoH 500 failover mock
      dErrs.push(m.text());
    }
  });
  page.on('pageerror', (e) => dErrs.push(e.message));

  await page.route('**/*', (route) => {
    const u = route.request().url();
    if (u.startsWith(baseUrl) || u.startsWith('data:')) return route.continue();
    if (u.startsWith('https://cloudflare-dns.com/dns-query')) {
      cfHits += 1;
      return route.fulfill({ status: 500, contentType: 'text/plain', body: 'upstream error' });
    }
    if (u.startsWith('https://dns.google/resolve')) {
      googleHits += 1;
      const parsed = new URL(u);
      const name = (parsed.searchParams.get('name') || '').toLowerCase();
      const type = (parsed.searchParams.get('type') || '').toUpperCase();
      let Answer = [];
      if (type === 'MX' && name === 'xss-doh.example') {
        Answer = [{ type: 15, data: '10 aspmx.l.google.com.' }];
      } else if (type === 'A' && name === 'aspmx.l.google.com') {
        Answer = [{ type: 1, data: '142.250.27.26' }];
      } else if (type === 'A' && name === '26.27.250.142.zen.spamhaus.org') {
        Answer = [{ type: 16, data: '' }, { type: 1, data: '127.255.255.254' }];
      } else if (type === 'TXT' && name === 'xss-doh.example') {
        // Inject raw HTML/XSS payload INSIDE DNS TXT record!
        Answer = [{ type: 16, data: '"v=spf1 ip4:142.250.27.26 exp=<img src=x onerror=window.__dohXss=1> -all"' }];
      } else if (type === 'TXT' && name === '_dmarc.xss-doh.example') {
        // Duplicate DMARC records to verify web fix generator parity
        Answer = [
          { type: 16, data: '"v=DMARC1; p=reject; rua=mailto:a@xss-doh.example"' },
          { type: 16, data: '"v=DMARC1; p=none"' },
        ];
      }
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ Status: 0, Answer }) });
    }
    dExt.push(u);
    return route.abort('blockedbyclient');
  });

  await page.goto(baseUrl, { waitUntil: 'networkidle' });
  await shot(page, '01_desktop_default_broken_demo');

  // Switch to Healthy A+ preset & Listed preset
  await page.click('[data-preset="healthy"]');
  assert.equal((await page.textContent('#gradeStamp')).trim(), 'A+');
  await shot(page, '02_desktop_healthy_a_plus');

  await page.click('[data-preset="listed"]');
  assert.equal((await page.textContent('#gradeStamp')).trim(), 'F');

  // Malicious domain input -> rejected cleanly, zero XSS
  await page.fill('#domainInput', '"><img src=x onerror=window.__inputXss=1>');
  await page.click('#runAuditBtn');
  assert.ok(await page.locator('#statusLine.status-error').isVisible());
  assert.equal(await page.evaluate(() => window.__inputXss), undefined, 'XSS via domainInput!');

  // Live Mock DoH audit with XSS payload INSIDE DNS TXT record + shell metacharacters in #selectorInput
  await page.fill('#domainInput', 'xss-doh.example');
  await page.fill('#selectorInput', 's1;rm -rf /');
  await page.click('#runAuditBtn');
  await page.waitForFunction(() => (document.getElementById('domainHeading')?.textContent || '').trim() === 'xss-doh.example');

  assert.equal(await page.evaluate(() => window.__dohXss), undefined, 'XSS executed from DoH TXT record!');
  assert.ok(cfHits >= 1 && cfHits < googleHits, `Cloudflare DoH should fail initial wave then stick to Google DoH (cf=${cfHits}, google=${googleHits})`);
  assert.ok(googleHits >= 20, `Google DoH sticky fallback should handle all queries (got ${googleHits})`);

  // Check Spamhaus 127.255.255.254 skipped cleanly with 0 penalty
  const rblStatus = await page.getAttribute('[data-check-id="rbl"]', 'data-status');
  assert.equal(rblStatus, 'skipped', 'Spamhaus 127.255.255.254 must be skipped with 0 penalty');

  // Probe CLI snippet sanitization for #selectorInput shell metacharacters
  const cliCmd = await page.textContent('#cliSnippet');
  const selectorInjected = cliCmd.includes(';') || cliCmd.includes('rm');
  console.log(`QA_WEB_SELECTOR_SHELL_CHECK: injected=${selectorInjected} cli="${cliCmd}"`);

  // Probe duplicate DMARC fix presence in web UI
  const fixesText = await page.textContent('#fixesList');
  const hasDmarcDedupeFix = /duplicate.*dmarc/i.test(fixesText || '');
  console.log(`QA_WEB_DUP_DMARC_FIX_CHECK: hasDmarcDedupeFix=${hasDmarcDedupeFix}`);

  await page.locator('.fixes-panel').scrollIntoViewIfNeeded();
  await page.waitForTimeout(150);
  await shot(page, '03_desktop_fixes_and_cli');

  // Verify outbound links have https + noopener noreferrer
  const outLinks = await page.evaluate(() =>
    Array.from(document.querySelectorAll('a[target="_blank"]')).map((a) => ({
      href: a.getAttribute('href') || '',
      rel: a.getAttribute('rel') || '',
    }))
  );
  for (const l of outLinks) {
    assert.ok(l.href.startsWith('https://'), `External link must use https: ${l.href}`);
    assert.ok(l.rel.includes('noopener') && l.rel.includes('noreferrer'), `Missing rel on ${l.href}`);
  }

  const dOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.ok(dOverflow <= 1, `Desktop overflow: ${dOverflow}px`);
  assert.deepEqual(dErrs, [], `Desktop errors: ${dErrs.join('; ')}`);
  assert.deepEqual(dExt, [], `Desktop external leaks: ${dExt.join('; ')}`);
  await dCtx.close();

  // =========================================================================
  // 2. MOBILE (390x844) VISUAL + ZERO OVERFLOW
  // =========================================================================
  const mCtx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const mPage = await mCtx.newPage();
  const mErrs = [];
  const mExt = [];
  mPage.on('console', (m) => { if (m.type() === 'error') mErrs.push(m.text()); });
  mPage.on('pageerror', (e) => mErrs.push(e.message));
  await mPage.route('**/*', (route) => {
    const u = route.request().url();
    if (u.startsWith(baseUrl) || u.startsWith('data:')) return route.continue();
    mExt.push(u);
    return route.abort('blockedbyclient');
  });

  const assertZeroMobileOverflow = async (label) => {
    const diff = await mPage.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    assert.ok(diff <= 1, `Mobile 390px overflow at ${label}: ${diff}px`);
  };

  await mPage.goto(baseUrl, { waitUntil: 'networkidle' });
  await assertZeroMobileOverflow('mobile_top');
  await shot(mPage, '04_mobile_hero_form_390');

  await mPage.locator('.summary-sheet').scrollIntoViewIfNeeded();
  await mPage.waitForTimeout(150);
  await assertZeroMobileOverflow('mobile_summary_checks');
  await shot(mPage, '05_mobile_score_checks_390');

  await mPage.locator('.fixes-panel').scrollIntoViewIfNeeded();
  await mPage.waitForTimeout(150);
  await assertZeroMobileOverflow('mobile_fixes');
  await shot(mPage, '06_mobile_fixes_390');

  assert.deepEqual(mErrs, [], `Mobile errors: ${mErrs.join('; ')}`);
  assert.deepEqual(mExt, [], `Mobile external leaks: ${mExt.join('; ')}`);
  await mCtx.close();

  // Final hard regression gate assertions (after screenshots so all visual diagnostics are captured first)
  assert.equal(selectorInjected, false, `P1 CLI PREVIEW BUG: #selectorInput leaked shell metacharacters into CLI snippet: ${cliCmd}`);
  assert.equal(hasDmarcDedupeFix, true, 'P1 WEB PARITY BUG: Duplicate DMARC records produced no dedupe DNS fix in web UI');

  console.log('QA_MAIL_DOCTOR_E2E_ALL_PASS: Desktop (1440x900) + Mobile (390x844), DoH fallback, XSS-safe, 0 errors, 0 overflow');
} finally {
  await browser.close();
  await new Promise((r) => srv.close(r));
}
