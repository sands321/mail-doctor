import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { handleMcpMessage, MCP_TOOLS } from '../../src/mcp.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../../bin/mail-doctor.js');

function createMockResolver(zones) {
  return {
    async resolveMx(name) {
      return zones[name]?.MX || [];
    },
    async resolveTxt(name) {
      return zones[name]?.TXT || [];
    },
    async resolve4(name) {
      return zones[name]?.A || [];
    },
    async resolve6(name) {
      return zones[name]?.AAAA || [];
    },
    async resolveCaa(name) {
      return zones[name]?.CAA || [];
    },
  };
}

const WEAK_ZONES = {
  'acme-startup.io': {
    MX: [{ exchange: 'aspmx.l.google.com', priority: 1 }],
    TXT: [],
    CAA: [],
  },
  'aspmx.l.google.com': {
    A: ['142.250.27.27'],
    AAAA: [],
  },
  '_dmarc.acme-startup.io': {
    TXT: [],
  },
  '_mta-sts.acme-startup.io': {
    TXT: [],
  },
  '_smtp._tls.acme-startup.io': {
    TXT: [],
  },
  'default._bimi.acme-startup.io': {
    TXT: [],
  },
};

const HEALTHY_ZONES = {
  'cleanmail.example': {
    MX: [{ exchange: 'route1.mx.cloudflare.net', priority: 10 }],
    TXT: ['v=spf1 include:_spf.mx.cloudflare.net -all'],
    CAA: [{ critical: 0, issue: 'letsencrypt.org' }],
  },
  '_spf.mx.cloudflare.net': {
    TXT: ['v=spf1 ip4:104.30.0.0/19 ~all'],
  },
  'route1.mx.cloudflare.net': {
    A: ['162.159.205.11'],
    AAAA: [],
  },
  's2026._domainkey.cleanmail.example': {
    TXT: ['v=DKIM1; k=ed25519; p=MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE='],
  },
  '_dmarc.cleanmail.example': {
    TXT: ['v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@cleanmail.example; adkim=r; aspf=r'],
  },
  '_mta-sts.cleanmail.example': {
    TXT: ['v=STSv1; id=2026122901'],
  },
  '_smtp._tls.cleanmail.example': {
    TXT: ['v=TLSRPTv1; rua=mailto:tls@cleanmail.example'],
  },
  'default._bimi.cleanmail.example': {
    TXT: ['v=BIMI1; l=https://cleanmail.example/logo.svg'],
  },
  '11.205.159.162.zen.spamhaus.org': {
    A: ['127.255.255.254'],
  },
};

test('MCP protocol: initialize, ping, notifications silence, tools/list, and errors', async () => {
  const init = await handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(init.id, 1);
  assert.equal(init.result.serverInfo.name, 'mail-doctor');
  assert.equal(init.result.serverInfo.version, '0.2.0');
  assert.ok(init.result.capabilities.tools);

  const notif = await handleMcpMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(notif, null);

  const ping = await handleMcpMessage({ jsonrpc: '2.0', id: 2, method: 'ping' });
  assert.deepEqual(ping.result, {});

  const list = await handleMcpMessage({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
  assert.equal(list.result.tools.length, 2);
  assert.deepEqual(
    list.result.tools.map((t) => t.name),
    ['check_email_deliverability', 'get_dns_fix_records']
  );
  assert.equal(MCP_TOOLS.length, 2);

  const unknownTool = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'exec_shell', arguments: {} },
  });
  assert.equal(unknownTool.error.code, -32602);

  const unknownMethod = await handleMcpMessage({ jsonrpc: '2.0', id: 5, method: 'resources/read' });
  assert.equal(unknownMethod.error.code, -32601);

  const badVer = await handleMcpMessage({ jsonrpc: '1.0', id: 6, method: 'ping' });
  assert.equal(badVer.error.code, -32600);
});

test('MCP tool check_email_deliverability audits domain with custom selector and returns 12 checks + fixes', async () => {
  const resolver = createMockResolver(HEALTHY_ZONES);
  const res = await handleMcpMessage(
    {
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: {
        name: 'check_email_deliverability',
        arguments: { domain: 'cleanmail.example', selector: 's2026', doh: true },
      },
    },
    { resolver }
  );

  assert.equal(res.result.isError, false);
  const report = JSON.parse(res.result.content[0].text);
  assert.equal(report.domain, 'cleanmail.example');
  assert.equal(report.provider, 'Cloudflare Email Routing');
  assert.equal(report.checks.length, 12);
  assert.ok(report.score >= 95, `expected high score, got ${report.score}`);
  assert.ok(report.activeDkimSelectors.includes('s2026'));
  assert.equal(report.dnsFixes.length, 0);
});

test('MCP tool get_dns_fix_records generates Cloudflare + BIND fixes and respects dmarcPolicy', async () => {
  const weakResolver = createMockResolver(WEAK_ZONES);
  const resWeak = await handleMcpMessage(
    {
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: {
        name: 'get_dns_fix_records',
        arguments: { domain: 'acme-startup.io', dmarcPolicy: 'reject' },
      },
    },
    { resolver: weakResolver }
  );

  assert.equal(resWeak.result.isError, false);
  const dataWeak = JSON.parse(resWeak.result.content[0].text);
  assert.equal(dataWeak.domain, 'acme-startup.io');
  assert.equal(dataWeak.provider, 'Google Workspace');
  assert.equal(dataWeak.targetDmarcPolicy, 'reject');
  assert.ok(dataWeak.fixCount >= 4);

  const dmarcFix = dataWeak.fixes.find((f) => f.host === '_dmarc');
  assert.ok(dmarcFix, 'expected _dmarc fix');
  assert.match(dmarcFix.value, /p=reject;/);
  assert.match(dmarcFix.bindLine, /^_dmarc 300 IN TXT "/);

  const caaFix = dataWeak.fixes.find((f) => f.type === 'CAA');
  assert.ok(caaFix, 'expected CAA fix');
  assert.equal(caaFix.bindLine, '@ 300 IN CAA 0 issue "letsencrypt.org"');

  // Existing p=quarantine upgraded to requested p=reject
  const healthyResolver = createMockResolver(HEALTHY_ZONES);
  const resUpgrade = await handleMcpMessage(
    {
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: {
        name: 'get_dns_fix_records',
        arguments: { domain: 'cleanmail.example', selector: 's2026', dmarcPolicy: 'reject' },
      },
    },
    { resolver: healthyResolver }
  );
  assert.equal(resUpgrade.result.isError, false);
  const dataUpgrade = JSON.parse(resUpgrade.result.content[0].text);
  assert.equal(dataUpgrade.fixCount, 1);
  assert.equal(dataUpgrade.fixes[0].id, 'dmarc_policy_target');
  assert.match(dataUpgrade.fixes[0].value, /p=reject;/);
});

test('MCP security guard blocks SSRF/local/IP/shell-injection domains, invalid selectors & invalid dmarcPolicy', async () => {
  const resolver = createMockResolver({});
  const badDomains = [
    '',
    'localhost',
    '127.0.0.1',
    '169.254.169.254',
    '[::1]',
    'printer.local',
    'db.internal',
    'host.home.arpa',
    'example.com;cat /etc/passwd',
    '$(whoami).example.com',
  ];

  for (const domain of badDomains) {
    const r = await handleMcpMessage(
      {
        jsonrpc: '2.0',
        id: 20,
        method: 'tools/call',
        params: { name: 'check_email_deliverability', arguments: { domain } },
      },
      { resolver }
    );
    assert.equal(r.result.isError, true, `expected rejection for domain="${domain}"`);
  }

  const badSel = await handleMcpMessage(
    {
      jsonrpc: '2.0',
      id: 21,
      method: 'tools/call',
      params: {
        name: 'check_email_deliverability',
        arguments: { domain: 'example.com', selector: 'good,bad;inject' },
      },
    },
    { resolver }
  );
  assert.equal(badSel.result.isError, true);

  const badPolicy = await handleMcpMessage(
    {
      jsonrpc: '2.0',
      id: 22,
      method: 'tools/call',
      params: {
        name: 'get_dns_fix_records',
        arguments: { domain: 'example.com', dmarcPolicy: 'allow_all' },
      },
    },
    { resolver }
  );
  assert.equal(badPolicy.result.isError, true);
});

test('MCP stdio E2E over real child process (--mcp and mcp alias) emits strictly valid JSON-RPC frames', async () => {
  async function runStdioSession(cliArgs) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CLI_PATH, ...cliArgs], {
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => {
        stdout += d.toString();
      });
      child.stderr.on('data', (d) => {
        stderr += d.toString();
      });
      child.on('error', reject);
      child.on('close', (code) => resolve({ code, stdout, stderr }));

      const frames = [
        'not valid json',
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
        JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
        JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'check_email_deliverability', arguments: { domain: '127.0.0.1' } },
        }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: { name: 'get_dns_fix_records', arguments: { domain: 'localhost' } },
        }),
      ];
      child.stdin.write(`${frames.join('\n')}\n`);
      child.stdin.end();
    });
  }

  for (const args of [['--mcp'], ['mcp']]) {
    const { code, stdout, stderr } = await runStdioSession(args);
    assert.equal(code, 0, `expected exit 0 for ${args}, stderr=${stderr}`);
    assert.equal(stderr, '', `expected clean stderr for ${args}`);
    const lines = stdout.trim().split('\n').filter(Boolean);
    // 7 inputs minus 1 silent notification = strictly 6 JSON-RPC responses
    assert.equal(lines.length, 6, `expected 6 JSON-RPC responses for ${args}, got ${lines.length}`);
    const parsed = lines.map((l) => JSON.parse(l));
    assert.equal(parsed[0].error.code, -32700);
    assert.equal(parsed[1].id, 1);
    assert.equal(parsed[1].result.serverInfo.name, 'mail-doctor');
    assert.equal(parsed[1].result.serverInfo.version, '0.2.0');
    assert.deepEqual(parsed[2], { jsonrpc: '2.0', id: 2, result: {} });
    assert.equal(parsed[3].id, 3);
    assert.equal(parsed[3].result.tools.length, 2);
    assert.equal(parsed[4].id, 4);
    assert.equal(parsed[4].result.isError, true);
    assert.equal(parsed[5].id, 5);
    assert.equal(parsed[5].result.isError, true);
  }
});
