#!/usr/bin/env node
/**
 * mail-doctor CLI
 * Zero-dependency 12-point email deliverability & DNS health diagnostic tool.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import net from 'node:net';
import path from 'node:path';
import { runMailDoctor } from '../src/checks.js';
import { createDohResolver, createNodeDnsResolver } from '../src/dns-adapter.js';
import { formatReportText } from '../src/format.js';
import { startMcpStdioServer } from '../src/mcp.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));

function printHelp() {
  console.log(`mail-doctor v${pkg.version} — Zero-API-key 12-point Email Deliverability & DNS Diagnostic CLI

Usage:
  npx mail-doctor <domain> [options]
  npx mail-doctor --mcp                Run zero-key stdio MCP server for Cursor / Claude Code / Antigravity
  npx mail-doctor mcp                  Alias for --mcp

Options:
  --mcp                Start stdio JSON-RPC 2.0 MCP server (check_email_deliverability, get_dns_fix_records)
  --selector <s1,s2>   Extra DKIM selector(s) to probe in addition to Top 25
  --doh                Use DNS-over-HTTPS (Cloudflare + Google fallback; avoids UDP truncation & Fake-IP VPNs)
  --dns <ip>           Custom DNS resolver IP (e.g. 1.1.1.1 or 8.8.8.8)
  --json               Output structured JSON report (great for CI/CD)
  --no-rbl             Skip Spamhaus ZEN IP reputation lookup
  --timeout <ms>       Per-DNS-query timeout in milliseconds (default: 4500)
  --strict             Exit with code 1 if any check fails (CI gate mode)
  -v, --version        Show version
  -h, --help           Show this help message

Examples:
  npx mail-doctor stripe.com
  npx mail-doctor alice@example.com --selector s2026,transactional
  npx mail-doctor example.com --json --strict
`);
}

function parseArgs(argv) {
  const opts = {
    domain: null,
    selectors: [],
    doh: false,
    dnsServers: [],
    json: false,
    checkRbl: true,
    timeoutMs: 4500,
    strict: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--no-rbl') {
      opts.checkRbl = false;
    } else if (arg === '--doh') {
      opts.doh = true;
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--selector' || arg === '-s') {
      const next = argv[++i];
      if (!next) throw new Error('--selector requires a comma-separated value');
      opts.selectors.push(...next.split(',').map((s) => s.trim()).filter(Boolean));
    } else if (arg.startsWith('--selector=')) {
      opts.selectors.push(...arg.slice('--selector='.length).split(',').map((s) => s.trim()).filter(Boolean));
    } else if (arg === '--dns') {
      const next = argv[++i];
      if (!next || !net.isIP(next)) throw new Error('--dns requires a valid IPv4 or IPv6 resolver address (e.g. 1.1.1.1)');
      opts.dnsServers.push(next);
    } else if (arg.startsWith('--dns=')) {
      const val = arg.slice('--dns='.length);
      if (!net.isIP(val)) throw new Error('--dns requires a valid IPv4 or IPv6 resolver address (e.g. 1.1.1.1)');
      opts.dnsServers.push(val);
    } else if (arg === '--timeout') {
      const next = Number(argv[++i]);
      if (!Number.isFinite(next) || next < 500 || next > 30000) {
        throw new Error('--timeout must be between 500 and 30000 ms');
      }
      opts.timeoutMs = next;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!opts.domain) {
      opts.domain = arg;
    } else {
      throw new Error(`Unexpected extra argument: ${arg}`);
    }
  }
  return opts;
}

async function main() {
  try {
    const rawArgs = process.argv.slice(2);
    if (rawArgs.includes('--mcp') || rawArgs[0] === 'mcp') {
      startMcpStdioServer();
      return;
    }

    const opts = parseArgs(rawArgs);
    if (opts.version) {
      console.log(pkg.version);
      return;
    }
    if (opts.help || !opts.domain) {
      printHelp();
      process.exit(opts.help ? 0 : 2);
    }

    const resolver = opts.doh
      ? createDohResolver({ timeoutMs: opts.timeoutMs })
      : createNodeDnsResolver({
          timeoutMs: opts.timeoutMs,
          servers: opts.dnsServers.length ? opts.dnsServers : null,
        });
    const report = await runMailDoctor(opts.domain, {
      resolver,
      selectors: opts.selectors,
      checkRbl: opts.checkRbl,
      timeoutMs: opts.timeoutMs,
    });

    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatReportText(report));
    }

    if (opts.strict && report.counts.fail > 0) {
      process.exit(1);
    }
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

main();
