/**
 * Zero-dependency MCP (Model Context Protocol) stdio JSON-RPC 2.0 server for mail-doctor.
 * Exposes 2 zero-API-key tools to Cursor, Claude Code, Antigravity, and other MCP hosts:
 *   1. check_email_deliverability — 12-point MX/SPF/DKIM/DMARC/MTA-STS/TLS-RPT/BIMI/CAA/RBL audit + DNS fixes
 *   2. get_dns_fix_records        — Actionable missing/weak DNS fix records (Cloudflare & BIND format)
 *
 * Supports newline-delimited JSON-RPC 2.0 (MCP 2024-11-05 / 2025-03-26 stdio transport).
 * Strictly never writes non-protocol text to stdout.
 */

import readline from 'node:readline';

import { runMailDoctor } from './checks.js';
import { createDohResolver, createNodeDnsResolver } from './dns-adapter.js';
import { normalizeDomain } from './domain.js';

const SERVER_INFO = Object.freeze({
  name: 'mail-doctor',
  version: '0.2.0',
});

const PROTOCOL_VERSION = '2024-11-05';
const VALID_DMARC_POLICIES = new Set(['none', 'quarantine', 'reject']);
const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/i;

export const MCP_TOOLS = Object.freeze([
  {
    name: 'check_email_deliverability',
    description:
      'Run a zero-API-key 12-point email deliverability and DNS health audit for a public domain (MX, recursive RFC 7208 SPF <=10 lookups, Top-25 + custom DKIM probe, DMARC, MTA-STS, TLS-RPT, BIMI, CAA, Spamhaus-safe RBL) and return score, grade, per-check breakdown, and copy-paste Cloudflare DNS fixes.',
    inputSchema: {
      type: 'object',
      required: ['domain'],
      properties: {
        domain: {
          type: 'string',
          description: 'Public domain name, email address, or URL to audit (e.g. example.com)',
        },
        selector: {
          type: 'string',
          description: 'Optional comma-separated custom DKIM selector(s) to probe alongside the built-in Top 25 (e.g. s2026,transactional)',
        },
        doh: {
          type: 'boolean',
          description: 'Use DNS-over-HTTPS (Cloudflare with Google fallback; default true to avoid UDP truncation and VPN Fake-IP resolvers)',
        },
        checkRbl: {
          type: 'boolean',
          description: 'Check public MX IPv4 hosts against Spamhaus ZEN with 127.255.255.* public-resolver immunity (default true)',
        },
      },
    },
  },
  {
    name: 'get_dns_fix_records',
    description:
      'Audit a public domain and return only the missing or weak email DNS fix records (SPF, DKIM, DMARC, MTA-STS, SMTP TLS-RPT, CAA) formatted for Cloudflare DNS and standard BIND zone paste, with optional target DMARC policy (none | quarantine | reject).',
    inputSchema: {
      type: 'object',
      required: ['domain'],
      properties: {
        domain: {
          type: 'string',
          description: 'Public domain name, email address, or URL to inspect (e.g. example.com)',
        },
        dmarcPolicy: {
          type: 'string',
          enum: ['none', 'quarantine', 'reject'],
          description: 'Optional target DMARC policy for generated _dmarc TXT fixes (none | quarantine | reject; default quarantine)',
        },
        selector: {
          type: 'string',
          description: 'Optional comma-separated custom DKIM selector(s) to check before recommending DKIM setup',
        },
        doh: {
          type: 'boolean',
          description: 'Use DNS-over-HTTPS (Cloudflare with Google fallback; default true)',
        },
      },
    },
  },
]);

function parseCustomSelectors(raw) {
  if (raw === undefined || raw === null || raw === '') return [];
  const items = Array.isArray(raw)
    ? raw.map((s) => String(s || '').trim())
    : typeof raw === 'string'
      ? raw.split(',').map((s) => s.trim())
      : null;

  if (!items) {
    throw new Error('selector must be a comma-separated string of valid DNS labels');
  }
  const filtered = items.filter(Boolean);
  if (filtered.length > 10) {
    throw new Error('At most 10 custom DKIM selectors are allowed per request');
  }
  for (const sel of filtered) {
    if (!SELECTOR_RE.test(sel)) {
      throw new Error(`Invalid DKIM selector "${sel}" (allowed: alphanumeric, hyphen, underscore, max 63 chars)`);
    }
  }
  return filtered;
}

function formatBindLine(fix) {
  const recType = String(fix.type || 'TXT').toUpperCase();
  const host = fix.host === '@' ? '@' : String(fix.host || '@');
  const val = String(fix.value || '');
  if (recType === 'TXT') {
    const escaped = val.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    return `${host} 300 IN TXT "${escaped}"`;
  }
  if (recType === 'CAA') {
    return `${host} 300 IN CAA ${val}`;
  }
  return `; ${host} (${recType}) -> ${val}`;
}

function applyTargetDmarcPolicy(domain, report, requestedPolicy) {
  const baseFixes = (report.dnsFixes || []).map((f) => ({ ...f }));
  if (!requestedPolicy) {
    return baseFixes;
  }

  let touchedDmarc = false;
  for (const fix of baseFixes) {
    if (fix.id === 'dmarc_add' || fix.id === 'dmarc_harden') {
      fix.value = String(fix.value || '').replace(/\bp=(none|quarantine|reject)\b/i, `p=${requestedPolicy}`);
      if (fix.id === 'dmarc_harden' && requestedPolicy === 'none') {
        fix.title = 'Publish DMARC monitor record (p=none) with aggregate reporting';
      } else if (fix.id === 'dmarc_harden') {
        fix.title = `Set DMARC enforcement policy to p=${requestedPolicy}`;
      }
      touchedDmarc = true;
    }
  }

  if (!touchedDmarc) {
    const dmarcCheck = (report.checks || []).find((c) => c.id === 'dmarc');
    const currentPolicy = String(dmarcCheck?.details?.tags?.p || '').toLowerCase();
    const currentRua = dmarcCheck?.details?.tags?.rua || `mailto:dmarc@${domain}`;
    const hasDuplicate = Array.isArray(dmarcCheck?.details?.records) && dmarcCheck.details.records.length > 1;
    if (!hasDuplicate && currentPolicy && currentPolicy !== requestedPolicy) {
      baseFixes.unshift({
        id: 'dmarc_policy_target',
        priority: requestedPolicy === 'reject' ? 'medium' : 'low',
        title: `Update DMARC policy from p=${currentPolicy} to p=${requestedPolicy}`,
        type: 'TXT',
        host: '_dmarc',
        fqdn: `_dmarc.${domain}`,
        value: `v=DMARC1; p=${requestedPolicy}; pct=100; rua=${currentRua}; adkim=r; aspf=r`,
        cloudflareNote: `Updates _dmarc.${domain} to your requested p=${requestedPolicy} policy while preserving aggregate reporting.`,
      });
    }
  }

  return baseFixes;
}

function buildResolver(useDoh, deps) {
  if (deps.resolver) return deps.resolver;
  const timeoutMs = deps.timeoutMs ?? 4500;
  return useDoh ? createDohResolver({ timeoutMs }) : createNodeDnsResolver({ timeoutMs });
}

export async function handleMcpMessage(msg, deps = {}) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return jsonRpcError(msg?.id ?? null, -32600, 'Invalid JSON-RPC 2.0 request');
  }

  const { id, method, params } = msg;

  // JSON-RPC 2.0 §4.1: notifications (missing id) MUST NOT receive a response frame
  if (!Object.prototype.hasOwnProperty.call(msg, 'id') || id === undefined) {
    return null;
  }

  if (method === 'initialize') {
    return jsonRpcResult(id, {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO,
    });
  }

  if (method === 'ping') {
    return jsonRpcResult(id, {});
  }

  if (method === 'tools/list') {
    return jsonRpcResult(id, { tools: MCP_TOOLS });
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};

    if (toolName !== 'check_email_deliverability' && toolName !== 'get_dns_fix_records') {
      return jsonRpcError(id, -32602, `Unknown tool: ${toolName}`);
    }

    try {
      const domain = normalizeDomain(args.domain);
      const selectors = parseCustomSelectors(args.selector);
      const useDoh = args.doh === undefined ? true : Boolean(args.doh);
      const resolver = buildResolver(useDoh, deps);

      if (toolName === 'check_email_deliverability') {
        const checkRbl = args.checkRbl === undefined ? true : Boolean(args.checkRbl);
        const report = await runMailDoctor(domain, {
          resolver,
          selectors,
          checkRbl,
          timeoutMs: deps.timeoutMs ?? 4500,
        });
        return jsonRpcResult(id, {
          content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
          isError: false,
        });
      }

      // get_dns_fix_records
      let requestedPolicy = null;
      if (args.dmarcPolicy !== undefined && args.dmarcPolicy !== null && args.dmarcPolicy !== '') {
        const p = String(args.dmarcPolicy).trim().toLowerCase();
        if (!VALID_DMARC_POLICIES.has(p)) {
          throw new Error(`Invalid dmarcPolicy "${args.dmarcPolicy}". Allowed values: none, quarantine, reject`);
        }
        requestedPolicy = p;
      }

      const report = await runMailDoctor(domain, {
        resolver,
        selectors,
        checkRbl: false,
        timeoutMs: deps.timeoutMs ?? 4500,
      });

      const fixes = applyTargetDmarcPolicy(domain, report, requestedPolicy).map((fix) => ({
        ...fix,
        bindLine: formatBindLine(fix),
      }));

      const payload = {
        domain: report.domain,
        checkedAt: report.checkedAt,
        provider: report.provider,
        score: report.score,
        grade: report.grade,
        targetDmarcPolicy: requestedPolicy || 'quarantine',
        fixCount: fixes.length,
        fixes,
        bindZoneSnippet: fixes.map((f) => f.bindLine).join('\n'),
      };

      return jsonRpcResult(id, {
        content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
        isError: false,
      });
    } catch (err) {
      return jsonRpcResult(id, {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                ok: false,
                code: err?.code || 'INVALID_INPUT',
                error: err?.message || 'Tool execution failed',
              },
              null,
              2
            ),
          },
        ],
        isError: true,
      });
    }
  }

  return jsonRpcError(id ?? null, -32601, `Method not found: ${method}`);
}

export function startMcpStdioServer(deps = {}) {
  const input = deps.input || process.stdin;
  const output = deps.output || process.stdout;
  const rl = readline.createInterface({ input, crlfDelay: Infinity });

  const safeWrite = (payload) => {
    if (!output.destroyed && output.writable) {
      output.write(`${JSON.stringify(payload)}\n`);
    }
  };

  if (typeof output.on === 'function') {
    output.on('error', (err) => {
      if (err && err.code === 'EPIPE') rl.close();
    });
  }

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      safeWrite(jsonRpcError(null, -32700, 'Parse error'));
      return;
    }
    const reply = await handleMcpMessage(parsed, deps);
    if (reply !== null) {
      safeWrite(reply);
    }
  });

  return rl;
}

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}
