/**
 * DNS resolver adapters for mail-doctor (zero dependencies):
 *  1) createNodeDnsResolver: native Node.js dns/promises with per-query timeout & optional --dns IP
 *  2) createDohResolver: DNS-over-HTTPS via Cloudflare (primary) + Google (sticky fallback)
 *     Avoids UDP TXT truncation on large enterprise apex zones and bypasses Fake-IP VPN resolvers.
 */

import dns from 'node:dns/promises';

function withTimeout(promise, ms, fallback) {
  let timer;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => resolve(fallback), ms);
  });
  return Promise.race([
    promise.then((val) => {
      clearTimeout(timer);
      return val;
    }).catch(() => {
      clearTimeout(timer);
      return fallback;
    }),
    timeout,
  ]);
}

export function unquoteTxtData(raw) {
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

export function createNodeDnsResolver({ timeoutMs = 4500, servers = null } = {}) {
  let backend = dns;
  if (Array.isArray(servers) && servers.length > 0) {
    const custom = new dns.Resolver();
    custom.setServers(servers);
    backend = custom;
  }

  return {
    async resolveTxt(host) {
      const rows = await withTimeout(backend.resolveTxt(host), timeoutMs, []);
      if (!Array.isArray(rows)) return [];
      return rows.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks)));
    },
    async resolveMx(host) {
      const rows = await withTimeout(backend.resolveMx(host), timeoutMs, []);
      if (!Array.isArray(rows)) return [];
      return rows
        .map((r) => ({
          exchange: String(r.exchange || '').toLowerCase().replace(/\.$/, ''),
          priority: Number(r.priority || 0),
        }))
        .sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange));
    },
    async resolve4(host) {
      const rows = await withTimeout(backend.resolve4(host), timeoutMs, []);
      return Array.isArray(rows) ? rows : [];
    },
    async resolve6(host) {
      const rows = await withTimeout(backend.resolve6(host), timeoutMs, []);
      return Array.isArray(rows) ? rows : [];
    },
    async resolveCaa(host) {
      const rows = await withTimeout(backend.resolveCaa(host), timeoutMs, []);
      return Array.isArray(rows) ? rows : [];
    },
  };
}

export function createDohResolver({ timeoutMs = 5000, fetchImpl = globalThis.fetch } = {}) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('DNS-over-HTTPS requires Node.js >= 18 with global fetch');
  }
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
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const res = await fetchImpl(url, {
          method: 'GET',
          headers: { Accept: 'application/dns-json' },
          signal: ctrl.signal,
        });
        clearTimeout(timer);
        if (!res.ok) {
          if (url === cfUrl) cfFailed = true;
          continue;
        }
        const json = await res.json();
        answers = Array.isArray(json.Answer) ? json.Answer : [];
        break;
      } catch {
        clearTimeout(timer);
        if (url === cfUrl) cfFailed = true;
      }
    }

    cache.set(key, answers);
    return answers;
  }

  return {
    async resolveTxt(host) {
      const ans = await queryDoh(host, 'TXT');
      return ans.filter((r) => r.type === 16).map((r) => unquoteTxtData(r.data));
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
