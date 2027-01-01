# mail-doctor

Zero-dependency 12-point email deliverability & DNS health diagnostic CLI and stdio MCP server (MX, recursive RFC 7208 SPF `<=10` lookup counter, Top-25 concurrent DKIM probe, DMARC, MTA-STS, TLS-RPT, BIMI, CAA, Spamhaus-safe RBL) with copy-paste Cloudflare DNS fixes.

No API keys. No accounts. No telemetry. Pure local DNS queries directly from your machine.

- Interactive Web Checker (100% browser-local via DNS-over-HTTPS): [clydetools.com/tools/email-deliverability-test/](https://clydetools.com/tools/email-deliverability-test/)
- Companion Local B2B List Pre-Cleaner (`$0`, `0` port-25 SMTP): [lead-scrub](https://github.com/sands321/lead-scrub) (`npx lead-scrub` to strip bad syntax, typos, duplicates, disposable domains, role mailboxes & dead MX locally before paid verification)
- License: MIT

![mail-doctor CLI preview — 12-point email deliverability and DNS health report](./docs/preview.png)

## Quick Start

```bash
# Diagnose any domain directly via npm (or paste an email address / URL)
npx mail-doctor stripe.com

# Use DNS-over-HTTPS (avoids UDP truncation on large TXT zones & Fake-IP VPN resolvers)
npx mail-doctor stripe.com --doh

# Probe custom DKIM selectors on top of the built-in Top 25
npx mail-doctor example.com --selector s2026,transactional

# JSON output + CI gate (exit 1 on any failing check)
npx mail-doctor example.com --json --strict

# Skip Spamhaus ZEN IP check
npx mail-doctor example.com --no-rbl

# Start zero-key stdio MCP server (Cursor / Claude Code / Antigravity)
npx mail-doctor --mcp
```

## MCP Server Setup (Cursor / Claude Code / Antigravity)

Add `mail-doctor` to your `mcp_config.json`, `.mcp.json`, or `~/.cursor/mcp.json` (zero API keys required):

```json
{
  "mcpServers": {
    "mail-doctor": {
      "command": "npx",
      "args": ["-y", "mail-doctor", "--mcp"]
    }
  }
}
```

Exposed MCP tools:
- `check_email_deliverability`: Runs the full 12-point DNS & email deliverability audit for any public domain (optional `selector`, `doh=true`, `checkRbl=true`) and returns score, grade, per-check breakdown, and copy-paste Cloudflare DNS fixes.
- `get_dns_fix_records`: Audits missing/weak SPF, DKIM, DMARC, MTA-STS, TLS-RPT, and CAA records (optional `dmarcPolicy`: `none` | `quarantine` | `reject`) and returns Cloudflare DNS fields plus ready-to-paste BIND zone lines.

## Why mail-doctor?

1. `Recursive SPF <= 10 lookup counter (RFC 7208)`: Most quick checkers only read the top-level TXT record. `mail-doctor` walks nested `include:` and `redirect=` chains (with cycle and depth guards) to catch hidden SPF PermErrors before your emails land in spam.
2. `Zero Spamhaus false positives`: Public DNS resolvers (`1.1.1.1`, `8.8.8.8`) receive `127.255.255.252 / .254 / .255` refusal codes from `zen.spamhaus.org`. Many legacy tools mistakenly flag clean domains as blacklisted. `mail-doctor` explicitly distinguishes resolver refusal codes (`SKIP · 0 penalty`) from real `127.0.0.2–11` listings.
3. `Concurrent Top-25 DKIM discovery`: Probes 25 popular selectors (`google`, `selector1`, `selector2`, `k1`, `resend`, `brevo1`, `mailgun`, `postmark`, `protonmail`, `cf2024-1`, etc.) plus custom `--selector` flags, detecting both active RSA/Ed25519 keys and revoked empty `p=` keys.
4. `Copy-paste Cloudflare DNS fixes`: Automatically generates tailored `TXT` / `CAA` fix snippets matched to your detected mail provider (Google Workspace, Microsoft 365, Cloudflare Email Routing, Fastmail, Proton, Zoho, Amazon SES, etc.).

## The 12 Diagnostic Checks (0–100 Score)

| # | Check | Weight | What it verifies |
| --- | --- | --- | --- |
| 1 | `MX Records & Provider` | 10 | Valid MX records, Null MX (RFC 7505), provider detection |
| 2 | `MX Host IP Resolution` | 6 | Top MX hosts resolve to public A/AAAA IPs (flags dangling/private IPs) |
| 3 | `SPF Record Uniqueness` | 10 | Strictly one `v=spf1` TXT record (flags 0 or >1 PermError) |
| 4 | `SPF Recursive Lookups (<=10)` | 14 | Full recursive `include`/`redirect`/`a`/`mx`/`exists`/`ptr` budget + loop guard |
| 5 | `SPF Enforcement Policy` | 8 | Checks `-all` / `~all` vs weak `?all` or critical `+all` |
| 6 | `DKIM Keys (Top-25 + Custom)` | 14 | Active public key presence, RSA bit-length estimate, revoked `p=` detection |
| 7 | `DMARC Policy & Reporting` | 16 | Uniqueness, `p=reject`/`quarantine`/`none`, `pct`, and `rua=` reporting |
| 8 | `MTA-STS Transport Security` | 4 | `_mta-sts` `v=STSv1; id=...` presence |
| 9 | `SMTP TLS-RPT Reporting` | 3 | `_smtp._tls` `v=TLSRPTv1; rua=...` presence |
| 10 | `BIMI Brand Indicator` | 3 | `default._bimi` `v=BIMI1; l=...` SVG logo & VMC presence |
| 11 | `CAA Certificate Policy` | 4 | Domain CAA authorization records |
| 12 | `Spamhaus ZEN RBL (Resolver-Safe)` | 8 | Checks public MX IPv4s while safely skipping `127.255.255.*` block codes |

## Fixing Deliverability Beyond DNS

Passing all 12 DNS checks is step one. Before spending per-email cloud credits, you can pre-clean recipient CSV/JSON lists locally at `$0` (`0` port-25 SMTP) with our companion tool [lead-scrub](https://github.com/sands321/lead-scrub) (`npx lead-scrub leads.csv --doh`). If emails still bounce, hit spam traps, or need reliable sending infrastructure and inbox warmup, these established tools address the rest of the deliverability stack:

> FTC Affiliate Disclosure: Links explicitly marked `(Partner Link)` below (`ZeroBounce`) are affiliate links that help fund ongoing maintenance of this MIT open-source tool at zero extra cost to you. All other vendor links (`Brevo`, `Postmark`, `Resend`, `Instantly`, `Smartlead`) point to clean official pages. DNS diagnostics, scores, and recommendations remain strictly independent.

| Category | Provider | Free Tier / Pricing | Best For | Link |
| --- | --- | --- | --- | --- |
| `Email List Verification` | `ZeroBounce` | `100 free email verifications/mo` | Verify bounces, spam traps & invalid addresses before sending to protect domain reputation | [zerobounce.net (Partner Link)](https://www.zerobounce.net/members/signin/register?ref_code=aff-a5de8cebab454770) |
| `Transactional & Marketing SMTP` | `Brevo` | `300 emails/day free` | Startup transactional SMTP + marketing automation with guided SPF/DKIM setup | [brevo.com](https://www.brevo.com/) |
| `Transactional Email` | `Postmark` | `100 emails/mo free (dev)` | Fast, isolated transactional delivery streams separated from bulk marketing mail | [postmarkapp.com](https://postmarkapp.com/) |
| `Developer Email API` | `Resend` | `3,000 emails/mo free (100/day)` | Developer-first transactional API with React Email & guided DNS records | [resend.com](https://resend.com/) |
| `Outbound & Warmup` | `Instantly` | `Paid plans (14-day trial)` | Automated inbox warmup & multi-sender cold outbound deliverability | [instantly.ai](https://instantly.ai/) |
| `Outbound & Warmup` | `Smartlead` | `Paid plans (14-day trial)` | Agency multi-inbox rotation, automated warmup & unified reply management | [smartlead.ai](https://www.smartlead.ai/) |

Published free tiers and trial terms are subject to change; verify current pricing directly on each provider's website.

## Programmatic Usage

```js
import { runMailDoctor } from 'mail-doctor';

const report = await runMailDoctor('example.com', {
  selectors: ['custom2026'],
  checkRbl: true,
});

console.log(report.score, report.grade, report.dnsFixes);
```

## Sponsoring mail-doctor

`mail-doctor` is free, open-source, and MIT-licensed. Email infrastructure providers, deliverability platforms, and security teams can sponsor ongoing RFC coverage and selector maintenance — see [SPONSORS.md](./SPONSORS.md).

## Development & Tests

```bash
npm run test:unit
npm run test:e2e
npm test
```

## License

MIT © Clyde Labs
