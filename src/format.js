/**
 * Clean terminal formatter for mail-doctor diagnostic reports.
 */

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
};

function badge(status, useColor) {
  const map = {
    pass: ['PASS', C.green],
    warn: ['WARN', C.yellow],
    fail: ['FAIL', C.red],
    info: ['INFO', C.cyan],
    skipped: ['SKIP', C.gray],
  };
  const [label, col] = map[status] || ['INFO', C.cyan];
  return useColor ? `${col}${C.bold}[${label}]${C.reset}` : `[${label}]`;
}

export function formatReportText(report, { color = process.stdout.isTTY } = {}) {
  const lines = [];
  const paint = (code, str) => (color ? `${code}${str}${C.reset}` : str);
  const gradeColor =
    report.score >= 88 ? C.green : report.score >= 68 ? C.yellow : C.red;

  lines.push('');
  lines.push(
    paint(C.bold, `mail-doctor · ${report.domain}`) +
      '  ' +
      paint(gradeColor + C.bold, `${report.score}/100 (Grade ${report.grade})`)
  );
  lines.push(
    paint(
      C.dim,
      `Provider: ${report.provider} | Checks: ${report.counts.pass} pass, ${report.counts.warn} warn, ${report.counts.fail} fail, ${report.counts.info + report.counts.skipped} info/skip | Probed ${report.selectorsProbed} DKIM selectors`
    )
  );
  lines.push('');

  for (const chk of report.checks) {
    const pts = `${String(chk.earned).padStart(2, ' ')}/${String(chk.weight).padEnd(2, ' ')}`;
    lines.push(`${badge(chk.status, color)} ${paint(C.bold, chk.label)} ${paint(C.dim, `(${pts})`)}`);
    lines.push(`       ${chk.summary}`);
  }

  if (report.dnsFixes.length > 0) {
    lines.push('');
    lines.push(paint(C.bold + C.cyan, `Copy-Paste DNS Fixes (${report.dnsFixes.length})`));
    for (const fix of report.dnsFixes) {
      lines.push('');
      lines.push(`  [${fix.priority.toUpperCase()}] ${paint(C.bold, fix.title)}`);
      lines.push(`    Type : ${fix.type}`);
      lines.push(`    Host : ${fix.host}  (${fix.fqdn})`);
      lines.push(`    Value: ${fix.value}`);
      lines.push(paint(C.dim, `    Tip  : ${fix.cloudflareNote}`));
    }
  } else {
    lines.push('');
    lines.push(paint(C.green + C.bold, 'No blocking DNS fixes required — domain deliverability posture is healthy.'));
  }

  lines.push('');
  lines.push(
    paint(
      C.dim,
      'Web checker & docs: https://clydetools.com/tools/email-deliverability-test/ | Zero API keys · Local DNS only'
    )
  );
  lines.push('');
  return lines.join('\n');
}
