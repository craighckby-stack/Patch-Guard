/**
 * Zero-dependency Node HTTP preview server for patchguard (port 3000).
 * Keeps container preview health checks green while displaying live self-test results
 * and copy-paste integration snippets for CLI, Library, MCP, and GitHub Actions.
 */

import http from 'node:http';
import { runSelfTest } from './src/selftest.js';

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderHtml(): string {
  const report = runSelfTest();
  const rows = report.results
    .map(
      (r) =>
        `<tr>
          <td><span class="badge ${r.ok ? 'pass' : 'fail'}">${r.ok ? 'PASS' : 'FAIL'}</span></td>
          <td class="mono">${escapeHtml(r.category)}</td>
          <td>${escapeHtml(r.title)}</td>
          <td class="muted">${escapeHtml(r.detail)}</td>
        </tr>`
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>patchguard — Deterministic Patch &amp; Commit Firewall</title>
  <style>
    :root { color-scheme: dark; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: #0a0c10; color: #e5e7eb; line-height: 1.5; }
    main { max-width: 1040px; margin: 0 auto; padding: 36px 20px 64px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 12px; border-bottom: 1px solid #1f2430; padding-bottom: 20px; margin-bottom: 28px; }
    h1 { margin: 0; font-size: 1.75rem; letter-spacing: -0.02em; color: #f9fafb; }
    h2 { margin: 32px 0 12px; font-size: 1.05rem; text-transform: uppercase; letter-spacing: 0.08em; color: #9ca3af; }
    .sub { margin: 6px 0 0; color: #9ca3af; font-size: 0.95rem; }
    .pill { display: inline-block; padding: 4px 10px; border-radius: 6px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.8rem; font-weight: 600; background: ${report.ok ? '#052e16' : '#450a0a'}; color: ${report.ok ? '#4ade80' : '#f87171'}; border: 1px solid ${report.ok ? '#166534' : '#991b1b'}; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 14px; }
    .card { background: #11151d; border: 1px solid #1f2430; border-radius: 8px; padding: 16px; }
    .card h3 { margin: 0 0 8px; font-size: 0.9rem; color: #f3f4f6; }
    pre { margin: 0; background: #07090d; border: 1px solid #1b202b; border-radius: 6px; padding: 10px 12px; overflow-x: auto; font-size: 0.78rem; color: #cbd5e1; font-family: ui-monospace, SFMono-Regular, monospace; }
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; background: #11151d; border: 1px solid #1f2430; border-radius: 8px; overflow: hidden; }
    th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid #1b202b; vertical-align: top; }
    th { background: #0d1118; color: #9ca3af; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; }
    tr:last-child td { border-bottom: none; }
    .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-family: ui-monospace, monospace; font-size: 0.7rem; font-weight: 700; }
    .badge.pass { background: #052e16; color: #4ade80; }
    .badge.fail { background: #450a0a; color: #f87171; }
    .mono { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.78rem; color: #93c5fd; }
    .muted { color: #9ca3af; font-size: 0.8rem; }
  </style>
</head>
<body>
  <main>
    <header>
      <div>
        <h1>patchguard</h1>
        <p class="sub">100% deterministic, offline patch &amp; commit firewall for LLM coding agents, CI, and Git hooks.</p>
      </div>
      <span class="pill">${report.passed}/${report.total} EVALS PASSED · FN ${(report.scorecard.falseNegativeRate * 100).toFixed(1)}% · FP ${(report.scorecard.falsePositiveRate * 100).toFixed(1)}% · ${report.durationMs}ms</span>
    </header>

    <section class="grid">
      <div class="card">
        <h3>CLI &amp; Pre-Commit Hook</h3>
        <pre>npx --no-install patchguard verify
npx --no-install patchguard check src/file.ts --baseline orig.ts
npx --no-install patchguard staged
npx --no-install patchguard init-hooks</pre>
      </div>
      <div class="card">
        <h3>MCP Server (stdio JSON-RPC)</h3>
        <pre>{
  "mcpServers": {
    "patchguard": {
      "command": "npx",
      "args": ["-p", "@craighckby-stack/patchguard", "patchguard-mcp"]
    }
  }
}</pre>
      </div>
      <div class="card">
        <h3>Library API</h3>
        <pre>import { validatePatch } from '@craighckby-stack/patchguard';

const res = validatePatch({
  filePath: 'src/app.ts',
  originalContent,
  content: proposedCode,
});</pre>
      </div>
    </section>

    <h2>Live Adversarial Eval Corpus (${report.total} fixtures)</h2>
    <table>
      <thead>
        <tr><th>Status</th><th>Category</th><th>Fixture</th><th>Result</th></tr>
      </thead>
      <tbody>
        ${rows}
      </tbody>
    </table>
  </main>
</body>
</html>`;
}

const server = http.createServer((req, res) => {
  const url = (req.url || '/').split('?')[0];

  if (url === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, service: 'patchguard' }));
    return;
  }

  if (url === '/api/selftest') {
    const report = runSelfTest();
    res.writeHead(report.ok ? 200 : 500, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(report, null, 2));
    return;
  }

  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(renderHtml());
});

server.listen(PORT, HOST, () => {
  console.log(`patchguard preview server listening on http://${HOST}:${PORT}`);
});
