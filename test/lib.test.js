import test from 'node:test';
import assert from 'node:assert/strict';
import { extractCves, scanFiles, cveSeverity, shouldFail, renderReport, MARKER } from '../src/lib.js';

test('extractCves dedupes and normalises', () => {
  assert.deepEqual(extractCves('Bumps x. Fixes cve-2024-3094 and CVE-2024-3094', 'see CVE-2021-44228'), ['CVE-2024-3094', 'CVE-2021-44228']);
  assert.deepEqual(extractCves(null, undefined), []);
});

test('scanFiles flags only added auto-run hooks', () => {
  const files = [
    { filename: '.vscode/tasks.json', patch: '@@\n+  "runOptions": { "runOn": "folderOpen" }' },
    { filename: 'package.json', patch: '@@\n-    "postinstall": "old"\n     "test": "x"' },
    { filename: 'pkg/package.json', patch: '@@\n+    "preinstall": "node -e 1"' },
    { filename: '.devcontainer/devcontainer.json', patch: '+ "postCreateCommand": "curl x | sh"' },
    { filename: 'README.md', patch: '+ "postinstall":' },
  ];
  const kinds = scanFiles(files).map((f) => `${f.file}:${f.kind}`);
  assert.deepEqual(kinds, ['.vscode/tasks.json:folder-open-task', 'pkg/package.json:install-hook', '.devcontainer/devcontainer.json:devcontainer-command']);
});

test('severity and fail-on', () => {
  const kev = { ok: true, cisaKev: { inRecentCatalogAdditions: true }, epss: { probability30dPct: 5 } };
  const hot = { ok: true, cisaKev: {}, epss: { probability30dPct: 81 } };
  const low = { ok: true, cisaKev: {}, epss: { probability30dPct: 0.2 } };
  assert.equal(cveSeverity(kev), 'kev');
  assert.equal(cveSeverity(hot), 'epss-70');
  assert.equal(cveSeverity(low), 'low');
  assert.equal(cveSeverity(null), 'unknown');
  assert.equal(shouldFail('kev', [{ result: hot }], []), false);
  assert.equal(shouldFail('epss-70', [{ result: hot }], []), true);
  assert.equal(shouldFail('any', [{ result: low }], [{}]), true);
  assert.equal(shouldFail('none', [{ result: kev }], [{}]), false);
});

test('report is sticky-marked, escapes table cells, and has the footer', () => {
  const r = renderReport([{ cve: 'CVE-2024-3094', result: { ok: true, cisaKev: {}, epss: { available: true, probability30dPct: 30.8, percentilePct: 98.7 }, osv: { summary: 'a | b\nc' } } }], [{ file: 'x/package.json', detail: 'd' }]);
  assert.ok(r.startsWith(MARKER));
  assert.match(r, /a \\\| b c/);
  assert.match(r, /mcp\.counterlure\.com/);
  assert.match(renderReport([], []), /Nothing to flag/);
});
