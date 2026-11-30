import test from 'node:test';
import assert from 'node:assert/strict';
import { extractCves, extractAdvisories, cvesFromOsv, scanFiles, cveSeverity, shouldFail, renderReport, isOwnComment, escapeData, MARKER } from '../src/lib.js';

const kinds = (files) => scanFiles(files).map((f) => `${f.file}:${f.kind}`);

test('extractCves dedupes and normalises', () => {
  assert.deepEqual(extractCves('Bumps x. Fixes cve-2024-3094 and CVE-2024-3094', 'see CVE-2021-44228'), ['CVE-2024-3094', 'CVE-2021-44228']);
  assert.deepEqual(extractCves(null, undefined), []);
});

test('advisory IDs are extracted and resolved through OSV aliases', () => {
  assert.deepEqual(
    extractAdvisories('Bump lodash (ghsa-35JH-r3h4-6jhm), RUSTSEC-2021-0078, PYSEC-2021-19 and GO-2022-0969'),
    ['GHSA-35jh-r3h4-6jhm', 'RUSTSEC-2021-0078', 'PYSEC-2021-19', 'GO-2022-0969'],
  );
  assert.deepEqual(cvesFromOsv({ id: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337', 'SNYK-JS-1'] }), ['CVE-2021-23337']);
  assert.deepEqual(cvesFromOsv({ id: 'CVE-2024-3094' }), ['CVE-2024-3094']);
  assert.deepEqual(cvesFromOsv(null), []);
});

test('scanFiles flags only added auto-run hooks', () => {
  assert.deepEqual(kinds([
    { filename: '.vscode/tasks.json', patch: '@@\n+  "runOptions": { "runOn": "folderOpen" }' },
    { filename: 'package.json', patch: '@@\n-    "postinstall": "old"\n     "test": "x"' },
    { filename: 'pkg/package.json', patch: '@@\n   "scripts": {\n+    "preinstall": "node -e 1"' },
    { filename: '.devcontainer/devcontainer.json', patch: '+ "postCreateCommand": "curl x | sh"' },
    { filename: 'README.md', patch: '+ "postinstall":' },
  ]), ['.vscode/tasks.json:folder-open-task', 'pkg/package.json:install-hook', '.devcontainer/devcontainer.json:devcontainer-command']);
});

test('package.json: hooks count only inside "scripts"; preprepare/postprepare; git and tarball deps', () => {
  // Patch-only: a "prepare" key under "config" is not a script.
  assert.deepEqual(kinds([{ filename: 'package.json', patch: '@@\n   "config": {\n+    "prepare": "x"\n   },\n   "scripts": {\n+    "postprepare": "node x"' }]),
    ['package.json:install-hook']);
  // With head content the check is exact.
  const content = JSON.stringify({ scripts: { test: 'x', preprepare: 'node a' }, config: { postinstall: 'nope' }, dependencies: { evil: 'github:someone/evil#main', ok: '^1.0.0', tar: 'https://x.example/t.tgz' } });
  const out = scanFiles([{ filename: 'package.json', patch: '@@\n+    "preprepare": "node a"\n+    "postinstall": "nope"\n+    "evil": "github:someone/evil#main"\n+    "ok": "^1.0.0"\n+    "tar": "https://x.example/t.tgz"', content }]);
  assert.deepEqual(out.map((f) => f.kind), ['install-hook', 'non-registry-dependency', 'non-registry-dependency']);
  assert.match(out[0].detail, /preprepare/);
  // repository.url is not a dependency.
  assert.deepEqual(kinds([{ filename: 'package.json', patch: '@@\n+    "url": "git+https://github.com/a/b.git"' }]), []);
});

test('new file types: VS Code settings/launch, yarnPath, build.rs, .envrc, submodules, husky, Python builds, pull_request_target', () => {
  assert.deepEqual(kinds([
    { filename: '.vscode/settings.json', patch: '+  "task.allowAutomaticTasks": "on"' },
    { filename: '.vscode/launch.json', patch: '+  "preLaunchTask": "build"' },
    { filename: '.yarnrc.yml', patch: '+yarnPath: .yarn/releases/yarn.cjs' },
    { filename: 'build.rs', patch: '+fn main() {}' },
    { filename: '.envrc', patch: '+export X=1' },
    { filename: '.gitmodules', patch: '+\turl = https://x.example/r.git' },
    { filename: '.husky/pre-commit', patch: '+npx lint-staged' },
    { filename: 'setup.py', patch: '+import subprocess' },
    { filename: 'pyproject.toml', patch: '+backend-path = ["."]' },
    { filename: '.github/workflows/ci.yml', patch: '+on: pull_request_target' },
    { filename: 'setup.py', status: 'removed' },
  ]), [
    '.vscode/settings.json:auto-tasks-enabled', '.vscode/launch.json:pre-launch-task', '.yarnrc.yml:yarnrc', 'build.rs:cargo-build-script',
    '.envrc:direnv', '.gitmodules:submodule-url', '.husky/pre-commit:git-hook', 'setup.py:setup-py-code', 'pyproject.toml:python-build-hook',
    '.github/workflows/ci.yml:pull-request-target',
  ]);
  const prt = scanFiles([{ filename: '.github/workflows/ci.yml', patch: '+on: pull_request_target', content: 'on: pull_request_target\n  ref: ${{ github.event.pull_request.head.sha }}' }]);
  assert.match(prt[0].detail, /checks out the PR head/);
});

test('missing patch: high-risk file is fetched-and-scanned or flagged as uninspected', () => {
  assert.deepEqual(kinds([{ filename: '.vscode/tasks.json' }, { filename: 'big.bin' }]), ['.vscode/tasks.json:uninspected-large-diff']);
  assert.deepEqual(kinds([{ filename: '.vscode/tasks.json', content: '{ "runOptions": { "runOn": "folderOpen" } }' }]), ['.vscode/tasks.json:folder-open-task']);
});

test('severity and fail-on', () => {
  const kev = { ok: true, cisaKev: { inCatalog: true }, epss: { probability30dPct: 5 } };
  const legacyKev = { ok: true, cisaKev: { inRecentCatalogAdditions: true }, epss: { probability30dPct: 5 } };
  const hot = { ok: true, cisaKev: { inCatalog: false }, epss: { probability30dPct: 81 } };
  const low = { ok: true, cisaKev: {}, epss: { probability30dPct: 0.2 } };
  assert.equal(cveSeverity(kev), 'kev');
  assert.equal(cveSeverity(legacyKev), 'kev');
  assert.equal(cveSeverity(hot), 'epss-70');
  assert.equal(cveSeverity(low), 'low');
  assert.equal(cveSeverity(null), 'unknown');
  assert.equal(shouldFail('kev', [{ result: hot }], []), false);
  assert.equal(shouldFail('epss-70', [{ result: hot }], []), true);
  assert.equal(shouldFail('any', [{ result: low }], [{}]), true);
  assert.equal(shouldFail('none', [{ result: kev }], [{}]), false);
});

test('report is sticky-marked, escapes table cells, shows advisory source, and can mark resolved', () => {
  const r = renderReport([{ cve: 'CVE-2024-3094', via: 'GHSA-xxxx-xxxx-xxxx', result: { ok: true, cisaKev: {}, epss: { available: true, probability30dPct: 30.8, percentilePct: 98.7 }, osv: { summary: 'a | b\nc' } } }], [{ file: 'x/package.json', detail: 'd' }]);
  assert.ok(r.startsWith(MARKER));
  assert.match(r, /a \\\| b c/);
  assert.match(r, /via GHSA-xxxx-xxxx-xxxx/);
  assert.match(r, /mcp\.counterlure\.com/);
  assert.match(renderReport([], []), /Nothing to flag/);
  assert.match(renderReport([], [], { resolved: true }), /Resolved/);
});

test('a file name with a backtick cannot break out of its code span', () => {
  const r = renderReport([], [{ file: 'a`[x](https://evil.example) @someone`.json', kind: 'install-hook', detail: 'd' }]);
  const line = r.split('\n').find((l) => l.startsWith('- '));
  assert.equal((line.match(/`/g) || []).length, 2);
  assert.ok(line.startsWith("- `a'[x]"));
});

test('only a bot-authored marker comment is treated as our own', () => {
  assert.equal(isOwnComment({ body: `${MARKER}\nfake`, user: { type: 'User', login: 'mallory' } }), false);
  assert.equal(isOwnComment({ body: `${MARKER}\nreal`, user: { type: 'Bot', login: 'github-actions[bot]' } }), true);
  assert.equal(isOwnComment({ body: 'other', user: { type: 'Bot' } }), false);
});

test('workflow-command data escapes line breaks', () => {
  assert.equal(escapeData('a\n::error::x%'), 'a%0A::error::x%25');
});
