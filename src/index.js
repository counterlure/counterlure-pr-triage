// Entry point. Reads the PR from the event payload, asks Counterlure about any CVEs, scans added lines for
// auto-run hooks, writes the job summary and (optionally) one sticky PR comment. No dependencies.
import { appendFileSync, readFileSync } from 'node:fs';
import { extractCves, scanFiles, renderReport, shouldFail, MARKER } from './lib.js';

const input = (name, def = '') => (process.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] ?? def).trim() || def;
const MCP = input('mcp-url', 'https://mcp.counterlure.com/mcp');
const TOKEN = input('github-token');
const COMMENT = input('comment', 'true') === 'true';
const FAIL_ON = input('fail-on', 'none');
const API = process.env.GITHUB_API_URL || 'https://api.github.com';
const UA = 'counterlure-pr-triage/1.0';

async function gh(path, init = {}) {
  const res = await fetch(`${API}${path}`, { ...init, headers: { authorization: `Bearer ${TOKEN}`, accept: 'application/vnd.github+json', 'user-agent': UA, ...(init.headers || {}) } });
  if (!res.ok) throw new Error(`GitHub ${init.method || 'GET'} ${path}: ${res.status}`);
  return res.status === 204 ? null : res.json();
}

async function checkCve(cve) {
  try {
    const res = await fetch(MCP, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'user-agent': UA },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'check_cve_weaponization', arguments: { cve } } }),
      signal: AbortSignal.timeout(15000),
    });
    const body = await res.json();
    return JSON.parse(body?.result?.content?.[0]?.text || 'null');
  } catch (err) {
    console.log(`::warning::Counterlure lookup for ${cve} failed: ${err.message}`);
    return null;
  }
}

async function listFiles(repo, number) {
  const files = [];
  for (let page = 1; page <= 10; page++) {
    const batch = await gh(`/repos/${repo}/pulls/${number}/files?per_page=100&page=${page}`);
    files.push(...batch);
    if (batch.length < 100) break;
  }
  return files;
}

async function upsertComment(repo, number, body) {
  const comments = await gh(`/repos/${repo}/issues/${number}/comments?per_page=100`);
  const mine = comments.find((c) => c.body?.startsWith(MARKER));
  const init = { method: mine ? 'PATCH' : 'POST', body: JSON.stringify({ body }), headers: { 'content-type': 'application/json' } };
  await gh(mine ? `/repos/${repo}/issues/comments/${mine.id}` : `/repos/${repo}/issues/${number}/comments`, init);
}

async function main() {
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
  const pr = event.pull_request;
  if (!pr) { console.log('Not a pull_request event; nothing to do.'); return; }
  const repo = process.env.GITHUB_REPOSITORY;
  const files = TOKEN ? await listFiles(repo, pr.number) : [];
  const cves = extractCves(pr.title, pr.body, ...files.map((f) => f.patch));
  const cveResults = [];
  for (const cve of cves) cveResults.push({ cve, result: await checkCve(cve) });
  const findings = scanFiles(files);
  const report = renderReport(cveResults, findings);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, report + '\n');
  console.log(report);
  if (COMMENT && TOKEN && (cveResults.length || findings.length)) {
    try { await upsertComment(repo, pr.number, report); }
    catch (err) { console.log(`::warning::Could not comment (fork PRs get a read-only token): ${err.message}`); }
  }
  if (shouldFail(FAIL_ON, cveResults, findings)) { console.log(`::error::Counterlure flagged this PR (fail-on: ${FAIL_ON}).`); process.exitCode = 1; }
}

main().catch((err) => { console.log(`::error::${err.message}`); process.exitCode = 1; });
