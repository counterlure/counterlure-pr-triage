// Entry point. Reads the PR from the event payload, asks Counterlure about any CVEs (and the CVEs behind any
// GHSA/RUSTSEC/PYSEC/GO advisory IDs), scans added lines for auto-run hooks, hidden AI-reviewer text,
// the XZ pattern and lockfile swaps, writes the job summary, optional SARIF, and one sticky PR comment.
// No dependencies.
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { extractCves, extractAdvisories, cvesFromOsv, scanFiles, isHighRisk, renderReport, shouldFail, isOwnComment, escapeData, MARKER,
  scanReviewerInjection, scanXzPattern, scanLockfiles, isLockfile, registrySignals, renderSarif, PUBLIC_REGISTRIES } from './lib.js';

const input = (name, def = '') => (process.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] ?? def).trim() || def;
const MCP = input('mcp-url', 'https://mcp.counterlure.com/mcp');
const TOKEN = input('github-token');
const COMMENT = input('comment', 'true') === 'true';
const FAIL_ON = input('fail-on', 'none');
const API = process.env.GITHUB_API_URL || 'https://api.github.com';
const SARIF_FILE = input('sarif-file');
const NEW_DAYS = Math.max(1, Number(input('new-contributor-days', '30')) || 30);
const ALLOWED_REGISTRIES = input('allowed-registries').split(/[s,]+/).filter(Boolean);
const REGISTRY_CHECK = input('registry-check', 'true') === 'true';
const UA = 'counterlure-pr-triage/1.2';
const MAX_REGISTRY_LOOKUPS = 30;
const BATCH = 10; // the server accepts JSON-RPC batches of 1..10
const MAX_CONTENT_FETCHES = 25;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const retryable = (status) => status === 429 || status >= 500;

// fetch with one retry on 429/5xx or a network error, honouring Retry-After up to 10s.
async function fetchRetry(url, init, timeoutMs) {
  for (let attempt = 0; ; attempt++) {
    try {
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (attempt === 0 && retryable(res.status)) {
        await sleep(Math.min(10, Number(res.headers.get('retry-after')) || 2) * 1000);
        continue;
      }
      return res;
    } catch (err) {
      if (attempt > 0) throw err;
      await sleep(2000);
    }
  }
}

async function gh(path, init = {}) {
  const res = await fetchRetry(`${API}${path}`, { ...init, headers: { authorization: `Bearer ${TOKEN}`, accept: 'application/vnd.github+json', 'user-agent': UA, ...(init.headers || {}) } }, 20000);
  if (!res.ok) throw new Error(`GitHub ${init.method || 'GET'} ${path}: ${res.status}`);
  return res.status === 204 ? null : res.json();
}

async function paginate(path, maxPages = 10) {
  const out = [];
  for (let page = 1; page <= maxPages; page++) {
    const batch = await gh(`${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
    out.push(...batch);
    if (batch.length < 100) break;
  }
  return out;
}

// One JSON-RPC batch per 10 CVEs. Every CVE gets a result slot; failures come back as null.
async function checkCves(cves) {
  const results = new Map();
  for (let i = 0; i < cves.length; i += BATCH) {
    const chunk = cves.slice(i, i + BATCH);
    const body = chunk.map((cve, j) => ({ jsonrpc: '2.0', id: i + j + 1, method: 'tools/call', params: { name: 'check_cve_weaponization', arguments: { cve } } }));
    try {
      const res = await fetchRetry(MCP, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'user-agent': UA },
        body: JSON.stringify(body),
      }, 60000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const replies = await res.json();
      for (const r of Array.isArray(replies) ? replies : [replies]) {
        const cve = chunk[Number(r?.id) - i - 1];
        if (!cve) continue;
        if (r.error || r.result?.isError) { console.log(`::warning::Counterlure lookup for ${cve} failed: ${r.error?.message || 'tool error'}`); continue; }
        try { results.set(cve, JSON.parse(r.result?.content?.[0]?.text || 'null')); } catch { /* leave unset */ }
      }
    } catch (err) {
      console.log(`::warning::Counterlure lookup for ${chunk.join(', ')} failed: ${err.message}`);
    }
  }
  return results;
}

// GHSA-/RUSTSEC-/PYSEC-/GO- IDs -> CVEs through OSV.dev aliases. Returns [{ cve, via }].
async function resolveAdvisories(ids) {
  const out = [];
  for (const id of ids) {
    try {
      const res = await fetchRetry(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { headers: { 'user-agent': UA } }, 15000);
      if (!res.ok) { if (res.status !== 404) console.log(`::warning::OSV lookup for ${id} failed: HTTP ${res.status}`); continue; }
      for (const cve of cvesFromOsv(await res.json())) out.push({ cve, via: id });
    } catch (err) {
      console.log(`::warning::OSV lookup for ${id} failed: ${err.message}`);
    }
  }
  return out;
}

// File at the PR head. Works for fork PRs too: the head commit is reachable from the base repo.
async function fetchContent(repo, path, sha) {
  const res = await fetchRetry(`${API}/repos/${repo}/contents/${path.split('/').map(encodeURIComponent).join('/')}?ref=${sha}`, {
    headers: { authorization: `Bearer ${TOKEN}`, accept: 'application/vnd.github.raw+json', 'user-agent': UA },
  }, 20000);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}

// Fill `content` for high-risk files GitHub sent without a patch, and for package.json files so the
// scripts/dependencies check can be exact. Files that cannot be fetched stay patch-only (or become
// an "uninspected" finding in scanFiles).
async function attachContents(repo, sha, baseSha, files) {
  let budget = MAX_CONTENT_FETCHES;
  for (const f of files) {
    if (f.status === 'removed' || budget <= 0) continue;
    // A big lockfile comes without a patch: compare the whole file at head and base instead.
    if (isLockfile(f.filename) && typeof f.patch !== 'string') {
      budget -= 2;
      try {
        f.content = await fetchContent(repo, f.filename, sha);
        if (f.status !== 'added' && baseSha) f.baseContent = await fetchContent(repo, f.previous_filename || f.filename, baseSha).catch(() => '');
      } catch (err) { console.log(`::notice::Could not fetch ${escapeData(f.filename)}: ${escapeData(err.message)}`); }
      continue;
    }
    const needs = (typeof f.patch !== 'string' && isHighRisk(f.filename)) || /(^|\/)package\.json$/i.test(f.filename)
      || (/^\.github\/workflows\//i.test(f.filename) && /pull_request_target/.test(f.patch || ''));
    if (!needs) continue;
    budget--;
    try { f.content = await fetchContent(repo, f.filename, sha); } catch (err) { console.log(`::notice::Could not fetch ${escapeData(f.filename)}: ${escapeData(err.message)}`); }
  }
}

// Account age, for the XZ-pattern gate. Public data; failure means "unknown", not "new".
async function authorInfo(pr) {
  const info = { association: pr.author_association, days: NEW_DAYS };
  if (TOKEN && pr.user?.login) {
    try { info.createdAt = (await gh(`/users/${encodeURIComponent(pr.user.login)}`)).created_at; } catch { /* unknown */ }
  }
  return info;
}

// Packages new to a lockfile, looked up on the public npm registry. Only names that install from the
// public registry (or record no source) are sent, so private package names never leave the runner.
async function checkRegistry(added) {
  const out = [];
  const seen = new Set();
  for (const a of added) {
    if (seen.size >= MAX_REGISTRY_LOOKUPS) break;
    if (seen.has(a.name)) continue;
    if (a.source) { try { if (!PUBLIC_REGISTRIES.includes(new URL(a.source).host)) continue; } catch { continue; } }
    seen.add(a.name);
    try {
      const res = await fetchRetry(`https://registry.npmjs.org/${a.name.replace('/', '%2F')}`, { headers: { accept: 'application/json', 'user-agent': UA } }, 15000);
      out.push(...registrySignals(a.file, a.name, { status: res.status, doc: res.ok ? await res.json() : null }));
    } catch (err) { console.log(`::notice::npm lookup for ${escapeData(a.name)} failed: ${escapeData(err.message)}`); }
  }
  return out;
}

async function findComment(repo, number) {
  const comments = await paginate(`/repos/${repo}/issues/${number}/comments`, 20);
  // Only our own earlier comment counts. Anyone can post a comment that starts with the marker; trusting
  // it would make us PATCH a comment we cannot edit, and the real report would never appear.
  return comments.find((c) => isOwnComment(c, MARKER)) || null;
}

async function writeComment(repo, number, existing, body) {
  const init = { method: existing ? 'PATCH' : 'POST', body: JSON.stringify({ body }), headers: { 'content-type': 'application/json' } };
  await gh(existing ? `/repos/${repo}/issues/comments/${existing.id}` : `/repos/${repo}/issues/${number}/comments`, init);
}

async function main() {
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
  const pr = event.pull_request;
  if (!pr) { console.log('Not a pull_request event; nothing to do.'); return; }
  const repo = process.env.GITHUB_REPOSITORY;
  const files = TOKEN ? await paginate(`/repos/${repo}/pulls/${pr.number}/files`) : [];
  if (TOKEN) await attachContents(repo, pr.head?.sha, pr.base?.sha, files);

  const texts = [pr.title, pr.body, ...files.map((f) => f.patch)];
  const direct = extractCves(...texts).map((cve) => ({ cve, via: null }));
  const viaAdvisory = await resolveAdvisories(extractAdvisories(...texts));
  const seen = new Set();
  const targets = [...direct, ...viaAdvisory].filter((t) => !seen.has(t.cve) && seen.add(t.cve)).slice(0, 30);
  const looked = await checkCves(targets.map((t) => t.cve));
  const cveResults = targets.map((t) => ({ ...t, result: looked.get(t.cve) || null }));

  const lock = scanLockfiles(files, { allowedRegistries: ALLOWED_REGISTRIES });
  const findings = [
    ...scanReviewerInjection(files, pr),
    ...scanXzPattern(files, await authorInfo(pr)),
    ...lock.findings,
    ...(REGISTRY_CHECK ? await checkRegistry(lock.added) : []),
    ...scanFiles(files),
  ];
  const flagged = cveResults.length > 0 || findings.length > 0;

  let existing = null;
  if (COMMENT && TOKEN) {
    try { existing = await findComment(repo, pr.number); } catch (err) { console.log(`::warning::Could not read comments: ${err.message}`); }
  }
  const report = renderReport(cveResults, findings, { resolved: !flagged && Boolean(existing) });
  if (SARIF_FILE) {
    try { writeFileSync(SARIF_FILE, JSON.stringify(renderSarif(cveResults, findings, { defaultUri: files[0]?.filename || 'README.md' }), null, 2)); }
    catch (err) { console.log(`::warning::Could not write SARIF: ${escapeData(err.message)}`); }
  }
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, report + '\n');
  // The report holds PR-controlled text. Workflow commands are switched off while it prints, so a
  // line in it starting with "::" cannot act as one; the token is random so the PR cannot end the pause.
  const pause = randomBytes(16).toString('hex');
  console.log(`::stop-commands::${pause}`);
  console.log(report);
  console.log(`::${pause}::`);
  // Comment when there is something to say, and update an earlier comment to "Resolved" once the PR is clean.
  if (COMMENT && TOKEN && (flagged || existing) && existing?.body !== report) {
    try { await writeComment(repo, pr.number, existing, report); }
    catch (err) { console.log(`::warning::Could not comment (fork PRs get a read-only token): ${err.message}`); }
  }
  if (shouldFail(FAIL_ON, cveResults, findings)) { console.log(`::error::Counterlure flagged this PR (fail-on: ${FAIL_ON}).`); process.exitCode = 1; }
}

main().catch((err) => { console.log(`::error::${err.message}`); process.exitCode = 1; });
