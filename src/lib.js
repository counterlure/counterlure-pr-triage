// Pure helpers: no network, no environment. index.js does the I/O.

export const MARKER = '<!-- counterlure-pr-triage -->';
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare'];

export function extractCves(...texts) {
  const out = new Set();
  for (const t of texts) for (const m of String(t || '').matchAll(CVE_RE)) out.add(m[0].toUpperCase());
  return [...out].slice(0, 20);
}

// Only lines the PR adds count: a pre-existing postinstall is not this PR's doing.
function addedLines(patch) {
  return String(patch || '').split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).map((l) => l.slice(1));
}

// files: [{ filename, status, patch }] as the GitHub "list pull request files" API returns them.
export function scanFiles(files) {
  const findings = [];
  for (const f of files || []) {
    const name = String(f.filename || '');
    const added = addedLines(f.patch).join('\n');
    if (/(^|\/)\.vscode\/tasks\.json$/i.test(name) && /"runOn"\s*:\s*"folderOpen"/i.test(added)) {
      findings.push({ file: name, kind: 'folder-open-task', detail: 'VS Code task set to run as soon as the folder is opened (`runOn: folderOpen`).' });
    }
    if (/(^|\/)package\.json$/i.test(name)) {
      for (const hook of LIFECYCLE) {
        if (new RegExp(`"${hook}"\\s*:`).test(added)) findings.push({ file: name, kind: 'install-hook', detail: `Adds or changes the \`${hook}\` script, which runs on \`npm install\`.` });
      }
    }
    if (/(^|\/)\.npmrc$/i.test(name) && /^\s*(registry|ignore-scripts\s*=\s*false)/im.test(added)) {
      findings.push({ file: name, kind: 'npmrc', detail: 'Changes the npm registry or re-enables install scripts.' });
    }
    if (/(^|\/)\.devcontainer\//i.test(name) && /"(postCreateCommand|postStartCommand|initializeCommand)"/.test(added)) {
      findings.push({ file: name, kind: 'devcontainer-command', detail: 'Adds a dev container command that runs when the container is built or started.' });
    }
  }
  return findings;
}

export function cveSeverity(r) {
  if (!r || !r.ok) return 'unknown';
  if (r.cisaKev?.inRecentCatalogAdditions) return 'kev';
  if ((r.epss?.probability30dPct ?? 0) >= 70) return 'epss-70';
  if ((r.epss?.probability30dPct ?? 0) >= 10) return 'watch';
  return 'low';
}

// The lookup sees CISA KEV's recent additions only, so "not in KEV" is never claimed.
const SEV_LABEL = { kev: '🔴 newly added to CISA KEV', 'epss-70': '🟠 EPSS ≥ 70%', watch: '🟡 EPSS ≥ 10%', low: '🟢 low', unknown: '⚪ lookup failed' };

export function shouldFail(failOn, cveResults, findings) {
  const sevs = cveResults.map((c) => cveSeverity(c.result));
  if (failOn === 'kev') return sevs.includes('kev');
  if (failOn === 'epss-70') return sevs.includes('kev') || sevs.includes('epss-70');
  if (failOn === 'any') return sevs.some((s) => s === 'kev' || s === 'epss-70') || findings.length > 0;
  return false;
}

function cell(s) {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ').slice(0, 160);
}

export function renderReport(cveResults, findings) {
  const lines = [MARKER, '### Counterlure PR triage', ''];
  if (!cveResults.length && !findings.length) {
    lines.push('No CVEs mentioned and no auto-run hooks added. Nothing to flag.');
  }
  if (cveResults.length) {
    lines.push('| CVE | Signal | EPSS 30d | Summary |', '| --- | --- | --- | --- |');
    for (const { cve, result } of cveResults) {
      const epss = result?.epss?.available ? `${result.epss.probability30dPct}% (p${result.epss.percentilePct})` : 'n/a';
      lines.push(`| [${cve}](https://osv.dev/vulnerability/${cve}) | ${SEV_LABEL[cveSeverity(result)]} | ${epss} | ${cell(result?.osv?.summary)} |`);
    }
    lines.push('');
  }
  if (findings.length) {
    lines.push('**Code that runs without being asked.** Read these before you open the branch in an editor or run `npm install`:', '');
    for (const f of findings) lines.push(`- \`${cell(f.file)}\`: ${f.detail}`);
    lines.push('');
  }
  lines.push('<sub>EPSS from FIRST.org, KEV from CISA, advisories from OSV.dev, via the free <a href="https://mcp.counterlure.com/?utm_source=gh_action">Counterlure MCP server</a>. Only CVE IDs are sent; no code leaves the runner.</sub>');
  return lines.join('\n');
}
