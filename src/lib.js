// Pure helpers: no network, no environment. index.js does the I/O.

export const MARKER = '<!-- counterlure-pr-triage -->';
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
// Non-CVE advisory IDs that OSV.dev can map to CVEs through `aliases`.
const ADVISORY_RE = /\b(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|RUSTSEC-\d{4}-\d{4}|PYSEC-\d{4}-\d+|GO-\d{4}-\d{4,})\b/gi;
// npm runs these on `npm install` / `npm ci` (prepublish still runs on install for older npm).
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'preprepare', 'prepare', 'postprepare', 'prepublish'];
const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
// A dependency spec that fetches code from somewhere other than the registry.
const NON_REGISTRY_SPEC = /^(git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:\/\/|file:|link:)|^[\w.-]+\/[\w.-]+(#.*)?$/i;

export function extractCves(...texts) {
  const out = new Set();
  for (const t of texts) for (const m of String(t || '').matchAll(CVE_RE)) out.add(m[0].toUpperCase());
  return [...out].slice(0, 20);
}

export function extractAdvisories(...texts) {
  const out = new Set();
  for (const t of texts) {
    for (const m of String(t || '').matchAll(ADVISORY_RE)) {
      const id = m[0];
      out.add(/^ghsa-/i.test(id) ? `GHSA${id.slice(4).toLowerCase()}` : id.toUpperCase());
    }
  }
  return [...out].slice(0, 20);
}

// OSV record -> the CVE IDs it is, or is an alias of.
export function cvesFromOsv(record) {
  const ids = [record?.id, ...(Array.isArray(record?.aliases) ? record.aliases : [])];
  return ids.filter((x) => typeof x === 'string' && /^CVE-\d{4}-\d{4,7}$/i.test(x)).map((x) => x.toUpperCase());
}

// Only lines the PR adds count: a pre-existing postinstall is not this PR's doing.
function addedLines(patch) {
  return String(patch || '').split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).map((l) => l.slice(1));
}

// Files where code can run without anyone choosing to run it. A missing patch on one of these is a finding.
const HIGH_RISK = [
  /(^|\/)package\.json$/i, /(^|\/)\.vscode\/(tasks|settings|launch)\.json$/i, /(^|\/)\.npmrc$/i, /(^|\/)\.yarnrc(\.yml)?$/i,
  /(^|\/)\.devcontainer\//i, /(^|\/)build\.rs$/i, /(^|\/)\.envrc$/i, /^\.gitmodules$/i, /(^|\/)\.husky\//i,
  /(^|\/)setup\.py$/i, /(^|\/)pyproject\.toml$/i, /^\.github\/workflows\/[^/]+\.ya?ml$/i,
];
export const isHighRisk = (name) => HIGH_RISK.some((re) => re.test(String(name || '')));

function parseJson(text) {
  try { return JSON.parse(text); } catch { return null; }
}

// package.json: hooks count only inside "scripts", and non-registry dependency specs are flagged.
// With `content` (the file at the PR head) the check is exact; without it, fall back to the added lines.
function scanPackageJson(name, added, content) {
  const out = [];
  const pkg = content ? parseJson(content) : null;
  if (pkg && typeof pkg === 'object') {
    const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
    for (const hook of LIFECYCLE) {
      if (typeof scripts[hook] === 'string' && new RegExp(`"${hook}"\\s*:`).test(added)) {
        out.push({ file: name, kind: 'install-hook', detail: `Adds or changes the ${code(hook)} script, which runs on \`npm install\`.` });
      }
    }
    for (const field of DEP_FIELDS) {
      for (const [dep, spec] of Object.entries(pkg[field] || {})) {
        if (typeof spec === 'string' && NON_REGISTRY_SPEC.test(spec.trim()) && added.includes(`"${dep}"`)) {
          out.push({ file: name, kind: 'non-registry-dependency', detail: `${code(dep)} installs from ${code(spec.slice(0, 80))}, not the npm registry, so it skips registry checks and can change without a version bump.` });
        }
      }
    }
    return out;
  }
  return null; // unparseable: caller falls back to the patch
}

// Fallback: track whether each added line sits inside "scripts" using the hunk's context lines.
function scanPackagePatch(name, patch) {
  const out = [];
  let inScripts = null;
  let depth = 0;
  for (const raw of String(patch || '').split('\n')) {
    if (raw.startsWith('@@')) { inScripts = null; depth = 0; continue; }
    if (raw.startsWith('-') || raw.startsWith('+++') || raw.startsWith('---')) continue;
    const isAdded = raw.startsWith('+');
    const line = raw.slice(1);
    if (/"scripts"\s*:\s*\{/.test(line)) { inScripts = true; depth = 0; }
    else if (inScripts === true) {
      depth += (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
      if (depth < 0) { inScripts = false; depth = 0; }
    } else if (/^\s*"[\w-]+"\s*:\s*[{[]/.test(line)) inScripts = false;
    if (!isAdded) continue;
    for (const hook of LIFECYCLE) {
      // Unknown context (hunk began inside an object we cannot see) still counts: better a false alarm than a miss.
      if (inScripts !== false && new RegExp(`^\\s*"${hook}"\\s*:`).test(line)) {
        out.push({ file: name, kind: 'install-hook', detail: `Adds or changes the ${code(hook)} script, which runs on \`npm install\`.` });
      }
    }
    const dep = line.match(/^\s*"([^"]+)"\s*:\s*"([^"]+)"/);
    if (dep && !['url', 'repository', 'homepage', 'bugs', 'main', 'module', 'types', 'typings', 'browser', 'bin', 'directory'].includes(dep[1])
      && /^(git\+|git:|github:|gitlab:|bitbucket:|gist:)|^https?:\/\/\S+\.(tgz|tar\.gz)$/i.test(dep[2])) {
      out.push({ file: name, kind: 'non-registry-dependency', detail: `${code(dep[1])} installs from ${code(dep[2].slice(0, 80))}, not the npm registry.` });
    }
  }
  return out;
}

// files: [{ filename, status, patch, content? }] as the GitHub "list pull request files" API returns them,
// plus `content` (file at the PR head) when index.js fetched it.
export function scanFiles(files) {
  const findings = [];
  const add = (file, kind, detail) => findings.push({ file, kind, detail });
  for (const f of files || []) {
    const name = String(f.filename || '');
    if (f.status === 'removed') continue;
    const hasPatch = typeof f.patch === 'string';
    const hasContent = typeof f.content === 'string';
    if (!hasPatch && !hasContent) {
      if (isHighRisk(name)) add(name, 'uninspected-large-diff', 'GitHub sent no diff for this file (too large or binary) and its contents could not be fetched. Read it by hand: it is a file that can run code on its own.');
      continue;
    }
    // No patch but content fetched: treat the whole file as added.
    const added = hasPatch ? addedLines(f.patch).join('\n') : f.content;
    if (!added.trim()) continue;

    if (/(^|\/)package\.json$/i.test(name)) {
      const exact = hasContent ? scanPackageJson(name, added, f.content) : null;
      findings.push(...(exact || (hasPatch ? scanPackagePatch(name, f.patch) : [])));
    }
    if (/(^|\/)\.vscode\/tasks\.json$/i.test(name) && /"runOn"\s*:\s*"folderOpen"/i.test(added)) {
      add(name, 'folder-open-task', 'VS Code task set to run as soon as the folder is opened (`runOn: folderOpen`).');
    }
    if (/(^|\/)\.vscode\/settings\.json$/i.test(name) && /"task\.allowAutomaticTasks"\s*:\s*("on"|true)/i.test(added)) {
      add(name, 'auto-tasks-enabled', 'Turns on `task.allowAutomaticTasks`, so folder-open tasks run without the usual prompt.');
    }
    if (/(^|\/)\.vscode\/launch\.json$/i.test(name) && /"preLaunchTask"\s*:/.test(added)) {
      add(name, 'pre-launch-task', 'Adds a `preLaunchTask`: pressing Run/Debug executes that task first.');
    }
    if (/(^|\/)\.npmrc$/i.test(name) && /^\s*(registry|@[\w-]+:registry|ignore-scripts\s*=\s*false|script-shell|node-options)/im.test(added)) {
      add(name, 'npmrc', 'Changes the npm registry, the script shell or node options, or re-enables install scripts.');
    }
    if (/(^|\/)\.yarnrc\.yml$/i.test(name) && /^\s*(yarnPath|npmRegistryServer|enableScripts\s*:\s*true)/im.test(added)) {
      add(name, 'yarnrc', /yarnPath/.test(added) ? 'Sets `yarnPath`: every `yarn` command runs that JavaScript file instead of Yarn.' : 'Changes the Yarn registry or re-enables install scripts.');
    }
    if (/(^|\/)\.devcontainer\//i.test(name) && /"(postCreateCommand|postStartCommand|postAttachCommand|initializeCommand|onCreateCommand|updateContentCommand)"/.test(added)) {
      add(name, 'devcontainer-command', 'Adds a dev container command that runs when the container is built or started.');
    }
    if (/(^|\/)build\.rs$/i.test(name)) {
      add(name, 'cargo-build-script', 'Adds or changes `build.rs`, which Cargo compiles and runs on `cargo build`, `cargo test` and rust-analyzer load.');
    }
    if (/(^|\/)\.envrc$/i.test(name)) {
      add(name, 'direnv', 'Adds or changes `.envrc`, a shell script direnv runs on `cd` once allowed.');
    }
    if (/^\.gitmodules$/i.test(name) && /^\s*url\s*=/im.test(added)) {
      add(name, 'submodule-url', 'Adds or changes a submodule URL: `git clone --recursive` or `submodule update` fetches from it.');
    }
    if (/(^|\/)\.husky\//i.test(name)) {
      add(name, 'git-hook', 'Adds or changes a Husky git hook, which runs on commit or push once `npm install` sets Husky up.');
    }
    if (/(^|\/)setup\.py$/i.test(name) && /\b(cmdclass|os\.system|subprocess|exec\s*\(|eval\s*\(|urllib|urlopen|requests\.|socket|base64)\b/.test(added)) {
      add(name, 'setup-py-code', '`setup.py` runs on `pip install`; this change adds custom commands, shell calls, network access or decoding.');
    }
    if (/(^|\/)pyproject\.toml$/i.test(name) && /^\s*(backend-path|build-backend|\[tool\.setuptools\.cmdclass\]|\[tool\.hatch\.build\.hooks|\[tool\.pdm\.build\]|requires\s*=)/im.test(added)) {
      add(name, 'python-build-hook', 'Changes the Python build backend, its requirements or its build hooks, which run on `pip install`.');
    }
    if (/^\.github\/workflows\/[^/]+\.ya?ml$/i.test(name) && /\bpull_request_target\b/.test(added)) {
      const checksOutHead = /github\.event\.pull_request\.head\.(sha|ref)|refs\/pull\//.test(hasContent ? f.content : added);
      add(name, 'pull-request-target', checksOutHead
        ? 'Uses `pull_request_target` and checks out the PR head: fork code would run with this repo\'s secrets and a write token.'
        : 'Adds `pull_request_target`, which runs with this repo\'s secrets and a write token on PRs from forks.');
    }
  }
  return findings;
}

export function cveSeverity(r) {
  if (!r || !r.ok) return 'unknown';
  // inCatalog is the full-catalog answer; inRecentCatalogAdditions is what older server versions return.
  if (r.cisaKev?.inCatalog === true || r.cisaKev?.inRecentCatalogAdditions) return 'kev';
  if ((r.epss?.probability30dPct ?? 0) >= 70) return 'epss-70';
  if ((r.epss?.probability30dPct ?? 0) >= 10) return 'watch';
  return 'low';
}

const SEV_LABEL = { kev: '🔴 in CISA KEV (exploited)', 'epss-70': '🟠 EPSS ≥ 70%', watch: '🟡 EPSS ≥ 10%', low: '🟢 low', unknown: '⚪ lookup failed' };

export function shouldFail(failOn, cveResults, findings) {
  const sevs = cveResults.map((c) => cveSeverity(c.result));
  if (failOn === 'kev') return sevs.includes('kev');
  if (failOn === 'epss-70') return sevs.includes('kev') || sevs.includes('epss-70');
  if (failOn === 'any') return sevs.some((s) => s === 'kev' || s === 'epss-70') || findings.length > 0;
  return false;
}

// Text from the PR or from advisories goes into a comment people trust as the bot's own words.
// Table cells: no pipes, no line breaks, and no live @mentions (a zero-width space after the @).
export function cell(s) {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ').replace(/@/g, '@\u200b').slice(0, 160);
}

// An inline code span that PR text cannot close: a backtick in a file name or script would end the
// span and let the rest render as markdown (links, images, mentions), so backticks become quotes.
export function code(s) {
  return '`' + String(s ?? '').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ').replace(/`/g, "'").slice(0, 160) + '`';
}

// cveResults: [{ cve, via?, result }]. `resolved` marks a re-run that cleared an earlier sticky comment.
export function renderReport(cveResults, findings, { resolved = false } = {}) {
  const lines = [MARKER, '### Counterlure PR triage', ''];
  if (!cveResults.length && !findings.length) {
    lines.push(resolved
      ? '✅ **Resolved.** The latest commit mentions no CVEs and adds no auto-run hooks. Earlier findings no longer apply.'
      : 'No CVEs mentioned and no auto-run hooks added. Nothing to flag.');
  }
  if (cveResults.length) {
    lines.push('| CVE | Signal | EPSS 30d | Summary |', '| --- | --- | --- | --- |');
    for (const { cve, via, result } of cveResults) {
      const epss = result?.epss?.available ? `${result.epss.probability30dPct}% (p${result.epss.percentilePct})` : 'n/a';
      const name = `[${cve}](https://osv.dev/vulnerability/${cve})${via ? ` (via ${cell(via)})` : ''}`;
      lines.push(`| ${name} | ${SEV_LABEL[cveSeverity(result)]} | ${epss} | ${cell(result?.osv?.summary)} |`);
    }
    lines.push('');
  }
  if (findings.length) {
    lines.push('**Code that runs without being asked.** Read these before you open the branch in an editor or run an install:', '');
    for (const f of findings) lines.push(`- ${code(f.file)}: ${f.detail}`);
    lines.push('');
  }
  lines.push('<sub>EPSS from FIRST.org, KEV from CISA, advisories from OSV.dev, via the free <a href="https://mcp.counterlure.com/?utm_source=gh_action">Counterlure MCP server</a>. Only advisory IDs are sent; no code leaves the runner.</sub>');
  return lines.join('\n');
}

// Our sticky comment: starts with the marker AND was written by the Actions bot (or another bot app
// running this action under its own token), never by a person.
export function isOwnComment(c, marker = MARKER) {
  return Boolean(c?.body?.startsWith(marker)) && c.user?.type === 'Bot';
}

// GitHub's escaping for workflow-command data, so a name with a line break can't start a new command.
export const escapeData = (s) => String(s ?? '').replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
