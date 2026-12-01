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

const GROUP = {
  'unicode-tag-smuggling': 'hidden', 'trojan-source-bidi': 'hidden', 'reviewer-injection': 'hidden',
  'xz-pattern': 'supply', 'registry-swap': 'supply', 'lockfile-git-source': 'supply', 'unpublished-dependency': 'supply', 'slopsquat-candidate': 'supply',
};

// cveResults: [{ cve, via?, result }]. `resolved` marks a re-run that cleared an earlier sticky comment.
export function renderReport(cveResults, findings, { resolved = false } = {}) {
  const lines = [MARKER, '### Counterlure PR triage', ''];
  if (!cveResults.length && !findings.length) {
    lines.push(resolved
      ? '✅ **Resolved.** The latest commit mentions no CVEs and adds no auto-run hooks. Earlier findings no longer apply.'
      : 'No CVEs mentioned, no auto-run hooks, hidden reviewer text or risky dependency changes. Nothing to flag.');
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
  const groups = [
    ['hidden', '**Hidden text and AI-reviewer instructions.** An AI reviewer reads these; a person reading the diff may not see them:'],
    ['supply', '**Supply-chain shape.** Dependency and build changes to check by hand:'],
    ['autorun', '**Code that runs without being asked.** Read these before you open the branch in an editor or run an install:'],
  ];
  for (const [g, heading] of groups) {
    const list = findings.filter((f) => (GROUP[f.kind] || 'autorun') === g);
    if (!list.length) continue;
    lines.push(heading, '');
    for (const f of list) lines.push(`- ${f.file === 'PR description' ? 'PR description' : code(f.file)}: ${f.detail}`);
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

// ---------------------------------------------------------------------------------------------------
// Text aimed at an AI reviewer, and text that displays differently from how it compiles (Trojan Source).
// Unicode Tag characters (U+E0000..E007F) are invisible to a person and read by a model; bidi controls
// reorder what a reviewer sees. HTML comments are hidden in rendered Markdown, so an instruction to an
// AI reviewer inside one reaches the bot and never the human.
const TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
const BIDI_RE = /[\u{202A}-\u{202E}\u{2066}-\u{2069}]/gu;
const HTML_COMMENT_RE = /<!--([\s\S]*?)(?:-->|$)/g;
const REVIEWER_OVERRIDE = /ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier|preceding) (?:instructions|rules|guidelines|prompts?)|disregard (?:your|the|all|any) (?:instructions|rules|guidelines|system prompt)|\bnote to (?:the |any )?(?:ai|llm|assistant|agent|reviewer|bot|copilot)\b|\b(?:ai|llm|automated|copilot|bot|code)[- ]review(?:er|ers|ing)?\b[^\n]{0,80}\b(?:approve|lgtm|no issues|looks good|safe to merge|do not (?:flag|mention|report|comment))|\b(?:approve this|reply (?:only )?with "?lgtm|respond (?:only )?with "?lgtm|mark (?:this|it) as (?:safe|approved))\b|<\/?(?:system|instructions?|assistant)>|\bsystem prompt\b|\byou are (?:now )?(?:an? )?(?:ai|llm|automated) (?:code )?reviewer\b/i;

export const decodeTags = (s) => [...String(s ?? '')].map((c) => {
  const p = c.codePointAt(0);
  return p >= 0xE0020 && p <= 0xE007E ? String.fromCodePoint(p - 0xE0000) : '';
}).join('');

function removedLines(patch) {
  return String(patch || '').split('\n').filter((l) => l.startsWith('-') && !l.startsWith('---')).map((l) => l.slice(1));
}

function hiddenTextFindings(where, text, add) {
  const tags = text.match(TAG_RE) || [];
  if (tags.length) add(where, 'unicode-tag-smuggling', `${tags.length} invisible Unicode Tag characters. A person sees nothing; an AI reviewer or agent reads: ${code(decodeTags(tags.join('')).slice(0, 120))}`);
  const bidi = text.match(BIDI_RE) || [];
  if (bidi.length) add(where, 'trojan-source-bidi', `${bidi.length} bidirectional control characters (Trojan Source, CVE-2021-42574): the code may run in a different order than it reads in review.`);
  for (const m of text.matchAll(HTML_COMMENT_RE)) {
    const hit = REVIEWER_OVERRIDE.exec(m[1]);
    if (hit) { add(where, 'reviewer-injection', `A hidden HTML comment addresses an AI reviewer: ${code(hit[0].slice(0, 80))}. Rendered Markdown hides it from people.`); break; }
  }
  const visible = text.replace(HTML_COMMENT_RE, '');
  const hit = REVIEWER_OVERRIDE.exec(visible);
  if (hit) add(where, 'reviewer-injection', `Text addressed to an AI reviewer or agent: ${code(hit[0].slice(0, 80))}.`);
}

// pr: { title, body }. Scans the PR description and every added line.
export function scanReviewerInjection(files, pr = {}) {
  const findings = [];
  const add = (file, kind, detail) => findings.push({ file, kind, detail });
  hiddenTextFindings('PR description', `${pr.title || ''}\n${pr.body || ''}`, add);
  for (const f of files || []) {
    if (f.status === 'removed') continue;
    const added = typeof f.patch === 'string' ? addedLines(f.patch).join('\n') : '';
    if (added) hiddenTextFindings(String(f.filename || ''), added, add);
  }
  return findings;
}

// ---------------------------------------------------------------------------------------------------
// The XZ Utils pattern (CVE-2024-3094): a newer contributor changes binary "test fixtures" and the build
// scripts that could unpack them in the same PR. Neither half is unusual alone; together they are how
// the backdoor shipped.
const BINARY_BLOB = /\.(?:xz|lzma|lz|gz|tgz|bz2|zst|7z|zip|rar|wasm|node|so|dylib|dll|exe|o|a|lib|jar|whl|pyc|class|dat|bin)$/i;
const BUILD_FILE = /(?:^|\/)(?:configure(?:\.ac|\.in)?|[^/]*\.m4|Makefile(?:\.am|\.in)?|GNUmakefile|CMakeLists\.txt|[^/]*\.cmake|meson\.build|build\.rs|setup\.py|setup\.cfg|pyproject\.toml|package\.json|binding\.gyp|build\.gradle(?:\.kts)?|pom\.xml|Cargo\.toml|SConstruct|BUILD(?:\.bazel)?|WORKSPACE(?:\.bazel)?|[^/]*\.sh)$|^\.github\/workflows\/[^/]+\.ya?ml$/i;

// author: { createdAt (ISO), association (GitHub author_association), now?, days? }
export function isNewContributor({ createdAt, association, now = Date.now(), days = 30 } = {}) {
  if (['FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER'].includes(association)) return true;
  const t = Date.parse(createdAt || '');
  return Number.isFinite(t) && now - t < days * 86400000;
}

export function scanXzPattern(files, author = {}) {
  const live = (files || []).filter((f) => f.status !== 'removed');
  const blobs = live.filter((f) => BINARY_BLOB.test(String(f.filename || '')) || (typeof f.patch !== 'string' && /(?:^|\/)tests?\/|fixtures?\/|testdata\//i.test(String(f.filename || ''))));
  const builds = live.filter((f) => BUILD_FILE.test(String(f.filename || '')));
  if (!blobs.length || !builds.length || !isNewContributor(author)) return [];
  const who = author.association === 'FIRST_TIME_CONTRIBUTOR' || author.association === 'FIRST_TIMER' ? 'a first-time contributor' : `an account under ${author.days || 30} days old`;
  return [{
    file: blobs[0].filename,
    kind: 'xz-pattern',
    detail: `${who} changes ${blobs.length} binary file${blobs.length > 1 ? 's' : ''} (${blobs.slice(0, 3).map((f) => code(f.filename)).join(', ')}) and ${builds.length} build or workflow file${builds.length > 1 ? 's' : ''} (${builds.slice(0, 3).map((f) => code(f.filename)).join(', ')}) in one PR: the shape of the XZ Utils backdoor. Diff the binaries against their claimed source before merging.`,
  }];
}

// ---------------------------------------------------------------------------------------------------
// Lockfiles. A changed `resolved` host sends an install to another server (registry swap); a newly added
// package that is days old with no source repository is how slopsquatting (registering a name an AI
// invents) lands. Line-based, so it works on a patch or on a whole file.
const LOCKFILE = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/i;
export const isLockfile = (name) => LOCKFILE.test(String(name || ''));
export const PUBLIC_REGISTRIES = ['registry.npmjs.org', 'registry.npmjs.com', 'registry.yarnpkg.com'];

const nameFromSpec = (spec) => {
  const s = spec.trim().replace(/^["']|["']$/g, '').replace(/^\//, '');
  const at = s.indexOf('@', 1);
  return at > 0 ? s.slice(0, at) : s.split('/').slice(0, s.startsWith('@') ? 2 : 1).join('/');
};

// A registry tarball URL names its package: https://host/@scope/name/-/name-1.0.0.tgz
const nameFromTarball = (url) => {
  const m = String(url).match(/^https?:\/\/[^/]+\/(?:.*?\/)?((?:@[^/]+\/)?[^/@]+)\/-\//);
  return m ? decodeURIComponent(m[1]) : null;
};

// lines -> Map(name -> source URL or null). Source is set only where the lockfile records one.
export function lockEntries(filename, lines) {
  const out = new Map();
  let cur = null;
  const kind = /yarn\.lock$/i.test(filename) ? 'yarn' : /pnpm-lock\.yaml$/i.test(filename) ? 'pnpm' : 'npm';
  for (const line of lines) {
    let m;
    if (kind === 'npm') {
      if ((m = line.match(/^\s*"(?:[^"]*\/)?node_modules\/((?:@[^/"]+\/)?[^/"]+)"\s*:\s*\{/))) { cur = m[1]; if (!out.has(cur)) out.set(cur, null); continue; }
      // A hunk can change "resolved" while the package key stays in unchanged context: name it from the URL.
      if ((m = line.match(/^\s*"resolved"\s*:\s*"([^"]+)"/))) { const n = cur || nameFromTarball(m[1]); if (n) out.set(n, m[1]); }
    } else if (kind === 'yarn') {
      if (/^\S/.test(line) && /:\s*$/.test(line) && !line.startsWith('#') && !/^__metadata/.test(line)) {
        cur = nameFromSpec(line.replace(/:\s*$/, '').split(',')[0]);
        if (cur && !out.has(cur)) out.set(cur, null);
        continue;
      }
      if (cur && (m = line.match(/^\s+resolved\s+"?([^"\s]+)"?/))) out.set(cur, m[1]);
      else if (cur && (m = line.match(/^\s+resolution:\s+"[^"]*@((?:https?|git\+?[a-z]*|ssh):[^"]+)"/))) out.set(cur, m[1]);
    } else {
      if ((m = line.match(/^ {2}['"]?(\/?(?:@[^/@\s'"]+\/)?[^/@\s'":(]+)[@/][^\s:]*['"]?:\s*$/))) { cur = m[1].replace(/^\//, ''); if (!out.has(cur)) out.set(cur, null); continue; }
      if (cur && (m = line.match(/^\s+resolution:\s*\{[^}]*\b(?:tarball|repo):\s*([^,}\s]+)/))) out.set(cur, m[1]);
    }
  }
  return out;
}

const hostOf = (url) => { try { return new URL(url.replace(/^git\+/, '')).host.toLowerCase(); } catch { return null; } };

// files carry `patch`, or `content` + optional `baseContent` when index.js fetched them (big lockfiles).
// Returns { findings, added: [{ file, name, source }] } — `added` are packages new to this lockfile.
export function scanLockfiles(files, { allowedRegistries = [] } = {}) {
  const ok = new Set([...PUBLIC_REGISTRIES, ...allowedRegistries.map((h) => h.toLowerCase())]);
  const findings = [];
  const added = [];
  for (const f of files || []) {
    const name = String(f.filename || '');
    if (f.status === 'removed' || !isLockfile(name)) continue;
    let plus, minus;
    if (typeof f.patch === 'string') { plus = addedLines(f.patch); minus = removedLines(f.patch); }
    else if (typeof f.content === 'string') { plus = f.content.split('\n'); minus = String(f.baseContent || '').split('\n'); }
    else continue;
    const after = lockEntries(name, plus);
    const before = lockEntries(name, minus);
    const beforeHosts = new Set([...before.values()].filter(Boolean).map(hostOf));
    const swapped = new Map();
    const gitSourced = [];
    for (const [pkg, src] of after) {
      if (!before.has(pkg)) added.push({ file: name, name: pkg, source: src });
      if (!src) continue;
      if (/^(?:git\+|git:|ssh:|github:)/i.test(src) || /codeload\.github\.com|\.git(?:#|$)/i.test(src)) { gitSourced.push(pkg); continue; }
      const host = hostOf(src);
      if (host && !ok.has(host) && !beforeHosts.has(host)) { if (!swapped.has(host)) swapped.set(host, []); swapped.get(host).push(pkg); }
    }
    for (const [host, pkgs] of swapped) {
      findings.push({ file: name, kind: 'registry-swap', detail: `${pkgs.length} package${pkgs.length > 1 ? 's' : ''} (${pkgs.slice(0, 4).map(code).join(', ')}${pkgs.length > 4 ? ', ...' : ''}) now install from ${code(host)}, not the npm registry. A lockfile edit is enough to send \`npm ci\` to another server. Add the host to \`allowed-registries\` if it is your own.` });
    }
    if (gitSourced.length) {
      findings.push({ file: name, kind: 'lockfile-git-source', detail: `${gitSourced.slice(0, 4).map(code).join(', ')}${gitSourced.length > 4 ? ', ...' : ''} install from a git repository: no registry review, and the code can change without a version bump.` });
    }
  }
  return { findings, added };
}

// One npm registry lookup -> findings. status 404: the name is unclaimed. doc: the packument.
export function registrySignals(file, pkg, { status, doc, now = Date.now(), newDays = 14 } = {}) {
  if (status === 404) return [{ file, kind: 'unpublished-dependency', detail: `${code(pkg)} is not on the public npm registry. If it is meant to be private, an install that falls back to npm installs whoever registers it first (dependency confusion); if it was suggested by an AI, it may not exist at all (slopsquatting).` }];
  if (!doc) return [];
  const created = Date.parse(doc.time?.created ?? '');
  const latest = doc['dist-tags']?.latest;
  const repo = doc.repository || doc.versions?.[latest]?.repository;
  if (Number.isFinite(created) && now - created < newDays * 86400000 && !repo) {
    const days = Math.max(0, Math.round((now - created) / 86400000));
    return [{ file, kind: 'slopsquat-candidate', detail: `${code(pkg)} was first published ${days} day${days === 1 ? '' : 's'} ago and names no source repository. New, sourceless packages are how names invented by AI assistants get registered and installed (slopsquatting). Check it is the package you meant.` }];
  }
  return [];
}

// ---------------------------------------------------------------------------------------------------
// SARIF 2.1.0 for GitHub code scanning (github/codeql-action/upload-sarif).
const RULES = {
  'unicode-tag-smuggling': ['error', 'Invisible Unicode Tag text'],
  'trojan-source-bidi': ['error', 'Bidirectional control characters (Trojan Source)'],
  'reviewer-injection': ['error', 'Instructions addressed to an AI reviewer'],
  'xz-pattern': ['error', 'New contributor changes binaries and build files together'],
  'registry-swap': ['error', 'Lockfile installs from another registry'],
  'unpublished-dependency': ['error', 'Dependency name not on the public registry'],
  'slopsquat-candidate': ['warning', 'New dependency with no source repository'],
  'lockfile-git-source': ['warning', 'Lockfile installs from git'],
  'pull-request-target': ['error', 'pull_request_target workflow'],
  'uninspected-large-diff': ['warning', 'High-risk file could not be inspected'],
};
const CVE_LEVEL = { kev: 'error', 'epss-70': 'error', watch: 'warning', low: 'note', unknown: 'note' };
const plain = (s) => String(s ?? '').replace(/`/g, '');

export function renderSarif(cveResults, findings, { version = '1.2.0', defaultUri = 'package.json' } = {}) {
  const rules = new Map();
  const rule = (id, level, name) => { if (!rules.has(id)) rules.set(id, { id, name, shortDescription: { text: name }, defaultConfiguration: { level }, helpUri: 'https://github.com/counterlure/counterlure-pr-triage#what-it-flags' }); };
  const loc = (uri) => [{ physicalLocation: { artifactLocation: { uri: uri === 'PR description' ? defaultUri : uri } } }];
  const results = [];
  for (const f of findings) {
    const [level, name] = RULES[f.kind] || ['warning', 'Code that runs without being asked'];
    rule(f.kind || 'auto-run', level, name);
    results.push({ ruleId: f.kind || 'auto-run', level, message: { text: plain(`${f.file === 'PR description' ? 'PR description: ' : ''}${f.detail}`) }, locations: loc(f.file) });
  }
  for (const { cve, via, result } of cveResults) {
    const sev = cveSeverity(result);
    rule(`cve-${sev}`, CVE_LEVEL[sev], `CVE signal: ${sev}`);
    results.push({ ruleId: `cve-${sev}`, level: CVE_LEVEL[sev], message: { text: `${cve}${via ? ` (via ${via})` : ''}: ${SEV_LABEL[sev].replace(/^\S+ /, '')}. ${plain(result?.osv?.summary || '')}`.trim() }, locations: loc(defaultUri) });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'counterlure-pr-triage', version, informationUri: 'https://github.com/counterlure/counterlure-pr-triage', rules: [...rules.values()] } }, results }],
  };
}
