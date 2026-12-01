# Counterlure PR triage

A GitHub Action for four questions a reviewer should ask before merging, or even checking out, a pull request:

1. **Is any CVE in this PR being exploited right now?** Dependabot and Renovate PRs list CVEs and GHSA, RUSTSEC, PYSEC or GO advisory IDs (mapped to CVEs through OSV.dev aliases). The action looks each CVE up in FIRST.org EPSS, the full CISA KEV catalog and OSV.dev, and tells you which bumps to merge today.
2. **Does this PR make code run without being asked?** It flags added lines that:
   - set a VS Code task to `runOn: folderOpen`, turn on `task.allowAutomaticTasks`, or add a `preLaunchTask`
   - add npm install-time scripts (`preinstall`, `install`, `postinstall`, `preprepare`, `prepare`, `postprepare`, `prepublish`) inside `"scripts"`
   - add git, GitHub or tarball dependencies, point `.npmrc` at another registry, or set `yarnPath` in `.yarnrc.yml`
   - add dev container commands, `build.rs`, `.envrc`, submodule URLs or Husky git hooks
   - add `setup.py` shell or network calls, or change a `pyproject.toml` build backend or hook
   - add `pull_request_target` to a workflow

   If GitHub omits the diff for one of these files (too large), the action fetches the file instead, or says it could not inspect it. These are how fake "take-home test" repos and poisoned contributions run code the moment you open them.
3. **Is this PR talking to your AI reviewer?** It flags invisible Unicode Tag text (and shows what it decodes to), bidirectional control characters (Trojan Source, CVE-2021-42574), and instructions addressed to an AI reviewer ("note to the AI reviewer", "ignore previous instructions", "reply with LGTM"), including ones hidden in HTML comments that rendered Markdown never shows a person. It reads the PR title and description as well as the diff.
4. **Does it have the shape of a supply-chain attack?**
   - **The XZ pattern** (CVE-2024-3094): a first-time contributor, or an account under 30 days old, changes binary files (`.xz`, `.gz`, `.wasm`, `.node`, `.so` and the like, or binary test fixtures) and build scripts or workflows in the same PR.
   - **Lockfile registry swaps**: a `resolved` URL in `package-lock.json`, `yarn.lock` or `pnpm-lock.yaml` that now points at a host other than the npm registry, or at a git repository. A one-line lockfile edit is enough to send `npm ci` elsewhere, and lockfile diffs are the part nobody reads.
   - **Slopsquatting**: a package new to the lockfile that npm has never heard of, or that was first published under 14 days ago and names no source repository. That is how names AI assistants invent get registered and installed.

Advisory IDs go to OSV.dev and Counterlure, in batches of 10 with one retry. With `registry-check` on, the names of packages new to a lockfile go to registry.npmjs.org, but only names that already install from the public registry, so private package names stay on the runner. The author's account age comes from the GitHub API. Everything else, including every file and lockfile check, runs locally on the PR diff. When a PR that was flagged becomes clean, the sticky comment is updated to say so. No API key.

## Use

```yaml
# .github/workflows/pr-triage.yml
name: PR triage
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: counterlure/counterlure-pr-triage@v1
        with:
          fail-on: kev   # none | kev | epss-70 | any
```

The action needs no checkout: it reads the PR through the API.

To see findings in the Security tab as well, write SARIF and upload it:

```yaml
    permissions:
      contents: read
      pull-requests: write
      security-events: write
    steps:
      - uses: counterlure/counterlure-pr-triage@v1
        with:
          sarif-file: counterlure.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: counterlure.sarif
```

| Input | Default | |
| --- | --- | --- |
| `fail-on` | `none` | Fail the check on `kev` (in the CISA KEV catalog), `epss-70` (that or EPSS ≥ 70%), or `any` (also every file finding). |
| `sarif-file` | | Also write findings as SARIF 2.1.0 to this path, for code scanning. |
| `new-contributor-days` | `30` | Account age under which an author counts as new for the XZ-pattern check. |
| `allowed-registries` | | Comma-separated registry hosts your lockfiles may use besides the npm and Yarn registries. |
| `registry-check` | `true` | Look up packages new to a lockfile on npm. Set `false` to send nothing to npm. |
| `comment` | `true` | Post one PR comment when something is found, and update it on later pushes. |
| `github-token` | `github.token` | Lists PR files and posts the comment. Fork PRs get a read-only token, so they get the job summary only. |
| `mcp-url` | `https://mcp.counterlure.com/mcp` | The Counterlure MCP endpoint. |

## What it flags

| Group | Finding | Why |
| --- | --- | --- |
| Hidden text | `unicode-tag-smuggling`, `trojan-source-bidi`, `reviewer-injection` | What the AI reviewer reads differs from what the person reads. |
| Supply chain | `xz-pattern`, `registry-swap`, `lockfile-git-source`, `unpublished-dependency`, `slopsquat-candidate` | Dependency and build changes that need a human. |
| Runs on its own | `folder-open-task`, `install-hook`, `pull-request-target`, `git-hook`, `cargo-build-script` and the rest above | Code that runs when you open, install or build. |

These are prompts to read, not verdicts. A Unicode test suite has bidi characters; a vendored library adds binaries.

## Output

A job summary on every run, and a single PR comment when there is something to say, grouped as above:

| CVE | Signal | EPSS 30d | Summary |
| --- | --- | --- | --- |
| CVE-2024-3094 | 🟡 EPSS ≥ 10% | 30.83% (p98.7) | Xz: malicious code in distributed source |

## Develop

```sh
npm test
```

No dependencies. `src/lib.js` is pure and tested; `src/index.js` does the I/O.

## License

Apache-2.0
