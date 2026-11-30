# Counterlure PR triage

A GitHub Action for two questions a reviewer should ask before merging, or even checking out, a pull request:

1. **Is any CVE in this PR being exploited right now?** Dependabot and Renovate PRs list CVEs. The action looks each one up in FIRST.org EPSS, recent additions to the CISA KEV catalog and OSV.dev, and tells you which bumps to merge today.
2. **Does this PR make code run without being asked?** It flags added lines that set a VS Code task to `runOn: folderOpen`, add `preinstall`/`install`/`postinstall`/`prepare` scripts, point `.npmrc` at another registry, or add dev container start commands. These are how fake "take-home test" repos and poisoned contributions run code the moment you open them.

Only CVE IDs leave the runner. The file scan runs locally on the PR diff. No API key.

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

| Input | Default | |
| --- | --- | --- |
| `fail-on` | `none` | Fail the check on `kev` (newly added to KEV), `epss-70` (that or EPSS ≥ 70%), or `any` (also auto-run hooks). |
| `comment` | `true` | Post one PR comment when something is found, and update it on later pushes. |
| `github-token` | `github.token` | Lists PR files and posts the comment. Fork PRs get a read-only token, so they get the job summary only. |
| `mcp-url` | `https://mcp.counterlure.com/mcp` | The Counterlure MCP endpoint. |

## Output

A job summary on every run, and a single PR comment when there is something to say:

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
