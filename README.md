<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
    <img src="assets/brand/logo-light.svg" alt="Repo X-Ray" width="379">
  </picture>
</p>

<p align="center"><b>Contributors, lines of code, languages and leaked credentials across a repo's whole git history.</b></p>

<p align="center">
  <a href="https://repo-xray-beta.vercel.app"><img alt="live repo-xray" src="https://img.shields.io/badge/live-repo--xray-14b8a6?style=flat-square&logo=vercel&logoColor=white"></a>
  <img alt="Node &gt;=20" src="https://img.shields.io/badge/Node-%3E%3D20-339933?style=flat-square&logo=nodedotjs&logoColor=white">
  <img alt="scans every branch and tag" src="https://img.shields.io/badge/scans-every%20branch%20and%20tag-0b5c55?style=flat-square">
  <img alt="JavaScript no build" src="https://img.shields.io/badge/JavaScript-no%20build-F7DF1E?style=flat-square&logo=javascript&logoColor=white">
</p>

<p align="center">
  <a href="https://repo-xray-beta.vercel.app">Live demo</a> ·
  <a href="#run">Run</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#limits">Limits</a>
</p>

Paste a public GitHub repo, get a one-page report:

- **Credential checks** (pass / fail / could-not-confirm)
  - no credentials in the current code
  - no credentials anywhere in git history (every branch and tag, every file version ever committed)
  - no secret files (`.env`, SSH keys, keystores, Terraform state…) ever committed
  - on failure: what to do next, plus GitHub's guide on [removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
- **Codebase**: lines of code, files, commits, branches, tags, first/last commit, languages, largest files
- **Contributors**: total plus the full list with commit counts

## Run

```sh
npm start          # http://127.0.0.1:4321
npm test
```

Needs Node 20+. `npm install` downloads a portable git build ([dugite](https://github.com/desktop/dugite), checksum-verified); without it the system `git` is used.

Deploys to Vercel as is (zero-config `server.js`, no env vars). There the defaults drop to a 400 MB repo limit, a 90 s clone and a 140 s scan budget so a scan fits the 300 s function limit.

| Env | Default | |
|---|---|---|
| `PORT` / `HOST` | `4321` / `127.0.0.1` | |
| `GITHUB_TOKEN` | – | raises the GitHub API rate limit for repo metadata (stars, license, size pre-check) |
| `MAX_REPO_MB` | `1024` | refuse bigger repos |
| `CLONE_TIMEOUT_S` / `SCAN_BUDGET_S` | `180` / `150` | past the scan budget the history check turns "could not confirm", never green |
| `MAX_JOBS` | `2` | concurrent scans |
| `ALLOWED_HOSTS` | – | extra `host:port` values accepted when exposing beyond localhost |

## How it works

1. Bare clone (no checkout, no hooks, isolated git config, no credential helpers) into a temp folder that is deleted afterwards.
2. `git rev-list --objects --all` lists every unique file version; each blob ≤ 5 MB (UTF-8, UTF-16 or raw bytes) is read once through `git cat-file --batch` and run through the rule set in `secrets.js`, then every commit message is scanned too. Blob scanning cannot be hidden by `.gitattributes` `-diff` tricks.
3. Findings are mapped back to the commit that introduced them. Values are redacted before they leave the server.
4. Lines of code and languages come from the default branch tree. Docs and data (Markdown, JSON, YAML, CSV…) are counted separately; vendored folders, lockfiles and minified files are skipped.

## Limits

- Detection is pattern-based (24 rules: cloud and SaaS keys, tokens, private keys, passwords inside URLs, hard-coded passwords, `.env` files with secrets). Weak rules (generic passwords, URL passwords) ignore test, fixture and mock files; provider keys still fail there. A pass means no rule matched, not that the repo is clean. Pair with [gitleaks](https://github.com/gitleaks/gitleaks) or GitHub secret scanning for anything critical.
- Pull-request refs and forks are not scanned.
- Contributors are commit authors on the default branch, merged by email, GitHub login or name (never across two different logins), so the count can differ from GitHub's.
- Tag annotation messages are not scanned.
