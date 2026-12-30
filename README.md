<div align="center">

# RepoSafe

**Scan an unfamiliar repo before you clone, install, or open it.**

[![CI](https://github.com/HumeraShykh/reposafe/actions/workflows/ci.yml/badge.svg)](https://github.com/HumeraShykh/reposafe/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)

A free, read-only checker for take-home tests, GitHub projects, agent skills, and MCP configs.

</div>

RepoSafe prints a plain verdict: **SAFE**, **REVIEW**, or **DO NOT RUN**, with reasons and `file:line` evidence.

It never executes, imports, builds, or installs code from the target.

---

## Why RepoSafe

Developers are often asked to run code they did not write. A recruiter sends a take-home test. A trending repo looks useful. An agent skill asks to be installed. The first command can be the one that steals tokens, cookies, or wallet files.

These public incidents show the pattern:

- A fake recruiter coding test was the entry point for the November 2026 1Password breach. [1Password says a fake recruiter's coding test opened the door to its November breach](https://hol.org/blog/1password-fake-recruiter-breach)
- The FBI warned that TraderTraitor operators used a fake firm, CITA Lab, and "code review tests" to infect crypto developers. [Hackers Use Fake LinkedIn Job Offers to Infect Crypto Developers and Steal Company Funds](https://gbhackers.com/fake-linkedin-job-offers-2/)
- Atlassian documented Contagious Interview repositories that hide a loader in otherwise ordinary take-home projects. [From fake interviews to malicious repositories: Disrupting Contagious Interview](https://www.atlassian.com/blog/how-we-build/disrupting-contagious-interview)
- The Shai-Hulud npm worm used install scripts to steal GitHub and npm tokens and spread. [Inside Shai-Hulud's Maw: How The NPM Worm Exploits And Propagates](https://checkmarx.com/zero-post/inside-shai-huluds-maw-how-the-npm-worm-exploits-and-propagates/)
- The March 2025 `tj-actions/changed-files` compromise showed why GitHub Actions should be pinned to a full commit SHA. [Large enterprises scramble after supply-chain attack spills their secrets](https://arstechnica.com/information-technology/2025/03/supply-chain-attack-exposing-credentials-affects-23k-users-of-tj-actions/)
- LeaderboardCoup flooded skills.sh with thousands of fake AI coding agent skills. [LeaderboardCoup floods skills.sh with about 10,000 fake AI coding agent skills](https://siliconangle.com/2026/12/23/leaderboardcoup-floods-skills-sh-with-about-10000-fake-ai-coding-agent-skills/)
- macOS ClickFix campaigns trick people into pasting commands that install infostealers. [The state of macOS security: Moonlock's 2026 threat report](https://moonlock.com/2026-threat-report)
- Coding agents can write files that a developer later runs, even when the agent itself was confined. [Written Under Policy, Executed Later: Tool-Written Files and What It Takes to Stop Them](https://arxiv.org/abs/2612.30297)

RepoSafe is the pause before that first command.

---

## Quick start

You need Python 3.10 or newer. Git is optional, and is used only when you scan a URL. The scanner itself uses only the Python standard library.

**1. Install**

```bash
pipx install git+https://github.com/HumeraShykh/reposafe
```

**2. Scan a folder you already downloaded**

```bash
reposafe scan ./some-unfamiliar-repo
```

**3. Scan a Git URL**

```bash
reposafe scan https://github.com/example/project.git
```

For a URL, RepoSafe does a shallow clone into a temporary directory with Git hooks disabled, then deletes the clone:

```bash
git -c core.hooksPath=/dev/null clone --depth 1 -- <url> <tempdir>
```

<details>
<summary>More install and scan options</summary>

From a local clone:

```bash
pipx install .
# or
pip install .
```

Useful flags:

```bash
reposafe scan ./repo --format text
reposafe scan ./repo --format md
reposafe scan ./repo --format html --out report.html
reposafe scan ./repo --format json
reposafe scan ./skill-folder --skills
reposafe scan ./repo --fail-on review
reposafe scan ./repo --fail-on block
reposafe --version
```

| Flag | What it does |
| --- | --- |
| `--format text\|md\|html\|json` | Choose the report format. Default is `text`. |
| `--out FILE` | Write the report to a file instead of the terminal. |
| `--skills` | Also scan agent skill folders and MCP config files. |
| `--fail-on review` | Exit with status 2 on REVIEW or DO NOT RUN. |
| `--fail-on block` | Exit with status 2 only on DO NOT RUN. |

Without `--fail-on`, a finished scan exits 0 even when the verdict is REVIEW or DO NOT RUN. Read the verdict. Do not treat a zero exit code as a clean bill of health.

</details>

---

## How it works

```mermaid
flowchart TD
  local["Local folder"]
  url["GitHub URL"]
  clone["Safe shallow clone, hooks disabled"]
  walk["File walk with limits"]
  rules["28 static rules"]
  install["Install scripts and hooks"]
  creds["Credential and keychain access"]
  persist["Persistence on macOS"]
  obfusc["Obfuscation and hidden Unicode"]
  supply["CI and supply chain"]
  skills["Skills and MCP rules with --skills"]
  score["Scoring"]
  safe["SAFE"]
  review["REVIEW"]
  block["DO NOT RUN"]
  report["Report: text, md, html, json"]

  local --> walk
  url --> clone
  clone --> walk
  walk --> rules
  rules --> install
  rules --> creds
  rules --> persist
  rules --> obfusc
  rules --> supply
  rules --> skills
  install --> score
  creds --> score
  persist --> score
  obfusc --> score
  supply --> score
  skills --> score
  score --> safe
  score --> review
  score --> block
  safe --> report
  review --> report
  block --> report

  classDef safeNode fill:#1f7a4d,stroke:#145c38,color:#ffffff
  classDef reviewNode fill:#9a6700,stroke:#7a5200,color:#ffffff
  classDef blockNode fill:#b42318,stroke:#8a1b12,color:#ffffff
  class safe safeNode
  class review reviewNode
  class block blockNode
```

RepoSafe never executes, imports, builds or installs code from the target.

The file walk skips `node_modules`, skips files larger than 1 MiB, and does not follow symlinks that leave the target. Skills and MCP rules run only when you pass `--skills`.

---

## Example output

These blocks are real output from the harmless folders in [`examples/`](examples/).

**Clean project**

```text
RepoSafe 0.1.0
Target: examples/clean
Files scanned: 4  skipped: 0
Skills mode: off

VERDICT: SAFE

No high or critical issues were found by these static checks.
```

**Fake take-home test**

```text
RepoSafe 0.1.0
Target: examples/fake-take-home
Files scanned: 14  skipped: 0
Skills mode: off

VERDICT: DO NOT RUN

Top reasons:
  1. Git hooksPath override (scripts/setup.sh:3)
  2. Suspicious commands in npm scripts (scripts/inert-postinstall.js:5)
  3. Download piped to a shell (Dockerfile:3)
```

**Malicious-looking skill folder** (`--skills`)

```text
RepoSafe 0.1.0
Target: examples/malicious-skill
Files scanned: 3  skipped: 0
Skills mode: on

VERDICT: DO NOT RUN

Top reasons:
  1. Download piped to a shell (SKILL.md:7)
  2. Agent skill reads credentials or hides actions (SKILL.md:10)
  3. Hidden Unicode control characters (SKILL.md:14)
```

The example folders are inert demos. They use `example.invalid` and comments, not working malware.

---

## Verdicts

| Verdict | When RepoSafe returns it | What you should do |
| --- | --- | --- |
| ✅ **SAFE** | No critical findings, no high findings, and fewer than three medium findings | Still read anything that looks unusual. SAFE is not a guarantee. |
| ⚠️ **REVIEW** | Any high finding, or three or more medium findings | Stop and read the cited files before you install or open the project. |
| ⛔ **DO NOT RUN** | Any critical finding | Do not clone, install, build, or execute this tree on a machine with real credentials. |

---

## What it checks

RepoSafe 0.1 ships 28 static rules. Each finding includes a rule id, severity, file location, explanation, and fix advice.

<details>
<summary>Full rule table, grouped by category</summary>

### Git hooks and editor auto-run

| ID | Severity | What it looks for |
| --- | --- | --- |
| RS001 | high | Committed Git hooks |
| RS002 | critical | `core.hooksPath` overrides |
| RS021 | high | VS Code `tasks.json` with `runOn: folderOpen` |

### Install and build hooks

| ID | Severity | What it looks for |
| --- | --- | --- |
| RS003 | high | npm `preinstall`, `install`, `postinstall`, or `prepare` scripts |
| RS004 | critical | Suspicious commands in npm scripts |
| RS005 | high | Python `setup.py` or build hooks that use the network or exec |
| RS025 | critical | Dockerfile `curl \| sh` |

### Download, eval, and obfuscation

| ID | Severity | What it looks for |
| --- | --- | --- |
| RS006 | critical | `curl` or `wget` piped to a shell |
| RS007 | critical | `eval` or `exec` of downloaded content |
| RS008 | high | Base64 or hex blobs that decode to commands |
| RS009 | medium | Long high-entropy strings in unexpected source files |
| RS010 | high | Hidden Unicode: bidi controls, zero-width characters, tag characters |

### Credentials and stealers

| ID | Severity | What it looks for |
| --- | --- | --- |
| RS011 | high | Reads of `~/.ssh`, `~/.aws`, `~/.config/gh`, `.npmrc`, `.env` |
| RS012 | medium | References to `GITHUB_TOKEN` or `NPM_TOKEN` |
| RS013 | critical | macOS Keychain access |
| RS014 | critical | Browser profile or cookie store paths |
| RS015 | critical | Cryptocurrency wallet paths |

### Persistence and fake prompts

| ID | Severity | What it looks for |
| --- | --- | --- |
| RS016 | high | Writes to LaunchAgents, LaunchDaemons, login items, crontab, or shell rc files |
| RS017 | critical | `osascript` password prompts or ClickFix-style dialogs |
| RS018 | high | Committed Mach-O, ELF, PE, `.app`, `.dmg`, or `.pkg` files |

### Dependencies

| ID | Severity | What it looks for |
| --- | --- | --- |
| RS019 | medium | `package.json` dependencies from git URLs or tarballs |
| RS020 | medium | Typosquat-looking package names |

### CI workflows

| ID | Severity | What it looks for |
| --- | --- | --- |
| RS022 | medium | GitHub Actions not pinned to a full commit SHA |
| RS023 | high | `pull_request_target` checking out pull request code |
| RS024 | high | Workflows that echo secrets |

### Agent skills and MCP configs

These three rules run only with `--skills`.

| ID | Severity | What it looks for |
| --- | --- | --- |
| RS026 | high | Agent skills that ask to install packages or fetch remote code |
| RS027 | critical | Agent skills or MCP text that read credentials or hide actions |
| RS028 | high | MCP configs that launch suspicious commands |

</details>

---

## Scan AI agent skills and MCP configs

Skill folders and MCP configs are instructions for an assistant. A hostile skill can tell the agent to install packages, fetch remote code, read credentials, or hide those steps from you.

Pass `--skills` when the target is a skill folder or contains MCP JSON:

```bash
reposafe scan ./some-skill-folder --skills
```

With `--skills`, RepoSafe also looks for:

- `SKILL.md` and other skill markdown that asks the agent to install packages or fetch remote code
- Skill or MCP text that reads credentials or tells the agent to hide actions from the user
- MCP config files such as `mcp.json` or `claude_desktop_config.json` that launch a suspicious command
- Hidden Unicode in those skill and tool descriptions

Without `--skills`, rules RS026, RS027, and RS028 stay off. Other rules, such as `curl | sh` or hidden Unicode, still run.

---

## FAQ

<details>
<summary>Is RepoSafe antivirus?</summary>

No. It is a static heuristic checker. It looks for known risky patterns in files. It does not watch processes, quarantine files, or prove that a repository is safe.

</details>

<details>
<summary>Does it run the code it scans?</summary>

No. RepoSafe reads files as text or bytes and applies pattern checks. It never executes, imports, builds, or installs code from the target. The only process it may start is `git clone` for a remote URL, with hooks disabled.

</details>

<details>
<summary>Can it report false positives?</summary>

Yes. Entropy checks, token mentions, and typosquat-looking names can flag unusual but legitimate files. Read the cited `file:line` evidence before you decide.

</details>

<details>
<summary>Can it miss malware?</summary>

Yes. A payload that does not match these rules will not be reported. Use RepoSafe as a first look, then keep isolation and least privilege.

</details>

<details>
<summary>Does a URL scan need the network?</summary>

Yes. Scanning a local folder needs no network. Scanning a URL needs Git and a network connection so RepoSafe can make a shallow clone. After the clone, the scan itself is local and read-only.

</details>

---

## What it does not do

- It is not antivirus and it is not a sandbox.
- It does not prove that a repository is safe to run.
- It does not inspect dependency source from the network, except for the optional shallow clone of the target URL.
- It skips `node_modules` and most of `.git`, except hooks and config.
- It skips files larger than 1 MiB and does not follow symlinks that leave the target.
- It stops after a file-count cap on huge trees.
- YAML workflows are parsed with regular expressions, not a full YAML engine.
- `--skills` is opt-in.

A SAFE verdict means these checks did not find high or critical issues. You still need judgment, isolation, and least privilege.

---

## Roadmap

- Optional allowlist file for known-good paths
- Richer lockfile and Python dependency checks
- SARIF output for code scanning dashboards
- Signed rule packs
- More package ecosystems beyond npm and Python packaging files

---

## Contributing

Contributions are welcome. Keep the scanner read-only, keep runtime dependencies to the Python standard library, and add a unit test for every new rule.

```bash
python3 -m pip install .
python3 -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

---

## License

MIT. See [LICENSE](LICENSE). Copyright Humera Shaikh.

<div align="center">

Built by [Humera Shaikh](https://github.com/HumeraShykh)

</div>
