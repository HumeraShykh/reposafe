# RepoSafe

RepoSafe is a free, read-only safety checker you run **before** you clone, install, or open an unfamiliar repository. It is meant for recruiter take-home tests, trending GitHub projects, AI-generated repos, agent skill folders, and MCP server configs.

It prints a plain verdict: **SAFE**, **REVIEW**, or **DO NOT RUN**, with reasons and `file:line` evidence.

RepoSafe never executes, imports, builds, or installs code from the target.

## Why this exists

Developers are being asked to run code they did not write. Recent public incidents show how that goes wrong:

- A fake recruiter coding test was the entry point for the November 2026 1Password breach. [1Password says a fake recruiter's coding test opened the door to its November breach](https://hol.org/blog/1password-fake-recruiter-breach)
- The FBI warned that TraderTraitor operators used a fake firm, CITA Lab, and "code review tests" to infect crypto developers. [Hackers Use Fake LinkedIn Job Offers to Infect Crypto Developers and Steal Company Funds](https://gbhackers.com/fake-linkedin-job-offers-2/)
- Atlassian documented Contagious Interview repositories that hide a loader in otherwise ordinary take-home projects. [From fake interviews to malicious repositories: Disrupting Contagious Interview](https://www.atlassian.com/blog/how-we-build/disrupting-contagious-interview)
- The Shai-Hulud npm worm used install scripts to steal GitHub and npm tokens and spread. [Inside Shai-Hulud's Maw: How The NPM Worm Exploits And Propagates](https://checkmarx.com/zero-post/inside-shai-huluds-maw-how-the-npm-worm-exploits-and-propagates/)
- The March 2025 `tj-actions/changed-files` compromise showed why GitHub Actions should be pinned to a full commit SHA. [Large enterprises scramble after supply-chain attack spills their secrets](https://arstechnica.com/information-technology/2025/03/supply-chain-attack-exposing-credentials-affects-23k-users-of-tj-actions/)
- LeaderboardCoup flooded skills.sh with thousands of fake AI coding agent skills. [LeaderboardCoup floods skills.sh with about 10,000 fake AI coding agent skills](https://siliconangle.com/2026/12/23/leaderboardcoup-floods-skills-sh-with-about-10000-fake-ai-coding-agent-skills/)
- macOS ClickFix campaigns trick people into pasting commands that install infostealers. [The state of macOS security: Moonlock's 2026 threat report](https://moonlock.com/2026-threat-report)
- Coding agents can write files that a developer later runs, even when the agent itself was confined. [Written Under Policy, Executed Later: Tool-Written Files and What It Takes to Stop Them](https://arxiv.org/abs/2612.30297)

## 30-second quickstart

RepoSafe needs Python 3.10 or newer. The scanner itself uses only the Python standard library. Git is optional and is used only when you scan a remote URL.

```bash
pipx install .
# or: pip install .

reposafe scan ./some-unfamiliar-repo
reposafe scan https://github.com/example/project.git
reposafe scan ./some-skill-folder --skills
```

Useful flags:

```bash
reposafe scan ./repo --format text|md|html|json
reposafe scan ./repo --out report.html --format html
reposafe scan ./repo --fail-on review
reposafe scan ./repo --fail-on block
```

For a URL, RepoSafe does a shallow clone into a temporary directory with Git hooks disabled:

```bash
git -c core.hooksPath=/dev/null clone --depth 1 -- <url> <tempdir>
```

The temporary clone is deleted after the scan.

## Example output

These reports are real output from the harmless folders in `examples/`.

### Clean project: SAFE

```
RepoSafe 0.1.0
Target: examples/clean
Files scanned: 4  skipped: 0
Skills mode: off

VERDICT: SAFE

No high or critical issues were found by these static checks.
```

### Fake take-home test: DO NOT RUN

```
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

### Malicious-looking skill folder: DO NOT RUN

```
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

## Verdicts

| Verdict | Rule |
| --- | --- |
| DO NOT RUN | Any critical finding |
| REVIEW | Any high finding, or three or more medium findings |
| SAFE | Everything else |

## Rules

RepoSafe 0.1 ships 28 static rules.

| ID | Severity | What it looks for |
| --- | --- | --- |
| RS001 | high | Committed Git hooks |
| RS002 | critical | `core.hooksPath` overrides |
| RS003 | high | npm `preinstall` / `install` / `postinstall` / `prepare` scripts |
| RS004 | critical | Suspicious commands in npm scripts |
| RS005 | high | Python `setup.py` or build hooks that use the network or exec |
| RS006 | critical | `curl` or `wget` piped to a shell |
| RS007 | critical | `eval` or `exec` of downloaded content |
| RS008 | high | Base64 or hex blobs that decode to commands |
| RS009 | medium | Long high-entropy strings in unexpected source files |
| RS010 | high | Hidden Unicode: bidi controls, zero-width characters, tag characters |
| RS011 | high | Reads of `~/.ssh`, `~/.aws`, `~/.config/gh`, `.npmrc`, `.env` |
| RS012 | medium | References to `GITHUB_TOKEN` or `NPM_TOKEN` |
| RS013 | critical | macOS Keychain access |
| RS014 | critical | Browser profile or cookie store paths |
| RS015 | critical | Cryptocurrency wallet paths |
| RS016 | high | Writes to LaunchAgents, LaunchDaemons, login items, crontab, or shell rc files |
| RS017 | critical | `osascript` password prompts or ClickFix-style dialogs |
| RS018 | high | Committed Mach-O, ELF, PE, `.app`, `.dmg`, or `.pkg` files |
| RS019 | medium | `package.json` dependencies from git URLs or tarballs |
| RS020 | medium | Typosquat-looking package names |
| RS021 | high | VS Code `tasks.json` with `runOn: folderOpen` |
| RS022 | medium | GitHub Actions not pinned to a full commit SHA |
| RS023 | high | `pull_request_target` checking out pull request code |
| RS024 | high | Workflows that echo secrets |
| RS025 | critical | Dockerfile `curl \| sh` |
| RS026 | high | Agent skills that ask to install packages or fetch remote code (`--skills`) |
| RS027 | critical | Agent skills or MCP text that read credentials or hide actions (`--skills`) |
| RS028 | high | MCP configs that launch suspicious commands (`--skills`) |

## What RepoSafe does not do

- It is not antivirus and it is not a sandbox.
- It uses static heuristics. False positives and false negatives are possible.
- It does not prove that a repository is safe to run.
- It does not inspect dependency source from the network, except for the optional shallow clone of the target URL.
- It skips `node_modules` and most of `.git`, except hooks and config.
- It skips very large files and does not follow symlinks that leave the target.
- `--skills` is opt-in. Without it, skill-specific rules RS026 to RS028 are not applied.

A SAFE verdict means these checks did not find high or critical issues. You still need judgment, isolation, and least privilege.

## Safety promise

RepoSafe never executes, imports, builds, or installs code from the target. It reads files as text or bytes, applies pattern checks, and writes a report. The only process it may start is `git clone` for a remote URL, with hooks disabled.

## Limits

- Files larger than 1 MiB are not fully scanned.
- YAML workflows are parsed with regular expressions, not a full YAML engine.
- Entropy and typosquat checks can flag unusual but legitimate names or fixtures.
- Scanning a huge monorepo stops after a file-count cap.

## Roadmap

- Optional allowlist file for known-good paths
- Richer lockfile and Python dependency checks
- SARIF output for code scanning dashboards
- Signed rule packs
- More package ecosystems beyond npm and Python packaging files

## Development

```bash
python3 -m pip install .
python3 -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT. Copyright Humera Shaikh.
