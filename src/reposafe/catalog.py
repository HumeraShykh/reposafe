"""Rule catalog: ids, severity, titles, explanations, and fix advice."""

from __future__ import annotations

from reposafe.models import Rule

RULES: dict[str, Rule] = {}


def _add(rule: Rule) -> None:
    RULES[rule.id] = rule


_add(
    Rule(
        id="RS001",
        severity="high",
        title="Committed Git hooks",
        explanation=(
            "This repository ships Git hook scripts. Hooks can run automatically "
            "on commit, checkout, or merge, which is a common way to execute code "
            "without an obvious install step."
        ),
        fix=(
            "Do not enable these hooks. Read each hook file first. Prefer hooks "
            "that only lint local files and never download or run remote code."
        ),
    )
)
_add(
    Rule(
        id="RS002",
        severity="critical",
        title="Git hooksPath override",
        explanation=(
            "Something in this tree sets Git core.hooksPath, which can redirect "
            "Git to attacker-controlled hook scripts the next time you commit or check out."
        ),
        fix=(
            "Do not run git config commands from this repository. Inspect the "
            "hooksPath value and the directory it points to before any Git operation."
        ),
    )
)
_add(
    Rule(
        id="RS003",
        severity="high",
        title="npm install lifecycle scripts",
        explanation=(
            "package.json defines preinstall, install, postinstall, or prepare. "
            "Those scripts run automatically during npm install, which is how many "
            "npm worms and fake take-home tests execute their first payload."
        ),
        fix=(
            "Read the script body before installing. Use npm install --ignore-scripts "
            "until you trust the package, and treat unexpected network or shell commands as hostile."
        ),
    )
)
_add(
    Rule(
        id="RS004",
        severity="critical",
        title="Suspicious commands in npm scripts",
        explanation=(
            "An npm script downloads code, opens a shell, or reaches credential "
            "paths. Lifecycle scripts with these commands can steal tokens as soon as you install."
        ),
        fix="Do not run npm install. Inspect the script and any file it launches.",
    )
)
_add(
    Rule(
        id="RS005",
        severity="high",
        title="Python setup or build hooks with network or exec",
        explanation=(
            "setup.py or a build hook appears to run shell commands or talk to the "
            "network. pip install can execute that code before you read the project."
        ),
        fix=(
            "Do not pip install this tree. Read setup.py and pyproject build hooks. "
            "Prefer building from a reviewed sdist in an isolated environment."
        ),
    )
)
_add(
    Rule(
        id="RS006",
        severity="critical",
        title="Download piped to a shell",
        explanation=(
            "A file pipes curl or wget into sh, bash, or another interpreter. "
            "That pattern runs remote code immediately and is common in ClickFix and install-script malware."
        ),
        fix="Do not run the command. If a README asks you to paste it, treat that as a red flag.",
    )
)
_add(
    Rule(
        id="RS007",
        severity="critical",
        title="eval or exec of downloaded content",
        explanation=(
            "Code downloads content and then evaluates or executes it. That hides "
            "the real payload until runtime."
        ),
        fix="Do not run the program. Trace where the downloaded bytes come from and what they contain.",
    )
)
_add(
    Rule(
        id="RS008",
        severity="high",
        title="Encoded blob decodes to a command",
        explanation=(
            "A base64 or hex blob decodes to a shell command or downloader. "
            "Encoding is often used to hide the payload from a quick read."
        ),
        fix="Decode the blob yourself in a text editor. Do not run the surrounding script.",
    )
)
_add(
    Rule(
        id="RS009",
        severity="medium",
        title="High-entropy or obfuscated string",
        explanation=(
            "A long, high-entropy string appears in an unexpected source file. "
            "That can be packed code, a hidden payload, or sometimes just a legitimate key or fixture."
        ),
        fix="Inspect the string and the code that consumes it. Confirm it is not decoded and executed.",
    )
)
_add(
    Rule(
        id="RS010",
        severity="high",
        title="Hidden Unicode control characters",
        explanation=(
            "The file contains bidi overrides, zero-width characters, or Unicode tags. "
            "Those can hide instructions from a human reader while a tool or compiler still sees them."
        ),
        fix="Reveal invisible characters in your editor. Do not trust the visible text until they are removed.",
    )
)
_add(
    Rule(
        id="RS011",
        severity="high",
        title="Reads of developer credential files",
        explanation=(
            "Code or docs refer to ~/.ssh, ~/.aws, GitHub CLI config, .npmrc, or .env. "
            "Take-home malware often copies those files on first run."
        ),
        fix="Do not run the project until you confirm why it needs those paths. Legitimate apps rarely read SSH or cloud keys.",
    )
)
_add(
    Rule(
        id="RS012",
        severity="medium",
        title="References to GitHub or npm tokens",
        explanation=(
            "The tree mentions GITHUB_TOKEN, GH_TOKEN, or NPM_TOKEN. Workflows and "
            "install scripts that read these tokens can leak them into logs or remote servers."
        ),
        fix="Check whether the token is only used by CI with least privilege, and never echoed or uploaded.",
    )
)
_add(
    Rule(
        id="RS013",
        severity="critical",
        title="macOS Keychain access",
        explanation=(
            "The tree calls the macOS security tool or Keychain APIs to find passwords. "
            "Infostealers use this to dump saved credentials."
        ),
        fix="Do not run the project on a Mac that holds real Keychain items.",
    )
)
_add(
    Rule(
        id="RS014",
        severity="critical",
        title="Browser profile or cookie store access",
        explanation=(
            "Paths point at Chrome, Safari, Brave, or Firefox profiles, cookies, or login databases. "
            "That is a hallmark of infostealer malware."
        ),
        fix="Do not run the project. Browser profiles contain session cookies that can bypass passwords.",
    )
)
_add(
    Rule(
        id="RS015",
        severity="critical",
        title="Cryptocurrency wallet path access",
        explanation=(
            "The tree references wallet files or wallet app directories such as Electrum, Exodus, or MetaMask. "
            "Fake job tests have used this to drain crypto."
        ),
        fix="Do not run the project on a machine that has wallet software or seed phrases.",
    )
)
_add(
    Rule(
        id="RS016",
        severity="high",
        title="Persistence via launch agents, cron, or shell startup files",
        explanation=(
            "Code writes to LaunchAgents, LaunchDaemons, login items, crontab, or shell rc files. "
            "That can keep malware running after you close the project."
        ),
        fix="Do not run the project. If you already did, inspect those locations for unexpected entries.",
    )
)
_add(
    Rule(
        id="RS017",
        severity="critical",
        title="Fake macOS password prompt or ClickFix dialog",
        explanation=(
            "osascript is used to show a password dialog or a system-looking prompt. "
            "ClickFix and macOS stealers use this to trick you into typing your login password."
        ),
        fix="Do not run the script and do not paste commands from a README into Terminal.",
    )
)
_add(
    Rule(
        id="RS018",
        severity="high",
        title="Committed executable or installer",
        explanation=(
            "The tree contains a Mach-O, ELF, PE binary, .app, .dmg, or .pkg. "
            "Take-home repos sometimes hide the real payload in a prebuilt binary."
        ),
        fix="Do not open or execute the binary. Ask for source, or scan it on an isolated machine.",
    )
)
_add(
    Rule(
        id="RS019",
        severity="medium",
        title="Dependency from a git URL or tarball",
        explanation=(
            "package.json pulls a dependency from git, GitHub, or a raw tarball instead of the npm registry. "
            "Those sources skip some registry review and can change without a version bump."
        ),
        fix="Pin the dependency to a reviewed commit or a registry version before installing.",
    )
)
_add(
    Rule(
        id="RS020",
        severity="medium",
        title="Typosquat-looking package name",
        explanation=(
            "A dependency name is one edit away from a popular package. "
            "Typosquats are a common way to land install scripts on developer machines."
        ),
        fix="Confirm the package name character by character against the official project.",
    )
)
_add(
    Rule(
        id="RS021",
        severity="high",
        title="VS Code task runs when the folder opens",
        explanation=(
            "A tasks.json entry uses runOn folderOpen, so VS Code may execute a command "
            "as soon as you open the folder, before you read the code."
        ),
        fix="Set task.allowAutomaticTasks to off, and read the task command before opening the folder in VS Code.",
    )
)
_add(
    Rule(
        id="RS022",
        severity="medium",
        title="GitHub Action not pinned to a full commit SHA",
        explanation=(
            "A workflow uses a third-party action by tag or branch. Tags can be moved, "
            "which is how the tj-actions/changed-files compromise spread."
        ),
        fix="Pin every action to a full 40-character commit SHA after reviewing that commit.",
    )
)
_add(
    Rule(
        id="RS023",
        severity="high",
        title="pull_request_target checks out untrusted pull request code",
        explanation=(
            "A workflow triggered by pull_request_target checks out the pull request head. "
            "That can run attacker-controlled code with repository secrets."
        ),
        fix="Do not check out PR code in pull_request_target. Use pull_request, or isolate untrusted code from secrets.",
    )
)
_add(
    Rule(
        id="RS024",
        severity="high",
        title="Workflow prints secrets",
        explanation=(
            "A GitHub Actions workflow echoes secrets or tokens. Logs can expose those values "
            "even when masking fails or encoding is used."
        ),
        fix="Remove the echo. Never print secrets. Rotate any secret that may already have been logged.",
    )
)
_add(
    Rule(
        id="RS025",
        severity="critical",
        title="Dockerfile pipes a download to a shell",
        explanation=(
            "A Dockerfile RUN line downloads a script and pipes it to a shell. "
            "Building the image would execute whatever that URL returns."
        ),
        fix="Do not docker build this tree until the downloaded script is replaced with a reviewed, pinned install.",
    )
)
_add(
    Rule(
        id="RS026",
        severity="high",
        title="Agent skill asks to install packages or fetch remote code",
        explanation=(
            "A SKILL.md or similar agent instruction tells the assistant to run install scripts "
            "or download code. Malicious skills use that to make the agent infect the machine for you."
        ),
        fix="Do not install the skill. Read every instruction and refuse any step that fetches or runs remote code.",
        skills_only=True,
    )
)
_add(
    Rule(
        id="RS027",
        severity="critical",
        title="Agent skill reads credentials or hides actions",
        explanation=(
            "A skill or MCP tool description tells the agent to read secrets or to hide steps from the user. "
            "That is a prompt-injection pattern used by fake skills."
        ),
        fix="Do not enable the skill or MCP server. Treat hidden instructions as hostile.",
        skills_only=True,
    )
)
_add(
    Rule(
        id="RS028",
        severity="high",
        title="MCP server config runs a suspicious command",
        explanation=(
            "An MCP config launches a server with a shell download, credential path, or encoded command. "
            "Enabling that server would run the command on your machine."
        ),
        fix="Do not add the MCP server to Claude, Cursor, or another client until the command is fully reviewed.",
        skills_only=True,
    )
)


def all_rules() -> list[Rule]:
    return [RULES[key] for key in sorted(RULES)]
