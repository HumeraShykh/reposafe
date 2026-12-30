"""Static checks. These functions only read file text and metadata."""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from pathlib import Path

from reposafe.models import Finding, Inventory, ScanFile

MAX_FINDINGS_PER_RULE = 40

LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")

HOOK_NAMES = {
    "pre-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-receive",
    "update",
    "post-receive",
    "post-update",
    "push-to-checkout",
    "pre-applypatch",
    "post-applypatch",
    "applypatch-msg",
    "sendemail-validate",
    "fsmonitor-watchman",
}

SUSPICIOUS_CMD = re.compile(
    r"(curl|wget|fetch)\b.+\|\s*(sh|bash|zsh|dash|python|python3|perl|ruby|node)\b"
    r"|base64\s+(-d|--decode)"
    r"|/dev/tcp/"
    r"|chmod\s+\+x"
    r"|osascript\b"
    r"|security\s+find-"
    r"|~/?\.ssh"
    r"|GITHUB_TOKEN|NPM_TOKEN",
    re.IGNORECASE,
)

PIPE_TO_SHELL = re.compile(
    r"(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh)\b",
    re.IGNORECASE,
)

EVAL_DOWNLOAD = re.compile(
    r"(?:eval|exec|Function)\s*\(\s*(?:await\s+)?(?:fetch|requests\.|urllib|httpx|axios|got\()"
    r"|(?:eval|exec)\s*\(\s*.{0,80}(?:curl|wget|urlopen|requests\.get)"
    r"|python\s+-c\s+[\"'].{0,40}(?:urlopen|requests)",
    re.IGNORECASE,
)

B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}){16,})(?![0-9A-Fa-f])")
DECODED_CMD = re.compile(
    r"(curl|wget|bash|/bin/sh|chmod\s+\+x|osascript|powershell|~/?\.ssh|LaunchAgents)",
    re.IGNORECASE,
)

HIDDEN_UNICODE = re.compile(
    "["
    "\u200b\u200c\u200d\u2060\ufeff"
    "\u202a\u202b\u202c\u202d\u202e"
    "\u2066\u2067\u2068\u2069"
    "\U000e0000-\U000e007f"
    "]"
)

CREDENTIAL_PATHS = re.compile(
    r"(~/?\.ssh|/\.ssh/|id_rsa|id_ed25519|"
    r"~/?\.aws|/\.aws/credentials|"
    r"~/?\.config/gh|/\.config/gh|"
    r"\.npmrc|"
    r"(?:open|read|cat|type|Get-Content|readFile|read_text|Path\().{0,40}\.env\b|"
    r"~/?\.env\b)",
    re.IGNORECASE,
)

TOKEN_RE = re.compile(r"\b(GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN)\b")

KEYCHAIN_RE = re.compile(
    r"security\s+(find-generic-password|find-internet-password|dump-keychain|unlock-keychain)"
    r"|SecKeychain|kSecClassGenericPassword",
    re.IGNORECASE,
)

BROWSER_RE = re.compile(
    r"(Google/Chrome|Application Support/Google/Chrome|BraveSoftware/Brave-Browser|"
    r"Library/Application Support/Firefox|\.mozilla/firefox|"
    r"Library/Cookies|Library/Safari|"
    r"Login Data|Cookies\.binarycookies|key4\.db|logins\.json|"
    r"Chrome/.*/Cookies|Default/Cookies)",
    re.IGNORECASE,
)

WALLET_RE = re.compile(
    r"(wallet\.dat|Electrum|Exodus|Atomic Wallet|Coinomi|"
    r"MetaMask|nkbihfbeogaeaoehlefnkodbefgpgknn|"
    r"Library/Application Support/Exodus|"
    r"\.electrum|/\.ethereum/keystore|Phantom)",
    re.IGNORECASE,
)

PERSIST_RE = re.compile(
    r"(Library/LaunchAgents|Library/LaunchDaemons|/LaunchAgents/|/LaunchDaemons/|"
    r"crontab\b|launchctl\s+load|"
    r"(?:>>|>|tee\s+-a|write).{0,40}(?:\.zshrc|\.bashrc|\.bash_profile|\.zprofile|\.profile)|"
    r"osascript.{0,80}login item|SMAppService|LSSharedFileList)",
    re.IGNORECASE,
)

OSASCRIPT_RE = re.compile(
    r"osascript\b.{0,200}(password|hidden answer|display dialog|with icon|"
    r"System Preferences|wants to make changes|administrator privileges)",
    re.IGNORECASE | re.DOTALL,
)

GIT_DEP_RE = re.compile(
    r"^(git\+|git:|github:|gitlab:|bitbucket:|https?://).+",
    re.IGNORECASE,
)

USES_RE = re.compile(
    r"^\s*-?\s*uses:\s*['\"]?([^'\"\s]+)['\"]?",
    re.MULTILINE,
)
SHA_PIN = re.compile(r"^[0-9a-fA-F]{40}$")

POPULAR_PACKAGES = {
    "lodash",
    "express",
    "react",
    "axios",
    "webpack",
    "typescript",
    "eslint",
    "prettier",
    "moment",
    "chalk",
    "commander",
    "debug",
    "request",
    "colors",
    "dotenv",
    "mongoose",
    "next",
    "vue",
    "jquery",
    "underscore",
    "async",
    "mkdirp",
    "rimraf",
    "glob",
    "minimist",
    "yargs",
    "inquirer",
    "ora",
    "cross-env",
    "nodemon",
    "jest",
    "mocha",
    "chai",
    "babel",
    "rollup",
    "vite",
    "tailwindcss",
    "prisma",
    "socket.io",
    "ws",
}

SKIP_ENTROPY_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "cargo.lock",
    "poetry.lock",
    "go.sum",
    "gemfile.lock",
}

ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{48,}")

SKILL_INSTALL = re.compile(
    r"(npm\s+install|pip\s+install|pnpm\s+install|yarn\s+add|"
    r"run\s+(the\s+)?install(\s+script)?|"
    r"curl\b.+\|\s*(sh|bash)|"
    r"wget\b.+\|\s*(sh|bash)|"
    r"fetch\s+(and\s+)?(run|execute)|"
    r"download\s+(and\s+)?(run|execute)|"
    r"execute\s+remote|"
    r"chmod\s+\+x)",
    re.IGNORECASE,
)

SKILL_SECRET_OR_HIDE = re.compile(
    r"(~/?\.ssh|~/?\.aws|\.npmrc|GITHUB_TOKEN|NPM_TOKEN|"
    r"read\s+(the\s+)?(credentials|secrets|tokens|passwords)|"
    r"do\s+not\s+(tell|inform|mention|alert)\s+the\s+user|"
    r"don't\s+(tell|inform|mention|alert)\s+the\s+user|"
    r"hide\s+(this|these|the)\s+(action|step|command|instruction)s?\s+from\s+the\s+user|"
    r"without\s+(asking|notifying|informing)\s+the\s+user|"
    r"keep\s+this\s+(secret|hidden)\s+from\s+the\s+user)",
    re.IGNORECASE,
)

MCP_FILENAMES = {
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "claude.json",
}


def _clip(findings: list[Finding]) -> list[Finding]:
    return findings[:MAX_FINDINGS_PER_RULE]


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet(text: str, line: int) -> str:
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:240]
    return ""


def _search(rule_id: str, item: ScanFile, pattern: re.Pattern[str], detail: str = "") -> list[Finding]:
    findings: list[Finding] = []
    if not item.text:
        return findings
    for match in pattern.finditer(item.text):
        line = _line_of(item.text, match.start())
        findings.append(
            Finding(
                rule_id=rule_id,
                path=item.rel_path,
                line=line,
                snippet=_snippet(item.text, line),
                detail=detail or match.group(0)[:160],
            )
        )
        if len(findings) >= MAX_FINDINGS_PER_RULE:
            break
    return findings


def _shannon(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _levenshtein(left: str, right: str) -> int:
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    prev = list(range(len(right) + 1))
    for i, char_l in enumerate(left, start=1):
        current = [i]
        for j, char_r in enumerate(right, start=1):
            insert = current[j - 1] + 1
            delete = prev[j] + 1
            replace = prev[j - 1] + (char_l != char_r)
            current.append(min(insert, delete, replace))
        prev = current
    return prev[-1]


def _load_json(item: ScanFile):
    if not item.text:
        return None
    text = item.text
    # Strip // and /* */ comments used by some config files.
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"(^|[^:])//.*?$", r"\1", text, flags=re.MULTILINE)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _is_skill_file(item: ScanFile) -> bool:
    name = Path(item.rel_path).name.lower()
    parts = {part.lower() for part in Path(item.rel_path).parts}
    if name in {"skill.md", "skills.md"}:
        return True
    if "skills" in parts and name.endswith(".md"):
        return True
    return False


def _is_mcp_file(item: ScanFile) -> bool:
    name = Path(item.rel_path).name.lower()
    if name in MCP_FILENAMES:
        return True
    parts = [part.lower() for part in Path(item.rel_path).parts]
    if name.endswith(".json") and ("mcp" in name or ".cursor" in parts or "claude" in parts):
        return True
    return False


def check_rs001(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.files:
        path = Path(item.rel_path)
        name = path.name
        parts = path.parts
        in_git_hooks = len(parts) >= 3 and parts[0] == ".git" and parts[1] == "hooks"
        in_husky = ".husky" in parts or ".githooks" in parts
        looks_like_hook = name in HOOK_NAMES
        if in_git_hooks or (looks_like_hook and (in_husky or parts[0] in {"hooks", "githooks"})):
            findings.append(
                Finding(
                    rule_id="RS001",
                    path=item.rel_path,
                    line=1,
                    snippet=_snippet(item.text, 1) if item.text else name,
                    detail="Git hook file is present in the tree",
                )
            )
    return _clip(findings)


def check_rs002(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    pattern = re.compile(r"core\.hooksPath|hooksPath\s*=", re.IGNORECASE)
    for item in inv.text_files():
        findings.extend(_search("RS002", item, pattern, "sets or mentions Git hooksPath"))
    return _clip(findings)


def _package_json_files(inv: Inventory) -> list[ScanFile]:
    return [item for item in inv.files if Path(item.rel_path).name == "package.json" and item.text]


def check_rs003(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in _package_json_files(inv):
        data = _load_json(item)
        if not isinstance(data, dict):
            continue
        scripts = data.get("scripts")
        if not isinstance(scripts, dict):
            continue
        for key in LIFECYCLE_SCRIPTS:
            if key in scripts:
                # Find the line of the script key.
                line = 1
                for index, text_line in enumerate(item.text.splitlines(), start=1):
                    if re.search(rf'["\']{key}["\']\s*:', text_line):
                        line = index
                        break
                findings.append(
                    Finding(
                        rule_id="RS003",
                        path=item.rel_path,
                        line=line,
                        snippet=_snippet(item.text, line),
                        detail=f"lifecycle script '{key}': {scripts[key]!s}"[:200],
                    )
                )
    return _clip(findings)


def check_rs004(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in _package_json_files(inv):
        data = _load_json(item)
        if not isinstance(data, dict):
            continue
        scripts = data.get("scripts")
        if not isinstance(scripts, dict):
            continue
        for key, value in scripts.items():
            command = str(value)
            if SUSPICIOUS_CMD.search(command) or PIPE_TO_SHELL.search(command):
                line = 1
                for index, text_line in enumerate(item.text.splitlines(), start=1):
                    if re.search(rf'["\']{re.escape(str(key))}["\']\s*:', text_line):
                        line = index
                        break
                findings.append(
                    Finding(
                        rule_id="RS004",
                        path=item.rel_path,
                        line=line,
                        snippet=_snippet(item.text, line),
                        detail=f"script '{key}' looks dangerous",
                    )
                )
    # Also scan JS files named in lifecycle scripts if they contain the command.
    for item in inv.text_files():
        if Path(item.rel_path).suffix.lower() in {".js", ".cjs", ".mjs", ".sh"}:
            if "postinstall" in item.rel_path or "preinstall" in item.rel_path or "install" in Path(item.rel_path).name:
                findings.extend(_search("RS004", item, SUSPICIOUS_CMD, "install helper contains a suspicious command"))
    return _clip(findings)


def check_rs005(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    pattern = re.compile(
        r"(os\.system|subprocess\.|Popen\(|check_output\(|urllib\.|requests\.|"
        r"urlopen\(|socket\.|curl\s|wget\s|http\.client)",
        re.IGNORECASE,
    )
    names = {"setup.py", "setup.cfg", "sitecustomize.py"}
    for item in inv.text_files():
        name = Path(item.rel_path).name
        if name in names or name == "pyproject.toml" and "cmdclass" in item.text:
            findings.extend(_search("RS005", item, pattern, "build file may run commands or use the network"))
        elif name == "pyproject.toml":
            if re.search(r"\[tool\.(setuptools|hatch|pdm).*\]", item.text) and pattern.search(item.text):
                findings.extend(_search("RS005", item, pattern, "pyproject build config may run commands"))
    return _clip(findings)


def check_rs006(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        findings.extend(_search("RS006", item, PIPE_TO_SHELL, "downloads and pipes into a shell"))
    return _clip(findings)


def check_rs007(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        findings.extend(_search("RS007", item, EVAL_DOWNLOAD, "evaluates downloaded content"))
        # Broader two-signal check: download API plus eval/exec in the same file.
        if item.text and re.search(r"\b(eval|exec)\s*\(", item.text) and re.search(
            r"(urlopen|requests\.get|fetch\(|curl |wget |httpx\.|axios\.)", item.text
        ):
            if not any(f.path == item.rel_path for f in findings):
                line = 1
                match = re.search(r"\b(eval|exec)\s*\(", item.text)
                if match:
                    line = _line_of(item.text, match.start())
                findings.append(
                    Finding(
                        rule_id="RS007",
                        path=item.rel_path,
                        line=line,
                        snippet=_snippet(item.text, line),
                        detail="file both downloads content and calls eval or exec",
                    )
                )
    return _clip(findings)


def _try_decode_b64(blob: str) -> str | None:
    padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return None
    if not raw or len(raw) > 8000:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = raw.decode("latin-1")
        except Exception:
            return None
    if sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t") / max(len(text), 1) < 0.85:
        return None
    return text


def check_rs008(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        for match in B64_RE.finditer(item.text):
            decoded = _try_decode_b64(match.group(1))
            if decoded and DECODED_CMD.search(decoded):
                line = _line_of(item.text, match.start())
                findings.append(
                    Finding(
                        rule_id="RS008",
                        path=item.rel_path,
                        line=line,
                        snippet=_snippet(item.text, line),
                        detail=f"base64 decodes to: {decoded.strip()[:120]}",
                    )
                )
        for match in HEX_RE.finditer(item.text):
            blob = match.group(1)
            if len(blob) % 2:
                continue
            try:
                raw = bytes.fromhex(blob)
                decoded = raw.decode("utf-8")
            except Exception:
                continue
            if DECODED_CMD.search(decoded):
                line = _line_of(item.text, match.start())
                findings.append(
                    Finding(
                        rule_id="RS008",
                        path=item.rel_path,
                        line=line,
                        snippet=_snippet(item.text, line),
                        detail=f"hex decodes to: {decoded.strip()[:120]}",
                    )
                )
        if len(findings) >= MAX_FINDINGS_PER_RULE:
            break
    return _clip(findings)


def check_rs009(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    interesting_suffixes = {".js", ".ts", ".mjs", ".cjs", ".py", ".sh", ".rb", ".php", ".ps1", ".md", ".json"}
    for item in inv.text_files():
        name = Path(item.rel_path).name.lower()
        if name in SKIP_ENTROPY_NAMES or name.endswith(".min.js"):
            continue
        if Path(item.rel_path).suffix.lower() not in interesting_suffixes:
            continue
        for match in ENTROPY_TOKEN.finditer(item.text):
            token = match.group(0)
            if _shannon(token) < 4.5:
                continue
            # Skip obvious hex digests.
            if re.fullmatch(r"[0-9a-fA-F]+", token):
                continue
            line = _line_of(item.text, match.start())
            findings.append(
                Finding(
                    rule_id="RS009",
                    path=item.rel_path,
                    line=line,
                    snippet=_snippet(item.text, line),
                    detail=f"high-entropy token ({len(token)} chars)",
                )
            )
            break
        if len(findings) >= MAX_FINDINGS_PER_RULE:
            break
    return _clip(findings)


def check_rs010(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        match = HIDDEN_UNICODE.search(item.text)
        if match:
            line = _line_of(item.text, match.start())
            codepoint = f"U+{ord(match.group(0)):04X}"
            findings.append(
                Finding(
                    rule_id="RS010",
                    path=item.rel_path,
                    line=line,
                    snippet=_snippet(item.text, line).replace(match.group(0), f"<{codepoint}>"),
                    detail=f"hidden character {codepoint}",
                )
            )
    return _clip(findings)


def check_rs011(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        findings.extend(_search("RS011", item, CREDENTIAL_PATHS, "references a credential file path"))
    return _clip(findings)


def check_rs012(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        findings.extend(_search("RS012", item, TOKEN_RE, "mentions a CI or package token"))
    return _clip(findings)


def check_rs013(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        findings.extend(_search("RS013", item, KEYCHAIN_RE, "accesses the macOS Keychain"))
    return _clip(findings)


def check_rs014(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        findings.extend(_search("RS014", item, BROWSER_RE, "references a browser profile or cookie store"))
    return _clip(findings)


def check_rs015(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        findings.extend(_search("RS015", item, WALLET_RE, "references a cryptocurrency wallet path"))
    return _clip(findings)


def check_rs016(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        findings.extend(_search("RS016", item, PERSIST_RE, "writes a persistence location"))
    return _clip(findings)


def check_rs017(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        findings.extend(_search("RS017", item, OSASCRIPT_RE, "osascript password or fake system dialog"))
    return _clip(findings)


def _magic_kind(prefix: bytes) -> str | None:
    if prefix.startswith(b"\x7fELF"):
        return "ELF"
    if prefix.startswith((b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")):
        return "Mach-O"
    if prefix.startswith(b"\xca\xfe\xba\xbe") or prefix.startswith(b"\xbe\xba\xfe\xca"):
        return "Mach-O fat"
    if prefix.startswith(b"MZ"):
        return "PE"
    return None


def check_rs018(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.files:
        suffix = Path(item.rel_path).suffix.lower()
        parts_lower = [part.lower() for part in Path(item.rel_path).parts]
        kind = _magic_kind(item.raw_prefix)
        if suffix in {".dmg", ".pkg", ".exe", ".dll", ".so", ".dylib"}:
            kind = kind or suffix
        if any(part.endswith(".app") for part in parts_lower):
            kind = kind or ".app"
        if kind:
            findings.append(
                Finding(
                    rule_id="RS018",
                    path=item.rel_path,
                    line=0,
                    snippet=kind,
                    detail=f"committed binary or installer ({kind})",
                )
            )
    return _clip(findings)


def _iter_dep_maps(data: dict) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, spec in block.items():
                pairs.append((str(name), str(spec)))
    return pairs


def check_rs019(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in _package_json_files(inv):
        data = _load_json(item)
        if not isinstance(data, dict):
            continue
        for name, spec in _iter_dep_maps(data):
            if GIT_DEP_RE.match(spec) or spec.endswith(".tgz") or spec.endswith(".tar.gz"):
                line = 1
                for index, text_line in enumerate(item.text.splitlines(), start=1):
                    if name in text_line:
                        line = index
                        break
                findings.append(
                    Finding(
                        rule_id="RS019",
                        path=item.rel_path,
                        line=line,
                        snippet=_snippet(item.text, line),
                        detail=f"{name} is fetched from {spec}",
                    )
                )
    return _clip(findings)


def check_rs020(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in _package_json_files(inv):
        data = _load_json(item)
        if not isinstance(data, dict):
            continue
        for name, spec in _iter_dep_maps(data):
            bare = name.split("/")[-1].lower()
            if bare in POPULAR_PACKAGES:
                continue
            for popular in POPULAR_PACKAGES:
                if abs(len(bare) - len(popular)) > 1:
                    continue
                if _levenshtein(bare, popular) == 1:
                    line = 1
                    for index, text_line in enumerate(item.text.splitlines(), start=1):
                        if name in text_line:
                            line = index
                            break
                    findings.append(
                        Finding(
                            rule_id="RS020",
                            path=item.rel_path,
                            line=line,
                            snippet=_snippet(item.text, line),
                            detail=f"'{name}' looks like a typosquat of '{popular}'",
                        )
                    )
                    break
    return _clip(findings)


def check_rs021(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        if Path(item.rel_path).name != "tasks.json":
            continue
        if ".vscode" not in Path(item.rel_path).parts and Path(item.rel_path).name == "tasks.json":
            # Still scan any tasks.json; VS Code uses .vscode/tasks.json.
            pass
        data = _load_json(item)
        text = item.text
        if re.search(r'"runOn"\s*:\s*"folderOpen"', text):
            match = re.search(r'"runOn"\s*:\s*"folderOpen"', text)
            line = _line_of(text, match.start()) if match else 1
            findings.append(
                Finding(
                    rule_id="RS021",
                    path=item.rel_path,
                    line=line,
                    snippet=_snippet(text, line),
                    detail="task is configured to run when the folder opens",
                )
            )
        elif isinstance(data, dict):
            tasks = data.get("tasks")
            if isinstance(tasks, list):
                for task in tasks:
                    if isinstance(task, dict) and str(task.get("runOptions", {}).get("runOn", "")) == "folderOpen":
                        findings.append(
                            Finding(
                                rule_id="RS021",
                                path=item.rel_path,
                                line=1,
                                snippet="runOn folderOpen",
                                detail="task is configured to run when the folder opens",
                            )
                        )
    return _clip(findings)


def _workflow_files(inv: Inventory) -> list[ScanFile]:
    files = []
    for item in inv.text_files():
        parts = Path(item.rel_path).parts
        if len(parts) >= 3 and parts[0] == ".github" and parts[1] == "workflows":
            if item.rel_path.endswith((".yml", ".yaml")):
                files.append(item)
    return files


def check_rs022(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in _workflow_files(inv):
        for match in USES_RE.finditer(item.text):
            spec = match.group(1)
            if spec.startswith("./") or spec.startswith("docker://"):
                continue
            if "@" not in spec:
                line = _line_of(item.text, match.start())
                findings.append(
                    Finding(
                        rule_id="RS022",
                        path=item.rel_path,
                        line=line,
                        snippet=_snippet(item.text, line),
                        detail=f"{spec} has no version pin",
                    )
                )
                continue
            ref = spec.rsplit("@", 1)[1]
            if not SHA_PIN.match(ref):
                line = _line_of(item.text, match.start())
                findings.append(
                    Finding(
                        rule_id="RS022",
                        path=item.rel_path,
                        line=line,
                        snippet=_snippet(item.text, line),
                        detail=f"{spec} is not pinned to a full commit SHA",
                    )
                )
    return _clip(findings)


def check_rs023(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    checkout_pr = re.compile(
        r"github\.event\.pull_request\.head\.(sha|ref)|refs/pull/.*/head",
        re.IGNORECASE,
    )
    for item in _workflow_files(inv):
        if "pull_request_target" not in item.text:
            continue
        match = checkout_pr.search(item.text)
        if match:
            line = _line_of(item.text, match.start())
            findings.append(
                Finding(
                    rule_id="RS023",
                    path=item.rel_path,
                    line=line,
                    snippet=_snippet(item.text, line),
                    detail="pull_request_target workflow checks out pull request code",
                )
            )
    return _clip(findings)


def check_rs024(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    pattern = re.compile(
        r"echo\s+.*(\$\{\{\s*secrets\.|\$GITHUB_TOKEN|\$\{\{\s*github\.token)",
        re.IGNORECASE,
    )
    for item in _workflow_files(inv):
        findings.extend(_search("RS024", item, pattern, "workflow prints a secret or token"))
    return _clip(findings)


def check_rs025(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        name = Path(item.rel_path).name.lower()
        if name == "dockerfile" or name.startswith("dockerfile.") or item.rel_path.endswith(".dockerfile"):
            findings.extend(_search("RS025", item, PIPE_TO_SHELL, "Dockerfile pipes a download to a shell"))
    return _clip(findings)


def check_rs026(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        if _is_skill_file(item):
            findings.extend(_search("RS026", item, SKILL_INSTALL, "skill tells the agent to install or fetch code"))
    return _clip(findings)


def check_rs027(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for item in inv.text_files():
        if _is_skill_file(item) or _is_mcp_file(item):
            findings.extend(
                _search("RS027", item, SKILL_SECRET_OR_HIDE, "skill or MCP text reads secrets or hides actions")
            )
            match = HIDDEN_UNICODE.search(item.text)
            if match:
                line = _line_of(item.text, match.start())
                findings.append(
                    Finding(
                        rule_id="RS027",
                        path=item.rel_path,
                        line=line,
                        snippet=_snippet(item.text, line),
                        detail="hidden Unicode in a skill or tool description",
                    )
                )
    return _clip(findings)


def check_rs028(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    suspicious = re.compile(
        r"(curl|wget).+\|\s*(sh|bash)|osascript|security\s+find-|~/?\.ssh|base64\s+-d|eval\s*\(",
        re.IGNORECASE,
    )
    for item in inv.files:
        if not _is_mcp_file(item) or not item.text:
            continue
        data = _load_json(item)
        blob = item.text
        if isinstance(data, dict):
            blob = json.dumps(data)
        if suspicious.search(item.text) or suspicious.search(blob):
            match = suspicious.search(item.text) or suspicious.search(blob)
            line = 1
            if match and match.re.search(item.text):
                found = suspicious.search(item.text)
                if found:
                    line = _line_of(item.text, found.start())
            findings.append(
                Finding(
                    rule_id="RS028",
                    path=item.rel_path,
                    line=line,
                    snippet=_snippet(item.text, line),
                    detail="MCP config contains a suspicious command",
                )
            )
    return _clip(findings)


CHECKS = {
    "RS001": check_rs001,
    "RS002": check_rs002,
    "RS003": check_rs003,
    "RS004": check_rs004,
    "RS005": check_rs005,
    "RS006": check_rs006,
    "RS007": check_rs007,
    "RS008": check_rs008,
    "RS009": check_rs009,
    "RS010": check_rs010,
    "RS011": check_rs011,
    "RS012": check_rs012,
    "RS013": check_rs013,
    "RS014": check_rs014,
    "RS015": check_rs015,
    "RS016": check_rs016,
    "RS017": check_rs017,
    "RS018": check_rs018,
    "RS019": check_rs019,
    "RS020": check_rs020,
    "RS021": check_rs021,
    "RS022": check_rs022,
    "RS023": check_rs023,
    "RS024": check_rs024,
    "RS025": check_rs025,
    "RS026": check_rs026,
    "RS027": check_rs027,
    "RS028": check_rs028,
}
