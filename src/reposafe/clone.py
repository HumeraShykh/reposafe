"""Optional shallow clone. Git hooks are disabled. Target code is never run."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse


class CloneError(RuntimeError):
    pass


def looks_like_git_url(value: str) -> bool:
    text = value.strip()
    if text.startswith(("https://", "http://", "ssh://", "git://", "git@")):
        return True
    if text.endswith(".git") and "://" in text:
        return True
    parsed = urlparse(text)
    return parsed.scheme in {"http", "https", "ssh", "git", "file"} and bool(parsed.path)


def git_available() -> bool:
    return shutil.which("git") is not None


def shallow_clone(url: str) -> tuple[Path, tempfile.TemporaryDirectory[str]]:
    if not git_available():
        raise CloneError("git is required to scan a remote URL, but it was not found on PATH.")
    if url.strip().startswith("-"):
        raise CloneError("Refusing a URL that looks like a command-line option.")

    tmp = tempfile.TemporaryDirectory(prefix="reposafe-clone-")
    dest = Path(tmp.name) / "repo"
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = "echo"
    env["GCM_INTERACTIVE"] = "never"
    # Isolate from user templates and hooks.
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    command = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.file.allow=always",
        "clone",
        "--depth",
        "1",
        "--no-tags",
        "--",
        url,
        str(dest),
    ]
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
    except subprocess.TimeoutExpired as exc:
        tmp.cleanup()
        raise CloneError("Timed out while cloning the remote repository.") from exc
    except OSError as exc:
        tmp.cleanup()
        raise CloneError(f"Failed to start git: {exc}") from exc

    if completed.returncode != 0:
        tmp.cleanup()
        detail = (completed.stderr or completed.stdout or "git clone failed").strip()
        raise CloneError(detail)
    return dest, tmp
