"""Walk a target tree without executing anything or following unsafe links."""

from __future__ import annotations

import os
from pathlib import Path

from reposafe.models import Inventory, ScanFile

MAX_FILE_BYTES = 1_048_576
MAX_FILES = 40_000
PREFIX_BYTES = 16

SKIP_DIR_NAMES = {
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    "dist",
    "build",
    ".eggs",
}

GIT_KEEP_FILES = {"config"}
HOOK_SAMPLE_SUFFIX = ".sample"

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".zip",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".pdf",
    ".mp3",
    ".mp4",
    ".mov",
    ".wav",
    ".class",
    ".pyc",
    ".pyo",
    ".wasm",
}


def _is_within(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root)
        return True
    except (OSError, ValueError):
        return False


def _looks_binary(prefix: bytes, suffix: str) -> bool:
    if suffix.lower() in BINARY_EXTENSIONS:
        return True
    if not prefix:
        return False
    if b"\x00" in prefix:
        return True
    # High ratio of non-text bytes in the prefix.
    textish = sum(1 for byte in prefix if byte in (9, 10, 13) or 32 <= byte <= 126)
    return (textish / max(len(prefix), 1)) < 0.75


def _read_text(path: Path, size: int) -> tuple[str, bytes, bool]:
    with path.open("rb") as handle:
        prefix = handle.read(min(PREFIX_BYTES if size else 0, 8192) or 8192)
        rest = b""
        if size <= MAX_FILE_BYTES:
            rest = handle.read()
        data = prefix + rest
    binary = _looks_binary(prefix[:8192], path.suffix)
    if binary or size > MAX_FILE_BYTES:
        return "", prefix[:PREFIX_BYTES], True if binary else False
    text = data.decode("utf-8", errors="replace")
    return text, prefix[:PREFIX_BYTES], False


def _add_file(inventory: Inventory, root: Path, path: Path, rel: str) -> None:
    if len(inventory.files) >= MAX_FILES:
        inventory.skipped.append((rel, "file limit reached"))
        return
    try:
        if path.is_symlink():
            if not _is_within(root, path):
                inventory.skipped.append((rel, "symlink escapes target"))
                return
            # Read the resolved file only if it stays inside the target.
            path = path.resolve()
        if not path.is_file():
            return
        size = path.stat().st_size
    except OSError as exc:
        inventory.skipped.append((rel, f"unreadable: {exc}"))
        return

    skipped_reason = ""
    text = ""
    prefix = b""
    is_binary = False
    try:
        if size > MAX_FILE_BYTES:
            with path.open("rb") as handle:
                prefix = handle.read(PREFIX_BYTES)
            is_binary = _looks_binary(prefix, path.suffix)
            skipped_reason = "file too large"
            inventory.skipped.append((rel, skipped_reason))
        else:
            text, prefix, is_binary = _read_text(path, size)
    except OSError as exc:
        inventory.skipped.append((rel, f"unreadable: {exc}"))
        return

    inventory.files.append(
        ScanFile(
            abs_path=path,
            rel_path=rel.replace("\\", "/"),
            size=size,
            is_binary=is_binary,
            skipped_reason=skipped_reason,
            text=text,
            raw_prefix=prefix,
        )
    )


def _scan_git_metadata(inventory: Inventory, root: Path) -> None:
    git_dir = root / ".git"
    if git_dir.is_file():
        # Worktree pointer. Do not follow it outside the target.
        return
    if not git_dir.is_dir() or git_dir.is_symlink():
        return
    config = git_dir / "config"
    if config.is_file() and not config.is_symlink():
        _add_file(inventory, root, config, ".git/config")
    hooks = git_dir / "hooks"
    if hooks.is_dir() and not hooks.is_symlink():
        try:
            entries = list(hooks.iterdir())
        except OSError:
            return
        for entry in entries:
            if entry.name.endswith(HOOK_SAMPLE_SUFFIX):
                continue
            if entry.is_file() or entry.is_symlink():
                _add_file(inventory, root, entry, f".git/hooks/{entry.name}")


def collect(target: Path) -> Inventory:
    root = target.resolve()
    inventory = Inventory(root=root)

    if root.is_file():
        _add_file(inventory, root.parent, root, root.name)
        return inventory

    if not root.is_dir():
        raise FileNotFoundError(f"Target does not exist: {target}")

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        # Drop skipped directories in place so os.walk does not descend.
        kept = []
        for name in dirnames:
            child = current / name
            rel_dir = str(child.relative_to(root)).replace("\\", "/")
            if name in SKIP_DIR_NAMES:
                inventory.skipped.append((rel_dir, "skipped directory"))
                continue
            if name == ".git":
                inventory.skipped.append((rel_dir, "git internals skipped except hooks and config"))
                continue
            if child.is_symlink():
                if not _is_within(root, child):
                    inventory.skipped.append((rel_dir, "symlink directory escapes target"))
                else:
                    inventory.skipped.append((rel_dir, "symlink directory not followed"))
                continue
            kept.append(name)
        dirnames[:] = kept

        for name in filenames:
            path = current / name
            rel = str(path.relative_to(root)).replace("\\", "/")
            _add_file(inventory, root, path, rel)

    _scan_git_metadata(inventory, root)
    return inventory
