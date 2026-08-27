from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from .brand import GITHUB, OWNER, REPO
from .wordlists import project_root


def find_git() -> str | None:
    for name in ("git", "git.exe"):
        found = shutil.which(name)
        if found and os.path.isfile(found):
            return found

    extra: list[Path] = []
    if sys.platform == "win32":
        pf = os.environ.get("ProgramFiles") or r"C:\Program Files"
        pfx86 = os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"
        local = os.environ.get("LOCALAPPDATA") or ""
        extra.extend(
            [
                Path(pf) / "Git" / "cmd" / "git.exe",
                Path(pfx86) / "Git" / "cmd" / "git.exe",
                Path(local) / "Programs" / "Git" / "cmd" / "git.exe",
            ]
        )
    else:
        extra.extend(
            [
                Path("/usr/bin/git"),
                Path("/usr/local/bin/git"),
                Path("/opt/homebrew/bin/git"),
                Path("/opt/local/bin/git"),
                Path("/data/data/com.termux/files/usr/bin/git"),
            ]
        )
        prefix = os.environ.get("PREFIX")
        if prefix:
            extra.append(Path(prefix) / "bin" / "git")
    for path in extra:
        try:
            if path.is_file():
                return str(path)
        except OSError:
            continue
    return None


def _run(cmd: list[str], cwd: str, timeout: int = 90) -> tuple[int, str]:
    kwargs: dict = {
        "cwd": cwd,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
        "check": False,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(cmd, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as extra:
        return 1, str(extra)
    text = ((completed.stdout or "") + "\n" + (completed.stderr or "")).strip()
    return completed.returncode, text


def _current_branch(git: str, base: str) -> str:
    code, text = _run([git, "rev-parse", "--abbrev-ref", "HEAD"], cwd=base, timeout=20)
    branch = (text or "").strip()
    if code != 0 or not branch or branch == "HEAD":
        return "main"
    return branch


def _head(git: str, base: str) -> str:
    code, text = _run([git, "rev-parse", "HEAD"], cwd=base, timeout=20)
    return (text or "").strip() if code == 0 else ""


def update_from_github(root: str | None = None) -> tuple[bool, str]:
    """Pull the latest published tree. Never rewrite history or touch contributors."""
    base = str(Path(root) if root else project_root())
    git = find_git()
    if git and os.path.isdir(os.path.join(base, ".git")):
        before = _head(git, base)
        code, text = _run([git, "fetch", "--tags", "origin"], cwd=base)
        if code != 0:
            return False, text or "git fetch failed"
        branch = _current_branch(git, base)
        code, pull = _run([git, "pull", "--ff-only", "origin", branch], cwd=base)
        combined = f"{text}\n{pull}".strip()
        if code != 0:
            return False, combined or "git pull failed"
        after = _head(git, base)
        if before and after and before == after:
            return True, combined or "already up to date"
        lowered = combined.lower()
        if "already up to date" in lowered or "already up-to-date" in lowered:
            return True, combined or "already up to date"
        return True, combined or "updated"
    return _fallback_zip(base)


def _safe_extract_path(base: str, rel: str) -> str | None:
    rel_norm = rel.replace("\\", "/").lstrip("/")
    parts: list[str] = []
    for part in rel_norm.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            return None
        parts.append(part)
    dest = os.path.normpath(os.path.join(base, *parts) if parts else base)
    try:
        Path(dest).resolve().relative_to(Path(base).resolve())
    except ValueError:
        return None
    return dest


def _fallback_zip(base: str) -> tuple[bool, str]:
    try:
        import io
        import zipfile

        import requests
    except Exception as extra:
        return False, f"git not found and zip fallback unavailable: {extra}"
    url = f"https://github.com/{OWNER}/{REPO}/archive/refs/heads/main.zip"
    try:
        resp = requests.get(url, timeout=30, headers={"User-Agent": "AdminPanelFinder-updater"})
        if resp.status_code != 200:
            return False, f"GitHub HTTP {resp.status_code} ({GITHUB})"
        archive = zipfile.ZipFile(io.BytesIO(resp.content))
        names = archive.namelist()
        if not names:
            return False, "empty archive"
        prefix = names[0].split("/")[0] + "/"
        skip = {".git", "results", "config/user_settings.json", "__pycache__"}
        for info in archive.infolist():
            rel = info.filename[len(prefix) :] if info.filename.startswith(prefix) else info.filename
            if not rel or rel.endswith("/"):
                continue
            if any(rel == item or rel.startswith(item.rstrip("/") + "/") for item in skip):
                continue
            if rel.startswith("results/") or rel.endswith(".pyc"):
                continue
            dest = _safe_extract_path(base, rel)
            if not dest:
                continue
            parent = os.path.dirname(dest)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with archive.open(info) as src, open(dest, "wb") as out:
                out.write(src.read())
        return True, f"updated from {url}"
    except Exception as extra:
        return False, str(extra)
