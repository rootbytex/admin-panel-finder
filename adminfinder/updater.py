from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .brand import GITHUB, OWNER, REPO
from .wordlists import project_root

GIT_CANDIDATES = (
    "git",
    r"C:\Program Files\Git\cmd\git.exe",
    r"C:\Program Files (x86)\Git\cmd\git.exe",
    "/usr/bin/git",
    "/usr/local/bin/git",
    "git.exe",
)


def find_git() -> str | None:
    for candidate in GIT_CANDIDATES:
        path = shutil.which(candidate) if os.path.basename(candidate) == candidate else candidate
        if path and os.path.isfile(path):
            return path
        if candidate == "git":
            found = shutil.which("git")
            if found:
                return found
    return None


def _run(cmd: list[str], cwd: str, timeout: int = 90) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as extra:
        return 1, str(extra)
    text = ((completed.stdout or "") + "\n" + (completed.stderr or "")).strip()
    return completed.returncode, text


def update_from_github(root: str | None = None) -> tuple[bool, str]:
    """Pull the latest published tree. Never rewrite history or touch contributors."""
    base = str(Path(root) if root else project_root())
    git = find_git()
    if git and os.path.isdir(os.path.join(base, ".git")):
        code, text = _run([git, "fetch", "--tags", "origin"], cwd=base)
        if code != 0:
            return False, text or "git fetch failed"
        code, pull = _run([git, "pull", "--ff-only", "origin"], cwd=base)
        combined = f"{text}\n{pull}".strip()
        if code != 0:
            return False, combined or "git pull failed"
        lowered = combined.lower()
        if "already up to date" in lowered or "already up-to-date" in lowered:
            return True, combined or "already up to date"
        return True, combined or "updated"
    return _fallback_zip(base)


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
            dest = os.path.join(base, rel.replace("/", os.sep))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with archive.open(info) as src, open(dest, "wb") as out:
                out.write(src.read())
        return True, f"updated from {url}"
    except Exception as extra:
        return False, str(extra)
