#!/usr/bin/env python3
"""Admin Panel Finder — finds admin/login/CMS panels. Owner: rootbytex."""

from __future__ import annotations

import sys


def _check_deps() -> None:
    missing: list[str] = []
    packages = (
        ("requests", "requests"),
        ("dns", "dnspython"),
        ("bs4", "beautifulsoup4"),
        ("colorama", "colorama"),
        ("rich", "rich"),
    )
    for module, pip_name in packages:
        try:
            __import__(module)
        except ImportError:
            missing.append(pip_name)
    if missing:
        sys.stderr.write(
            "Missing dependencies: {0}\n"
            "Install them with:\n"
            "  pip install -r requirements.txt\n"
            "Required packages: {0}\n".format(", ".join(missing))
        )
        raise SystemExit(1)


def main() -> None:
    try:
        _check_deps()
        from adminfinder.terminal import configure_terminal

        configure_terminal()
        from adminfinder.cli import main as cli_main

        raise SystemExit(cli_main())
    except KeyboardInterrupt:
        raise SystemExit(130)


if __name__ == "__main__":
    main()
