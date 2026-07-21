"""Filesystem layout and engagement resolution.

An *engagement* is one lab network (or the exam). It holds many *targets*,
each identified by IP. Everything lives under a single engagement root so it
can be dropped into an Obsidian vault and version-controlled separately.

Layout::

    <root>/
      engagement.json            # engagement metadata + target index
      creds.json                 # credential store (network-wide)
      <ip>/
        target.json              # per-target state
        notes.md                 # human + auto notes (report-ready)
        nmap/                    # raw scan output
        web/  smb/  loot/  ...   # per-service evidence
        screenshots/
"""

from __future__ import annotations

import os
from pathlib import Path

ENV_ROOT = "LABKIT_ENGAGEMENT"
DEFAULT_DIRNAME = "engagements"
DEFAULT_ENGAGEMENT = "default"


def engagement_root(explicit: str | None = None) -> Path:
    """Resolve the active engagement directory.

    Precedence: explicit --engagement flag > LABKIT_ENGAGEMENT env var >
    ./engagements/default. The directory is created on demand.
    """
    if explicit:
        root = Path(explicit).expanduser()
    elif os.environ.get(ENV_ROOT):
        root = Path(os.environ[ENV_ROOT]).expanduser()
    else:
        root = Path.cwd() / DEFAULT_DIRNAME / DEFAULT_ENGAGEMENT
    root.mkdir(parents=True, exist_ok=True)
    return root


def target_dir(root: Path, ip: str) -> Path:
    return root / ip


# Standard evidence subdirectories created for every target.
TARGET_SUBDIRS = ("nmap", "web", "smb", "creds", "loot", "screenshots")
