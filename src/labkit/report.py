"""Stitch the engagement into one report-ready Markdown document.

Concatenates every target's notes.md, lists the collected evidence files, and
appends the credential table and network board. The output is a single Markdown
file you can polish into an OffSec-style report (PEN-200 Module 5).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from . import board, config, notes
from .creds import CredStore
from .workspace import Engagement, Target

_SKIP_FILES = {"target.json", "notes.md"}


def _evidence_files(tdir: Path) -> list[tuple[str, int]]:
    files: list[tuple[str, int]] = []
    for path in sorted(tdir.rglob("*")):
        if path.is_file() and path.name not in _SKIP_FILES:
            files.append((str(path.relative_to(tdir)).replace("\\", "/"), path.stat().st_size))
    return files


def build(root: Path) -> str:
    eng = Engagement.load(root)
    store = CredStore(root)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")

    out: list[str] = [
        f"# {eng.name} — engagement report",
        "",
        f"_Generated {now} by labkit._",
        "",
        "## Network overview",
        "",
        "```",
        board.render(root),
        "```",
        "",
    ]

    for ip in eng.targets:
        tdir = config.target_dir(root, ip)
        t = Target.load(root, ip)
        out.append(f"---\n\n## {ip}"
                   + (f" ({t.hostname})" if t.hostname else "")
                   + f"  —  {t.stage()}\n")
        if t.os:
            out.append(f"**OS:** {t.os}\n")

        note_file = notes.notes_path(tdir)
        if note_file.exists():
            body = note_file.read_text(encoding="utf-8")
            # drop the per-file H1 so it nests under the target's H2
            body = "\n".join(l for l in body.splitlines() if not l.startswith("# "))
            out.append(body.strip() + "\n")

        evidence = _evidence_files(tdir)
        if evidence:
            out.append("### Evidence files\n")
            for rel, size in evidence:
                out.append(f"- `{rel}` ({size} bytes)")
            out.append("")

    if store.items:
        out.append("---\n\n## Credentials\n")
        out.append("| user | kind | secret | source | works on |")
        out.append("| --- | --- | --- | --- | --- |")
        for c in store.items:
            who = f"{c.domain}\\\\{c.username}" if c.domain else c.username
            works = ", ".join(c.works_on) or "-"
            out.append(f"| {who} | {c.kind} | `{c.secret[:32]}` | {c.source or '-'} | {works} |")
        out.append("")

    return "\n".join(out)


def write(root: Path, out_path: Path | None = None) -> Path:
    dest = out_path or (root / "report.md")
    dest.write_text(build(root), encoding="utf-8")
    return dest
