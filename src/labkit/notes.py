"""Report-ready Markdown notes per target.

Notes are plain Markdown so they render in Obsidian and paste straight into an
OffSec report (PEN-200 Module 5). labkit appends timestamped, structured
entries; you edit the same file freely by hand.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .workspace import Target


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def notes_path(target_root: Path) -> Path:
    return target_root / "notes.md"


def ensure_header(target_root: Path, target: Target) -> None:
    path = notes_path(target_root)
    if path.exists():
        return
    path.write_text(
        f"# {target.ip}\n\n"
        f"- Created: {target.created}\n"
        f"- Hostname: {target.hostname or 'TBD'}\n"
        f"- OS: {target.os or 'TBD'}\n\n"
        f"## Open ports\n\n_(updated by `labkit scan`)_\n\n"
        f"## Timeline\n\n",
        encoding="utf-8",
    )


def append(target_root: Path, heading: str, body: str = "") -> None:
    """Append a timestamped entry to the target's Timeline section."""
    path = notes_path(target_root)
    entry = f"\n### {_stamp()} — {heading}\n\n"
    if body:
        entry += body.rstrip() + "\n"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(entry)


def append_command(target_root: Path, result_command: str, note: str = "") -> None:
    body = f"```\n$ {result_command}\n```\n"
    if note:
        body += f"\n{note}\n"
    append(target_root, "command", body)


def update_ports_section(target_root: Path, target: Target) -> None:
    """Rewrite the '## Open ports' block from current target state."""
    path = notes_path(target_root)
    if not path.exists():
        return
    lines = path.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    skipping = False
    for line in lines:
        if line.strip() == "## Open ports":
            out.append(line)
            out.append("")
            for prt in sorted(target.ports, key=lambda x: x.port):
                out.append(f"- {prt.label()}")
            out.append("")
            skipping = True
            continue
        if skipping:
            if line.startswith("## "):  # next section — stop skipping
                skipping = False
                out.append(line)
            continue
        out.append(line)
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
