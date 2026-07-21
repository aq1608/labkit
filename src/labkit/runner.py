"""Subprocess wrapper with tool detection, logging, and timeouts.

Every external command goes through :func:`run`. On Kali the tools exist and
run normally; on Windows (dev box) missing tools are reported cleanly instead
of crashing, so the whole workflow is testable without a pentest toolchain.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class CmdResult:
    argv: list[str]
    ok: bool
    returncode: int | None
    stdout: str
    stderr: str
    duration: float
    skipped_reason: str | None = None

    @property
    def command(self) -> str:
        return " ".join(self.argv)


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def run(
    argv: list[str],
    *,
    timeout: int | None = 600,
    log_path: Path | None = None,
    input_text: str | None = None,
    cwd: Path | None = None,
) -> CmdResult:
    """Run ``argv``. Returns a :class:`CmdResult`; never raises on tool failure.

    If the executable is not on PATH, the command is *skipped* (ok=False,
    skipped_reason set) rather than raising — this is the Windows-dev path.
    ``cwd`` runs the command from that directory (e.g. BloodHound dumps JSON
    into the working dir).
    """
    tool = argv[0]
    if not tool_available(tool):
        result = CmdResult(
            argv=argv,
            ok=False,
            returncode=None,
            stdout="",
            stderr="",
            duration=0.0,
            skipped_reason=f"'{tool}' not found on PATH (install it on Kali)",
        )
        _write_log(log_path, result)
        return result

    start = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=input_text,
            cwd=str(cwd) if cwd else None,
        )
        result = CmdResult(
            argv=argv,
            ok=proc.returncode == 0,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration=time.monotonic() - start,
        )
    except subprocess.TimeoutExpired as exc:
        result = CmdResult(
            argv=argv,
            ok=False,
            returncode=None,
            stdout=exc.stdout or "",
            stderr=(exc.stderr or "") + f"\n[timed out after {timeout}s]",
            duration=time.monotonic() - start,
            skipped_reason=None,
        )
    _write_log(log_path, result)
    return result


def _write_log(log_path: Path | None, result: CmdResult) -> None:
    if log_path is None:
        return
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8") as fh:
        fh.write(f"$ {result.command}\n")
        if result.skipped_reason:
            fh.write(f"[skipped] {result.skipped_reason}\n")
            return
        fh.write(f"[exit {result.returncode} in {result.duration:.1f}s]\n\n")
        if result.stdout:
            fh.write(result.stdout)
        if result.stderr:
            fh.write("\n--- stderr ---\n")
            fh.write(result.stderr)
