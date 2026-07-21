"""Credential reuse checking across the engagement.

Takes every credential in the store and validates it against every target with
``nxc`` (``--continue-on-success``). This is authentication *validation*, the
backbone of the AD / "Assembling the Pieces" modules — not brute force. Confirmed
hits are recorded on the credential (``works_on``) so the board and report show
where each login lands.

Caution: password spraying can trigger account lockout. Check the lockout policy
(``labkit ad`` / ``nxc --pass-pol``) before spraying passwords broadly.
"""

from __future__ import annotations

from pathlib import Path

from . import config
from .creds import CredStore
from .runner import run
from .workspace import Engagement


def _looks_success(stdout: str) -> bool:
    # nxc marks a valid login with [+] and admin access with (Pwn3d!)
    return "[+]" in stdout or "Pwn3d" in stdout


def _argv_for(cred, protocol: str, host: str) -> list[str]:
    argv = ["nxc", protocol, host, "-u", cred.username]
    argv += ["-H", cred.secret] if cred.kind == "hash" else ["-p", cred.secret]
    if cred.domain:
        argv += ["-d", cred.domain]
    argv += ["--continue-on-success"]
    return argv


def spray(
    root: Path,
    protocol: str = "smb",
    hosts: list[str] | None = None,
    dry_run: bool = True,
) -> list[str]:
    """Validate stored credentials against hosts. Returns log lines.

    ``dry_run`` (the default) only prints the ``nxc`` commands that *would*
    run — nothing is sent to any target, so it can't trigger lockouts. Pass
    ``dry_run=False`` to actually authenticate.
    """
    store = CredStore(root)
    eng = Engagement.load(root)
    targets = hosts or eng.targets
    out: list[str] = []

    if not store.items:
        return ["No credentials stored — add some with 'labkit creds add'."]
    if not targets:
        return ["No targets in this engagement."]

    if dry_run:
        out.append(f"DRY RUN — {len(store.items)} cred(s) x {len(targets)} host(s), "
                   f"nothing sent. Add --run to execute.")

    for cred in store.items:
        if cred.kind == "key":
            continue  # ssh keys aren't sprayed this way
        who = f"{cred.domain}\\{cred.username}" if cred.domain else cred.username
        for host in targets:
            argv = _argv_for(cred, protocol, host)

            if dry_run:
                out.append("  [dry]  " + " ".join(argv))
                continue

            log = config.target_dir(root, host) / "creds" / f"spray_{cred.username}_{protocol}.log"
            res = run(argv, timeout=300, log_path=log)

            if res.skipped_reason:
                out.append(f"  [skip] {who} @ {host}: {res.skipped_reason}")
            elif _looks_success(res.stdout):
                pwn = " (Pwn3d!)" if "Pwn3d" in res.stdout else ""
                store.mark_works(cred.username, host)
                out.append(f"  [HIT]  {who} @ {host} via {protocol}{pwn}")
            else:
                out.append(f"  [--]   {who} @ {host}")
    return out
