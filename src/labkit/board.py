"""Network progress board — one glance at where every target stands."""

from __future__ import annotations

from pathlib import Path

from .workspace import Engagement, Target

STAGE_MARK = {
    "NEW": " ",
    "ENUM": "~",
    "FOOTHOLD": "F",
    "LOCAL": "L",
    "ROOT": "R",
}


def render(root: Path) -> str:
    eng = Engagement.load(root)
    if not eng.targets:
        return "No targets yet. Add one with:  labkit add <ip>"

    rows = []
    for ip in eng.targets:
        t = Target.load(root, ip)
        ports = ",".join(str(p) for p in t.open_ports()[:8]) or "-"
        if len(t.open_ports()) > 8:
            ports += ",…"
        rows.append((ip, t.hostname or "-", t.stage(), ports))

    ipw = max(len("TARGET"), *(len(r[0]) for r in rows))
    hw = max(len("HOST"), *(len(r[1]) for r in rows))
    sw = max(len("STAGE"), *(len(r[2]) for r in rows))

    out = [
        f"Engagement: {eng.name}   ({len(eng.targets)} targets)",
        "",
        f"  {'TARGET':<{ipw}}  {'HOST':<{hw}}  {'STAGE':<{sw}}  PORTS",
        f"  {'-'*ipw}  {'-'*hw}  {'-'*sw}  {'-'*20}",
    ]
    for ip, host, stage, ports in rows:
        out.append(f"  {ip:<{ipw}}  {host:<{hw}}  {stage:<{sw}}  {ports}")
    out += [
        "",
        "Stages:  ENUM=scanned  FOOTHOLD=shell  LOCAL=user  ROOT=admin/system",
    ]
    return "\n".join(out)
