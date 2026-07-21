"""Service-triggered enumeration.

Given the open ports nmap found, fan out to the right follow-up enumeration
tools. Everything here is enumeration only — no exploitation — so it is legal
for the OSCP exam. Commands whose tools are absent are skipped cleanly.

Placeholders in command templates:
    {ip}   target IP        {port}  matched port
    {out}  service out dir  {url}   http(s)://{ip}:{port}
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..runner import CmdResult, run
from ..workspace import Port


@dataclass
class EnumStep:
    name: str
    argv: list[str]
    subdir: str  # evidence subdir under the target folder
    cwd: bool = False  # run from the evidence subdir (tools that dump files there)


# When one of these enum steps completes successfully, tick the matching
# methodology checklist item automatically. (step name -> (checklist, item))
AUTOTICK: dict[str, tuple[str, str]] = {
    "whatweb": ("web", "fingerprint"),
    "gobuster": ("web", "dirbust"),
    "nxc-users": ("ad", "enum-users"),
    "bloodhound": ("ad", "bloodhound"),
    "getnpusers": ("ad", "asprep"),
    "getuserspns": ("ad", "kerberoast"),
}


# Matchers key off the nmap service name; ports list is a fallback.
# Keep wordlist paths Kali-default; override on your box as needed.
WEB_WORDLIST = "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"


def steps_for(port: Port) -> list[EnumStep]:
    svc = port.service.lower()
    p = port.port

    if svc in {"http", "https", "http-proxy"} or p in {80, 443, 8080, 8000, 8443}:
        scheme = "https" if (svc == "https" or p in {443, 8443}) else "http"
        url = f"{scheme}://{{ip}}:{p}"
        return [
            EnumStep("whatweb", ["whatweb", "-a", "3", url], "web"),
            EnumStep(
                "gobuster",
                ["gobuster", "dir", "-u", url, "-w", WEB_WORDLIST,
                 "-x", "php,html,txt", "-t", "40", "-q",
                 "-o", "{out}/gobuster_{port}.txt"],
                "web",
            ),
            EnumStep("nikto", ["nikto", "-h", url, "-o", "{out}/nikto_{port}.txt"], "web"),
        ]

    if svc in {"microsoft-ds", "netbios-ssn"} or p in {139, 445}:
        return [
            EnumStep("enum4linux-ng", ["enum4linux-ng", "-A", "{ip}"], "smb"),
            EnumStep("smbclient", ["smbclient", "-N", "-L", "//{ip}/"], "smb"),
            EnumStep("nxc-shares", ["nxc", "smb", "{ip}", "-u", "", "-p", "", "--shares"], "smb"),
        ]

    if svc == "ldap" or p in {389, 636, 3268}:
        return [
            EnumStep(
                "ldapsearch",
                ["ldapsearch", "-x", "-H", "ldap://{ip}", "-s", "base", "namingContexts"],
                "smb",
            ),
        ]

    if svc in {"ftp"} or p == 21:
        return [EnumStep("nmap-ftp", ["nmap", "-p", "21", "--script", "ftp-anon,ftp-syst", "{ip}"], "loot")]

    if svc in {"dns", "domain"} or p == 53:
        return [EnumStep("dns-version", ["nmap", "-p", "53", "--script", "dns-nsid", "{ip}"], "loot")]

    if svc in {"mysql"} or p == 3306:
        return [EnumStep("nmap-mysql", ["nmap", "-p", "3306", "--script", "mysql-info", "{ip}"], "loot")]

    if svc in {"ms-sql-s", "mssql"} or p == 1433:
        return [EnumStep("nmap-mssql", ["nmap", "-p", "1433", "--script", "ms-sql-info", "{ip}"], "loot")]

    return []


def run_step(step: EnumStep, ip: str, target_root: Path, port: Port | None = None) -> CmdResult:
    out = target_root / step.subdir
    out.mkdir(parents=True, exist_ok=True)
    subs = {"{ip}": ip, "{out}": str(out)}
    if port is not None:
        subs["{port}"] = str(port.port)
    argv = [_sub(tok, subs) for tok in step.argv]
    suffix = f"_{port.port}" if port is not None else ""
    log = out / f"{step.name}{suffix}.log"
    return run(argv, timeout=1800, log_path=log, cwd=out if step.cwd else None)


def _sub(token: str, subs: dict[str, str]) -> str:
    for k, v in subs.items():
        token = token.replace(k, v)
    return token
