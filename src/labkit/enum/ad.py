"""Active Directory enumeration (PEN-200 Mod 22-24).

Enumeration only — LDAP/SMB enumeration, BloodHound ingestion, and roastable-
account discovery. AS-REP/Kerberoast *requests* produce hashes you crack
offline; nothing here escalates on-target, so it stays exam-legal.

Steps adapt to what you supply:
  * no creds  -> null-session SMB/LDAP enum, AS-REP roast against a userlist
  * creds     -> full nxc enum, BloodHound -c All, Kerberoast + AS-REP -request
"""

from __future__ import annotations

from .dispatch import EnumStep


def steps_for_ad(
    ip: str,
    *,
    domain: str | None = None,
    user: str | None = None,
    password: str | None = None,
    nthash: str | None = None,
    dc_ip: str | None = None,
    userlist: str | None = None,
) -> list[EnumStep]:
    dc = dc_ip or ip
    have_creds = bool(user and (password or nthash))

    # nxc auth fragment
    auth: list[str] = ["-u", user or "", "-p", password or ""] if user else ["-u", "", "-p", ""]
    if user and nthash:
        auth = ["-u", user, "-H", nthash]

    steps: list[EnumStep] = [
        EnumStep("enum4linux-ng", ["enum4linux-ng", "-A", ip], "ad"),
        EnumStep(
            "ldapsearch-base",
            ["ldapsearch", "-x", "-H", f"ldap://{ip}", "-s", "base", "namingContexts"],
            "ad",
        ),
        EnumStep("nxc-users", ["nxc", "smb", ip, *auth, "--users"], "ad"),
        EnumStep("nxc-pass-pol", ["nxc", "smb", ip, *auth, "--pass-pol"], "ad"),
        EnumStep("nxc-shares", ["nxc", "smb", ip, *auth, "--shares"], "ad"),
    ]

    # AS-REP roasting — with creds, no userlist needed; without, need a userlist.
    if domain:
        npargv = ["impacket-GetNPUsers", f"{domain}/", "-dc-ip", dc, "-request", "-format", "hashcat",
                  "-outputfile", "{out}/asrep.hash"]
        if have_creds:
            npargv = ["impacket-GetNPUsers", f"{domain}/{user}:{password or ''}", "-dc-ip", dc,
                      "-request", "-format", "hashcat", "-outputfile", "{out}/asrep.hash"]
        elif userlist:
            npargv = ["impacket-GetNPUsers", f"{domain}/", "-dc-ip", dc, "-no-pass",
                      "-usersfile", userlist, "-format", "hashcat", "-outputfile", "{out}/asrep.hash"]
        else:
            npargv = None  # nothing to roast against yet
        if npargv:
            steps.append(EnumStep("getnpusers", npargv, "ad"))

    # Kerberoasting + BloodHound require creds
    if domain and have_creds:
        secret = password if password else ""
        steps.append(EnumStep(
            "getuserspns",
            ["impacket-GetUserSPNs", f"{domain}/{user}:{secret}", "-dc-ip", dc, "-request",
             "-outputfile", "{out}/spn.hash"],
            "ad",
        ))
        bh = ["bloodhound-python", "-d", domain, "-u", user, "-ns", dc, "-c", "All", "--zip"]
        bh += ["--hashes", f":{nthash}"] if nthash else ["-p", password or ""]
        steps.append(EnumStep("bloodhound", bh, "ad", cwd=True))

    return steps
