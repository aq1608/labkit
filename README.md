# labkit

Enumeration orchestrator, methodology tracker, and report-ready note collector

## Install

```bash
python -m pip install -e .
```

Dev/test on Windows (external tools are skipped cleanly); run for real on Kali
where `nmap`, `gobuster`, `enum4linux-ng`, `nxc`, etc. are installed.

## Workflow

```bash
# one engagement = one lab network (or the exam)
export LABKIT_ENGAGEMENT=~/oscp/labs         # or use --engagement

labkit add 10.10.10.5 --hostname web01       # register a target
labkit scan 10.10.10.5                        # nmap quick -> deep (auto)
labkit enum 10.10.10.5                         # service-specific enumeration
labkit checklist 10.10.10.5 web                # show the web methodology
labkit checklist 10.10.10.5 web --done sqli    # tick an item off
labkit note 10.10.10.5 "found creds in /backup" --cmd "curl http://.../backup.zip"
labkit creds add --username bob --secret P@ss --source 10.10.10.5
labkit set 10.10.10.5 --local                  # mark progress
labkit board                                   # whole-network status

# Active Directory (null-session, or authenticated with creds)
labkit ad 10.10.10.10 --domain corp.local --user bob --password P@ss --dc-ip 10.10.10.10
#   -> nxc/ldap enum, AS-REP + Kerberoast hashes, BloodHound zip under <ip>/ad/

labkit spray                                   # DRY RUN: print the nxc cmds, send nothing
labkit spray --run                             # actually check cred reuse across all hosts
labkit report                                  # stitch notes + evidence into report.md
```

`enum` and `ad` auto-tick the matching checklist items when a step succeeds
(e.g. a successful `gobuster` ticks `web/dirbust`, BloodHound ticks `ad/bloodhound`).

## What lands where

```
$LABKIT_ENGAGEMENT/
  engagement.json      creds.json
  10.10.10.5/
    target.json        notes.md          <- report-ready, Obsidian-friendly
    nmap/  web/  smb/  loot/  screenshots/
```

`notes.md` is plain Markdown — it renders in Obsidian and pastes into an OffSec
report. Everything under an engagement folder is git-ignored by default so you
never commit lab loot.

## Checklists

`web`, `ad`, `privesc-linux`, `privesc-windows` — derived from the PEN-200
modules. Edit the YAML in `src/labkit/checklists/` to fit your own methodology.

## Extending enumeration

Service-to-tool mappings live in `src/labkit/enum/dispatch.py`. Add a branch in
`steps_for()` for new services/ports. Keep it enumeration-only to stay exam-legal.
