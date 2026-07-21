# labkit

Enumeration orchestrator, methodology tracker, and report-ready note collector
for **PEN-200 / OSCP** labs.

> **Exam-legal by design.** labkit automates *enumeration*, *note-taking*, and
> *progress tracking* only. It never auto-exploits, never mass-scans for you
> beyond nmap, and leaves every exploitation decision to you — so it's useful
> in the exam and it doesn't rob you of the learning.

## Why

The OSCP exam bans automated exploitation and mass vulnerability scanners and
limits Metasploit to one host. The tedious-but-allowed parts — port scanning,
service enumeration, organizing evidence, tracking creds across a network, and
not forgetting a methodology step — are exactly what a tool *should* do. That's
labkit.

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
```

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
