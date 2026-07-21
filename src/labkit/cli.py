"""labkit command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, board, checklist, config, notes, report, spray
from .creds import CredStore, Credential
from .enum import ad, dispatch, nmap
from .workspace import Engagement, Target


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _root(args) -> Path:
    return config.engagement_root(getattr(args, "engagement", None))


def _load_target(root: Path, ip: str) -> Target:
    return Target.load(root, ip)


def _print_result(res, label: str) -> None:
    if res.skipped_reason:
        print(f"  [skip] {label}: {res.skipped_reason}")
    elif res.ok:
        print(f"  [ok]   {label} ({res.duration:.0f}s)")
    else:
        rc = res.returncode
        print(f"  [warn] {label}: exit {rc} — see log")


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
def cmd_add(args) -> int:
    root = _root(args)
    eng = Engagement.load(root)
    fresh = eng.add_target(args.ip)
    eng.save(root)

    t = _load_target(root, args.ip)
    if args.hostname:
        t.hostname = args.hostname
    for sub in config.TARGET_SUBDIRS:
        (config.target_dir(root, args.ip) / sub).mkdir(parents=True, exist_ok=True)
    t.save(root)
    notes.ensure_header(config.target_dir(root, args.ip), t)
    print(f"{'Added' if fresh else 'Already present'}: {args.ip}  ->  {config.target_dir(root, args.ip)}")
    return 0


def cmd_scan(args) -> int:
    root = _root(args)
    tdir = config.target_dir(root, args.ip)
    t = _load_target(root, args.ip)
    if args.ip not in Engagement.load(root).targets:
        cmd_add(argparse.Namespace(ip=args.ip, hostname=None, engagement=args.engagement))
        t = _load_target(root, args.ip)

    profiles = ["quick"] if args.profile == "auto" else [args.profile]
    print(f"Scanning {args.ip} [{', '.join(profiles)}] ...")
    found: dict[int, object] = {p.port: p for p in t.ports}
    for prof in profiles:
        res, ports = nmap.scan(args.ip, prof, tdir / "nmap")
        _print_result(res, f"nmap {prof}")
        for p in ports:
            found[p.port] = p

    # auto profile: deep-scan the ports quick found
    if args.profile == "auto" and found:
        res, ports = nmap.scan(args.ip, "deep", tdir / "nmap", ports=sorted(found))
        _print_result(res, "nmap deep")
        for p in ports:
            found[p.port] = p

    t.ports = [found[k] for k in sorted(found)]
    t.save(root)
    notes.ensure_header(tdir, t)
    notes.update_ports_section(tdir, t)
    notes.append(tdir, f"scan ({', '.join(profiles)})",
                 "\n".join(f"- {p.label()}" for p in t.ports) or "_no open ports found_")

    if t.ports:
        print(f"Open ports: {', '.join(p.label() for p in t.ports)}")
        print("Next:  labkit enum " + args.ip)
    else:
        print("No open ports parsed (on Windows nmap is skipped — run on Kali).")
    return 0


def _autotick(step_name: str, target: Target) -> str | None:
    """Tick the checklist item mapped to a completed enum step. Returns a label."""
    mapping = dispatch.AUTOTICK.get(step_name)
    if not mapping:
        return None
    clist, item = mapping
    try:
        checklist.toggle(clist, item, target, True)
        return f"{clist}/{item}"
    except KeyError:
        return None


def cmd_enum(args) -> int:
    root = _root(args)
    tdir = config.target_dir(root, args.ip)
    t = _load_target(root, args.ip)
    if not t.ports:
        print("No known ports. Run 'labkit scan' first.")
        return 1
    print(f"Service enumeration for {args.ip} ({len(t.ports)} ports) ...")
    ran = 0
    ticked: set[str] = set()
    for port in t.ports:
        for step in dispatch.steps_for(port):
            res = dispatch.run_step(step, args.ip, tdir, port=port)
            _print_result(res, f"{step.name} :{port.port}")
            notes.append_command(tdir, res.command)
            if res.ok:
                label = _autotick(step.name, t)
                if label:
                    ticked.add(label)
            ran += 1
    t.save(root)
    if ran == 0:
        print("No enumeration steps matched the open services.")
    else:
        print(f"Ran {ran} step(s). Evidence under {tdir}")
        if ticked:
            print("Auto-ticked: " + ", ".join(sorted(ticked)))
    return 0


def cmd_ad(args) -> int:
    root = _root(args)
    tdir = config.target_dir(root, args.ip)
    t = _load_target(root, args.ip)
    if args.ip not in Engagement.load(root).targets:
        cmd_add(argparse.Namespace(ip=args.ip, hostname=None, engagement=args.engagement))
        t = _load_target(root, args.ip)
    steps = ad.steps_for_ad(
        args.ip, domain=args.domain, user=args.user, password=args.password,
        nthash=args.hash, dc_ip=args.dc_ip, userlist=args.userlist,
    )
    print(f"AD enumeration for {args.ip} "
          f"({'authenticated' if args.user else 'null-session'}) — {len(steps)} step(s) ...")
    ticked: set[str] = set()
    for step in steps:
        res = dispatch.run_step(step, args.ip, tdir)
        _print_result(res, step.name)
        notes.append_command(tdir, res.command)
        if res.ok:
            label = _autotick(step.name, t)
            if label:
                ticked.add(label)
    t.save(root)
    print(f"Evidence under {tdir / 'ad'}")
    if ticked:
        print("Auto-ticked: " + ", ".join(sorted(ticked)))
    print("Next:  crack ad/*.hash offline, import ad/*.zip into BloodHound, then 'labkit spray'")
    return 0


def cmd_spray(args) -> int:
    root = _root(args)
    mode = "LIVE" if args.run else "dry-run"
    print(f"Credential reuse check ({args.protocol}, {mode}) across the engagement ...")
    for line in spray.spray(root, protocol=args.protocol, dry_run=not args.run):
        print(line)
    return 0


def cmd_report(args) -> int:
    root = _root(args)
    dest = report.write(root, Path(args.output) if args.output else None)
    print(f"Report written -> {dest}")
    return 0


def cmd_board(args) -> int:
    print(board.render(_root(args)))
    return 0


def cmd_note(args) -> int:
    root = _root(args)
    tdir = config.target_dir(root, args.ip)
    if not tdir.exists():
        print(f"Unknown target {args.ip}. Add it first: labkit add {args.ip}")
        return 1
    if args.cmd:
        notes.append_command(tdir, args.cmd, note=args.text or "")
    else:
        notes.append(tdir, "note", args.text or "")
    print(f"Noted -> {notes.notes_path(tdir)}")
    return 0


def cmd_checklist(args) -> int:
    root = _root(args)
    t = _load_target(root, args.ip)
    if not args.name:
        print("Checklists: " + ", ".join(checklist.available()))
        return 0
    if args.done or args.undo:
        for item in (args.done or []):
            checklist.toggle(args.name, item, t, True)
        for item in (args.undo or []):
            checklist.toggle(args.name, item, t, False)
        t.save(root)
    print(checklist.render(args.name, t))
    return 0


def cmd_set(args) -> int:
    root = _root(args)
    t = _load_target(root, args.ip)
    if args.hostname is not None:
        t.hostname = args.hostname
    if args.os is not None:
        t.os = args.os
    if args.foothold:
        t.foothold = True
    if args.local:
        t.foothold = t.local = True
    if args.root:
        t.foothold = t.local = t.root = True
    t.save(root)
    print(f"{t.ip}: stage={t.stage()} host={t.hostname or '-'} os={t.os or '-'}")
    return 0


def cmd_creds(args) -> int:
    root = _root(args)
    store = CredStore(root)
    if args.action == "add":
        added = store.add(Credential(
            username=args.username, secret=args.secret or "",
            kind=args.kind, domain=args.domain or "", source=args.source or "",
        ))
        print("Added." if added else "Already stored (deduped).")
    else:  # list
        if not store.items:
            print("No credentials stored.")
            return 0
        for c in store.items:
            who = f"{c.domain}\\{c.username}" if c.domain else c.username
            works = f" works={','.join(c.works_on)}" if c.works_on else ""
            print(f"  {who:<28} {c.kind:<8} {c.secret[:24]:<24} src={c.source}{works}")
    return 0


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="labkit", description=__doc__)
    p.add_argument("--version", action="version", version=f"labkit {__version__}")
    p.add_argument("--engagement", help="engagement dir (default ./engagements/default or $LABKIT_ENGAGEMENT)")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("add", help="register a target")
    a.add_argument("ip")
    a.add_argument("--hostname")
    a.set_defaults(func=cmd_add)

    s = sub.add_parser("scan", help="nmap a target")
    s.add_argument("ip")
    s.add_argument("--profile", choices=[*nmap.PROFILES, "auto"], default="auto")
    s.set_defaults(func=cmd_scan)

    e = sub.add_parser("enum", help="service-specific enumeration from known ports")
    e.add_argument("ip")
    e.set_defaults(func=cmd_enum)

    ad_p = sub.add_parser("ad", help="Active Directory enumeration (LDAP/SMB/BloodHound/roasting)")
    ad_p.add_argument("ip")
    ad_p.add_argument("--domain")
    ad_p.add_argument("--user")
    ad_p.add_argument("--password")
    ad_p.add_argument("--hash", help="NTLM hash (use instead of --password)")
    ad_p.add_argument("--dc-ip", help="domain controller IP (defaults to ip)")
    ad_p.add_argument("--userlist", help="userlist for unauthenticated AS-REP roasting")
    ad_p.set_defaults(func=cmd_ad)

    sp = sub.add_parser("spray", help="validate stored creds across all targets (nxc); dry-run by default")
    sp.add_argument("--protocol", default="smb", choices=["smb", "winrm", "ldap", "ssh", "mssql", "ftp"])
    sp.add_argument("--run", action="store_true",
                    help="actually authenticate (default is dry-run — prints commands, sends nothing)")
    sp.set_defaults(func=cmd_spray)

    rp = sub.add_parser("report", help="export a single report-ready markdown")
    rp.add_argument("-o", "--output", help="output path (default <engagement>/report.md)")
    rp.set_defaults(func=cmd_report)

    b = sub.add_parser("board", help="network progress board")
    b.set_defaults(func=cmd_board)

    n = sub.add_parser("note", help="append a note (report-ready markdown)")
    n.add_argument("ip")
    n.add_argument("text", nargs="?", default="")
    n.add_argument("--cmd", help="record this command string in a code block")
    n.set_defaults(func=cmd_note)

    c = sub.add_parser("checklist", help="show/update a methodology checklist")
    c.add_argument("ip")
    c.add_argument("name", nargs="?", help="web | ad | privesc-linux | privesc-windows")
    c.add_argument("--done", nargs="+", metavar="ITEM")
    c.add_argument("--undo", nargs="+", metavar="ITEM")
    c.set_defaults(func=cmd_checklist)

    st = sub.add_parser("set", help="update target facts / progress")
    st.add_argument("ip")
    st.add_argument("--hostname")
    st.add_argument("--os")
    st.add_argument("--foothold", action="store_true")
    st.add_argument("--local", action="store_true")
    st.add_argument("--root", action="store_true")
    st.set_defaults(func=cmd_set)

    cr = sub.add_parser("creds", help="credential store")
    cr.add_argument("action", choices=["add", "list"])
    cr.add_argument("--username", default="")
    cr.add_argument("--secret")
    cr.add_argument("--kind", default="password", choices=["password", "hash", "key"])
    cr.add_argument("--domain")
    cr.add_argument("--source")
    cr.set_defaults(func=cmd_creds)

    return p


def main(argv: list[str] | None = None) -> int:
    # Render em-dashes/arrows cleanly on the Windows console (cp1252 default).
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv if argv is not None else sys.argv[1:])
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
