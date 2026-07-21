"""nmap wrapper: run scans, parse XML into Port objects."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from ..runner import CmdResult, run
from ..workspace import Port

# Scan profiles. -oX writes XML we parse; -oN keeps a human copy alongside.
PROFILES = {
    "quick": ["-T4", "--top-ports", "1000"],
    "full": ["-p-", "-T4"],
    "deep": ["-sCV", "-T4"],   # run against discovered open ports
    "udp": ["-sU", "--top-ports", "50", "-T4"],
}


def scan(ip: str, profile: str, out_dir: Path, ports: list[int] | None = None) -> tuple[CmdResult, list[Port]]:
    """Run an nmap profile against ``ip``; return the result and parsed ports."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; choose from {list(PROFILES)}")
    out_dir.mkdir(parents=True, exist_ok=True)
    xml_path = out_dir / f"{profile}.xml"
    argv = ["nmap", *PROFILES[profile]]
    if ports:
        argv += ["-p", ",".join(str(p) for p in ports)]
    argv += ["-oX", str(xml_path), "-oN", str(out_dir / f"{profile}.txt"), ip]

    result = run(argv, timeout=1800, log_path=out_dir / f"{profile}.log")
    parsed = parse_xml(xml_path) if xml_path.exists() else []
    return result, parsed


def parse_xml(xml_path: Path) -> list[Port]:
    """Parse nmap XML into open Port objects. Tolerant of partial output."""
    try:
        tree = ET.parse(xml_path)
    except ET.ParseError:
        return []
    ports: list[Port] = []
    for host in tree.getroot().findall("host"):
        for port_el in host.findall("./ports/port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port_el.find("service")
            ports.append(
                Port(
                    port=int(port_el.get("portid", 0)),
                    proto=port_el.get("protocol", "tcp"),
                    service=(svc.get("name") if svc is not None else "") or "",
                    product=(svc.get("product") if svc is not None else "") or "",
                    version=(svc.get("version") if svc is not None else "") or "",
                )
            )
    return ports
