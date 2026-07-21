"""Target and engagement state — JSON-backed, human-readable."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import config


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


@dataclass
class Port:
    port: int
    proto: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""

    def label(self) -> str:
        bits = [f"{self.port}/{self.proto}", self.service]
        extra = " ".join(x for x in (self.product, self.version) if x)
        if extra:
            bits.append(f"({extra})")
        return " ".join(b for b in bits if b)


@dataclass
class Target:
    ip: str
    hostname: str = ""
    os: str = ""
    ports: list[Port] = field(default_factory=list)
    # progress flags mirror the OSCP kill-chain
    foothold: bool = False
    local: bool = False
    root: bool = False
    # checklist id -> {item_id: done_bool}
    checklists: dict[str, dict[str, bool]] = field(default_factory=dict)
    created: str = field(default_factory=_now)
    updated: str = field(default_factory=_now)

    # --- persistence ---------------------------------------------------
    @classmethod
    def load(cls, root: Path, ip: str) -> "Target":
        path = config.target_dir(root, ip) / "target.json"
        if not path.exists():
            return cls(ip=ip)
        data = json.loads(path.read_text(encoding="utf-8"))
        data["ports"] = [Port(**p) for p in data.get("ports", [])]
        return cls(**data)

    def save(self, root: Path) -> None:
        self.updated = _now()
        tdir = config.target_dir(root, self.ip)
        tdir.mkdir(parents=True, exist_ok=True)
        (tdir / "target.json").write_text(
            json.dumps(asdict(self), indent=2), encoding="utf-8"
        )

    # --- helpers -------------------------------------------------------
    def open_ports(self) -> list[int]:
        return sorted(p.port for p in self.ports)

    def stage(self) -> str:
        if self.root:
            return "ROOT"
        if self.local:
            return "LOCAL"
        if self.foothold:
            return "FOOTHOLD"
        if self.ports:
            return "ENUM"
        return "NEW"


@dataclass
class Engagement:
    name: str
    targets: list[str] = field(default_factory=list)
    created: str = field(default_factory=_now)

    @classmethod
    def load(cls, root: Path) -> "Engagement":
        path = root / "engagement.json"
        if not path.exists():
            return cls(name=root.name)
        return cls(**json.loads(path.read_text(encoding="utf-8")))

    def save(self, root: Path) -> None:
        (root / "engagement.json").write_text(
            json.dumps(asdict(self), indent=2), encoding="utf-8"
        )

    def add_target(self, ip: str) -> bool:
        if ip in self.targets:
            return False
        self.targets.append(ip)
        return True
