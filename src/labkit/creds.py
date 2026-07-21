"""Network-wide credential store.

Credential reuse across hosts is the backbone of the AD and "Assembling the
Pieces" modules. labkit keeps every credential you find in one place, tagged
with where it came from and where it's confirmed working.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


@dataclass
class Credential:
    username: str
    secret: str = ""          # password or NTLM hash
    kind: str = "password"    # password | hash | key
    domain: str = ""
    source: str = ""          # where it was found (ip / file / service)
    works_on: list[str] = field(default_factory=list)  # confirmed hosts
    added: str = field(default_factory=_now)

    def key(self) -> tuple[str, str, str]:
        return (self.domain.lower(), self.username.lower(), self.secret)


class CredStore:
    def __init__(self, root: Path):
        self.path = root / "creds.json"
        self.items: list[Credential] = []
        if self.path.exists():
            self.items = [Credential(**c) for c in json.loads(self.path.read_text("utf-8"))]

    def add(self, cred: Credential) -> bool:
        for existing in self.items:
            if existing.key() == cred.key():
                return False  # dedupe
        self.items.append(cred)
        self.save()
        return True

    def mark_works(self, username: str, host: str) -> None:
        for c in self.items:
            if c.username.lower() == username.lower() and host not in c.works_on:
                c.works_on.append(host)
        self.save()

    def save(self) -> None:
        self.path.write_text(
            json.dumps([asdict(c) for c in self.items], indent=2), encoding="utf-8"
        )
