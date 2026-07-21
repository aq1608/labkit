"""Load methodology checklists and track per-target progress."""

from __future__ import annotations

from pathlib import Path

import yaml

from .workspace import Target

CHECKLIST_DIR = Path(__file__).parent / "checklists"


def available() -> list[str]:
    return sorted(p.stem for p in CHECKLIST_DIR.glob("*.yaml"))


def load(name: str) -> dict:
    path = CHECKLIST_DIR / f"{name}.yaml"
    if not path.exists():
        raise FileNotFoundError(
            f"no checklist '{name}'. Available: {', '.join(available())}"
        )
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def render(name: str, target: Target) -> str:
    data = load(name)
    done = target.checklists.get(name, {})
    lines = [f"[{name}] {data['title']}  —  {target.ip}", ""]
    for item in data["items"]:
        mark = "x" if done.get(item["id"]) else " "
        lines.append(f"  [{mark}] {item['id']:<16} {item['text']}")
    remaining = sum(1 for i in data["items"] if not done.get(i["id"]))
    lines += ["", f"  {remaining}/{len(data['items'])} remaining"]
    return "\n".join(lines)


def toggle(name: str, item_id: str, target: Target, value: bool = True) -> None:
    data = load(name)
    valid = {i["id"] for i in data["items"]}
    if item_id not in valid:
        raise KeyError(f"'{item_id}' not in checklist '{name}'. Items: {', '.join(sorted(valid))}")
    target.checklists.setdefault(name, {})[item_id] = value
