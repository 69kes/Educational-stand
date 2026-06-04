from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Set


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def _iter_domain_suffixes(domain: str) -> Iterable[str]:
    parts = domain.split(".")
    for i in range(len(parts)):
        yield ".".join(parts[i:])


@dataclass
class DomainFilter:

    blocklist_path: Path
    blocked: Set[str] = field(default_factory=set, init=False)

    def __post_init__(self) -> None:
        self.blocklist_path = Path(self.blocklist_path)
        self.reload()

    def reload(self) -> None:
        blocked: set[str] = set()
        if not self.blocklist_path.exists():
            self.blocked = set()
            return

        for raw in self.blocklist_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            dom = _normalize_domain(line)
            if dom:
                blocked.add(dom)

        self.blocked = blocked

    def is_blocked(self, domain: str) -> bool:

        dom = _normalize_domain(domain)
        if not dom:
            return False

        for suffix in _iter_domain_suffixes(dom):
            if suffix in self.blocked:
                return True
        return False

