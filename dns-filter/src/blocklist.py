from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Set

from .filter import DomainFilter


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


def _normalize(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


@dataclass
class BlocklistManager:

    path: Path
    domain_filter: DomainFilter

    def __post_init__(self) -> None:
        self.path = Path(self.path)
        self._load_into_filter()

    def add(self, domain: str) -> bool:
        dom = _normalize(domain)
        if not self._is_valid(dom):
            return False
        blocked = set(self.domain_filter.blocked)
        if dom in blocked:
            return True
        blocked.add(dom)
        self._write(blocked)
        self.domain_filter.blocked = blocked
        return True

    def remove(self, domain: str) -> bool:
        dom = _normalize(domain)
        blocked = set(self.domain_filter.blocked)
        if dom not in blocked:
            return True
        blocked.remove(dom)
        self._write(blocked)
        self.domain_filter.blocked = blocked
        return True

    def list_all(self) -> List[str]:
        return sorted(self.domain_filter.blocked)

    def _load_into_filter(self) -> None:
        self.domain_filter.blocklist_path = self.path
        self.domain_filter.reload()

    def _write(self, blocked: Set[str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lines = "\n".join(sorted(blocked)) + ("\n" if blocked else "")
        self.path.write_text(lines, encoding="utf-8")

    def _is_valid(self, domain: str) -> bool:
        return bool(_DOMAIN_RE.match(domain))

