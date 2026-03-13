from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Finding:
    id: str
    severity: str        # CRITICAL | HIGH | MEDIUM | LOW | INFO
    title: str
    target: str
    detail: str
    evidence: str = ""
    remediation: str = ""
    module: str = ""

    _SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    @property
    def severity_rank(self) -> int:
        return self._SEVERITY_ORDER.get(self.severity, 5)
