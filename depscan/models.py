"""Shared data model for dependency scanning."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str  # OSV ecosystem name: PyPI, npm, crates.io
    source: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.name.lower(), self.version, self.ecosystem)

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Vulnerability:
    id: str
    aliases: tuple[str, ...] = ()
    summary: str = ""
    severity: str = "unknown"
    fixed: str | None = None

    def as_dict(self) -> dict:
        data = asdict(self)
        data["aliases"] = list(self.aliases)
        return data


@dataclass
class PackageReport:
    package: Package
    vulnerabilities: list[Vulnerability] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "package": self.package.as_dict(),
            "vulnerabilities": [vuln.as_dict() for vuln in self.vulnerabilities],
        }
