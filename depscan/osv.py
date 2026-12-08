"""Minimal OSV API client (standard library only)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from .models import Package, PackageReport, Vulnerability

DEFAULT_BASE_URL = "https://api.osv.dev"
BATCH_SIZE = 500

_SEVERITY_ORDER = {
    "unknown": 0,
    "low": 1,
    "medium": 2,
    "moderate": 2,
    "high": 3,
    "critical": 4,
}


class OsvError(RuntimeError):
    """Raised when the OSV API cannot be queried."""


def severity_rank(severity: str) -> int:
    return _SEVERITY_ORDER.get(severity.lower(), 0)


def extract_severity(raw: dict) -> str:
    for source in (raw.get("database_specific"), raw.get("ecosystem_specific")):
        if isinstance(source, dict):
            value = source.get("severity")
            if isinstance(value, str):
                return value.lower()
    return "unknown"


def fixed_version(raw: dict, package: Package) -> str | None:
    for affected in raw.get("affected", []):
        info = affected.get("package", {})
        if info.get("ecosystem") != package.ecosystem:
            continue
        if info.get("name", "").lower() != package.name.lower():
            continue
        for range_ in affected.get("ranges", []):
            for event in range_.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return None


def _looks_like_version(value: str) -> bool:
    return value[:1].isdigit() and len(value) <= 20


def merge_vulnerabilities(vulnerabilities: list[Vulnerability]) -> list[Vulnerability]:
    """Merge records that describe the same issue (shared CVE/alias)."""
    parent = list(range(len(vulnerabilities)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(a: int, b: int) -> None:
        root_a, root_b = find(a), find(b)
        if root_a != root_b:
            parent[root_b] = root_a

    seen: dict[str, int] = {}
    for index, vuln in enumerate(vulnerabilities):
        for identifier in (vuln.id, *vuln.aliases):
            key = identifier.lower()
            if key in seen:
                union(index, seen[key])
            else:
                seen[key] = index

    groups: dict[int, list[Vulnerability]] = {}
    for index, vuln in enumerate(vulnerabilities):
        groups.setdefault(find(index), []).append(vuln)
    return [_merge_group(group) for group in groups.values()]


def _merge_group(group: list[Vulnerability]) -> Vulnerability:
    def rank(vuln: Vulnerability) -> tuple:
        return (
            vuln.severity == "unknown",
            not vuln.id.startswith("GHSA"),
            len(vuln.id),
        )

    group = sorted(group, key=rank)
    representative = group[0]

    aliases: set[str] = set()
    for vuln in group:
        aliases.add(vuln.id)
        aliases.update(vuln.aliases)
    aliases.discard(representative.id)

    severity = next(
        (vuln.severity for vuln in group if vuln.severity != "unknown"),
        representative.severity,
    )
    fixed = next(
        (vuln.fixed for vuln in group if vuln.fixed and _looks_like_version(vuln.fixed)),
        None,
    ) or next((vuln.fixed for vuln in group if vuln.fixed), None)
    summary = next((vuln.summary for vuln in group if vuln.summary), "")

    return Vulnerability(
        id=representative.id,
        aliases=tuple(sorted(aliases)),
        summary=summary,
        severity=severity,
        fixed=fixed,
    )


class OsvClient:
    def __init__(self, base_url: str = DEFAULT_BASE_URL, timeout: float = 20.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._vuln_cache: dict[str, dict] = {}

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        url = self.base_url + path
        data = None
        headers = {"User-Agent": "depscan/0.1"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            raise OsvError(f"error consultando OSV ({url}): {error}") from error

    def vuln_ids(self, packages: list[Package]) -> list[list[str]]:
        """Return vulnerability IDs per package, in the same order."""
        results: list[list[str]] = []
        for start in range(0, len(packages), BATCH_SIZE):
            chunk = packages[start:start + BATCH_SIZE]
            payload = {
                "queries": [
                    {
                        "package": {"name": package.name, "ecosystem": package.ecosystem},
                        "version": package.version,
                    }
                    for package in chunk
                ]
            }
            response = self._request("POST", "/v1/querybatch", payload)
            for item in response.get("results", []):
                results.append(
                    [vuln.get("id") for vuln in item.get("vulns", []) if vuln.get("id")]
                )
            while len(results) < start + len(chunk):
                results.append([])
        return results

    def vuln_details(self, vuln_id: str) -> dict:
        if vuln_id not in self._vuln_cache:
            self._vuln_cache[vuln_id] = self._request("GET", f"/v1/vulns/{vuln_id}")
        return self._vuln_cache[vuln_id]

    def scan(
        self, packages: list[Package], details: bool = True
    ) -> list[PackageReport]:
        ids_per_package = self.vuln_ids(packages)
        reports: list[PackageReport] = []
        for package, ids in zip(packages, ids_per_package):
            vulnerabilities: list[Vulnerability] = []
            for vuln_id in ids:
                if details:
                    vulnerabilities.append(self._to_vulnerability(vuln_id, package))
                else:
                    vulnerabilities.append(Vulnerability(id=vuln_id))
            if details:
                vulnerabilities = merge_vulnerabilities(vulnerabilities)
            vulnerabilities.sort(
                key=lambda vuln: (-severity_rank(vuln.severity), vuln.id)
            )
            reports.append(PackageReport(package, vulnerabilities))
        return reports

    def _to_vulnerability(self, vuln_id: str, package: Package) -> Vulnerability:
        raw = self.vuln_details(vuln_id)
        summary = raw.get("summary") or raw.get("details", "").split("\n", 1)[0][:200]
        return Vulnerability(
            id=raw.get("id", vuln_id),
            aliases=tuple(raw.get("aliases", [])),
            summary=summary,
            severity=extract_severity(raw),
            fixed=fixed_version(raw, package),
        )
