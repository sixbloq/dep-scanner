"""Lockfile and manifest parsers."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .models import Package

# Exact pins only: ranges cannot be checked reliably against OSV.
_REQUIREMENT_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*"
    r"(?P<version>[A-Za-z0-9][A-Za-z0-9._+-]*)"
)
_CARGO_BLOCK_RE = re.compile(r"\[\[package\]\]\s*(.*?)(?=\[\[package\]\]|\Z)", re.S)
_CARGO_NAME_RE = re.compile(r'^name\s*=\s*"([^"]+)"', re.M)
_CARGO_VERSION_RE = re.compile(r'^version\s*=\s*"([^"]+)"', re.M)


@dataclass
class ParseResult:
    packages: list[Package] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    source: str = ""


def parse_path(path: Path) -> ParseResult:
    text = path.read_text(encoding="utf-8", errors="replace")
    name = path.name.lower()
    if name == "package-lock.json":
        return parse_package_lock(text, str(path))
    if name == "cargo.lock":
        return parse_cargo_lock(text, str(path))
    if name.endswith(".txt") or name == "requirements.txt":
        return parse_requirements(text, str(path))
    raise ValueError(
        f"formato no soportado: {path} (usa requirements.txt, package-lock.json o Cargo.lock)"
    )


def parse_requirements(text: str, source: str) -> ParseResult:
    result = ParseResult(source=source)
    for line_number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            result.skipped.append(f"{source}:{line_number}: {line}")
            continue
        match = _REQUIREMENT_RE.match(line)
        if not match:
            result.skipped.append(f"{source}:{line_number}: {line}")
            continue
        result.packages.append(
            Package(
                name=match.group("name"),
                version=match.group("version"),
                ecosystem="PyPI",
                source=source,
            )
        )
    return result


def _add_npm(
    result: ParseResult, seen: set[tuple[str, str]], name: str, version: str, source: str
) -> None:
    key = (name.lower(), version)
    if key in seen:
        return
    seen.add(key)
    result.packages.append(Package(name=name, version=version, ecosystem="npm", source=source))


def parse_package_lock(text: str, source: str) -> ParseResult:
    result = ParseResult(source=source)
    data = json.loads(text)
    seen: set[tuple[str, str]] = set()

    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfile v2/v3
        for path, info in packages.items():
            if not path or not isinstance(info, dict):
                continue
            version = info.get("version")
            if not version:
                continue
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            _add_npm(result, seen, name, version, source)
    else:  # lockfile v1
        def walk(dependencies: dict | None) -> None:
            for name, info in (dependencies or {}).items():
                if not isinstance(info, dict):
                    continue
                version = info.get("version")
                if version:
                    _add_npm(result, seen, name, version, source)
                walk(info.get("dependencies"))

        walk(data.get("dependencies"))
    return result


def parse_cargo_lock(text: str, source: str) -> ParseResult:
    result = ParseResult(source=source)
    for block in _CARGO_BLOCK_RE.findall(text):
        name = _CARGO_NAME_RE.search(block)
        version = _CARGO_VERSION_RE.search(block)
        if name and version:
            result.packages.append(
                Package(
                    name=name.group(1),
                    version=version.group(1),
                    ecosystem="crates.io",
                    source=source,
                )
            )
    return result


def parse_text(text: str, ecosystem: str, source: str = "<stdin>") -> ParseResult:
    """Parse stdin content given an OSV ecosystem name."""
    if ecosystem == "PyPI":
        return parse_requirements(text, source)
    if ecosystem == "npm":
        return parse_package_lock(text, source)
    if ecosystem == "crates.io":
        return parse_cargo_lock(text, source)
    raise ValueError(f"ecosistema no soportado: {ecosystem}")
