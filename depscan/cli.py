"""Command-line interface for depscan."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from .models import PackageReport
from .osv import DEFAULT_BASE_URL, OsvClient, OsvError, severity_rank
from .parsers import parse_path, parse_text

_ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "crates": "crates.io"}
_SEVERITY_LABELS = {
    "unknown": "?",
    "low": "BAJO",
    "medium": "MEDIO",
    "moderate": "MEDIO",
    "high": "ALTO",
    "critical": "CRÍTICO",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="depscan",
        description=(
            "Escáner de dependencias vulnerables usando la API de OSV. "
            "Soporta requirements.txt, package-lock.json y Cargo.lock."
        ),
        epilog=(
            "Ejemplos:\n"
            "  python -m depscan requirements.txt Cargo.lock\n"
            "  python -m depscan package-lock.json --json informe.json\n"
            "  cat requirements.txt | python -m depscan - --ecosystem pypi\n\n"
            "Consulta solo dependencias de proyectos que te pertenezcan."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "files",
        nargs="+",
        metavar="ARCHIVO",
        help="requirements.txt, package-lock.json, Cargo.lock, o '-' para stdin",
    )
    parser.add_argument(
        "--ecosystem",
        choices=sorted(_ECOSYSTEMS),
        help="ecosistema al leer de stdin (pypi, npm, crates)",
    )
    parser.add_argument(
        "--json",
        metavar="ARCHIVO",
        help="guardar el informe en JSON",
    )
    parser.add_argument(
        "--min-severity",
        choices=["unknown", "low", "medium", "high", "critical"],
        default="unknown",
        help="gravedad mínima mostrada (por defecto: unknown)",
    )
    parser.add_argument(
        "--osv-url",
        default=DEFAULT_BASE_URL,
        metavar="URL",
        help=f"URL base de la API OSV (por defecto {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=20.0,
        help="timeout HTTP en segundos (por defecto 20)",
    )
    parser.add_argument(
        "--no-details",
        action="store_true",
        help="no consultar resumen/gravedad de cada vulnerabilidad (más rápido)",
    )
    return parser


def _label(severity: str) -> str:
    return _SEVERITY_LABELS.get(severity.lower(), "?")


def print_report(reports: list[PackageReport], min_severity: str) -> None:
    threshold = severity_rank(min_severity)
    print()
    print("Resultados:")
    shown = 0
    for report in reports:
        visible = [
            vuln
            for vuln in report.vulnerabilities
            if severity_rank(vuln.severity) >= threshold
        ]
        if not visible:
            continue
        shown += len(visible)
        package = report.package
        print(f"\n  {package.name} {package.version} ({package.ecosystem})  [{package.source}]")
        for vuln in visible:
            aliases = f" ({', '.join(vuln.aliases)})" if vuln.aliases else ""
            fixed = f" | fixed: {vuln.fixed}" if vuln.fixed else ""
            print(f"    [{_label(vuln.severity):<8}] {vuln.id}{aliases}{fixed}")
            if vuln.summary:
                print(f"               {vuln.summary}")

    total = sum(len(report.vulnerabilities) for report in reports)
    affected = sum(1 for report in reports if report.vulnerabilities)
    print()
    if total == 0:
        print(f"Resumen: {len(reports)} dependencia(s) comprobada(s), sin vulnerabilidades.")
    else:
        print(
            f"Resumen: {affected} paquete(s) afectado(s), {total} vulnerabilidad(es) "
            f"({shown} mostrada(s))."
        )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout debe ser mayor que 0")

    packages = []
    for filename in args.files:
        try:
            if filename == "-":
                if not args.ecosystem:
                    parser.error("--ecosystem es obligatorio al leer de stdin")
                result = parse_text(
                    sys.stdin.read(), _ECOSYSTEMS[args.ecosystem], "<stdin>"
                )
            else:
                result = parse_path(Path(filename))
        except (OSError, ValueError, json.JSONDecodeError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        for skipped in result.skipped:
            print(f"aviso: omitido {skipped}", file=sys.stderr)
        packages.extend(result.packages)

    unique = list({package.key: package for package in packages}.values())
    if not unique:
        print("No se encontraron dependencias con versión exacta.")
        return 0
    print(f"Dependencias a comprobar: {len(unique)}")

    try:
        reports = OsvClient(args.osv_url, args.timeout).scan(
            unique, details=not args.no_details
        )
    except OsvError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    print_report(reports, args.min_severity)

    if args.json:
        payload = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "osv_url": args.osv_url,
            "dependencies": len(unique),
            "summary": {
                "affected_packages": sum(1 for report in reports if report.vulnerabilities),
                "vulnerabilities": sum(len(report.vulnerabilities) for report in reports),
            },
            "results": [report.as_dict() for report in reports],
        }
        Path(args.json).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"Informe guardado en {args.json}")

    total = sum(len(report.vulnerabilities) for report in reports)
    return 1 if total else 0
