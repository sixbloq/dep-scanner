# depscan

**English** | [Español](README.es.md)

[![Tests](https://github.com/sixbloq/dep-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/dep-scanner/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A dependency vulnerability scanner powered by the [OSV](https://osv.dev)
database. It reads your lockfiles, asks OSV about each exact version,
de-duplicates records that describe the same issue (GHSA/PYSEC/CVE aliases) and
reports severity, summary and the version that fixes it.

## Features

- **Inputs**: `requirements.txt` (exact pins), `package-lock.json` (v1/v2/v3),
  `Cargo.lock`, or `stdin` with an explicit ecosystem.
- **OSV API**: batched queries (`/v1/querybatch`) plus cached details
  (`/v1/vulns/{id}`).
- **De-duplication**: GHSA, PYSEC and CVE records for the same issue are merged,
  keeping the best severity, summary and fixed version.
- **Filters and reports**: `--min-severity`, readable output or `--json`.
- **Exit codes** ready for CI: `0` clean, `1` vulnerabilities, `2` error.
- **No dependencies**: only the Python standard library.

## Installation

Requires Python 3.10+ and internet access to reach the OSV API.

```bash
git clone https://github.com/sixbloq/dep-scanner.git
cd dep-scanner
python -m depscan --help
```

Optionally install the `depscan` command:

```bash
pip install -e .
```

## Usage

```bash
# A Python requirements file
python -m depscan requirements.txt

# Several lockfiles at once, with a JSON report
python -m depscan package-lock.json Cargo.lock --json report.json

# Only high or worse, from stdin
cat requirements.txt | python -m depscan - --ecosystem pypi --min-severity high
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `ARCHIVO...` | `requirements.txt`, `package-lock.json`, `Cargo.lock` or `-` | — |
| `--ecosystem` | `pypi`, `npm` or `crates` (needed for stdin) | — |
| `--json ARCHIVO` | Save the report as JSON | — |
| `--min-severity` | `unknown`, `low`, `medium`, `high` or `critical` | `unknown` |
| `--osv-url URL` | OSV API base URL | `https://api.osv.dev` |
| `--timeout SEGUNDOS` | HTTP timeout | `20` |
| `--no-details` | Skip per-vulnerability details (faster) | — |

### Sample output

```
Dependencias a comprobar: 3

Resultados:

  pyyaml 5.3.1 (PyPI)  [requirements.txt]
    [CRÍTICO ] GHSA-8q59-q68h-6hv4 (CVE-2020-14343, PYSEC-2021-142) | fixed: 5.4
               Improper Input Validation in PyYAML

  requests 2.19.0 (PyPI)  [requirements.txt]
    [ALTO    ] GHSA-x84v-xcm2-53pg (CVE-2018-18074, PYSEC-2018-28) | fixed: 2.20.0
               Insufficiently Protected Credentials in Requests

Resumen: 2 paquete(s) afectado(s), 6 vulnerabilidad(es) (6 mostrada(s)).
```

## Supported files

| File | Ecosystem | Notes |
| --- | --- | --- |
| `requirements.txt` | PyPI | Only exact `==` pins; ranges are skipped with a warning |
| `package-lock.json` | npm | Lockfile v1, v2 and v3 |
| `Cargo.lock` | crates.io | All `[[package]]` entries |

## How it works

1. Parse the lockfiles into `(name, version, ecosystem)` tuples.
2. Send them to `/v1/querybatch` (500 per request).
3. Fetch details of each unique vulnerability and cache them.
4. Merge records that share an ID/alias and compute the severity.
5. Print the report and exit with `1` if anything was found.

## Limitations

- Only exact versions can be checked: manifests with ranges need a lockfile.
- Severity comes from the OSV record (`database_specific.severity`); some
  records do not publish it and show as `?`.
- The fixed version is the first one found in the affected ranges: check the
  advisory if several branches exist.
- OSV coverage depends on each ecosystem's advisory sources.
- No authentication, rate-limit handling or offline database.

## Legal notice

Scan only dependencies of projects you own or have permission to analyze.
Queries go to the public OSV API: package names and versions are sent there.

## Development

```bash
python -m unittest discover -s tests -v
```

Project layout:

```
dep-scanner/
├── depscan/
│   ├── models.py    # Package, Vulnerability, PackageReport
│   ├── parsers.py   # requirements.txt, package-lock.json, Cargo.lock
│   ├── osv.py       # OSV client, severity, fixed version, de-duplication
│   └── cli.py       # arguments, report and JSON
├── tests/
│   ├── test_parsers.py
│   ├── test_osv.py
│   └── test_cli.py  # fake OSV server, end-to-end
├── pyproject.toml
└── README.md
```

## License

MIT. See [LICENSE](LICENSE).
