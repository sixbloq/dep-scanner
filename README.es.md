# depscan

**Español** | [English](README.md)

[![Tests](https://github.com/sixbloq/dep-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/dep-scanner/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencias-ninguna-brightgreen)
[![License: MIT](https://img.shields.io/badge/licencia-MIT-yellow.svg)](LICENSE)

Escáner de dependencias vulnerables usando la base de datos
[OSV](https://osv.dev). Lee tus lockfiles, pregunta a OSV por cada versión
exacta, deduplica los registros que describen el mismo problema (alias
GHSA/PYSEC/CVE) e informa de gravedad, resumen y versión que lo corrige.

## Características

- **Entradas**: `requirements.txt` (pines exactos), `package-lock.json`
  (v1/v2/v3), `Cargo.lock` o `stdin` con ecosistema explícito.
- **API OSV**: consultas por lotes (`/v1/querybatch`) y detalles con caché
  (`/v1/vulns/{id}`).
- **Deduplicación**: los registros GHSA, PYSEC y CVE del mismo problema se
  fusionan conservando la mejor gravedad, resumen y versión corregida.
- **Filtros e informes**: `--min-severity`, salida legible o `--json`.
- **Códigos de salida** para CI: `0` limpio, `1` vulnerabilidades, `2` error.
- **Sin dependencias**: solo la biblioteca estándar de Python.

## Instalación

Requiere Python 3.10+ y conexión a internet para la API de OSV.

```bash
git clone https://github.com/sixbloq/dep-scanner.git
cd dep-scanner
python -m depscan --help
```

Opcionalmente instala el comando `depscan`:

```bash
pip install -e .
```

## Uso

```bash
# Un requirements.txt
python -m depscan requirements.txt

# Varios lockfiles a la vez, con informe JSON
python -m depscan package-lock.json Cargo.lock --json report.json

# Solo gravedad alta o peor, desde stdin
cat requirements.txt | python -m depscan - --ecosystem pypi --min-severity high
```

### Opciones

| Opción | Descripción | Por defecto |
| --- | --- | --- |
| `ARCHIVO...` | `requirements.txt`, `package-lock.json`, `Cargo.lock` o `-` | — |
| `--ecosystem` | `pypi`, `npm` o `crates` (necesario con stdin) | — |
| `--json ARCHIVO` | Guardar el informe en JSON | — |
| `--min-severity` | `unknown`, `low`, `medium`, `high` o `critical` | `unknown` |
| `--osv-url URL` | URL base de la API OSV | `https://api.osv.dev` |
| `--timeout SEGUNDOS` | Timeout HTTP | `20` |
| `--no-details` | Omitir detalles por vulnerabilidad (más rápido) | — |

### Ejemplo de salida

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

## Archivos soportados

| Archivo | Ecosistema | Notas |
| --- | --- | --- |
| `requirements.txt` | PyPI | Solo pines exactos `==`; los rangos se omiten con aviso |
| `package-lock.json` | npm | Lockfile v1, v2 y v3 |
| `Cargo.lock` | crates.io | Todas las entradas `[[package]]` |

## Cómo funciona

1. Parsea los lockfiles a tuplas `(nombre, versión, ecosistema)`.
2. Las envía a `/v1/querybatch` (500 por petición).
3. Descarga los detalles de cada vulnerabilidad única y los cachea.
4. Fusiona registros que comparten ID/alias y calcula la gravedad.
5. Imprime el informe y sale con `1` si encontró algo.

## Limitaciones

- Solo se comprueban versiones exactas: los manifiestos con rangos necesitan
  un lockfile.
- La gravedad viene del registro OSV (`database_specific.severity`); algunos
  registros no la publican y se muestran como `?`.
- La versión corregida es la primera de los rangos afectados: revisa el aviso
  si hay varias ramas.
- La cobertura de OSV depende de las fuentes de avisos de cada ecosistema.
- Sin autenticación, manejo de rate limits ni base de datos offline.

## Aviso legal

Escanea solo dependencias de proyectos que te pertenezcan o que puedas
analizar. Las consultas van a la API pública de OSV: allí se envían nombres y
versiones de paquetes.

## Desarrollo

```bash
python -m unittest discover -s tests -v
```

Estructura del proyecto:

```
dep-scanner/
├── depscan/
│   ├── models.py    # Package, Vulnerability, PackageReport
│   ├── parsers.py   # requirements.txt, package-lock.json, Cargo.lock
│   ├── osv.py       # cliente OSV, gravedad, versión corregida, deduplicación
│   └── cli.py       # argumentos, informe y JSON
├── tests/
│   ├── test_parsers.py
│   ├── test_osv.py
│   └── test_cli.py  # servidor OSV falso, end-to-end
├── pyproject.toml
└── README.md
```

## Licencia

MIT. Ver [LICENSE](LICENSE).
