"""Dependency vulnerability scanner powered by OSV."""

from .models import Package, PackageReport, Vulnerability
from .osv import OsvClient, OsvError
from .parsers import parse_path, parse_text

__version__ = "0.1.0"
__all__ = [
    "OsvClient",
    "OsvError",
    "Package",
    "PackageReport",
    "Vulnerability",
    "parse_path",
    "parse_text",
    "__version__",
]
