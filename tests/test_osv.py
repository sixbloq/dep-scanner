import unittest

from depscan.models import Package
from depscan.osv import extract_severity, fixed_version, severity_rank

RAW = {
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "flask"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.12.3"}]}
            ],
        }
    ],
}


class OsvHelpersTests(unittest.TestCase):
    def test_extract_severity(self):
        self.assertEqual(extract_severity(RAW), "high")

    def test_extract_severity_from_ecosystem_specific(self):
        self.assertEqual(
            extract_severity({"ecosystem_specific": {"severity": "Moderate"}}), "moderate"
        )

    def test_extract_severity_unknown(self):
        self.assertEqual(extract_severity({}), "unknown")

    def test_fixed_version(self):
        package = Package("flask", "0.12.2", "PyPI", "requirements.txt")
        self.assertEqual(fixed_version(RAW, package), "0.12.3")

    def test_fixed_version_for_other_package(self):
        package = Package("django", "1.0", "PyPI", "requirements.txt")
        self.assertIsNone(fixed_version(RAW, package))

    def test_severity_rank(self):
        self.assertGreater(severity_rank("high"), severity_rank("medium"))
        self.assertEqual(severity_rank("moderate"), severity_rank("medium"))
        self.assertEqual(severity_rank("desconocido"), 0)


class MergeTests(unittest.TestCase):
    def test_duplicates_sharing_a_cve_are_merged(self):
        from depscan.models import Vulnerability
        from depscan.osv import merge_vulnerabilities

        ghsa = Vulnerability(
            id="GHSA-aaaa",
            aliases=("CVE-2026-0001",),
            summary="Resumen bueno",
            severity="high",
            fixed="1.2.3",
        )
        pysec = Vulnerability(
            id="PYSEC-2026-1",
            aliases=("CVE-2026-0001",),
            summary="Otro resumen",
            severity="unknown",
            fixed="deadbeef" * 5,
        )
        merged = merge_vulnerabilities([pysec, ghsa])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].id, "GHSA-aaaa")
        self.assertEqual(merged[0].severity, "high")
        self.assertEqual(merged[0].fixed, "1.2.3")
        self.assertIn("PYSEC-2026-1", merged[0].aliases)

    def test_unrelated_vulnerabilities_stay_separate(self):
        from depscan.models import Vulnerability
        from depscan.osv import merge_vulnerabilities

        merged = merge_vulnerabilities(
            [
                Vulnerability(id="GHSA-one", aliases=("CVE-1",)),
                Vulnerability(id="GHSA-two", aliases=("CVE-2",)),
            ]
        )
        self.assertEqual(len(merged), 2)


if __name__ == "__main__":
    unittest.main()
