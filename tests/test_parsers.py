import unittest

from depscan.parsers import (
    parse_cargo_lock,
    parse_package_lock,
    parse_requirements,
    parse_text,
)


class RequirementsTests(unittest.TestCase):
    def test_pinned_packages(self):
        result = parse_requirements(
            "flask==3.0.0\nrequests==2.31.0  # comentario\n", "requirements.txt"
        )
        self.assertEqual(
            [(p.name, p.version, p.ecosystem) for p in result.packages],
            [("flask", "3.0.0", "PyPI"), ("requests", "2.31.0", "PyPI")],
        )

    def test_ranges_and_options_are_skipped(self):
        result = parse_requirements("flask>=2.0\n-r other.txt\n\n", "requirements.txt")
        self.assertEqual(result.packages, [])
        self.assertEqual(len(result.skipped), 2)

    def test_comments_only(self):
        result = parse_requirements("# nada\n", "requirements.txt")
        self.assertEqual(result.packages, [])
        self.assertEqual(result.skipped, [])


class CargoLockTests(unittest.TestCase):
    TEXT = (
        'version = 4\n\n'
        '[[package]]\nname = "serde"\nversion = "1.0.229"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
        '[[package]]\nname = "anyhow"\nversion = "1.0.105"\n'
    )

    def test_packages(self):
        result = parse_cargo_lock(self.TEXT, "Cargo.lock")
        self.assertEqual(
            [(p.name, p.version, p.ecosystem) for p in result.packages],
            [("serde", "1.0.229", "crates.io"), ("anyhow", "1.0.105", "crates.io")],
        )


class PackageLockTests(unittest.TestCase):
    V2 = """
    {
      "name": "demo",
      "lockfileVersion": 3,
      "packages": {
        "": {"name": "demo", "version": "1.0.0"},
        "node_modules/express": {"version": "4.18.2"},
        "node_modules/express/node_modules/cookie": {"version": "0.5.0"}
      }
    }
    """

    V1 = """
    {
      "lockfileVersion": 1,
      "dependencies": {
        "express": {"version": "4.18.2", "dependencies": {"cookie": {"version": "0.5.0"}}}
      }
    }
    """

    def test_v2_v3(self):
        result = parse_package_lock(self.V2, "package-lock.json")
        pairs = {(p.name, p.version) for p in result.packages}
        self.assertIn(("express", "4.18.2"), pairs)
        self.assertIn(("cookie", "0.5.0"), pairs)
        self.assertNotIn(("demo", "1.0.0"), pairs)

    def test_v1(self):
        result = parse_package_lock(self.V1, "package-lock.json")
        pairs = {(p.name, p.version) for p in result.packages}
        self.assertEqual(pairs, {("express", "4.18.2"), ("cookie", "0.5.0")})

    def test_invalid_json_raises(self):
        with self.assertRaises(ValueError):
            parse_package_lock("{no json", "package-lock.json")


class TextInputTests(unittest.TestCase):
    def test_pypi_stdin(self):
        result = parse_text("flask==3.0.0\n", "PyPI")
        self.assertEqual(result.source, "<stdin>")
        self.assertEqual(result.packages[0].name, "flask")

    def test_unknown_ecosystem(self):
        with self.assertRaises(ValueError):
            parse_text("x", "rubygems")


if __name__ == "__main__":
    unittest.main()
