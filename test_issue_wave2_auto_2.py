import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent


class TestPawnIOScriptEdgeCases(unittest.TestCase):
    def test_install_lhm_version_format_and_host_guards(self):
        src = (ROOT / "install.ps1").read_text(encoding="utf-8")
        self.assertIn(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$", src)
        self.assertIn("$uri.Host.ToLowerInvariant()", src)
        self.assertIn("$AllowedHosts -notcontains $hostLower", src)

    def test_rollback_installed_files_dll_filename_pattern(self):
        src = (ROOT / "rollback.ps1").read_text(encoding="utf-8")
        self.assertIn(r"^[A-Za-z0-9._-]+\.dll$", src)
        self.assertIn("Skipping unsafe entry in installed-files.txt", src)

    def test_verify_markdown_escaping_and_reparse_guards(self):
        src = (ROOT / "verify.ps1").read_text(encoding="utf-8")
        self.assertIn("function ConvertTo-SafeMarkdown(", src)
        self.assertIn(r"([`*_[\x5d<>|])", src.replace("\\]", "\\x5d"))
        self.assertIn("parent directory cannot be a symbolic link or reparse point", src)


if __name__ == "__main__":
    unittest.main()
