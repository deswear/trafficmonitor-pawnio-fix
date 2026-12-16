import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent


class TestPowerShellScriptStaticGuards(unittest.TestCase):
    def test_install_ps1_static_guards(self):
        src = (ROOT / "install.ps1").read_text(encoding="utf-8")
        self.assertIn("function Test-SafePath(", src)
        self.assertIn("function Test-SafeHttpsUrl(", src)
        self.assertIn("function Get-FileSha256Hex(", src)
        self.assertIn("Remove-Item -LiteralPath $work", src)
        self.assertIn("Invalid LhmVersion format:", src)

    def test_rollback_ps1_path_containment_and_dll_filters(self):
        src = (ROOT / "rollback.ps1").read_text(encoding="utf-8")
        self.assertIn("function Test-SafePath(", src)
        self.assertIn("Skipping unsafe entry in installed-files.txt", src)
        self.assertIn("Skipping out-of-directory entry in installed-files.txt", src)
        self.assertIn("installed-files.txt", src)

    def test_verify_ps1_device_path_and_reparse_guards(self):
        src = (ROOT / "verify.ps1").read_text(encoding="utf-8")
        self.assertIn("Windows device paths are not allowed", src)
        self.assertIn("[IO.FileAttributes]::ReparsePoint", src)
        self.assertIn("ConvertTo-SafeHtml", src)
        self.assertIn("ConvertTo-SafeMarkdown", src)


if __name__ == "__main__":
    unittest.main()
