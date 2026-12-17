import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent


class TestPawnIOAdditionalGuards(unittest.TestCase):
    def test_install_ps1_security_and_integrity_guards(self):
        src = (ROOT / "install.ps1").read_text(encoding="utf-8")
        self.assertIn("DtdProcessing]::Prohibit", src)
        self.assertIn("Zip-slip extraction path rejected", src)
        self.assertIn("packageHashAlgorithm", src)

    def test_verify_ps1_driver_and_device_guards(self):
        src = (ROOT / "verify.ps1").read_text(encoding="utf-8")
        self.assertIn("Win32_SystemDriver", src)
        self.assertIn("Windows device paths are not allowed", src)
        self.assertIn("[IO.FileAttributes]::ReparsePoint", src)

    def test_verify_ps1_safe_html_sanitization(self):
        src = (ROOT / "verify.ps1").read_text(encoding="utf-8")
        self.assertIn("ConvertTo-SafeHtml", src)
        self.assertIn("[System.Net.WebUtility]::HtmlEncode", src)
        self.assertIn("&#39;", src)
        self.assertIn("if ($null -eq $Value) { return '' }", src)


if __name__ == "__main__":
    unittest.main()
