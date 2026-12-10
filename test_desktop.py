import unittest
from unittest.mock import patch

from nexttransit_desktop import configured_saas_url, validate_saas_url


class DesktopClientTests(unittest.TestCase):
    def test_saas_url_requires_https_origin(self):
        self.assertEqual(validate_saas_url("https://erp.example.test"), "https://erp.example.test/")
        for value in (
            "http://erp.example.test",
            "https://user@erp.example.test",
            "https://erp.example.test/path",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_saas_url(value)

    def test_saas_url_can_be_configured_for_desktop_client(self):
        with patch.dict("os.environ", {"NEXTTRANSIT_SAAS_URL": "https://erp.example.test/"}):
            self.assertEqual(configured_saas_url(), "https://erp.example.test/")


if __name__ == "__main__":
    unittest.main()
