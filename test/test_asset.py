import unittest

from scan import asset


class TestAssetFunction(unittest.TestCase):
    def test_dict_with_asset_identifier(self):
        self.assertEqual(asset({"asset_identifier": "example.com"}), "example.com")

    def test_dict_with_target(self):
        self.assertEqual(asset({"target": "https://example.org"}), "https://example.org")

    def test_plain_string(self):
        self.assertEqual(asset("plain-string"), "plain-string")

    def test_none_input(self):
        self.assertEqual(asset(None), "")

    def test_empty_dict(self):
        self.assertEqual(asset({}), "")


if __name__ == "__main__":
    unittest.main()