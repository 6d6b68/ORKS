"""Unit tests for the key format (run: python3 -m unittest discover -s poc)."""
import unittest

import orks


class Checksum(unittest.TestCase):
    def test_asf_reference_vector(self):
        self.assertEqual(orks.checksum("0" * 27), "2MvMGi")

    def test_orks_reference_vector(self):
        body = "orks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE"
        self.assertEqual(orks.checksum(body), "15KzgI")
        key = orks.parse(body + "_15KzgI")
        self.assertEqual((key.issuer, key.tag), ("api.example.com", None))


class Parse(unittest.TestCase):
    def setUp(self):
        self.key = orks.mint("api.example.com", tag="test")

    def test_mint_round_trip(self):
        k = orks.parse(self.key)
        self.assertEqual((k.issuer, k.tag, len(k.secret)), ("api.example.com", "test", 27))

    def test_secret_token_uri_is_stripped(self):
        self.assertEqual(orks.parse("Secret-Token:" + self.key).key, self.key)

    def test_rejects(self):
        body, check = self.key.rsplit("_", 1)
        flipped = "1" if check[-1] != "1" else "2"
        bad = {
            "partial key": self.key[:-8],
            "wrong checksum": f"{body}_{check[:-1]}{flipped}",
            "uppercase prefix": "ORKS" + self.key[4:],
            "uppercase issuer": self.key.replace("api.example.com", "API.example.com"),
            "trailing data": self.key + "x",
            "short secret": orks.mint("a.io", length=22)[:-8],
            "label starts with hyphen": self.key.replace("api.example", "-api.example"),
            "not a string": None,
        }
        for name, value in bad.items():
            with self.subTest(name), self.assertRaises(ValueError):
                orks.parse(value)

    def test_secret_length_bounds(self):
        for n in (22, 86):
            orks.parse(orks.mint("a.io", length=n))
        for n in (21, 87):
            with self.assertRaises(ValueError):
                orks.mint("a.io", length=n)


if __name__ == "__main__":
    unittest.main()
