import unittest

from scripts.build import domain_valid, parse_rule, read_whitelist, whitelist_matches


class RuleTests(unittest.TestCase):
    def test_valid_hosts(self):
        for host in ("ads.example.com", "xn--bcher-kva.example"):
            with self.subTest(host=host):
                self.assertTrue(domain_valid(host))

    def test_invalid_hosts(self):
        for host in ("localhost", "127.0.0.1", "*.example.com", "-bad.example", "bad-.example", "a..example", "example.com/path", "münich.example"):
            with self.subTest(host=host):
                self.assertFalse(domain_valid(host))

    def test_rule_normalization_and_rejection(self):
        self.assertEqual(parse_rule("DOMAIN,ADS.Example.com,REJECT"), "DOMAIN,ads.example.com,REJECT")
        for item in ("DOMAIN,example.com,DIRECT", "DOMAIN,example.com", "DOMAIN,example.com,REJECT,extra", "||example.com^", "@@||example.com^", "example.com##.ad"):
            with self.subTest(item=item):
                self.assertIsNone(parse_rule(item))

    def test_suffix_match_has_label_boundary(self):
        self.assertTrue(whitelist_matches("login.example.com", [("SUFFIX", "example.com")]))
        self.assertFalse(whitelist_matches("notexample.com", [("SUFFIX", "example.com")]))

    def test_exact_whitelist_does_not_expand_to_subdomains(self):
        entry = [("EXACT", "accounts.example.com")]
        self.assertTrue(whitelist_matches("accounts.example.com", entry))
        self.assertFalse(whitelist_matches("login.accounts.example.com", entry))

    def test_repository_preserves_thirty_five_protected_domains(self):
        entries = read_whitelist()
        self.assertEqual(len(entries), 35)
        self.assertTrue(all(mode in {"EXACT", "SUFFIX"} for mode, _ in entries))


if __name__ == "__main__":
    unittest.main()
