import unittest

from scripts.validate import validate_text


GOOD = "#!name=Hai AdBlock Ultimate\n#!desc=Ads and tracking blocker; domain rules only\n#!author=Hai\n#!version=3.1.0\n\n[Rule]\nDOMAIN,ads.example.com,REJECT\n"
AGGRESSIVE = GOOD.replace("Hai AdBlock Ultimate", "Hai AdBlock Ultimate (Aggressive)")


class ValidateTests(unittest.TestCase):
    def test_standard_and_aggressive_metadata(self):
        self.assertEqual(validate_text(GOOD, profile="standard", whitelist=[]), [])
        self.assertEqual(validate_text(AGGRESSIVE, profile="aggressive", whitelist=[]), [])

    def test_empty_and_missing_section_or_metadata(self):
        self.assertTrue(validate_text(""))
        self.assertTrue(any("metadata" in e for e in validate_text("[Rule]\n")))
        self.assertTrue(any("section" in e for e in validate_text(GOOD.replace("[Rule]", "[General]"))))

    def test_duplicate_and_bad_action(self):
        errors = validate_text(GOOD + "DOMAIN,ads.example.com,REJECT\nDOMAIN,x.example,DIRECT\n", whitelist=[])
        self.assertTrue(any("duplicate" in e for e in errors))
        self.assertTrue(any("malformed" in e for e in errors))

    def test_exact_and_suffix_whitelist_conflicts(self):
        exact = [("EXACT", "login.example.com")]
        suffix = [("SUFFIX", "example.com")]
        self.assertTrue(any("protected" in e for e in validate_text(GOOD.replace("ads.example.com", "login.example.com"), whitelist=exact)))
        self.assertTrue(any("protected" in e for e in validate_text(GOOD, whitelist=suffix)))
        self.assertEqual(validate_text(GOOD.replace("ads.example.com", "other.example.com"), whitelist=exact), [])

    def test_invalid_hostname_and_unsupported_syntax(self):
        text = GOOD + "DOMAIN,127.0.0.1,REJECT\n||tracker.example^\n"
        errors = validate_text(text, whitelist=[])
        self.assertTrue(any("invalid hostname" in e for e in errors))
        self.assertTrue(any("unsupported" in e for e in errors))

    def test_module_size_bound(self):
        text = GOOD + "#" + "x" * 8_000_001
        self.assertTrue(any("8 MB" in e for e in validate_text(text, whitelist=[])))

    def test_rule_set_reference_and_generated_entries(self):
        module = GOOD + "RULE-SET,https://raw.githubusercontent.com/haidnph/Shadowrocket-AdBlock/main/generated/standard.list,REJECT\n"
        valid = "DOMAIN,ads.example.net\nDOMAIN-SUFFIX,tracker.example.net\n"
        self.assertEqual(validate_text(module, rule_set_text=valid, whitelist=[]), [])

    def test_rule_set_rejects_wrong_profile_unsupported_and_protected_entries(self):
        module = GOOD + "RULE-SET,https://raw.githubusercontent.com/haidnph/Shadowrocket-AdBlock/main/generated/aggressive.list,REJECT\n"
        errors = validate_text(module, rule_set_text="DOMAIN,login.facebook.com\nURL-REGEX,/ads\n", whitelist=[("SUFFIX", "facebook.com")])
        self.assertTrue(any("wrong profile" in e for e in errors))
        self.assertTrue(any("protected hostname" in e for e in errors))
        self.assertTrue(any("unsupported" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
