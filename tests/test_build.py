import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.build import build, collect_sources, fetch_source, parse_rule, rule_overlaps_whitelist
from scripts.sources import parse_adblock, parse_hosts

RULE_FILES = ("game_ads.txt", "facebook.txt", "tiktok.txt", "social_ads.txt", "web_ads.txt", "tracking.txt", "mobile_ads.txt")


def make_repo(root: Path, source_list: list[dict] | None = None) -> None:
    (root / "rules").mkdir(parents=True, exist_ok=True)
    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "rules" / "whitelist.txt").write_text("SUFFIX,safe.example\nEXACT,accounts.auth.test\n", encoding="utf-8")
    for name in RULE_FILES:
        (root / "rules" / name).write_text("", encoding="utf-8")
    source_list = source_list or []
    ids = [item["id"] for item in source_list]
    config = {"profiles": {"standard": {"sources": ids}, "aggressive": {"sources": ids}}, "sources": source_list}
    (root / "config" / "sources.json").write_text(json.dumps(config), encoding="utf-8")


class BuildTests(unittest.TestCase):
    def test_local_rule_normalization(self):
        self.assertEqual(parse_rule("DOMAIN,ADS.Example.com,REJECT"), "DOMAIN,ads.example.com,REJECT")
        self.assertIsNone(parse_rule("DOMAIN,example.com,DIRECT"))
        self.assertIsNone(parse_rule("DOMAIN,example.com/path,REJECT"))

    def test_hosts_format_fixture(self):
        parsed = parse_hosts("# header\n0.0.0.0 ads.example.com metrics.example.com\n127.0.0.1 localhost\n")
        self.assertEqual(parsed.lines, 3)
        self.assertEqual(parsed.accepted, 2)
        self.assertEqual(parsed.unsupported, 1)
        self.assertEqual(parsed.rules, ["DOMAIN,ads.example.com,REJECT", "DOMAIN,metrics.example.com,REJECT"])

    def test_real_source_format_fixtures(self):
        fixtures = Path(__file__).parent / "fixtures"
        adaway = parse_hosts((fixtures / "adaway_hosts.txt").read_text(encoding="utf-8"))
        hostsvn = parse_hosts((fixtures / "hostsvn_hosts.txt").read_text(encoding="utf-8"))
        self.assertEqual(adaway.accepted, 2)
        self.assertIn("DOMAIN,apps.admob.com,REJECT", adaway.rules)
        self.assertEqual(hostsvn.accepted, 3)
        self.assertIn("DOMAIN,metrics.example-vn.test,REJECT", hostsvn.rules)

    def test_hosts_duplicates_invalid_rows_and_unsupported_ip(self):
        parsed = parse_hosts("0.0.0.0 ads.example.com\n0.0.0.0 ads.example.com\n192.0.2.1 test.example\nmalformed\n")
        self.assertEqual((parsed.accepted, parsed.duplicates, parsed.unsupported, parsed.invalid), (1, 1, 1, 1))

    def test_adblock_domain_only_semantics_and_exceptions(self):
        body = "! comment\n||example.com^\n@@||allow.example^\n||example.com^\n||ads.example/path^\nexample.com##.ad\n"
        parsed = parse_adblock(body)
        self.assertEqual(parsed.rules, ["DOMAIN-SUFFIX,example.com,REJECT"])
        self.assertEqual((parsed.exceptions, parsed.duplicates, parsed.unsupported), (1, 1, 3))

    def test_typed_whitelist_exact_and_suffix(self):
        whitelist = [("EXACT", "accounts.auth.test"), ("SUFFIX", "safe.example")]
        self.assertTrue(rule_overlaps_whitelist("DOMAIN,accounts.auth.test,REJECT", whitelist))
        self.assertFalse(rule_overlaps_whitelist("DOMAIN,login.accounts.auth.test,REJECT", whitelist))
        self.assertTrue(rule_overlaps_whitelist("DOMAIN,login.safe.example,REJECT", whitelist))
        self.assertTrue(rule_overlaps_whitelist("DOMAIN-SUFFIX,auth.test,REJECT", whitelist))

    @patch("scripts.build.urllib.request.urlopen")
    def test_fetch_timeout(self, mocked):
        mocked.side_effect = TimeoutError("timeout")
        with self.assertRaises(RuntimeError):
            fetch_source("https://example.invalid/list", retries=0)

    @patch("scripts.build.urllib.request.urlopen")
    def test_fetch_http_failure(self, mocked):
        import urllib.error
        mocked.side_effect = urllib.error.HTTPError("https://example.invalid/list", 503, "down", {}, None)
        with self.assertRaises(RuntimeError):
            fetch_source("https://example.invalid/list", retries=0)

    def test_offline_build_is_deterministic_and_dry_run_does_not_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_repo(root)
            with patch("scripts.build.ROOT", root):
                first = build(dry_run=True)
                second = build(dry_run=True)
            self.assertEqual(first, second)
            self.assertFalse((root / "Hai-AdBlock.sgmodule").exists())
            self.assertFalse((root / "Hai-AdBlock-Aggressive.sgmodule").exists())

    def test_update_download_parses_and_builds_both_profiles(self):
        source = {"id": "sample", "name": "fixture", "url": "https://fixture.invalid/hosts", "format": "hosts", "profiles": ["standard", "aggressive"], "group": "mobile_ads", "enabled": True, "min_rules": 1, "max_change_ratio": 0.5, "max_bytes": 1000}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_repo(root, [source])
            with patch("scripts.build.ROOT", root), patch("scripts.build.fetch_source", return_value="0.0.0.0 ad.one.test ad.two.test\n"):
                result = build(update=True)
            self.assertEqual(result["profiles"]["standard"]["output"], 2)
            self.assertEqual(result["profiles"]["aggressive"]["output"], 2)
            self.assertEqual(result["sources"][0]["parsed"], 2)
            self.assertTrue((root / ".cache" / "sources" / "sample.txt").exists())
            self.assertIn("#!version=3.1.0", (root / "Hai-AdBlock.sgmodule").read_text(encoding="utf-8"))

    def test_failed_update_without_cache_preserves_both_modules(self):
        source = {"id": "sample", "name": "fixture", "url": "https://fixture.invalid/hosts", "format": "hosts", "profiles": ["standard", "aggressive"], "group": "mobile_ads", "enabled": True, "min_rules": 1, "max_bytes": 1000}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_repo(root, [source])
            (root / "Hai-AdBlock.sgmodule").write_text("old standard\n", encoding="utf-8")
            (root / "Hai-AdBlock-Aggressive.sgmodule").write_text("old aggressive\n", encoding="utf-8")
            with patch("scripts.build.ROOT", root), patch("scripts.build.fetch_source", side_effect=RuntimeError("upstream down")):
                with self.assertRaises(RuntimeError):
                    build(update=True)
            self.assertEqual((root / "Hai-AdBlock.sgmodule").read_text(encoding="utf-8"), "old standard\n")
            self.assertEqual((root / "Hai-AdBlock-Aggressive.sgmodule").read_text(encoding="utf-8"), "old aggressive\n")

    def test_last_good_cache_fallback_is_reported(self):
        source = {"id": "sample", "name": "fixture", "url": "https://fixture.invalid/hosts", "format": "hosts", "profiles": ["standard"], "group": "mobile_ads", "enabled": True, "min_rules": 1, "max_bytes": 1000}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_repo(root, [source])
            cache = root / ".cache" / "sources"
            cache.mkdir(parents=True)
            (cache / "sample.txt").write_text("0.0.0.0 old.ad.test\n", encoding="utf-8")
            config = json.loads((root / "config" / "sources.json").read_text(encoding="utf-8"))
            with patch("scripts.build.ROOT", root), patch("scripts.build.fetch_source", side_effect=RuntimeError("offline")):
                loaded, reports, _ = collect_sources(config, ("standard",), update=True)
            self.assertIn("DOMAIN,old.ad.test,REJECT", loaded["sample"][0])
            self.assertIn("cache fallback", reports[0]["state"])


if __name__ == "__main__":
    unittest.main()
