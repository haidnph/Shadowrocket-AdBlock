"""Build Standard and Aggressive Shadowrocket modules from reviewed rules."""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

try:
    from .sources import ParseReport, parse_adblock, parse_hosts, sources, valid_hostname
except ImportError:  # direct `python scripts/build.py` execution
    from sources import ParseReport, parse_adblock, parse_hosts, sources, valid_hostname

ROOT = Path(__file__).resolve().parents[1]
RULE_FILES = ("game_ads.txt", "facebook.txt", "tiktok.txt", "social_ads.txt", "web_ads.txt", "tracking.txt", "mobile_ads.txt")
PROFILES = ("standard", "aggressive")
MODULES = {"standard": "Hai-AdBlock.sgmodule", "aggressive": "Hai-AdBlock-Aggressive.sgmodule"}
MODULE_NAMES = {"standard": "Hai AdBlock Ultimate", "aggressive": "Hai AdBlock Ultimate (Aggressive)"}
DOMAIN_RE = re.compile(r"^(DOMAIN|DOMAIN-SUFFIX),([a-z0-9.-]+),REJECT$", re.IGNORECASE)
LOG = logging.getLogger("adblock.build")


def domain_valid(host: str) -> bool:
    """Compatibility wrapper for tests and local rule parsing."""
    return valid_hostname(host)


def read_lines(path: Path) -> list[str]:
    """Read UTF-8 rule lines while omitting blank and comment lines."""
    try:
        body = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    return [line.strip() for line in body.splitlines() if line.strip() and not line.lstrip().startswith(("#", "!"))]


def parse_rule(line: str) -> str | None:
    """Validate an already-reviewed Shadowrocket DOMAIN REJECT rule."""
    match = DOMAIN_RE.fullmatch(line.strip())
    if not match or not domain_valid(match.group(2)):
        return None
    return f"{match.group(1).upper()},{match.group(2).lower()},REJECT"


def read_whitelist(path: Path | None = None) -> list[tuple[str, str]]:
    """Read typed whitelist entries; legacy bare entries remain suffix entries."""
    entries: list[tuple[str, str]] = []
    for line in read_lines(path or ROOT / "rules" / "whitelist.txt"):
        fields = [part.strip() for part in line.split(",")]
        if len(fields) == 1:
            mode, host = "SUFFIX", fields[0]
        elif len(fields) == 2:
            mode, host = fields[0].upper(), fields[1]
        else:
            raise ValueError(f"invalid whitelist row: {line}")
        if mode not in {"EXACT", "SUFFIX"} or not domain_valid(host):
            raise ValueError(f"invalid whitelist entry: {line}")
        entries.append((mode, host.lower()))
    return entries


def whitelist_matches(host: str, whitelist: list[tuple[str, str]]) -> bool:
    """Match exact and suffix whitelist entries with DNS label boundaries."""
    return any(host == domain if mode == "EXACT" else host == domain or host.endswith("." + domain) for mode, domain in whitelist)


def rule_overlaps_whitelist(rule: str, whitelist: list[tuple[str, str]]) -> bool:
    """Return true if a block rule could reject any protected hostname."""
    match = DOMAIN_RE.fullmatch(rule)
    if not match:
        return False
    kind, host = match.group(1).upper(), match.group(2).lower()
    if kind == "DOMAIN":
        return whitelist_matches(host, whitelist)
    for mode, protected in whitelist:
        # A suffix block overlaps any protected hostname below it. A protected
        # suffix also overlaps any block root below that protected suffix.
        if host == protected or host.endswith("." + protected) or protected.endswith("." + host):
            return True
    return False


def fetch_source(url: str, timeout: float = 20.0, retries: int = 2, max_bytes: int = 2_000_000) -> str:
    """Fetch bounded UTF-8 text and reject HTTP/error pages or oversized feeds."""
    error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "Hai-AdBlock-Builder/3.1.0"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise urllib.error.HTTPError(url, response.status, "unexpected status", response.headers, None)
                content_type = response.headers.get("Content-Type", "").lower()
                if content_type and not ("text/" in content_type or "octet-stream" in content_type):
                    raise ValueError(f"unexpected content type: {content_type}")
                payload = response.read(max_bytes + 1)
                if len(payload) > max_bytes:
                    raise ValueError(f"source exceeds configured {max_bytes} byte limit")
                text = payload.decode("utf-8-sig")
                if not text.strip() or "<html" in text[:4096].lower() or "<!doctype html" in text[:4096].lower():
                    raise ValueError("source is empty or contains an HTML error page")
                return text
        except Exception as exc:  # network boundary
            error = exc
            if attempt < retries:
                time.sleep(0.25 * (attempt + 1))
    raise RuntimeError(f"failed to fetch {url}: {error}")


def parse_source(source: dict[str, Any], body: str) -> ParseReport:
    """Dispatch a source to a declared format parser."""
    fmt = source.get("format")
    if fmt == "hosts":
        return parse_hosts(body)
    if fmt == "adblock-domain-only":
        return parse_adblock(body)
    raise ValueError(f"unsupported source format: {fmt}")


def source_cache_path(source_id: str) -> Path:
    return ROOT / ".cache" / "sources" / f"{source_id}.txt"


def source_report(source: dict[str, Any], report: ParseReport, state: str) -> dict[str, Any]:
    return {
        "id": source["id"],
        "name": source["name"],
        "url": source["url"],
        "state": state,
        "lines": report.lines,
        "parsed": report.accepted,
        "duplicates_in_source": report.duplicates,
        "invalid": report.invalid,
        "unsupported": report.unsupported,
        "exceptions": report.exceptions,
    }


def validate_source_data(source: dict[str, Any], body: str, previous_body: str | None) -> ParseReport:
    """Reject abnormal feed responses before any module can be overwritten."""
    report = parse_source(source, body)
    min_rules = int(source.get("min_rules", 1))
    if report.accepted < min_rules:
        raise ValueError(f"only {report.accepted} parsed rules; minimum is {min_rules}")
    data_rows = report.accepted + report.invalid + report.unsupported
    if data_rows and report.invalid / data_rows > 0.05:
        raise ValueError(f"invalid row ratio is abnormal ({report.invalid}/{data_rows})")
    if report.exceptions:
        raise ValueError(f"source has {report.exceptions} exception rules that this format cannot preserve")
    if previous_body is not None:
        old_rules = set(parse_source(source, previous_body).rules)
        new_rules = set(report.rules)
        old = len(old_rules)
        ratio_limit = float(source.get("max_change_ratio", 0.5))
        if old and abs(report.accepted - old) / old > ratio_limit:
            raise ValueError(f"rule count changed abnormally from {old} to {report.accepted}")
        union = old_rules | new_rules
        changed_ratio = 1 - (len(old_rules & new_rules) / len(union)) if union else 0.0
        if union and changed_ratio > float(source.get("max_content_change_ratio", ratio_limit)):
            raise ValueError(f"source content changed abnormally ({changed_ratio:.1%} of domains)")
    return report


def collect_sources(config: dict[str, Any], profile_names: tuple[str, ...], *, update: bool) -> tuple[dict[str, tuple[list[str], str]], list[dict[str, Any]], dict[str, str]]:
    """Load profile-relevant feeds online or from the last known-good cache."""
    profiles = config["profiles"]
    sources_by_id = {item["id"]: item for item in sources(ROOT / "config" / "sources.json")}
    loaded: dict[str, tuple[list[str], str]] = {}
    reports: list[dict[str, Any]] = []
    pending_cache: dict[str, str] = {}
    for profile in profile_names:
        for source_id in profiles[profile]["sources"]:
            if source_id in loaded:
                continue
            item = sources_by_id[source_id]
            if not item.get("enabled", False):
                continue
            cache_path = source_cache_path(source_id)
            old_body = cache_path.read_text(encoding="utf-8") if cache_path.is_file() else None
            try:
                if old_body is not None and len(old_body.encode("utf-8")) > int(item.get("max_bytes", 2_000_000)):
                    raise ValueError("cached source exceeds configured size limit")
                if update:
                    body = fetch_source(item["url"], max_bytes=int(item.get("max_bytes", 2_000_000)))
                    parsed = validate_source_data(item, body, old_body)
                    state = "downloaded"
                    pending_cache[source_id] = body
                elif old_body is not None:
                    body = old_body
                    parsed = validate_source_data(item, body, None)
                    state = "cache"
                else:
                    continue
            except Exception as exc:
                if old_body is None or len(old_body.encode("utf-8")) > int(item.get("max_bytes", 2_000_000)):
                    raise RuntimeError(f"source {item['name']} failed and has no good cache: {exc}") from exc
                body = old_body
                parsed = validate_source_data(item, body, None)
                state = f"cache fallback after fetch/validation failure: {exc}"
                LOG.warning("%s; using validated last-known-good cache", state)
            loaded[source_id] = (parsed.rules, item["group"])
            reports.append(source_report(item, parsed, state))
    return loaded, reports, pending_cache


def build_contents(profile: str, source_rules: dict[str, tuple[list[str], str]], whitelist: list[tuple[str, str]]) -> tuple[str, str, dict[str, int]]:
    """Build one module plus its two-field remote RULE-SET file in memory."""
    groups: dict[str, list[str]] = {}
    for filename in RULE_FILES:
        group = Path(filename).stem
        groups.setdefault(group, []).extend(read_lines(ROOT / "rules" / filename))
    config = json.loads((ROOT / "config" / "sources.json").read_text(encoding="utf-8"))

    local_output: list[str] = []
    source_output: list[str] = []
    seen: set[str] = set()
    stats: dict[str, int] = {"input": 0, "valid": 0, "duplicates": 0, "invalid": 0, "whitelisted": 0, "unsupported": 0}
    group_counts: dict[str, int] = {}
    for group, raw_rules in groups.items():
        count = 0
        for raw in raw_rules:
            stats["input"] += 1
            rule = parse_rule(raw)
            if rule is None:
                stats["invalid"] += 1
                continue
            if rule_overlaps_whitelist(rule, whitelist):
                stats["whitelisted"] += 1
                continue
            if rule in seen:
                stats["duplicates"] += 1
                continue
            seen.add(rule)
            local_output.append(rule)
            count += 1
        group_counts[group] = count

    for source_id in config["profiles"][profile]["sources"]:
        if source_id not in source_rules:
            continue
        raw_rules, group = source_rules[source_id]
        count = 0
        for raw in raw_rules:
            stats["input"] += 1
            rule = parse_rule(raw)
            if rule is None:
                stats["invalid"] += 1
                continue
            if rule_overlaps_whitelist(rule, whitelist):
                stats["whitelisted"] += 1
                continue
            if rule in seen:
                stats["duplicates"] += 1
                continue
            seen.add(rule)
            source_output.append(rule.rsplit(",", 1)[0])
            count += 1
        group_counts[group] = group_counts.get(group, 0) + count
    remote_url = f"https://raw.githubusercontent.com/haidnph/Shadowrocket-AdBlock/main/generated/{profile}.list"
    rule_set_line = f"RULE-SET,{remote_url},REJECT" if source_output else ""
    header = (
        f"#!name={MODULE_NAMES[profile]}\n"
        "#!desc=Ads and tracking blocker; domain rules only\n"
        "#!author=Hai\n"
        "#!version=3.1.0\n\n[Rule]\n"
    )
    module_rules = local_output + ([rule_set_line] if rule_set_line else [])
    text = header + "\n".join(module_rules) + "\n"
    set_text = "# Hai AdBlock Ultimate v3.1.0 generated domain rules; policy is assigned by the module.\n" + "\n".join(source_output) + "\n" if source_output else ""
    try:
        from .validate import validate_text
    except ImportError:
        from validate import validate_text
    errors = validate_text(text, profile=profile, whitelist=whitelist, rule_set_text=set_text)
    if errors:
        raise RuntimeError(f"{profile} module invalid: " + "; ".join(errors[:10]))
    stats.update({"valid": len(seen), "output": len(seen), "module_rules": len(local_output), "rule_set_rules": len(source_output), "module_bytes": len(text.encode("utf-8")), "rule_set_bytes": len(set_text.encode("utf-8")), **group_counts})
    return text, set_text, stats


def atomic_write(path: Path, text: str) -> None:
    """Atomically replace one UTF-8 text file from a temporary sibling."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def build(*, update: bool = False, dry_run: bool = False, profile: str = "both") -> dict[str, Any]:
    """Build requested modules; fetch/validate all inputs before replacing outputs."""
    if profile not in {"both", *PROFILES}:
        raise ValueError(f"unknown profile: {profile}")
    config = json.loads((ROOT / "config" / "sources.json").read_text(encoding="utf-8"))
    selected = PROFILES if profile == "both" else (profile,)
    loaded, source_stats, pending_cache = collect_sources(config, selected, update=update)
    whitelist = read_whitelist()
    products: dict[str, tuple[str, str, dict[str, int]]] = {}
    for name in selected:
        products[name] = build_contents(name, loaded, whitelist)
    if not dry_run:
        for name, (text, set_text, _) in products.items():
            atomic_write(ROOT / MODULES[name], text)
            if set_text:
                atomic_write(ROOT / "generated" / f"{name}.list", set_text)
        for source_id, body in pending_cache.items():
            atomic_write(source_cache_path(source_id), body)
    result: dict[str, Any] = {"sources": source_stats, "profiles": {name: stats for name, (_, _, stats) in products.items()}, "dry_run": dry_run}
    LOG.info("Build summary: %s", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="use reviewed local rules and last-known-good caches")
    parser.add_argument("--update", action="store_true", help="fetch enabled sources; cache fallback is reported")
    parser.add_argument("--dry-run", action="store_true", help="build and validate without writing modules or cache")
    parser.add_argument("--profile", choices=("both", *PROFILES), default="both")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        print(json.dumps(build(update=args.update, dry_run=args.dry_run, profile=args.profile), ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        LOG.error("Build failed; existing module files were preserved: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
