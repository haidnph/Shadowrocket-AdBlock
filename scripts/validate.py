"""Validate one or both generated Shadowrocket modules."""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[1]
VERSION = "3.1.0"
MODULES = {
    "standard": ("Hai-AdBlock.sgmodule", "Hai AdBlock Ultimate"),
    "aggressive": ("Hai-AdBlock-Aggressive.sgmodule", "Hai AdBlock Ultimate (Aggressive)"),
}
RULE_RE = re.compile(r"^(DOMAIN|DOMAIN-SUFFIX),([a-z0-9.-]+),REJECT$")
RULE_SET_RE = re.compile(r"^RULE-SET,https://raw\.githubusercontent\.com/haidnph/Shadowrocket-AdBlock/main/generated/(standard|aggressive)\.list,REJECT$")
RULE_SET_ENTRY_RE = re.compile(r"^(DOMAIN|DOMAIN-SUFFIX),([a-z0-9.-]+)$")


def is_domain(value: str) -> bool:
    """Validate a plain ASCII hostname; IDNs must be encoded as punycode."""
    if not value or len(value) > 253 or value.endswith(".") or "*" in value:
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        pass
    labels = value.lower().split(".")
    return len(labels) >= 2 and all(
        1 <= len(label) <= 63
        and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    )


def read_whitelist(path: Path | None = None) -> list[tuple[str, str]]:
    """Load typed EXACT/SUFFIX protection entries."""
    entries: list[tuple[str, str]] = []
    target = path or ROOT / "rules" / "whitelist.txt"
    if not target.exists():
        return entries
    for raw in target.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [x.strip() for x in line.split(",")]
        if len(parts) == 1:
            mode, host = "SUFFIX", parts[0]
        elif len(parts) == 2:
            mode, host = parts[0].upper(), parts[1]
        else:
            raise ValueError(f"invalid whitelist row: {line}")
        if mode not in {"EXACT", "SUFFIX"} or not is_domain(host):
            raise ValueError(f"invalid whitelist entry: {line}")
        entries.append((mode, host.lower()))
    return entries


def protected_overlap(rule: str, whitelist: Iterable[tuple[str, str]]) -> bool:
    match = RULE_RE.fullmatch(rule)
    if not match:
        return False
    kind, host = match.group(1), match.group(2)
    entries = list(whitelist)
    if kind == "DOMAIN":
        return any(host == protected if mode == "EXACT" else host == protected or host.endswith("." + protected) for mode, protected in entries)
    return any(host == protected or host.endswith("." + protected) or protected.endswith("." + host) for _, protected in entries)


def validate_text(text: str, *, profile: str = "standard", whitelist: list[tuple[str, str]] | None = None, rule_set_text: str | None = None) -> list[str]:
    """Validate metadata, Shadowrocket rule grammar, bounds, duplicates and protections."""
    errors: list[str] = []
    if not text.strip():
        return ["file is empty"]
    if profile not in MODULES:
        return [f"unknown profile: {profile}"]
    filename, name = MODULES[profile]
    required = (f"#!name={name}", "#!desc=Ads and tracking blocker; domain rules only", "#!author=Hai", f"#!version={VERSION}")
    lines = text.splitlines()
    for item in required:
        if item not in lines:
            errors.append(f"missing metadata: {item}")
    if "[Rule]" not in lines:
        errors.append("missing [Rule] section")
        return errors
    rules = text.split("[Rule]", 1)[1]
    seen: set[str] = set()
    protected = whitelist if whitelist is not None else read_whitelist()
    start = lines.index("[Rule]") + 2
    rule_set_count = 0
    for number, raw in enumerate(rules.splitlines(), start):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        set_match = RULE_SET_RE.fullmatch(line)
        if set_match:
            rule_set_count += 1
            if set_match.group(1) != profile:
                errors.append(f"line {number}: RULE-SET points at the wrong profile")
            continue
        match = RULE_RE.fullmatch(line)
        if not match:
            errors.append(f"line {number}: unsupported or malformed rule")
            continue
        host = match.group(2)
        if not is_domain(host):
            errors.append(f"line {number}: invalid hostname")
        if line in seen:
            errors.append(f"line {number}: duplicate rule")
        seen.add(line)
        if protected_overlap(line, protected):
            errors.append(f"line {number}: protected hostname conflict")
    if rule_set_count > 1:
        errors.append("module has more than one generated RULE-SET reference")
    if rule_set_count and rule_set_text is None:
        path = ROOT / "generated" / f"{profile}.list"
        try:
            rule_set_text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            errors.append(f"generated rule-set file is missing or unreadable: {path.name}")
    if rule_set_count and not rule_set_text:
        errors.append("generated RULE-SET file is empty")
    if rule_set_count and rule_set_text is not None:
        set_seen: set[str] = set()
        for number, raw in enumerate(rule_set_text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            match = RULE_SET_ENTRY_RE.fullmatch(line)
            if not match:
                errors.append(f"generated rule-set line {number}: unsupported or malformed entry")
                continue
            host = match.group(2)
            if not is_domain(host):
                errors.append(f"generated rule-set line {number}: invalid hostname")
            if line in set_seen:
                errors.append(f"generated rule-set line {number}: duplicate entry")
            set_seen.add(line)
            if protected_overlap(line + ",REJECT", protected):
                errors.append(f"generated rule-set line {number}: protected hostname conflict")
    size = len(text.encode("utf-8"))
    if size > 8_000_000:
        errors.append("module exceeds 8 MB safety limit")
    if rule_set_text is not None and len(rule_set_text.encode("utf-8")) > 8_000_000:
        errors.append("generated RULE-SET file exceeds 8 MB safety limit")
    if len(seen) > 100_000:
        errors.append("rule count exceeds 100,000 safety limit")
    return errors


def validate_file(profile: str) -> tuple[bool, int, int, list[str]]:
    filename, _ = MODULES[profile]
    path = ROOT / filename
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return False, 0, 0, [f"cannot read UTF-8 module {path.name}: {exc}"]
    rule_set_text = None
    if RULE_SET_RE.search(text):
        set_path = ROOT / "generated" / f"{profile}.list"
        try:
            rule_set_text = set_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            rule_set_text = None
    errors = validate_text(text, profile=profile, rule_set_text=rule_set_text)
    count = sum(1 for line in text.split("[Rule]", 1)[1].splitlines() if RULE_RE.fullmatch(line.strip())) if "[Rule]" in text else 0
    if rule_set_text:
        count += sum(1 for line in rule_set_text.splitlines() if RULE_SET_ENTRY_RE.fullmatch(line.strip()))
    return not errors, count, len(text.encode("utf-8")) + len((rule_set_text or "").encode("utf-8")), errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("both", *MODULES), default="both")
    args = parser.parse_args()
    selected = tuple(MODULES) if args.profile == "both" else (args.profile,)
    failed = False
    results: dict[str, tuple[int, int]] = {}
    for profile in selected:
        ok, count, size, errors = validate_file(profile)
        if ok:
            print(f"OK: {profile}; {count} rules; {size} bytes")
            results[profile] = (count, size)
        else:
            failed = True
            print(f"FAIL: {profile}: " + "\nFAIL: ".join(errors))
    if len(selected) == 2 and all(key in results for key in MODULES):
        std = (ROOT / MODULES["standard"][0]).read_text(encoding="utf-8")
        agg = (ROOT / MODULES["aggressive"][0]).read_text(encoding="utf-8")
        get_rules = lambda content: {line.strip() for line in content.split("[Rule]", 1)[1].splitlines() if RULE_RE.fullmatch(line.strip())}
        std_list = (ROOT / "generated" / "standard.list").read_text(encoding="utf-8") if (ROOT / "generated" / "standard.list").exists() else ""
        agg_list = (ROOT / "generated" / "aggressive.list").read_text(encoding="utf-8") if (ROOT / "generated" / "aggressive.list").exists() else ""
        get_set = lambda content: {line.strip() for line in content.splitlines() if RULE_SET_ENTRY_RE.fullmatch(line.strip())}
        if not get_rules(std).issubset(get_rules(agg)) or not get_set(std_list).issubset(get_set(agg_list)):
            print("FAIL: aggressive profile must retain every standard profile rule")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
