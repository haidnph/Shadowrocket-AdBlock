"""Parsers for explicitly supported, domain-only blocklist formats."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HOSTS_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:1"}
ABP_DOMAIN = re.compile(r"^\|\|([^/^|*]+)\^$")


def valid_hostname(host: str) -> bool:
    """Check a DNS hostname without silently accepting IPs or wildcards."""
    host = host.rstrip(".").lower()
    if not host or len(host) > 253 or "*" in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    labels = host.split(".")
    return len(labels) >= 2 and all(
        1 <= len(label) <= 63
        and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    )


@dataclass
class ParseReport:
    """Rule lines and transparent parser counters for a downloaded source."""

    rules: list[str] = field(default_factory=list)
    lines: int = 0
    accepted: int = 0
    invalid: int = 0
    unsupported: int = 0
    duplicates: int = 0
    exceptions: int = 0


def parse_hosts(text: str) -> ParseReport:
    """Parse standard hosts rows as exact hostname rules (hosts semantics)."""
    report = ParseReport()
    seen: set[str] = set()
    for raw in text.splitlines():
        report.lines += 1
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) < 2:
            report.invalid += 1
            continue
        address = fields[0].lower()
        try:
            ipaddress.ip_address(address)
        except ValueError:
            report.invalid += 1
            continue
        if address not in HOSTS_IPS:
            report.unsupported += len(fields) - 1
            continue
        for raw_host in fields[1:]:
            host = raw_host.rstrip(".").lower()
            if host in {"localhost", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"}:
                report.unsupported += 1
                continue
            if not valid_hostname(host):
                report.invalid += 1
                continue
            if host in seen:
                report.duplicates += 1
                continue
            seen.add(host)
            report.rules.append(f"DOMAIN,{host},REJECT")
            report.accepted += 1
    return report


def parse_adblock(text: str) -> ParseReport:
    """Convert only domain-only ABP rules; record unsupported semantics clearly.

    `||host^` covers the host and its subdomains, so DOMAIN-SUFFIX preserves its
    meaning. Exceptions are never discarded silently: they are counted and a
    caller may choose to reject this source if exceptions are present.
    """
    report = ParseReport()
    seen: set[str] = set()
    for raw in text.splitlines():
        report.lines += 1
        item = raw.strip()
        if not item or item.startswith(("!", "#")):
            continue
        if item.startswith("@@"):
            report.exceptions += 1
            report.unsupported += 1
            continue
        match = ABP_DOMAIN.fullmatch(item)
        if not match:
            report.unsupported += 1
            continue
        host = match.group(1).lower()
        if not valid_hostname(host):
            report.invalid += 1
            continue
        rule = f"DOMAIN-SUFFIX,{host},REJECT"
        if rule in seen:
            report.duplicates += 1
            continue
        seen.add(rule)
        report.rules.append(rule)
        report.accepted += 1
    return report


def sources(path: Path) -> list[dict[str, Any]]:
    """Read the repository's source catalogue."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("sources", [])
