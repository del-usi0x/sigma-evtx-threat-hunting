"""
Offline threat hunting over Windows EVTX files with Sigma rules.

Usage:
    python tools/hunt_evtx.py --rules rules --input datasets/EVTX-ATTACK-SAMPLES --out reports/output

Input files are treated as untrusted: XML is parsed with defusedxml, record and field sizes
are bounded, and malformed records are skipped and counted instead of crashing the run.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from defusedxml import ElementTree as SafeET
from Evtx.Evtx import Evtx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sigma_matcher import SigmaRule, load_rules  # noqa: E402

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"
MAX_FIELD_CHARS = 32_768
DETAIL_FIELDS = (
    "Image", "CommandLine", "ParentImage", "User",
    "SourceImage", "TargetImage", "GrantedAccess", "SubjectUserName",
)
SECURITY_4688_ALIASES = {"NewProcessName": "Image", "ParentProcessName": "ParentImage"}


@dataclass
class Finding:
    timestamp: str
    computer: str
    channel: str
    event_id: str
    rule_title: str
    rule_id: str
    level: str
    techniques: list[str]
    details: dict[str, str]
    source_file: str


@dataclass
class Stats:
    files: int = 0
    records: int = 0
    malformed: int = 0
    truncated_files: int = 0


def parse_record(xml_text: str) -> dict[str, Any] | None:
    try:
        root = SafeET.fromstring(xml_text)
    except Exception:
        return None

    system = root.find(f"{NS}System")
    if system is None:
        return None

    def text(tag: str) -> str:
        el = system.find(f"{NS}{tag}")
        return (el.text or "").strip() if el is not None else ""

    time_el = system.find(f"{NS}TimeCreated")
    provider_el = system.find(f"{NS}Provider")
    event: dict[str, Any] = {
        "EventID": text("EventID"),
        "Channel": text("Channel"),
        "Computer": text("Computer"),
        "TimeCreated": time_el.get("SystemTime", "") if time_el is not None else "",
        "Provider": provider_el.get("Name", "") if provider_el is not None else "",
    }

    event_data = root.find(f"{NS}EventData")
    if event_data is not None:
        for data in event_data.findall(f"{NS}Data"):
            name = data.get("Name")
            if name:
                event[name] = (data.text or "")[:MAX_FIELD_CHARS]

    user_data = root.find(f"{NS}UserData")
    if user_data is not None:
        for el in user_data.iter():
            if len(el) == 0 and el.text and el.text.strip():
                event[el.tag.split("}")[-1]] = el.text.strip()[:MAX_FIELD_CHARS]

    if event["Channel"].lower() == "security" and event["EventID"] == "4688":
        for src, dst in SECURITY_4688_ALIASES.items():
            if src in event and dst not in event:
                event[dst] = event[src]
    return event


def rule_applies(rule: SigmaRule, event: dict[str, Any]) -> bool:
    category = rule.logsource.get("category", "").lower()
    service = rule.logsource.get("service", "").lower()
    channel = str(event.get("Channel", "")).lower()
    event_id = str(event.get("EventID", ""))

    if category == "process_creation":
        return (channel == SYSMON_CHANNEL and event_id == "1") or (channel == "security" and event_id == "4688")
    if category == "process_access":
        return channel == SYSMON_CHANNEL and event_id == "10"
    if category:
        return False
    if service == "security":
        return channel == "security"
    if service == "sysmon":
        return channel == SYSMON_CHANNEL
    return not service


def iter_evtx_files(target: Path) -> Iterator[Path]:
    if target.is_file():
        if target.suffix.lower() == ".evtx":
            yield target
        return
    yield from sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() == ".evtx")


def hunt(rules: list[SigmaRule], target: Path, max_records: int, stats: Stats) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_evtx_files(target):
        stats.files += 1
        try:
            with Evtx(str(path)) as log:
                for count, record in enumerate(log.records(), start=1):
                    if count > max_records:
                        stats.truncated_files += 1
                        break
                    stats.records += 1
                    try:
                        event = parse_record(record.xml())
                    except Exception:
                        event = None
                    if event is None:
                        stats.malformed += 1
                        continue
                    for rule in rules:
                        if rule_applies(rule, event) and rule.matches(event):
                            findings.append(Finding(
                                timestamp=str(event.get("TimeCreated", "")),
                                computer=str(event.get("Computer", "")),
                                channel=str(event.get("Channel", "")),
                                event_id=str(event.get("EventID", "")),
                                rule_title=rule.title,
                                rule_id=rule.rule_id,
                                level=rule.level,
                                techniques=rule.mitre_techniques,
                                details={k: str(event[k])[:300] for k in DETAIL_FIELDS if event.get(k)},
                                source_file=path.name,
                            ))
        except Exception as exc:
            print(f"[!] Could not read {path.name}: {exc}", file=sys.stderr)
    findings.sort(key=lambda f: f.timestamp)
    return findings


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def write_reports(findings: list[Finding], stats: Stats, rule_errors: list[str], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "findings.json").write_text(
        json.dumps([asdict(f) for f in findings], indent=2, ensure_ascii=False), encoding="utf-8"
    )

    by_rule = Counter(f.rule_title for f in findings)
    by_level = Counter(f.level for f in findings)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Threat hunting summary",
        "",
        f"Generated: {generated}",
        "",
        f"- EVTX files: {stats.files}",
        f"- Records scanned: {stats.records}",
        f"- Malformed records skipped: {stats.malformed}",
        f"- Files truncated by --max-records: {stats.truncated_files}",
        f"- Findings: {len(findings)}",
        "",
        "## Findings by level",
        "",
        "| Level | Count |",
        "|---|---|",
        *[f"| {lvl} | {cnt} |" for lvl, cnt in by_level.most_common()],
        "",
        "## Findings by rule",
        "",
        "| Rule | Count |",
        "|---|---|",
        *[f"| {_md(rule)} | {cnt} |" for rule, cnt in by_rule.most_common()],
        "",
        "## Timeline (first 100)",
        "",
        "| Time (UTC) | Host | Rule | Level | ATT&CK | Details | File |",
        "|---|---|---|---|---|---|---|",
    ]
    for f in findings[:100]:
        detail = "; ".join(f"{k}={v}" for k, v in f.details.items())[:400]
        lines.append(
            f"| {_md(f.timestamp)} | {_md(f.computer)} | {_md(f.rule_title)} | {f.level} | "
            f"{', '.join(f.techniques)} | {_md(detail)} | {_md(f.source_file)} |"
        )
    if rule_errors:
        lines += ["", "## Rules skipped", "", *[f"- {_md(e)}" for e in rule_errors]]

    summary = out_dir / "summary.md"
    summary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hunt Windows EVTX files with Sigma rules.")
    parser.add_argument("--rules", type=Path, required=True, help="Folder with Sigma .yml rules")
    parser.add_argument("--input", type=Path, required=True, help="EVTX file or folder (searched recursively)")
    parser.add_argument("--out", type=Path, default=Path("reports/output"), help="Output folder")
    parser.add_argument("--max-records", type=int, default=500_000, help="Max records per file (1-10,000,000)")
    args = parser.parse_args(argv)

    if not args.rules.is_dir():
        parser.error(f"rules folder not found: {args.rules}")
    if not args.input.exists():
        parser.error(f"input not found: {args.input}")
    if not 1 <= args.max_records <= 10_000_000:
        parser.error("--max-records must be between 1 and 10,000,000")

    rules, rule_errors = load_rules(args.rules)
    for err in rule_errors:
        print(f"[!] Rule skipped: {err}", file=sys.stderr)
    if not rules:
        print("[x] No valid rules loaded.", file=sys.stderr)
        return 2

    stats = Stats()
    findings = hunt(rules, args.input, args.max_records, stats)
    summary = write_reports(findings, stats, rule_errors, args.out)
    print(f"[+] {len(rules)} rules, {stats.files} files, {stats.records} records, {len(findings)} findings")
    print(f"[+] Report: {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
