from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from hunt_evtx import parse_record, rule_applies  # noqa: E402
from sigma_matcher import SigmaRuleError, load_rule, load_rules  # noqa: E402

RULES = ROOT / "rules"
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def proc(image: str, cmd: str, channel: str = SYSMON, event_id: str = "1") -> dict:
    return {"Channel": channel, "EventID": event_id, "Image": image, "CommandLine": cmd}


class RuleCorpusTests(unittest.TestCase):
    def test_all_rules_load(self) -> None:
        rules, errors = load_rules(RULES)
        self.assertEqual(errors, [])
        self.assertEqual(len(rules), 5)
        for rule in rules:
            self.assertTrue(rule.mitre_techniques, f"{rule.title} has no ATT&CK technique tag")


class PowerShellEncodedTests(unittest.TestCase):
    rule = load_rule(RULES / "proc_creation_win_powershell_encoded_command.yml")

    def test_detects_encoded_command(self) -> None:
        ev = proc(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -NoP -Enc SQBFAFgA")
        self.assertTrue(rule_applies(self.rule, ev))
        self.assertTrue(self.rule.matches(ev))

    def test_detects_short_flag(self) -> None:
        ev = proc(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell -w hidden -e JABjAD0A")
        self.assertTrue(self.rule.matches(ev))

    def test_ignores_plain_powershell(self) -> None:
        ev = proc(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -File backup.ps1")
        self.assertFalse(self.rule.matches(ev))

    def test_security_4688_alias(self) -> None:
        xml = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID>"
            "<TimeCreated SystemTime='2025-11-21T10:00:00Z'/><Channel>Security</Channel><Computer>WS01</Computer>"
            "</System><EventData><Data Name='NewProcessName'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
            "<Data Name='CommandLine'>powershell -ec SQBFAFgA</Data></EventData></Event>"
        )
        ev = parse_record(xml)
        self.assertIsNotNone(ev)
        self.assertTrue(rule_applies(self.rule, ev))
        self.assertTrue(self.rule.matches(ev))


class LsassAccessTests(unittest.TestCase):
    rule = load_rule(RULES / "proc_access_win_lsass_memory_access.yml")

    def ev(self, source: str, access: str) -> dict:
        return {"Channel": SYSMON, "EventID": "10", "SourceImage": source,
                "TargetImage": r"C:\Windows\system32\lsass.exe", "GrantedAccess": access}

    def test_detects_dumping_tool(self) -> None:
        ev = self.ev(r"C:\Users\bob\Downloads\tool.exe", "0x1010")
        self.assertTrue(rule_applies(self.rule, ev))
        self.assertTrue(self.rule.matches(ev))

    def test_filters_system_process(self) -> None:
        self.assertFalse(self.rule.matches(self.ev(r"C:\Windows\System32\svchost.exe", "0x1410")))

    def test_ignores_harmless_access_mask(self) -> None:
        self.assertFalse(self.rule.matches(self.ev(r"C:\Users\bob\app.exe", "0x1000")))
        self.assertFalse(self.rule.matches(self.ev(r"C:\Users\bob\app.exe", "0x00001000")))

    def test_zero_padded_mask_from_older_sysmon(self) -> None:
        self.assertTrue(self.rule.matches(self.ev(r"C:\Users\bob\mimikatz.exe", "0x00001010")))
        self.assertTrue(self.rule.matches(self.ev(r"C:\Tools\procdump64.exe", "0x001FFFFF")))

    def test_mask_is_matched_exactly_not_as_substring(self) -> None:
        self.assertFalse(self.rule.matches(self.ev(r"C:\Users\bob\app.exe", "0x21010")))

    def test_lolbin_in_system32_is_not_filtered(self) -> None:
        self.assertTrue(self.rule.matches(self.ev(r"C:\Windows\System32\rundll32.exe", "0x1fffff")))
        self.assertTrue(self.rule.matches(self.ev(r"C:\Windows\system32\taskmgr.exe", "0x001fffff")))

    def test_filters_defender_engine(self) -> None:
        src = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2410.5-0\MsMpEng.exe"
        self.assertFalse(self.rule.matches(self.ev(src, "0x1fffff")))


class OtherRulesTests(unittest.TestCase):
    def test_schtasks_appdata(self) -> None:
        rule = load_rule(RULES / "proc_creation_win_schtasks_suspicious_path.yml")
        ev = proc(r"C:\Windows\System32\schtasks.exe",
                  r'schtasks /create /tn upd /tr "C:\Users\bob\AppData\Roaming\u.exe" /sc onlogon')
        self.assertTrue(rule.matches(ev))
        self.assertFalse(rule.matches(proc(r"C:\Windows\System32\schtasks.exe", "schtasks /query")))

    def test_defender_tampering(self) -> None:
        rule = load_rule(RULES / "proc_creation_win_defender_tampering.yml")
        self.assertTrue(rule.matches(proc("powershell.exe", "Set-MpPreference -DisableRealtimeMonitoring $true")))
        self.assertFalse(rule.matches(proc("powershell.exe", "Get-MpPreference")))

    def test_log_cleared_only_on_security_channel(self) -> None:
        rule = load_rule(RULES / "win_security_audit_log_cleared.yml")
        ev = {"Channel": "Security", "EventID": "1102"}
        self.assertTrue(rule_applies(rule, ev) and rule.matches(ev))
        self.assertFalse(rule_applies(rule, {"Channel": SYSMON, "EventID": "1102"}))


class MatcherSafetyTests(unittest.TestCase):
    def write_rule(self, body: str) -> Path:
        tmp = Path(tempfile.mkdtemp()) / "r.yml"
        tmp.write_text(body, encoding="utf-8")
        return tmp

    def test_condition_is_not_evaluated_as_code(self) -> None:
        path = self.write_rule(
            "title: t\nlogsource: {product: windows}\ndetection:\n"
            "  sel: {EventID: 1}\n  condition: __import__('os').system('calc')\n"
        )
        with self.assertRaises(SigmaRuleError):
            load_rule(path)

    def test_unknown_modifier_rejected(self) -> None:
        path = self.write_rule(
            "title: t\nlogsource: {product: windows}\ndetection:\n"
            "  sel: {Image|base64offset: x}\n  condition: sel\n"
        )
        with self.assertRaises(SigmaRuleError):
            load_rule(path)

    def test_hostile_xml_is_rejected(self) -> None:
        billion_laughs = (
            '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
            "<Event><System><EventID>&b;</EventID></System></Event>"
        )
        self.assertIsNone(parse_record(billion_laughs))

    def test_not_and_parentheses(self) -> None:
        path = self.write_rule(
            "title: t\nlogsource: {product: windows}\ndetection:\n"
            "  a: {X: 1}\n  b: {Y: 2}\n  c: {Z: 3}\n  condition: a and not (b or c)\n"
        )
        rule = load_rule(path)
        self.assertTrue(rule.matches({"X": "1"}))
        self.assertFalse(rule.matches({"X": "1", "Z": "3"}))


if __name__ == "__main__":
    unittest.main()
