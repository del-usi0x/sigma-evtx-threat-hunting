# SOC Lab: Sigma detection engineering and EVTX threat hunting

A hands-on blue team portfolio project: original Sigma detection rules mapped to MITRE ATT&CK,
a small, safe Sigma evaluator, and an offline hunting tool that runs the rules over real Windows
event logs and produces a timeline report.

## What is inside

| Path | Content |
|---|---|
| `rules/` | 5 original Sigma rules, written to pass `sigma check` with the SigmaHQ validators |
| `queries/` | The same rules converted to Splunk SPL and Elastic Lucene with pySigma |
| `tools/sigma_matcher.py` | Sigma subset evaluator: maps, lists, keywords, `contains/startswith/endswith/all/re/cased`, `and/or/not`, parentheses, `1 of`/`all of` |
| `tools/hunt_evtx.py` | Hunts EVTX files (Sysmon 1/10, Security 4688/1102) and writes `summary.md` + `findings.json` |
| `tests/` | 19 unit tests: true positives, false positives, tuning regressions, parser safety |
| `reports/IR-2025-001-lsass-credential-dumping.md` | Full incident report on a real LSASS dumping sample |
| `reports/detection-log.md` | How the LSASS rule went from 0 to 24 true detections, with root-cause analysis |
| `reports/hunt-2025-11-21-summary.md` | Hunt output over 278 EVTX files / 37,364 records |
| `reports/TEMPLATE-incident-report.md` | Incident report template (NIST SP 800-61 structure) |

## Detections

| Rule | ATT&CK | Level |
|---|---|---|
| PowerShell launched with encoded command | T1059.001, T1027 | high |
| Suspicious process access to LSASS memory | T1003.001 | high |
| Scheduled task pointing to a user-writable location | T1053.005 | medium |
| Microsoft Defender protection disabled via PowerShell | T1562.001 | high |
| Windows Security audit log cleared | T1070.001 | high |

## Results on EVTX-ATTACK-SAMPLES

| Rule | Run 1 | Run 2 (after tuning) |
|---|---|---|
| Suspicious process access to LSASS memory | 0 | **24** |
| Windows Security audit log cleared | 24 | 24 |
| Scheduled task in user-writable location | 3 | 3 |
| PowerShell encoded command | 1 | 1 |
| Defender protection disabled | 0 | 0 |

Run 1 exposed two real-world detection bugs. Details in `reports/detection-log.md`.

## Security of the tooling itself

The hunting tool processes untrusted, attacker-generated data, so it is hardened accordingly:

- XML is parsed with `defusedxml`.
- Sigma conditions are parsed by a recursive-descent parser,   never passed to `eval()`.
- Unknown Sigma modifiers are rejected instead of silently ignored; regex length is bounded.
- Rule files, field values and records per file are size-limited; malformed records are skipped and counted.

## Quick start

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\sigma.exe check rules
.\.venv\Scripts\python.exe tools\hunt_evtx.py --rules rules --input datasets\EVTX-ATTACK-SAMPLES --out reports\output
```

Datasets are not included. A suitable public one is
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0), cloned into `datasets/`.

## Limitations

- The evaluator supports the Sigma subset used by these rules; aggregations, correlations and
  `base64offset`/`windash` modifiers are not implemented and are rejected explicitly.
- Field mapping covers Sysmon (event IDs 1 and 10) and Security (4688, 1102).

## License and data attribution

Code and rules in this repository are released under the MIT License.

The reports analyse events from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
by Samir Bousseaden (GPL-3.0). The dataset itself is not redistributed here; host names, user names and
hashes quoted in the reports come from that public research dataset.
