# Incident Report: [short title]

| Field | Value |
|---|---|
| Incident ID | IR-YYYY-NNN |
| Analyst | [name] |
| Date opened / closed | YYYY-MM-DD / YYYY-MM-DD |
| Severity | Critical / High / Medium / Low |
| Status | Open / Contained / Eradicated / Closed |
| Data source | [e.g. Sysmon + Security logs from WS01, dataset name] |

## 1. Executive summary
Three to five sentences for a non-technical reader: what happened, what was affected, current status, business impact.

## 2. Detection
- **Rule / alert that fired:** [rule title, rule ID]
- **First seen (UTC):**
- **Why it was flagged:** [what in the event matched]

## 3. Timeline (UTC)
| Time | Host | Event | Evidence | ATT&CK |
|---|---|---|---|---|
| | | | | |

## 4. Analysis
- **Initial access:** how the attacker got in (or "unknown, evidence not available").
- **Execution and persistence:**
- **Privilege escalation / credential access:**
- **Lateral movement:**
- **Impact / data accessed:**
- **True positive or false positive, and why:**

## 5. Indicators of compromise
| Type | Value | Context |
|---|---|---|
| File hash (SHA-256) | | |
| File path | | |
| Command line | | |
| IP / domain | | |
| Account | | |

## 6. Containment, eradication, recovery (NIST SP 800-61)
- **Containment:** [isolate host, disable account, block IOC]
- **Eradication:** [remove persistence, reimage]
- **Recovery:** [restore, monitor for recurrence]

## 7. Lessons learned and recommendations
1. Detection improvements (new or tuned rules):
2. Hardening (configuration, patching, least privilege):
3. Process / training:

## 8. Appendix
Raw log excerpts, queries used (Splunk / Elastic), screenshots.
