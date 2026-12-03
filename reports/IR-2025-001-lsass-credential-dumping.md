# Incident Report: LSASS credential dumping with three tools on alice.insecurebank.local

| Field | Value |
|---|---|
| Incident ID | IR-2025-001 |
| Analyst | soc-lab (portfolio exercise) |
| Date of analysis | 2025-11-21 |
| Event window (UTC) | 2019-06-21 07:35:37 to 07:36:51 |
| Severity | **Critical** (domain account credentials exposed) |
| Status | Analysed (historical public dataset, no live containment possible) |
| Data source | `sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx` from EVTX-ATTACK-SAMPLES (Sysmon event IDs 1, 10, 11) |

## 1. Executive summary
In 74 seconds, the account `insecurebank\Administrator` ran three different tools on workstation
`alice.insecurebank.local` to copy the memory of LSASS, the Windows process that holds logged-on users'
passwords and hashes. Two memory dump files were written to disk. Anyone holding these files can extract
the credentials of every account that had logged on to the machine, including the domain Administrator
account used here. This must be treated as a full credential compromise of the host and, potentially, of
the domain.

## 2. Detection
- **Rule:** `Suspicious Process Access To LSASS Memory` (id `1593ef32-39ed-451b-a4f7-4a15a1bfff64`, T1003.001)
- **First alert:** 2019-06-21 07:35:37.329 UTC
- **Why it fired:** non-system processes opened `lsass.exe` with access mask `0x001fffff` (PROCESS_ALL_ACCESS),
  which includes the right to read its memory.
- **Note:** this rule initially missed the event, because this Sysmon version logs the mask zero-padded.
  See `reports/detection-log.md`.

## 3. Timeline (UTC)
| Time | Event | Evidence | ATT&CK |
|---|---|---|---|
| 07:35:37.185 | `Outflank-Dumpert.exe` started from `cmd.exe` on the Administrator's Desktop | Sysmon 1, user `insecurebank\Administrator` | T1059.003 |
| 07:35:37.329 | Dumpert opens LSASS with `0x001fffff` | Sysmon 10 | T1003.001 |
| 07:35:37.329 | Dump written to `C:\Windows\Temp\dumpert.dmp` | Sysmon 11 | T1003.001 |
| 07:35:50.128 | `rundll32.exe .\Outflank-Dumpert-DLL.dll, Dump`: the same technique packaged as a DLL, run through a signed Windows binary | Sysmon 1 | T1218.011 |
| 07:35:50.259 to .749 | `rundll32.exe` opens LSASS repeatedly with `0x001fffff`; `dumpert.dmp` is rewritten | Sysmon 10, 11 | T1003.001 |
| 07:36:50.450 | `AndrewSpecial.exe` started from `cmd.exe` | Sysmon 1 | T1059.003 |
| 07:36:51.681 | AndrewSpecial opens LSASS and writes `C:\Users\administrator\Desktop\Andrew.dmp` | Sysmon 10, 11 | T1003.001 |

## 4. Analysis
- **Initial access:** not visible in this data source (only the dumping phase was captured).
- **Execution:** all three tools were launched manually from an interactive `cmd.exe` by a domain administrator account.
- **Defense evasion / stealth:** Dumpert is a public tool designed to evade EDR user-mode hooks by calling the kernel
  directly (direct system calls). Running its DLL through `rundll32.exe` hides the activity behind a trusted,
  Microsoft-signed binary. The call stacks also contain `ctiuser.dll`, which belongs to an EDR sensor: the security
  product saw the access, yet the dump files were still created.
- **Credential access:** three successful LSASS dumps. Repetition suggests the operator was testing which method works.
- **Impact:** credentials of every account with a session on the host must be considered stolen. Because the
  operator used `insecurebank\Administrator`, domain-wide compromise is possible.
- **Verdict:** **true positive**. No legitimate process or administrator workflow explains three different dumping
  tools in 74 seconds.

## 5. Indicators of compromise
| Type | Value | Context |
|---|---|---|
| SHA-256 | `38879FE4AA25044DB241B093E6A1CF904BA9F4E999041C0CC039E2D5F7ABA044` | `Outflank-Dumpert.exe` |
| SHA-256 | `2969E70B74A12E3B0441D0BDA498322464A8614421B00321E889756D60AB4200` | `AndrewSpecial.exe` |
| File path | `C:\Users\administrator\Desktop\x64\Outflank-Dumpert-DLL.dll` | DLL loaded by rundll32 |
| File path | `C:\Windows\Temp\dumpert.dmp` | LSASS dump |
| File path | `C:\Users\administrator\Desktop\Andrew.dmp` | LSASS dump |
| Command line | `rundll32.exe .\Outflank-Dumpert-DLL.dll, Dump` | LOLBin execution |
| Account | `insecurebank\Administrator` | Account that ran the tools |
| Host | `alice.insecurebank.local` | Affected workstation |

## 6. Response actions (NIST SP 800-61)
- **Containment:** isolate the host from the network through the EDR; disable `insecurebank\Administrator`
  pending investigation; preserve the two `.dmp` files and a memory image as evidence (hash them first).
- **Eradication:** reset passwords for every account that logged on to the host; if domain admin compromise is
  confirmed, reset `krbtgt` twice (with replication time in between) and review privileged group membership;
  reimage the workstation.
- **Recovery:** return the host to service only after reimaging; monitor the reset accounts for logons from
  unusual hosts (Security 4624 logon types 3 and 10) for at least 30 days.
- **Scoping:** hunt across the estate for the IOC hashes, for `.dmp` files created outside crash-dump folders,
  and for logons by the affected accounts after 07:35 UTC.

## 7. Lessons learned and recommendations
1. **Detection:** keep the access-mask regex; add a rule for Sysmon 11 `*.dmp` files created by non-system
   processes; add a rule for `rundll32.exe` loading a DLL from a user-writable folder.
2. **Hardening:** enable LSA Protection (`RunAsPPL`) and Credential Guard; enable the Microsoft Defender ASR rule
   "Block credential stealing from the Windows local security authority subsystem"; stop using domain admin
   accounts for interactive logons on workstations (tiered administration).
3. **Process:** EDR alerts on LSASS access by unsigned binaries should trigger automatic host isolation.

## 8. Appendix
- Detection rule: `rules/proc_access_win_lsass_memory_access.yml`
- Splunk query: `queries/splunk.spl`; Elastic query: `queries/elastic-lucene.txt`
- Full hunt output: `reports/hunt-2025-11-21-summary.md`
