# Detection log

Dataset: EVTX-ATTACK-SAMPLES, 278 EVTX files, 37,364 records. Hunter: `tools/hunt_evtx.py`.

## Run 1 (2025-11-21): 28 findings

| Rule | Findings |
|---|---|
| Windows Security Audit Log Cleared | 24 |
| Scheduled Task Created Pointing To A User-Writable Location | 3 |
| PowerShell Launched With Encoded Command | 1 |
| Suspicious Process Access To LSASS Memory | **0** |
| Microsoft Defender Protection Disabled Via PowerShell | 0 |

**Problem:** the dataset contains at least 13 known LSASS dumping samples, yet the LSASS rule fired zero times.

**Root cause 1: log format.** An exploration of all Sysmon event 10 records targeting `lsass.exe` showed
masks such as `0x00001010` and `0x001fffff`. This Sysmon version zero-pads the value, while the rule matched
`contains: '0x1010'`, which can never match `0x00001010`.

**Root cause 2: over-broad filter.** The rule excluded every process under `C:\Windows\System32\`. That hid
`rundll32.exe` and `taskmgr.exe`: both classic credential theft paths
that run from System32.

## Fix
- Access mask matched with an anchored regex: `^0x0*(1010|1410|1438|143a|147a|1f0fff|1f1fff|1f2fff|1f3fff|1fffff|101ffb)$`
- Filter narrowed to exact paths of known-benign processes and to the Defender engine under its platform folder
- Encoded PowerShell rule: added the short flags `-e`, `-enco*` and the `/e` variants that malware commonly uses
- 5 new unit tests lock in these cases 

## Run 2 (2025-11-21): 52 findings

| Rule | Findings | Assessment |
|---|---|---|
| Suspicious Process Access To LSASS Memory | **24** (was 0) | All in credential-dumping samples: Mimikatz, Invoke-Mimikatz, ProcDump, Task Manager, Dumpert, AndrewSpecial, PPLdump, MalSeclogon, Meterpreter, handle-inheritance privesc. `services.exe` in the PPLdump sample stays filtered as intended. |
| Windows Security Audit Log Cleared | 24 | True positive for the technique. Most occur at the start of a recording: the dataset author cleared logs before each test. In a real network each one is investigated; here the context is benign. |
| Scheduled Task Created Pointing To A User-Writable Location | 3 | True positives: task from `%temp%` XML (privilege escalation), task running a binary from a shadow copy (persistence), task created via rundll32/cmd. |
| PowerShell Launched With Encoded Command | 1 | True positive (IIS config discovery). The other PowerShell samples are script-block logs (event 4104), which this rule does not cover. |
| Microsoft Defender Protection Disabled Via PowerShell | 0 | No matching sample in the dataset; logic covered by unit tests. |

## Next improvements
- Add a `ps_script` rule for event 4104 so encoded or obfuscated script blocks are covered.
- Add a Sysmon 11 rule for `.dmp` files written by non-system processes.