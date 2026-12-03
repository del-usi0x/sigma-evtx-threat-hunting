# Threat hunting summary

Generated: 2025-11-21 19:16 UTC

- EVTX files: 278
- Records scanned: 37364
- Malformed records skipped: 0
- Files truncated by --max-records: 0
- Findings: 52

## Findings by level

| Level | Count |
|---|---|
| high | 49 |
| medium | 3 |

## Findings by rule

| Rule | Count |
|---|---|
| Windows Security Audit Log Cleared | 24 |
| Suspicious Process Access To LSASS Memory | 24 |
| Scheduled Task Created Pointing To A User-Writable Location | 3 |
| PowerShell Launched With Encoded Command | 1 |

## Timeline (first 100)

| Time (UTC) | Host | Rule | Level | ATT&CK | Details | File |
|---|---|---|---|---|---|---|
| 2019-01-20 07:00:50.800224+00:00 | WIN-77LTAPHIQ1R.example.corp | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=Administrator | discovery_bloodhound.evtx |
| 2019-01-20 07:29:57.863892+00:00 | WIN-77LTAPHIQ1R.example.corp | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=Administrator | discovery_psloggedon.evtx |
| 2019-02-13 18:01:41.593830+00:00 | PC01.example.corp | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=admin01 | DE_RDP_Tunnel_5156.evtx |
| 2019-03-17 19:09:41.328867+00:00 | PC04.example.corp | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Users\IEUser\Desktop\procdump.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_lsass_memdump.evtx |
| 2019-03-17 19:10:03.991455+00:00 | PC04.example.corp | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Windows\system32\taskmgr.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_lsass_memdump.evtx |
| 2019-03-17 19:26:42.116688+00:00 | PC04.example.corp | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=IEUser | net_share_drive_5142.evtx |
| 2019-03-17 19:37:11.661928+00:00 | PC04.example.corp | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x00001010 | sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx |
| 2019-03-18 11:06:25.485214+00:00 | PC01.example.corp | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=user01 | LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx |
| 2019-03-18 11:27:00.438450+00:00 | PC01.example.corp | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=user01 | LM_WMIC_4648_rpcss.evtx |
| 2019-03-18 23:23:37.147709+00:00 | WIN-77LTAPHIQ1R.example.corp | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=administrator | dicovery_4661_net_group_domain_admins_target.evtx |
| 2019-03-19 00:02:00.383089+00:00 | WIN-77LTAPHIQ1R.example.corp | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=administrator | LM_ScheduledTask_ATSVC_target_host.evtx |
| 2019-03-19 23:35:07.524200+00:00 | PC01.example.corp | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=user01 | DE_1102_security_log_cleared.evtx |
| 2019-03-25 09:09:14.916618+00:00 | DC1.insecurebank.local | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=bob | ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx |
| 2019-03-25 21:28:11.073627+00:00 | DC1.insecurebank.local | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=bob | DACL_DCSync_Right_Powerview_ Add-DomainObjectAcl.evtx |
| 2019-04-18 16:58:14.811880+00:00 | IEWIN7 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x00001010 | babyshark_mimikatz_powershell.evtx |
| 2019-04-18 17:01:35.720774+00:00 | IEWIN7 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x00001010 | babyshark_mimikatz_powershell.evtx |
| 2019-04-27 19:27:55.274059+00:00 | IEWIN7 | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=IEUser | CA_chrome_firefox_opera_4663.evtx |
| 2019-04-30 07:23:00.899261+00:00 | IEWIN7 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=D:\m.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x00001410 | discovery_meterpreter_ps_cmd_process_listing_sysmon_10.evtx |
| 2019-04-30 12:43:43.784178+00:00 | IEWIN7 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=\\VBOXSVR\HTools\voice_mail.msg.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001f1fff | CA_sysmon_hashdump_cmd_meterpreter.evtx |
| 2019-05-02 14:50:17.955524+00:00 | IEWIN7 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x0000143a | sysmon_3_10_Invoke-Mimikatz_hosted_Github.evtx |
| 2019-05-08 03:00:11.778189+00:00 | DC1.insecurebank.local | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=administrator | persistence_security_dcshadow_4742.evtx |
| 2019-05-11 17:10:06.342443+00:00 | IEWIN7 | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=IEUser | security_4624_4673_token_manip.evtx |
| 2019-05-11 17:58:54.762533+00:00 | IEWIN7 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=c:\python27\python.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x00001410 | sysmon_20_21_1_CommandLineEventConsumer.evtx |
| 2019-05-11 18:10:42.637533+00:00 | IEWIN7 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=c:\python27\python.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x00101ffb | sysmon_privesc_from_admin_to_system_handle_inheritance.evtx |
| 2019-05-12 00:32:30.211386+00:00 | IEWIN7 | Scheduled Task Created Pointing To A User-Writable Location | medium | T1053.005 | Image=C:\Windows\System32\schtasks.exe; CommandLine="C:\Windows\System32\schtasks.exe" /create /xml c:\users\ieuser\appdata\local\temp\elevator.xml /tn elevator; ParentImage=C:\Python27\python.exe; User=IEWIN7\IEUser | sysmon_1_11_exec_as_system_via_schedtask.evtx |
| 2019-05-27 01:28:42.711006+00:00 | IEWIN7 | PowerShell Launched With Encoded Command | high | T1059.001, T1027 | Image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; CommandLine="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkAG8AdwBzAFwAVABlAG0AcABcADYAagByAHgAawAzAFwAZwBmAGc; ParentImage=C:\Window | discovery_sysmon_1_iis_pwd_and_config_discovery_appcmd.evtx |
| 2019-05-27 15:12:59.578070+00:00 | IEWIN7 | Scheduled Task Created Pointing To A User-Writable Location | medium | T1053.005 | Image=C:\Windows\System32\schtasks.exe; CommandLine=C:\Windows\system32\schtasks.exe  /create /sc minute /mo 1 /tn "eyNQLDvUSuvVPg" /tr "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\\Windows\Temp\svhost64.exe" ; ParentImage=C:\Windows\System32\cmd.exe; User=NT AUTHORITY\SYSTEM | sysmon_exec_from_vss_persistence.evtx |
| 2019-06-21 07:35:37.329185+00:00 | alice.insecurebank.local | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx |
| 2019-06-21 07:35:37.377197+00:00 | alice.insecurebank.local | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx |
| 2019-06-21 07:35:50.259077+00:00 | alice.insecurebank.local | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Windows\system32\rundll32.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx |
| 2019-06-21 07:35:50.264109+00:00 | alice.insecurebank.local | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Windows\system32\rundll32.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx |
| 2019-06-21 07:35:50.729225+00:00 | alice.insecurebank.local | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Windows\system32\rundll32.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx |
| 2019-06-21 07:35:50.749237+00:00 | alice.insecurebank.local | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Windows\system32\rundll32.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx |
| 2019-06-21 07:36:51.681566+00:00 | alice.insecurebank.local | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Users\administrator\Desktop\AndrewSpecial.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx |
| 2019-06-21 07:36:51.682571+00:00 | alice.insecurebank.local | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Users\administrator\Desktop\AndrewSpecial.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx |
| 2019-07-19 15:11:16.487989+00:00 | MSEDGEWIN10 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x00001010 | PanacheSysmon_vs_AtomicRedTeam01.evtx |
| 2019-11-15 08:19:02.298512+00:00 | alice.insecurebank.local | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=bob | 4624 LT3 AnonymousLogon Localhost - JuicyPotato.evtx |
| 2020-02-10 10:08:24.666489+00:00 | MSEDGEWIN10 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=c:\Users\Public\BYOV\ZAM64\ppldump.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x001fffff | DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx |
| 2020-07-07 21:51:39.204636+00:00 | LAPTOP-JU4M3I0E | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Users\Public\tools\SysinternalsSuite\procdump.exe; TargetImage=C:\windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx |
| 2020-07-07 21:51:39.256632+00:00 | LAPTOP-JU4M3I0E | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Users\Public\tools\SysinternalsSuite\procdump64.exe; TargetImage=C:\windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx |
| 2020-07-07 21:51:39.262861+00:00 | LAPTOP-JU4M3I0E | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=C:\Users\Public\tools\SysinternalsSuite\procdump64.exe; TargetImage=C:\windows\system32\lsass.exe; GrantedAccess=0x001fffff | sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx |
| 2020-07-22 20:29:27.321770+00:00 | 01566s-win16-ir.threebeesco.com | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=a-jbrown | kerberos_pwd_spray_4771.evtx |
| 2020-09-02 11:47:39.499107+00:00 | 01566s-win16-ir.threebeesco.com | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=a-jbrown | remote task update 4624 4702 same logonid.evtx |
| 2020-09-15 18:04:36.333990+00:00 | MSEDGEWIN10 | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=IEUser | Runas_4624_4648_Webshell_CreateProcessAsUserA.evtx |
| 2020-09-15 19:28:17.594374+00:00 | 01566s-win16-ir.threebeesco.com | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=a-jbrown | Zerologon_VoidSec_CVE-2020-1472_4626_LT3_Anonym_follwedby_4742_DC_Anony_DC.evtx |
| 2020-09-17 10:57:37.013214+00:00 | 01566s-win16-ir.threebeesco.com | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=a-jbrown | remote_pwd_reset_rpc_mimikatz_postzerologon_target_DC.evtx |
| 2020-09-23 16:49:41.578691+00:00 | 01566s-win16-ir.threebeesco.com | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=Administrator | DE_suspicious_remote_eventlog_svc_access_5145.evtx |
| 2020-10-23 21:57:36.631670+00:00 | MSEDGEWIN10 | Scheduled Task Created Pointing To A User-Writable Location | medium | T1053.005 | Image=C:\Windows\SysWOW64\schtasks.exe; CommandLine=schtasks  /Create /f /XML C:\Users\IEUser\AppData\Local\Temp\sduchxll.tmp /TN DataUsageHandlers; ParentImage=C:\Windows\SysWOW64\cmd.exe; User=MSEDGEWIN10\IEUser | rundll32_cmd_schtask.evtx |
| 2021-12-07 17:33:01.680326+00:00 | MSEDGEWIN10 | Suspicious Process Access To LSASS Memory | high | T1003.001 | SourceImage=Z:\bouss\Downloads\MalSeclogon-master\x64\Debug\MalSeclogon.exe; TargetImage=C:\Windows\system32\lsass.exe; GrantedAccess=0x00001410 | tutto_malseclogon.evtx |
| 2021-12-12 17:57:17.006376+00:00 | 01566s-win16-ir.threebeesco.com | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=a-jbrown | samaccount_spoofing_CVE-2021-42287_CVE-2021-42278_DC_securitylogs.evtx |
| 2022-02-16 10:37:07.251284+00:00 | 01566s-win16-ir.threebeesco.com | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=jbrown | remote_sam_registry_access_via_backup_operator_priv.evtx |
| 2022-05-01 04:40:18.084003+00:00 | wind10.winlab.local | Windows Security Audit Log Cleared | high | T1070.001 | SubjectUserName=admin | NTLM2SelfRelay-med0x2e-security_4624_4688.evtx |
