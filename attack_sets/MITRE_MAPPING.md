# MITRE ATT&CK mapping for the hackathon range

Eight attack stages fit our network: one Windows domain, 1 domain controller, 5 servers and 25 workstations, ending in ransomware across the domain. Cloud, container, Linux and Mac techniques are out, because the range has no such systems and the Linux log is empty.

## Core techniques and the records to inject

Set numbers refer to the synthetic sets in `attack_sets/`.

| Stage | Techniques | Records to write | Harmless look-alike | Sets |
| --- | --- | --- | --- | --- |
| 1. Initial access | T1566.001 malicious attachment, T1189 drive-by download, T1078 stolen account | Sysmon 1: Outlook, Word, Excel or Chrome leads to a script tool. Sysmon 11: dropped file | Office starts PowerShell about 480 times in the baseline week | T1566: 04, 05, 07, 08, 09, 12, 13. T1189: 01, 02. T1078: 11 |
| 2. Execution | T1059.001 PowerShell, T1059.007 JavaScript, T1218.005 mshta, T1218.010 regsvr32 | Sysmon 1 with the full parent chain, then the download: Sysmon 3 and 22, Zeek conn and dns, firewall | The same tools appear in the baseline | All 10 attack sets except 11 |
| 3. Command and control | T1071.001 web, T1071.004 DNS, T1105 tool transfer | Repeated contact from one process to one destination: Sysmon 3 and 22, Zeek conn, dns and http, firewall | 17 new addresses on the live day, contacted with identical 512/148-byte connections | DNS: 09. Web or bare IP: the other 9 |
| 4. Persistence | T1547.001 run key, T1053.005 scheduled task, T1543.003 service, T1136 new account | Security 4698 (task), 7045 (service), Sysmon 1 for `reg.exe`, `schtasks.exe`, `sc.exe` or `net.exe`, plus the entry in `host_details` | About 23 harmless entries per host, some with odd names | Run key: 02, 05, 08, 12, 13. Task: 01, 04, 07, 09, 12. Service: 08, 09, 11, 13. New account: 04, 12 |
| 5. Credential access | T1003.001 LSASS, T1003.002 SAM, T1003.003 NTDS, T1558.003 Kerberoasting | Sysmon 10 on `lsass.exe`, Sysmon 11 for the dump file, Security 4769 with encryption `0x17` | WerFault and rundll32 touch LSASS and write `lsass.dmp` in the baseline | LSASS: all except 02, 04. SAM: 09. NTDS: 08. Kerberoasting: 04 |
| 6. Discovery | T1087 accounts, T1018 hosts, T1482 domain trusts, T1135 shares | Sysmon 1: `whoami`, `net`, `nltest`, `systeminfo` under one parent. Port 445 checks across servers | None in the baseline | Commands: all 10. Shares: 08 |
| 7. Lateral movement | T1021.002 admin shares with T1569.002 service, T1047 WMI, T1021.006 WinRM, T1021.001 RDP, T1053.005 remote task | Zeek conn on port 445, 135, 5985 or 3389. Security 4624 type 3 or 10, 4672, 7045. Sysmon 1 on the target | PsExec by Administrator, 1,600 times in the baseline week | Service: 05, 07, 08, 09, 12, 13. WMI: 01, 12. WinRM: 11, 13. RDP: 11. Task: 04. Failed attempt: 02 |
| 8. Impact | T1484.001 group policy, T1490 backup deletion, T1486 encryption | Sysmon 1: `vssadmin delete shadows`. Sysmon 11: renamed files and a ransom note, a few hosts per 2-minute step | None in the baseline | Group policy: 04, 05, 08, 12. Encryption: 01, 04, 05, 08, 09, 12 |

## Supporting techniques

| Technique | How it is used |
| --- | --- |
| T1036 masquerading, T1027 encoded commands | Mixed into other stages: vendor-like file names, encoded PowerShell |
| T1562.001 disabling protection, T1070.001 clearing logs | Command lines only, in sets 01 and 05 |
| T1560 and T1041 packing and sending files out | Large outbound connections, in sets 11 and 12 |
| T1190 exploiting the web server | Not injected: the live day has no web server records |
| T1110 password guessing | Not injected: Security 4625 appears 96 times in the baseline and never on the live day |
| T1055 process injection, T1112 registry changes | Not injected as separate steps: our logs have no direct record of them |

## Out of scope

- **Reconnaissance and resource development (TA0043, TA0042):** they happen outside the network and leave no logs.
- **Cloud and containers:** for example T1651, T1610, T1537, T1578.
- **Linux and Mac:** for example T1647.
- **Hardware and physical access:** for example T1200, T1091, T1052, T1542.
- **Audio, video and screen capture (T1123, T1125, T1113):** no log would show them.

## Rules for a realistic injection

- **Same event types:** use the kinds the live day already contains. The one exception is Security 4778 for RDP, which exists in the baseline.
- **Same counters:** record ids and process ids continue the range’s own sequence.
- **One consistent story:** a process keeps its id, user and logon across all logs, and every file is written before it runs.
- **Irregular timing:** the attacker pauses between steps, and beacon gaps are drawn anew each time.
- **No single giveaway:** where the baseline has a look-alike, the attack should resemble it. The link between steps on the same host is what reveals the attacker.

## Basis

The mapping comes from the Dream\_WIN\_9 logs, the ATT&CK v13.1 file in that folder and the organizers’ documents. We have not seen the organizers’ real attack, so the likelihood of each technique is an estimate.
