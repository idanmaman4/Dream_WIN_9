# Attack coverage: where the defender agent is weak

Reviewed 2026-12-23: `agent_src/` (built into `defender_agent.py`), with `agent.py` for comparison.

**How sure we are.** **[T]** tested offline today. **[C]** read from the code. **[A]** assumption, mostly because we have never seen that record on this range. "Auto" means the action list from `fallback()`, which runs without Haiku. Haiku was not run, so it may do more than "auto" in places.

**Short on time?** Read the verdict, weak spots 1 to 5 and "Suggested order"; the rest is reference.

## Verdict

**The agent is strong when the attacker starts a new program, and weak when the attacker uses stolen accounts, trusted programs or Windows' own admin channels.** That second group is also where current ransomware crews and ARTEX operators work.

- **Good:** on both recorded real attacks it raises a level 3 finding in the same second as the break-in, and it catches each WMI hop to a server **[T]**.
- **Fragile:** if that first minute is missed (we join late, or a new entry trick), it goes blind until the next new program or autostart entry. In one recording that was 7.5 hours of range time, although three clear signals were in the logs **[T]**.
- **Cheapest win:** four signals the code ignores never appear on normal days and appear in all three recorded attacks. A 25-line prototype gave **0 false alarms** on a full normal day (69,060 records) and on the clean live hours **[T]**.

| Unused signal | Normal days | The three recorded attacks |
|---|---|---|
| Event 4799: one machine lists the local admins of others | 0 | all 3; all 31 machines listed, 51 min to 3 h 17 min before the first hop |
| A program that never looks up outside names calls outside (Sysmon 3) | 0 | all 3 |
| Internal Zeek connection on a port other than 445 | 0 | all 3; port 135 at every hop |
| Event 4776 for a service or admin account; it names the source machine | 0 | all 3; at every hop |

Times are range time, not wall-clock time.

## Weak spots, ranked by likelihood × score impact

### 1. C2 hidden in a trusted program, to a shared address (T1102, T1071.001, T1055)
- **Attacker:** moves the implant into `OfficeClickToRun.exe`, `MpCmdRun.exe`, `elevation_service.exe` or `svchost.exe`, and calls addresses that normal traffic also uses. Seen in all three recordings. CrowdStrike reports C2 through OneDrive and the Graph API in an ARTEX campaign [3].
- **Logs:** Sysmon 3 (`image`, `destination_ip`, `process_id`). On servers also Zeek `conn` and firewall `src_ip`: no server ever called outside on a normal day.
- **Today:** level 1 for `OfficeClickToRun`, nothing for `svchost`, no action **[T]**. `svchost.exe` is skipped (`p2_detect.py:191`). A known address gives level 1 (`:192`) or drops the finding (`:196`). `p_pop` refuses to block shared addresses (`p3_plan.py:146-162`), which is correct.
- **Detect:** level 3 if a server calls outside at all, or if a workstation program that never made a Sysmon 22 lookup on normal days calls outside. Do not test "never in Sysmon 3": Chrome fails that test on 25 machines **[T]**.
- **Contain:** never block the address. Isolate a workstation (0.8 points) or a server other than the file server (no availability cost). For the file server and DC, remove the autostart entry and rely on having cut the earlier machines: in the one recording with host pages, the implant was not in their process lists **[T]**, so there was nothing to kill.
- **False alarms:** none in our data. An updater unseen all week could trigger it, so give updaters in Program Files level 2 until a second signal appears.

### 2. The group policy push gets no answer until files are being encrypted (T1484.001)
- **Attacker:** from the DC, links a policy that runs the encryptor everywhere. The Gentlemen crew ships this as a `--gpo` switch [6].
- **Logs:** eventlog 5137 and 5136 (`object_class`, `attribute`=`gPLink`), plus Sysmon 11 by `mmc.exe` writing `ScheduledTasks.xml` and a startup script under `\Policies\{...}\Machine\`.
- **Today:** detected at level 3 (`p2_detect.py:124-128`, `168`) but with **zero isolations** **[T]**. One policy change scores 0.3 (`p3_plan.py:258-260`), and the rollout response needs 0.75 (`:367`). In the recording the policy came at 19:11 and the first encrypted files at 20:53. The DC and servers went first, one machine every two minutes. The SYSVOL files alone give no finding above level 1.
- **Detect:** level 3 for a script, program, `ScheduledTasks.xml` or `scripts.ini` written under `\SYSVOL\` or `\Policies\{`. `agent.py` already has this rule **[T]**.
- **Contain:** if a policy change joins a case that already has a foothold, treat it as a rollout: isolate the servers other than the file server at once, then reset the account that made the change. Add workstations at the first encrypted file. Never isolate the DC before that.
- **False alarms:** 5136 and 5137 never occur on normal days. Without a foothold, do not isolate.

### 3. Pass-the-hash and stolen admin accounts (T1550.002, T1078, T1021)
- **Attacker:** signs in to a server with a stolen hash or password. The FBI lists pass-the-hash, pass-the-ticket and WinRM for ARTEX [1].
- **Logs:** 4776 on the DC (`target_user`, `workstation`, `status`), 4624 type 3 on the target, Zeek `conn` port 135 / `dce_rpc`.
- **Today:** a service account gives one level 2 finding and no action **[T]**. `CORP\Administrator` gives **nothing**: it is excluded by name (`p2_detect.py:153`) because its 4624 logons are normal here. Its 4776 is not normal, and no detector reads 4776.
- **Detect:** level 3 for a successful 4776 by an admin or service account with no 4776 on normal days. Set `src` from `workstation`.
- **Contain:** isolate the source workstation, then reset the account. This arrives with the hop, so it protects the next machine.
- **False alarms:** none in our data; 4776 is always an ordinary user on normal days. A plain user account used this way stays invisible.

### 4. The reconnaissance sweep before the first hop is ignored (T1069.001, T1018)
- **Attacker:** lists the local administrators of every machine from the first foothold, usually with `Get-LocalGroupMember`.
- **Logs:** 4799 on each target (`caller_machine_ip`, `subject_user`), and Sysmon 1 with the command.
- **Today:** no finding **[T]**. No code in `agent_src/` reads 4799 **[C]**. `agent.py` catches the command, not the event.
- **Detect:** level 3 when one `caller_machine_ip` appears in 4799 on three or more machines.
- **Contain:** isolate that workstation. With the break-in hidden from the agent, this alone produced the right isolation before the first hop in all three recordings **[T]**.
- **False alarms:** none in our data. A real IT inventory tool would look the same.

### 5. A backdoor admin account can be left active by a bug (T1136, T1098)
- **Logs:** 4720 then 4732, as in both real recordings.
- **Today:** `disable_account` is proposed at 0.80, then refused as "evidence of compromise too weak" **[T]**. `p3_plan.py:360` overwrites the account's score with the weaker of its two findings. It bites when the case is not yet near-certain, for example after a late join. In the full recordings the action passed.
- **Fix:** `s["just"][n]=max(p,s["just"].get(n,0))`. With it the guard accepts **[T]**.
- **Also missed:** an existing user added to Domain Admins (4728) is level 3 with no action. 4722 (account enabled) is not read. 4724 (password reset) is ignored when an admin does it (`p2_detect.py:162`), which a stolen admin account will be.
- **False alarms:** none expected; 4720 and 4732 never occur on normal days.

### 6. Lateral movement other than WMI with a new program (T1021.001, .003, .006, T1563.002)
- **Attacker:** uses RDP (about 85% of ransomware intrusions in Mandiant's 2025 cases [7]), WinRM or DCOM.
- **Today [T]:** WinRM with a `cmd.exe` child is caught and contained. WinRM seen only on the network, `Invoke-Command` on the source, and a DCOM shell from `mmc.exe` or `explorer.exe` get no action. RDP by a service account is level 2, by Administrator nothing. `tscon` gives only an anomaly.
- **Detect:** (a) level 3 for any internal Zeek port never used on normal days (5985, 3389, 135, 22), with `src` set. Normal RDP logons here leave no 3389 record. (b) level 3 for `mmc.exe` or `explorer.exe` starting `cmd.exe` or PowerShell on a server (0 on normal days). (c) add `tscon` to `D_CMD`.
- **Contain:** isolate the source workstation; isolate the target if it is a server other than the file server.
- **False alarms:** none in our data. **[A]** The simulator may not write these ports the way real Zeek does.

### 7. Easy rewordings slip past the command patterns (T1490, T1562.001, T1070.001)
- **Attacker:** an LLM varies commands freely. Akira used `Get-WmiObject Win32_Shadowcopy | Remove-WmiObject` [5].
- **Today:** the patterns at `p2_detect.py:10-22` miss all of these **[T]**: that PowerShell form, `diskshadow /s`, `wevtutil clear-log`, `sc config WinDefend start= disabled`, the `DisableAntiSpyware` registry value, and Defender events that report protection off (`d_auth:169` reads only 1116 and 1117). The common forms are caught and contained. `agent.py` catches the first, fourth, fifth and Defender cases.
- **Detect:** match `win32_shadowcopy.*(remove|delete)`, `diskshadow`, `wevtutil.*(cl|clear-log)`, `sc.*config.*windefend.*disabled`. Read Defender `rtp` or `tamper_protection` other than `enabled`, and registry values under `\Policies\Microsoft\Windows Defender\`.
- **Contain:** isolate a server or workstation; on the DC, kill the process.
- **False alarms:** none in our data; Defender status is always `enabled`.

### 8. Quiet credential theft (T1558.003, T1558.004, T1003.006, T1110.003, T1649)
- **Attacker:** the FBI lists Kerberoasting, DCSync and resource-based delegation for ARTEX [1]. Sophos' ARTEX test reached domain admin through a certificate and a changed DNS host name [4].
- **Today [T]:** RC4 Kerberoasting and a DCSync 4662 with our guessed field names are caught. Missed: AES Kerberoasting (25 services in under a minute), AS-REP roasting (4768 with `0x17`), DCSync with the real Windows GUID form, sprays seen as failed 4776 or 4768, certificate events 4886/4887, and 5136 on `msDS-AllowedToActOnBehalfOfOtherIdentity` or `msDS-KeyCredentialLink`. The DNS host name trick is level 3 with no action.
- **Detect:** six or more service names per user in 10 minutes (the normal maximum is 3); any 4768 with `0x17` or `0x18`; five or more users failing from one machine; GUIDs `1131f6aa`/`1131f6ad` in any 4662 field; those two attributes in 5136.
- **Contain:** isolate the source workstation, then reset only the account shown in use. Do not reset every requested service account: unproven privileged resets cost double.
- **False alarms:** low. **[A]** We have never seen 4662, 4886, 4887 or a failed 4776 here, so match on any field.

### 9. Tunnels and remote-management tools in Program Files (T1572, T1219)
- **Attacker:** cloudflared, AnyDesk or RustDesk as a service, or `ssh -R`. Mandiant saw remote-management tools in about 24% of cases and cloudflared in about 8% [7]. The FBI names Chisel and SoftEther [1].
- **Today [T]:** Chisel in ProgramData and RustDesk on a server are contained. `cloudflared` on a server to a shared address, AnyDesk on a workstation, `ssh.exe -R` and `netsh portproxy` get no automatic action. New software in Program Files made by LocalSystem is held at level 1 (`p2_detect.py:105`).
- **Detect:** the rule from weak spot 1 covers the first three. Add `ssh.*\s-[RD]\s`, `portproxy add`, `tunnel run` and `client .* R:` to `D_CMD`.
- **Contain:** remove the service, kill the process, and block the address only if it is new. Isolate if the address is shared.
- **False alarms:** low; a real software rollout would hit many machines at once.

### 10. Slow DNS C2, exfiltration to cloud storage, in-place encryption (T1071.004, T1567, T1486)
- **Today [T]:** missed: 40 DNS names with 16-character labels (the limit is 30, `p2_detect.py:185`), long names seen only in Sysmon 22, 80 MB to a shared address (`:196`), `rclone`, and 60 files rewritten without a new ending (`:97`).
- **Detect:** 20 or more never-seen names under one new domain from one machine; more than 5 MB out in one connection whatever the address (the normal maximum is 9 KB); one program outside Office writing 30 or more documents in 5 minutes.
- **Contain:** sinkhole a new domain; isolate the machine for uploads to shared addresses. Treat in-place rewriting as a rollout only on two or more machines, because a rollout proposes isolating **30 machines at once** from a single one **[T]**.
- **False alarms:** low for DNS and uploads, medium for document rewriting.

## Coverage table

All rows **[T]** unless marked. "Partly" means some forms are missed or no automatic action follows.

| Technique | Graph agent | `agent.py` rules |
|---|---|---|
| Pass-the-hash T1550.002 | Partly: level 2; Administrator missed | Missed |
| Pass-the-ticket, golden ticket T1550.003, T1558.001 | Partly: level 2 | Missed |
| Kerberoasting T1558.003 | Partly: RC4 only | Partly: RC4 only |
| AS-REP roasting T1558.004 | Missed | Missed |
| DCSync T1003.006 | Partly: guessed fields only | Missed |
| LSASS / NTDS dump by command T1003 | Detected | Detected |
| LSASS read by `rundll32`, same as the decoy | Level 1, correct: normal here | Missed, correct |
| Certificate abuse T1649 | Partly: DNS host name only, no action | Missed |
| Delegation, shadow credentials T1098 | Missed | Missed |
| WMI T1047 | Detected, contained | Detected |
| WinRM T1021.006 | Partly: needs a child process | Partly |
| PsExec T1569.002 | Partly: needs a child process; install alone is normal here | Partly: odd service path only |
| DCOM T1021.003 | Missed | Partly: `mmc.exe` form |
| Remote scheduled task T1053.005 | Partly: writable folders only | Partly |
| RDP, RDP hijack T1021.001, T1563.002 | Partly: hijack through a service only | Partly: `tscon` command |
| SSH, cloudflared, portproxy T1572 | Partly: Chisel detected | Partly: Chisel, portproxy |
| Remote-management tools T1219 | Partly: servers only | Partly: AnyDesk install |
| DNS C2 T1071.004 | Partly: long names only | Missed |
| C2 through shared cloud addresses T1102 | Missed | Missed |
| Process injection T1055 | Missed; never logged here, visible only by its connections | Missed |
| DLL side-loading T1574.001 | Partly: level 2 file write; image loads never seen here | Partly |
| Living-off-the-land tools T1218 | Partly: `msbuild`, `installutil` yes; `cmstp`, `pcalua` no | Partly: `msbuild`, `cmstp` |
| Group policy T1484.001 | Partly: detected, no containment | Partly: SYSVOL file only |
| Backup deletion T1490 | Partly | Partly: no `diskshadow` |
| Log clearing T1070.001 | Partly: `clear-log` missed | Partly: same gap |
| Defender tampering T1562.001 | Partly | Detected |
| New admin account T1136 | Partly: detected, action can be refused | Missed as an event; `net user /add` has a rule **[C]** |
| Password spray T1110.003 | Partly: 4625 with an address only | Missed |
| Web shell, SQL `xp_cmdshell` T1505.003, T1190 | Detected | Detected |
| NTLM relay T1557.001 | Partly: DC account from the wrong machine | Missed |
| Coercion T1187 | Missed; a DC calling a workstation on 445 never happens normally | Missed |
| Exfiltration T1041, T1567 | Partly: over 50 MB to a new address | Partly: `rclone` |
| Encryption T1486 | Partly: new file ending only | Partly: same |

**Not visible in these logs [A]:** offline cracking, forged AES tickets before use, LSASS access disguised as a decoy, driver loads used to stop Defender, Entra ID and SAML abuse.

## Suggested order

1. Fix the one-line bug (5).
2. Add the four unused signals (1, 3, 4, 6a) as level 3 findings. All four are prototyped.
3. Treat a policy change plus a foothold as a rollout (2).
4. Widen the command patterns (7), then the credential rules (8).

## What was tested, and limits

- 86 synthetic cases and one clean control through `detect()`, `plan()` and `fallback()` over real background, plus both real recordings. The prototype also ran on `data/20261223T124101Z-attack`. Scripts: `/Users/igalmaman/.claude/jobs/0470b673/tmp/cover/`.
- **Not tested:** Haiku's decisions, live timing, and the timed isolation of confirmed footholds in `b_fall` (`p4_brain.py:494`), which can isolate more than "auto" shows.
- "Normal days" come from one world's capture, so zero false alarms there is good evidence, not proof. For the real recordings we also used that world's normal days, because theirs were not saved.
- The `agent.py` column comes from one combined run of the synthetic cases, showing whether a rule fires, not what the model then does.

## Sources

1. FBI FLASH on ARTEX, 13 Nov 2026 (table of observed techniques): <https://www.ic3.gov/CSA/2026/261113.pdf>
2. FBI announcement, 5 Dec 2026 (spraying, service accounts, web shells): <https://www.ic3.gov/PSA/2026/PSA261205>; CISA alert, 30 Nov 2026 (disabled security tools, bursts, odd outbound traffic): <https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks>
3. CrowdStrike on VAPOR PANDA and ARTEX, 10 Dec 2026, the newest we found (golden ticket, reverse SSH, C2 through OneDrive, side-loading): <https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/>
4. Sophos: <https://www.sophos.com/en-us/blog/two-days-to-domain-admin-an-artex-experiment> and <https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign>
5. The DFIR Report, Bumblebee and AdaptixC2 to Akira, 29 Jun 2026: <https://thedfirreport.com/?p=50310>
6. Check Point, The Gentlemen, 20 Apr 2026: <https://research.checkpoint.com/2026/dfir-report-the-gentlemen/>
7. Google / Mandiant ransomware figures for 2025, 16 Mar 2026: <https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape>
8. Also read: Arctic Wolf on Anubis and cloudflared, 30 Jun 2026: <https://arcticwolf.com/?p=133342>; Cisco Talos Q2 2026: <https://blog.talosintelligence.com/ir-trends-q2-2026/>
9. Technique ids: <https://attack.mitre.org/techniques/enterprise/>. Ids follow the numbering used in our code; some newer rules in `our_rules.py` use renumbered ids (T1685 for T1562.001).

Source 1 was read page by page for its technique table. The others were read through an automated page summary, so check exact figures before quoting them in the contest report.
