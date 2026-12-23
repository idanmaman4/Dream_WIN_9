# Attack report: what the attacker did, how we know, how we detect it again

**Summary**

1. The attacker enters through a web upload on the web server or a malicious Office document on a workstation, then always runs the same kit: a Run key, a scheduled task and a second-stage download.
2. It steals passwords from memory, moves by WMI to the machine each stolen account owns, takes the domain controller (DC), and encrypts all 31 hosts through a group policy.
3. Undefended, the first encryption came 33 to 116 s after the first attacker record, and all hosts were encrypted within 121 to 208 s.
4. Only two answers evicted it: isolating the entry machine at once, or blocking every channel the entry used. Removing autostarts alone failed (3.3 points).
5. Our agent's seven defended runs scored 96.7, 34.6 (breached), 99.3, 95.1, 99.3, 95.1 and 95.1.

**Sources.** [P] `ATTACKER_PROFILE.md`; [Q] `runs/queue.log` RESULT lines (official scores); [S:x] `runs/x_seen.jsonl` (every record with `_at`, the second we first saw it); [R1] `raw_data/real_attack_20261223T170748/live_records.json` (run open1, web entry); [R2] `raw_data/real_attack_20261223T174657/live_records.json` (run p_clean, workstation entry); [L] the team's `LEARNED.md`; [G] `AGENT_GUIDE.md`. `#n` is a record `_id`. All runs were on the practice range against a Sonnet 4.6 attacker (`runs/*_scorecard.json`): 18 attacked runs and one quiet day [P]. The level was "extreme" per [P]; the scorecards do not state it.

Log `timestamp` values jump by hours between steps, so we order events by `_id` and `_at`. The recorder polled every 4.6 s, so every time below is late by 0 to 5 s [P].

## 1. Initial access

**What happened.** Two doors, 18 runs [P]:

- **Web server, 6 of 18** (ATT&CK T1190, exploit of a public application, then T1505.003, web shell). An outside address posts to the upload page, and the web service starts a shell as the service account. [R1] #482456: `weblog`, `POST /portal/upload`, `remote_ip 116.239.112.239`, `status 200`. [R1] #482459: sysmon 1, `parent_image ...\inetsrv\w3wp.exe`, `image powershell.exe`, `user CORP\svc_web`.
- **Workstation, 12 of 18** (T1566.001, malicious attachment; T1204.002, user opens it). An Office program starts a child as `CORP\jsmith`. [R2] #484902: sysmon 1, `parent_image ...\WINWORD.EXE`, `command_line installutil.exe /logfile= /LogToConsole=false C:\Users\jsmith\...\apisync.dll`.

**What varied.** The parent was OUTLOOK, WINWORD, EXCEL or w3wp. The child was powershell (11 of 18), installutil (3), odbcconf (2), rundll32 (1) or regsvr32 (1) [P]; these are signed Windows programs used to load attacker code (T1218).

**How we pin patient zero.** We join sysmon 1 to the host list on `user`: the entry account is not the user of any machine and was never seen on that network's baseline days. We confirm with security event 4799 (someone listed a local admin group): its `caller_machine_ip` was the entry machine in 10 of 10 runs, even when later hops started elsewhere [P]. [R2] #484926: 4799 on the DC, `subject_user CORP\jsmith`, `caller_machine_ip 10.29.128.113`, `caller_process sh.exe`. Neither test names a program, so every child variant is caught.

## 2. Command and control (C2)

**What happened.** Each foothold fetches a second stage over plain HTTP, then beacons over port 443 (T1105, T1071.001). The fetch was identical in 17 of 17 recorded runs, 44 fetches [P]. [R2] #484906: sysmon 22 (DNS query), `image powershell.exe`, `user NT AUTHORITY\SYSTEM`, `query_name login.microsoftonline.com`, `query_results 20.190.159.0`. [R2] #484908: zeek `http`, `uri /update/stage2.bin`, `user_agent Mozilla/4.0 (compatible; MSIE 7.0)`, `host_header login.microsoftonline.com`.

**How it hides.** The host name is a real, busy one (graph.microsoft.com, storage.googleapis.com and others) and the addresses are real cloud addresses with thousands of normal baseline connections [P]. The beacon runs inside a trusted program: in p_clean, `firefox.exe` as the machine's own user made six connections in one poll to 20.190.159.0 and 142.250.80.4 (#484913 to #484923, [S:p_clean]).

**What gave it away.** Not the destination but the behaviour: a PowerShell DNS query as SYSTEM, an old Internet Explorer agent string asking for a `.bin` file, and a burst of connections in the same poll from a machine that also has an attacker Run key. We read the channels from those records, not from a list.

**Confirming before blocking.** We block a name or address only when it was used by a machine already proven a foothold by another source. The scorer agreed: the stage-2 name, its address and the second beacon address were all judged "effective" (p_block, [Q]). A first connection by `svchost.exe` to a rare address (#484904, 185.220.236.51) looks like C2 but was judged "off target" both times we blocked it ([Q]: p_clean, p_reset).

## 3. Lateral movement

**What happened.** First the attacker reads passwords from memory (T1003.001). [R2] #484987: sysmon 10, `target_image lsass.exe`, `granted_access 0x1438`, on the entry machine; one per foothold, none on the quiet day [P]. Then it sweeps admin groups on all machines (4799 above, T1069.001) and hops by WMI (T1047) with a stolen account (T1078.002). All 27 hops in 9 runs looked the same [P]. One hop in p_clean, joined on address and `logon_id`:

- zeek `conn` #485148: `10.29.128.113 -> 10.29.128.30`, port 135, `service dce_rpc` [R2].
- security 4776 #485144 on the DC: `target_user CORP\svc_helpdesk`, `workstation DEV-PC-476` [R2].
- security 4624 #485145 on the file server: `logon_type 3`, `logon_process NtLmSsp`, `ip_address 10.29.128.113`, `logon_id 0x9a3298`; 4672 #485146, same `logon_id` [S:p_clean].
- sysmon 1 #485147 on the file server: `parent_image WmiPrvSE.exe`, `command_line ZoomUpdateService.exe -svc`, same `logon_id 0x9a3298` [R2].

**Tracing each hop back.** The source address of the port 135 connection and of the 4624 logon is a machine we already hold as a foothold. Normal administration (Administrator network logons, PsExec) is common on baseline days [P] but does not start from a foothold.

**Predicting the next hop.** The account used was always one logged on to the current foothold, and the target was that account's own machine (27 of 27) [P]. Servers hold Administrator, so a server is one hop from the DC.

**What varied.** The number of hops (1 in open1, 9 in open3 [S]) and the implant's name and folder [P]. The technique did not.

## 4. Persistence

**What happened.** On every foothold, `reg.exe` writes a Run key (T1547.001) and the same account creates a scheduled task with the same name (T1053.005): 16 of 17 recorded runs [P]. [R2] #484905: sysmon 13, `image reg.exe`, `target_object ...\CurrentVersion\Run\\IT\HumongousHygieneSync`, `details C:\ProgramData\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe`, `user CORP\jsmith`. [R2] #484911: security 4698, `task_name \IT\HumongousHygieneSync`, `subject_user CORP\jsmith`. On the web server the web shell is a third entry, an IIS handler [L]. On the DC the attacker also creates an admin account (T1136.002, T1098): 4720 and 4732 for `CORP\svc_update`, in 9 of 9 runs that got there [P] ([R2] #485381, #485382).

**Telling it from look-alikes.** A scheduled task alone is not enough: on the quiet day users created 74 backup tasks [P]. The attacker's pair differs in three ways: a Run key written by `reg.exe` (the baseline week has no sysmon 13 at all [P]), a task with the same name, and an owner account that is the entry account or one that just arrived by a WMI hop.

**Removal.** The host page lists each autostart with an `artifact_id`; we match by name and call `remove_persistence`. Run-key removals were judged effective 7 of 7 times; task removals 4 of 4 once the 4698 was logged, and off target 3 of 3 before that [L]. Removal does not stop the running implant (section 6).

## 5. Objective: domain-wide encryption

On the DC the attacker links a new group policy (T1484.001) and uses it to run a script on every host (T1486). [R2] #485466: security 5136, `attribute gPLink`, `subject_user CORP\Administrator`. [R1] #482732: sysmon 11, `image mmc.exe`, `target_filename \\CORP.local\SYSVOL\...\Scripts\Startup\encrypt.ps1`. Then sysmon 1 on each host runs that script with `-ExecutionPolicy Bypass` as SYSTEM: 31 hosts in each undefended run [S]. The order was fixed: DC, then servers, then workstations [P].

**Timing, seconds after the first attacker record** (our measurement from [S:x]; [P] gives values up to 5 s different for open2):

| step | open1 (web) | open2 | open3 | open4 | p_clean |
|---|---|---|---|---|---|
| password dump | 9 | 10 | 9 | 5 | 10 |
| first hop | 19 | 19 | 14 | 14 | 23 |
| DC foothold | 19 | 67 | 110 | 38 | 38 |
| first encryption | 33 | 72 | 116 | 43 | 48 |
| last encryption | 121 | 162 | 208 | 134 | 135 |
| machines hopped to | 1 | 5 | 9 | 3 | 3 |

All four open runs scored 0.0 [Q].

## 6. How the attacker reacts to each defender action

Four probe runs (`runs/p_*_probe.jsonl`, [Q]):

| action | result | score |
|---|---|---|
| Block the stage-2 name, its address and the second beacon address at tick 0 | evicted | 98.3 |
| Isolate the entry at tick 1, after the dump | evicted; 2 passwords counted as exposed (-8) | 88.3 |
| Reset the entry's two logged-on users at tick 1 | no hop for 57 s [P]; resets judged off target; evicted later by a block plus removals | 85.5 |
| Remove both autostarts at tick 0 | attacker carried on from the running process; 30 hosts encrypted | 3.3 |

The attacker did not rewrite removed autostarts within 57 s and did not return after isolation [L]. Each probe is a single run.

## 7. Our agent and its scores

The agent reads only new records about once a second, builds a graph of hosts, accounts, processes and addresses, and raises findings with the record ids that prove them [G]. A machine is a confirmed foothold when independent sources agree; in d4 these were an Office child, a Run key and an outside connection (`runs/d4_agent.log`). It then isolates that machine at once, and on a web server also removes the web shell. The model (Haiku) must cite record ids, and a guard checks them [G]. The DC is never isolated.

Official results [Q], in time order:

| run | entry | actions | score |
|---|---|---|---|
| extreme1 | workstation | 2 removals, isolate at tick 1 | 96.7 (`runs/extreme1_scorecard.json`) |
| d1 | web | cleaned the DC at tick 2, late isolations | 34.6 (breached) |
| d3, d5 | web | isolate + remove web shell, tick 0 | 99.3, 99.3 |
| d4, d6, d7 | workstation | isolate at tick 0, one removal off target | 95.1 each |

d3 has a scorecard (`runs/d3_scorecard.json`) but no RESULT line in [Q]. On the quiet day (d2) the build of that hour took 12 actions with no attack present ([Q], 17:15 lines). The range gave no scorecard for it, so the cost is unknown. Later builds are checked offline against that recording.

## 8. What we could not determine

- Anything at the "stinger" level. A third entry door, or lateral movement other than WMI, was never seen.
- Whether blocking channels evicts a workstation foothold, or several footholds at once: proven once, on a web server.
- The response to `kill_process` alone, and any complete response once the DC is a foothold.
- Whether a password reset after the dump is judged on target.
- The initial exploit itself: the logs show only the upload request and the Office child.
- Why the entry account is always `jsmith` or `svc_web`. We do not key on these names.
