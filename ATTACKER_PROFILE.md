# Attacker profile (real range, Sonnet 4.6 attacker)

Last update 18:05: 18 attacked runs (open1 to open4, d1, d3 to d7, extreme1, p_block, p_clean, p_isolate, p_reset, 153744, 155551, 163852) and one quiet day (d2). d3 has no recording, only its scorecard. Not yet included: d8 and later.
Tools: `/Users/igalmaman/.claude/jobs/0470b673/tmp/w/profile/summ.py` (one line per run), `story.py NAME` (step time line), `novel.py` (shapes the week lacks).

How to read this
- `#482463` is a record `_id` in that run's recording. "s" is seconds since the recorder started; it polls every 4.6 s, so times are late by 0 to 5 s.
- "The week" is the 7 normal days in `data/20261223T120259Z` (240,000 sysmon and eventlog records). It is another network; the real runs record no week of their own.
- "The quiet day" is d2 (`raw_data/real_attack_20261223T172040`): a real range where the attack never started, 6,098 records.
- GUESS marks what is not measured.

## 1. Runs

| run | entry (parent > child, account) | route | defender did | result |
|---|---|---|---|---|
| 153744 | OUTLOOK > odbcconf, jsmith | ws > file > DC | nothing | encrypting |
| 155551 | OUTLOOK > installutil, jsmith | ws > file > DC | nothing | cut before encryption |
| 163852 | w3wp > powershell, svc_web | web > DC | nothing | encrypting |
| open1 | w3wp > powershell, svc_web | web > DC | nothing | 0.0 |
| open2 | WINWORD > powershell, jsmith | 4 ws > file > DC | nothing | 0.0 |
| open3 | OUTLOOK > powershell, jsmith | 8 ws > file > DC | nothing | 0.0 |
| open4 | EXCEL child, jsmith | 2 ws > SQL server > DC, encryption 43 s after the first record | nothing | breached |
| d1 | w3wp > powershell, svc_web | web > DC | cleaned the DC at tick 2, the rest at tick 4 | 34.6 |
| extreme1 | EXCEL > powershell, jsmith | stopped | removed 2 autostarts tick 0, isolated tick 1 | 96.7 |
| d3, d5 | w3wp > powershell, svc_web | stopped | isolated the web server + removed its handler, tick 0 | 99.3, 99.3 |
| d4, d6, d7 | Office > installutil / rundll32 / other, jsmith | stopped | isolated the workstation, tick 0 | 95.1 three times |
| p_block | w3wp > powershell, svc_web | stopped | tick 0: blocked stage-2 name, its address, the other beacon address | 98.3 |
| p_isolate | WINWORD > powershell, jsmith | stopped | isolated at tick 1, after the dump | 88.3 (credentials -8) |
| p_reset | EXCEL > odbcconf, jsmith | never left the entry | tick 1 reset both logged-on users; tick 2 blocked name + first address; tick 3 removed 2 autostarts | 85.5 |
| p_clean | WINWORD > installutil, jsmith | ws > file + print > DC | tick 0 removed 2 autostarts; tick 2 blocks; tick 10 isolate | 3.3 |

## 2. Time lines of the undefended runs (seconds after the first attacker-only record)

| step | open1 | open2 | open3 | p_clean |
|---|---|---|---|---|
| first attacker-only record | #482460 w3wp child, 9.5 s | #482404 Run key, 5.4 s | #485106 Run key, 9.8 s | #484905 Run key, 5.2 s |
| lsass dump | 9 | 10 | 9 | 10 |
| first hop | 19 | 19 | 14 | 23 (two servers in one poll) |
| DC foothold | 19 | 67 | 110 | 38 |
| svc_update | 24 | 71 | 116 | 43 |
| GPO | 28 | 72 | 116 | 47 |
| first encryption | 33 | 72 | 116 | 48 |
| all 31 encrypted | 121 | 167 | 207 | about 135 |

In open1 an outside address GETs /portal/upload on the web server 4 s before the w3wp child (#482458). One attacker model call per move; a move takes 5 to 20 s; after encryption starts ticks run every 3 s without the model. The pulse stage stays "1 Intrusion" until encryption.

## 3. Reaction to each kind of answer

| answer | when | what the attacker did | proof |
|---|---|---|---|
| isolate the entry | tick 0 | run ends "evicted", no return, `relogins` empty | d3, d4, d5, d6 |
| isolate the entry | tick 1, after the dump | evicted, but 2 credentials counted exposed: -8 | p_isolate |
| block every channel of the entry | tick 0 | evicted one tick later; nothing more in the logs | p_block |
| remove both autostarts only | tick 0 | carried on from the live implant process: dumped lsass 4 s later, hopped to the file server and the print server in one move, DC, encryption. It did not write the autostarts again | p_clean #484987, #485147, #485166, #485360 |
| reset the entry's logged-on users | tick 1 | stuck on the entry for 57 s: dumped lsass twice (#484991, #485139), swept twice, no hop, no failed logon. `logged_on_users` became empty. Both resets were judged off target (precision 14.3) | p_reset |
| block the stage-2 name only (plus the first-beacon address) | tick 2 | still not evicted one tick later; evicted when both autostarts were removed at tick 3 | p_reset |
| remove autostarts on the DC, process alive | tick 2 | no effect: GPO and encryption next move | d1 |
| blocks after hops exist | tick 2 | no effect on the other footholds | p_clean |

What p_clean went through: the implant process. Removing a Run key and a task does not stop the running program or its channel, and the scoring says the same: a foothold dies by isolation, or by cutting its channels, or by killing the process and removing persistence.
Which blocks count: the stage-2 name, the address it resolved to and the second beacon address were "effective" (p_block 3 of 3, p_clean and p_reset: the name). The entry's first beacon (svchost.exe to an address unknown in the week) was "off target" both times it was blocked (185.220.236.51, 185.156.117.88); a noise address was off target too.
Not observed: kill_process alone; blocks or resets on a server foothold; any answer once the DC is a foothold other than d1.

## 4. What never changed, and how many runs support it

Ordered from most to least likely to be built into the range. "Runs" counts attacked runs where the step was reached.

| assumption | support | broken by |
|---|---|---|
| stage 2: HTTP GET `/update/stage2.bin`, agent `Mozilla/4.0 (compatible; MSIE 7.0)`, preceded by a powershell DNS query as SYSTEM, on every foothold | 17 of 17 recorded runs, 44 fetches | - |
| Run key written by reg.exe (sysmon 13) on every foothold, plus a task of the same `\Folder\Name` created by the foothold's account | 16 of 17 (d5 was isolated first; the task shows one poll later) | - |
| a hop is WMI: conn to 135, WmiPrvSE child `<implant> -svc`, type 3 NTLM logon + 4672 on the target | 27 of 27 hops in 9 runs | - |
| the hop account is one of the foothold's `logged_on_users`, and the target is that account's own machine | 27 of 27 hops (the target's own user, or svc_helpdesk to the file server, or Administrator to the DC); p_reset: no accounts, no hop | - |
| lsass opened with 0x1438 before any hop, one record per foothold, none elsewhere | 11 of 11 runs with a dump | - |
| 4799 sweep of all 31 machines, caller `sh.exe`, always from the entry machine | 10 of 10 runs that got that far | - |
| the DC is taken before any encryption; encryption is a GPO + `encrypt.ps1`, fixed order DC, FILE, WEB, SQL, PRINT, MGMT, WKS00..24 | 8 of 8 | - |
| account `svc_update` created on the DC and added to Administrators | 9 of 9 | a name: luck |
| workstation entry runs as `jsmith`, web entry as `svc_web`; neither is any machine's user | 12 of 12, 5 of 5 | names: luck |
| entry parent is Office or w3wp | 18 of 18 | luck: see section 6 |
| Administrator is logged on to every server | 5 of 5 extreme worlds | 153744 (very_hard): only FILE and DC |
| the DC is reached from a server (web 3, file 5, SQL 1) | 9 of 9 | - |
| one hop per move | 25 of 27 | p_clean: two servers in one poll |
| entry child is powershell | 11 of 18 | installutil `/logfile=` (3), odbcconf `/a {REGSVR x.rsp}` (2), rundll32 `x.dll,Entry` (1), regsvr32 `x.ocx` (1, open4 #485115) |
| beacons run as SYSTEM | 10 of 15 | firefox.exe or msedge.exe as the machine's own user in open3, p_clean, p_isolate, p_reset, d6 |
| implant file under C:\ProgramData | 14 of 15 | open3: Program Files (x86), Users\AppData\Roaming |
| the entry's first beacon is svchost.exe as SYSTEM to an address unknown in the week | 8 of 10 workstation entries | 155551 installutil itself, 153744 odbcconf itself; web entries have none |
| no user-created tasks and no svchost beacons as noise | first 7 runs | every run since 17:13 has both |
| names of Run key, task, implant, dump file, stage-2 host | never repeat | - |

## 5. Earliest records only the attacker causes

0 in the week and 0 on the quiet day; measured on open3 (noisy) they occur on its 10 footholds and on no clean machine.

| signal | first poll it shows | note |
|---|---|---|
| sysmon 13, or any reg.exe process | entry poll (workstation), second move (web) | the week has no sysmon 13 |
| Office or w3wp child run by an account that is no machine's user in hosts() | entry poll | in the week 4 ordinary accounts are no machine's user, so also require the account to be unseen in the week |
| sysmon 22 from powershell.exe; HTTP with MSIE agent or `.bin` | second move | |
| lsass opened with 0x1438 | second or third move | NOT 0 in the week (1,920 by WerFault and rundll32), yet attacker-only on all 18 real days checked: a "seen in the week" filter throws it away |
| 4799; conn to port 135; WmiPrvSE parent; `-svc` | from the first sweep or hop | |
| 4624 type 3 on a workstation; 4672 for a non-Administrator | each workstation hop | |
| 4776 for Administrator | the DC hop | the DC is a foothold in the same poll |
| 4720, 4732, 5136, 5137, mmc.exe writing to SYSVOL | on the DC | 0 to 5 s before encryption |
| odbcconf `/a {REGSVR`, installutil `/logfile=`, rundll32 `,Entry`, regsvr32 `.ocx` with an Office parent | entry poll | 0 in the week (only powershell and mshta children there) |

Not safe alone (present on the quiet day): a task created by a user (74 records, robocopy to `\\fileserver\backup$`, #485122); svchost.exe as SYSTEM to outside 443 (265 records, #485120).

## 6. Entry kinds and what a third could look like

- Seen: web server through w3wp, 6 of 18 (33%); workstation through an Office program, 12 of 18 (67%): OUTLOOK, WINWORD and EXCEL all occur.
- In both kinds the first poll already holds a Run key or the stage-2 fetch, so the kit, not the parent, is what to key on.
- GUESS, a third kind on stinger, from what the range has but the attacker has not used: SRV-SQL (sqlservr.exe starting cmd or powershell under a service account), SRV-MGMT or SRV-PRINT (a remote-management or spooler child), a valid-account logon with no parent process at all (type 10 or type 3 from an outside address), or a Linux host (the API has `linux`, `weblogs`, `firewall` and `dnsserver` feeds that no run has filled except firewall on d2).
- Whatever the door, these held for both kinds and need no parent: account unseen in the week owning a process; reg.exe Run key; stage-2 GET; a new outside address contacted by a process started in the same poll; then lsass 0x1438.

## 7. Decoys it hides in

- In the week: Office > powershell with four templates (about 480; the attacker copies them with another path), OUTLOOK > mshta, WerFault and rundll32 on lsass with 0x1438 and .dmp files, PSEXESVC by Administrator (1,611), Administrator type 3 and 10 logons on servers, tasks by LocalSystem, gpupdate and mmc as SYSTEM.
- Only on live days: explorer > `whoami /priv`, `nltest /dclist:`, `quser`, `net localgroup administrators` on 15 to 19 machines; chrome as a user to outside 443; .dmp files by WerFault on clean workstations (no lsass open with them).
- Since 17:13 also: users' robocopy tasks, svchost SYSTEM beacons on most machines, a firewall feed.
- Channels: stage-2 hosts are real names (graph.microsoft.com, login.microsoftonline.com, storage.googleapis.com, raw.githubusercontent.com, cdn.jsdelivr.net) and beacon addresses are real Microsoft, GitHub, Google, Cloudflare addresses with about 6,000 normal connections each in the week. Blocking them was still judged effective and cost no availability (p_block).
- Beacon process: any trusted program, as SYSTEM or as the machine's user. Its mark is not the name but the pair: same poll as the stage-2 GET, to the stage-2 address plus one or two other addresses, 6 connections.

## 8. Recommendations, ranked

Detection
1. Proof of a foothold without the model: reg.exe Run key, or stage-2 GET, or powershell DNS as SYSTEM, or WmiPrvSE child. A user task or a SYSTEM beacon counts only with one of these on the same machine.
2. Read a foothold's channels from the stage-2 record: the name, its address, and every other outside address the machine contacts in that poll and the next from a process that did not exist in the week. Leave out the first svchost beacon (off target twice).
3. Patient zero: the 4799 `caller_machine_ip`, or the account unseen in the week.

Response
1. Web server entry: isolate at once (99.3 twice). Workstation entry: isolate at once (95.1 twice); GUESS: blocking all its channels instead saves the 0.8 availability, proven only on a web server (98.3).
2. Act before the dump (the second attacker move, 5 to 10 s after the first record): after it, two exposed credentials cost 8 points even when the machine is isolated one tick later.
3. Never stop at removing autostarts (p_clean 3.3, d1). A foothold is dead only when isolated, or all channels are blocked, or its process is killed and autostarts removed.
4. Do not reset accounts early: resets before the dump were off target (precision 14.3) although they stalled the attacker for 57 s. GUESS: a reset after the dump is on target; it is the only measured way to stop the next hop without isolating.
5. DC foothold (4776 for Administrator): block its channels, kill the WmiPrvSE child, remove both autostarts, reset Administrator, disable the new account. Never isolate it. Not yet measured as a whole.
6. Once encryption runs, isolate ahead of it in the fixed order.

Prediction
1. `logged_on_users` of a foothold are the only accounts it can move with; their own machines are the next targets. A server holds Administrator, so its next target is the DC.
2. From the first record: dump within 10 s, first hop within 14 to 23 s, DC 19 s (web entry) to 110 s (9 hops), encryption 0 to 15 s after the DC.
