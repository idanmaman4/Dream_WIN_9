# Graph review: the agent's live graph

Checked 2026-12-23 against `agent_src/p1_world.py` (`w_graph`, saved 15:57) and two recorded real attacks. `p2`, `p3` and `p4` were being edited during the review, so read their current text before applying no. 1 or 2. No range was contacted and no code was changed. "Run A" is `real_attack_...153744` (undefended, up to encryption). "Run B" is `real_attack_...155551` (the agent4 run).

## Verdict

- **The graph shows almost every attack step, but one step at a time.** Six fixed queries returned 22 rows in run A and 20 in run B, all from the attack. They returned 0 rows on the 5 hours of normal traffic before the attack in run A.
- **As far as the logs show, nobody used it.** The logs contain no `graph_query` call, and `decide` does not log read calls at all. Any gain has to come from code running the queries, not from hoping Haiku writes them.
- **The query language sometimes gives wrong answers without an error.** Comparing two edges by time is the worst case.
- **The most useful finding is a second outside connection.** In both runs, a SYSTEM program on all three footholds calls shared cloud addresses after a `stage2.bin` download. The graph has it, the rules rate it level 1, and the agent never acted on it. It may be why agent4 did not evict (not proven; see no. 1 in section 5).

## 1. What the graph contains

| | Run A | Run B |
|---|---|---|
| Records / nodes / edges | 6,529 / 658 / 4,174 | 886 / 301 / 854 |
| Nodes | process 348, service 57, task 48, folder 43, file 32, machine 31, account 31, address 30, domain 13, site 12, ticket 6, drive 2, url 2, policy 2, registry 1 | process 111, folder 33, machine 31, account 31, address 26, file 16, domain 13, site 12, service 10, task 8, ticket 6, url 2, drive 1, registry 1 |
| Main edges | RAN 794, HTTPS 615, DNS 507, HTTP_GET 507, LOGON 288, ON 268, CREATED 205, IMAGE 204, CONNECTED 158, LOGON_FROM 119, WROTE 106, KERBEROS 97 | HTTPS 146, RAN 110, HTTP_GET 92, DNS 89, ON 74, CONTAINS 51, CONNECTED 51, LOGON 46, KERBEROS 34, CREATED 31 |
| Attack edges | READ_MEMORY 22, SET_AUTOSTART 3, CHANGED_POLICY 2, RPC 2, NTLM 2, MADE_ACCOUNT 1, CHANGED_ACCOUNT 1 | READ_MEMORY 8, SET_AUTOSTART 3, RPC 2, NTLM 2, MADE_ACCOUNT 1, CHANGED_ACCOUNT 1 |

`share` nodes appear in neither run (no 5140 records).

**Properties.** Every node has `id type name`. Some also have: machine `role`; address `outside`; process `host path`; task and service `host cmd`; registry `value`; account `group`; path parts `label`. Every edge has `rel n first last ids` (first 4 ids only). Some also have `cmd port access value type account enc status`.

## 2. Can a query show each step?

| Step | Result | What the query returned |
|---|---|---|
| First access | Yes | A: `outlook.exe > odbcconf.exe /a {REGSVR ...svcmon.rsp}`. B: `outlook.exe > installutil.exe ...libsvc.dll` |
| C2, direct address | Yes | A: `odbcconf.exe > 193.42.253.29`. B: `installutil.exe > 193.42.253.191` |
| C2, shared cloud addresses | Rows yes, meaning no | B: `mpcmdrun.exe` as SYSTEM on the workstation, SRV-FILE01 and the DC, 2x `104.16.85.20` and 4x `20.190.159.0` each. No edge gives the domain behind an address |
| Download | Yes | Both: `cdn.jsdelivr.net/update/stage2.bin`, once on each of the 3 footholds |
| Persistence | Partly | Run key and task are found on all 3 hosts, but all hosts share **one** registry node |
| Discovery | Partly | `Get-LocalGroupMember` commands are found (A 2 parent edges, B 3). Who was listed is missing: all 4799 records are dropped |
| WMI movement | Yes | One query: `IT-LT-525 -RPC-> SRV-FILE01`, then `wmiprvse > microsoftedgeupdater.exe`; the same for `SRV-FILE01 -> DC01-5` |
| Domain controller | Yes | `RPC*1..3` to the DC returns workstation > file server > DC in both runs |
| New account | Yes | `Administrator MADE_ACCOUNT svc_update`, group Administrators |
| Group policy (A only) | Partly | Policy change and `encrypt.ps1` in SYSVOL are both found, joined only through the Administrator account |
| Encryption (A only) | Partly | 54 `.LOCKED` files on 6 servers. `encrypt.ps1` has one edge (the write on the DC), so nothing links it to the hosts that ran it |
| Re-planting (B) | Partly | DC run key: `n=3`, but only the last program is kept; the other two names are lost |

Run B's recording stops at 01:55 on day 9. Re-planting on SRV-PRINT, WKS14 and WKS18, and the rollout, appear in `agent4.log` only, so they could not be tested.

### Records and fields that reach no node or edge

| Event | Lost | Records A / B |
|---|---|---|
| 4799 | whole record: `subject_user`, `caller_machine_ip`, `group_name` | 93 / 124 |
| 4672 | whole record: `target_user`, `privileges`, `logon_id` | 107 / 8 |
| Sysmon 22, Zeek dns | `query_results`, `answers` (the link from domain to address) | 1,012 / 97 |
| Zeek http | `user_agent` (`MSIE 7.0` on every stage 2 download, never on normal days) | 507 / 51 |
| 5136 | `attribute`, `value` (which policy was linked) | 1 / 0 |
| 4624, sysmon 1 | `logon_id` (joins the network logon to the program WMI started, 2 of 2 in each run) | all |
| 4769; 7045 | `ip_address`, `result_code`; `subject_user`, `start_type` | 501 / 42; 168 / 14 |
| Zeek conn; firewall | bytes, duration; action, rule | all |
| Defender | every record (only 1150 health records in these runs) | 167 / 16 |

In the normal-days capture, DNS server 256, 4768, 4634, 4779 and the web server logs also create no edge.

## 3. Queries in the real runs

| Run | Result | Model calls per decision | Graph queries |
|---|---|---|---|
| agent3 | evicted, 93.5 | 1 | None: a read always needs a second call |
| agent4 | not evicted | 1, 1, 1, failed, 2, 2, 1, 2 | None logged. All three 2-call decisions had refused actions, which also cause a second call. A read there cannot be ruled out |
| agent5 | evicted, 97.0 | 1 | None, same reason as agent3 |

**Why Haiku does not query.** The prompt says to read "only if the answer would change a decision" and "never delay". That is right: agent4's 2-call decisions took 14 to 17 s, 1-call ones about 3 to 4 s.

**What the tool text lacks**
- The `RPC` edge, which is the WMI hop, is not listed. Nor are `HOSTS`, `IMAGE` targets or most properties (`role path outside value access account type`).
- It does not say that times must be written in full (`2026-11-12T07:00`), or what is unsupported.
- There is one example, and no defender question such as "which hosts were reached by WMI".

## 4. Query language tests

| Wanted | Result |
|---|---|
| Time window, full date | Works |
| Time window `'07:00'` | **Silent 0 rows** |
| Compare two edges: `s.first >= r.first` | **Wrong, no error.** The right side is read as text. The true order gave 0 rows and the reversed one gave 1 |
| Same variable twice: `(a)-[..]->(b)-[..]->(a)` | **Wrong, no error.** The second match overwrites the first; it reported a hop from the DC that does not exist |
| `NOT EXISTS {}`, `NOT (p)-[..]->()`, `IS NULL` | Error "bad condition" |
| "Never before today" (`r.base = 0`, `x.new = true`) | Silent 0 rows; the graph holds today only |
| Variable-length paths | Work, but time may run backwards: A gives `ON` at 05:10, then a DC logon at 03:45. 12 of 99 Outlook-to-DC paths in A and 7 of 15 in B are impossible in time |
| `count(x)` with grouping | Works. Counts paths, ignores `distinct`, always sorts high to low, ignores `ORDER BY` |
| `sum`, `min`, `collect`, `type(r)` | **Silent null** |
| `RETURN x.name AS ip, count(p) AS c` | **Wrong:** one row, `None` |
| `WITH`, two patterns, `OPTIONAL MATCH`, `shortestPath` | Error |
| `=~ '.*(A\|B).*'` | Silent 0 rows; only plain text between `.*` works |
| `ORDER BY`, `LIMIT`, `AND/OR`, `NOT x = y`, `STARTS/ENDS WITH`, `IN` | Work |
| Unknown type, edge or property name | Silent 0 rows |
| Very wide query | Stops safely in 1.4 s, but hitting the 5,000-row limit reports `stopped_early: false` |

## 5. Improvements, best first

"Cost" is range queries. Sizes are estimates.

### Confirmed gaps, shown on recorded data

| # | Add | Fed by | Exposes | Cost | Size |
|---|---|---|---|---|---|
| 1 | **Shared-cloud C2.** `RESOLVES` edge from domain to address, account on `CONNECTED`, `user_agent` on `HTTP_*`. Rule: a non-browser program calls outside on a host that is already a foothold | sysmon 3, 22; Zeek dns, http | Second C2 path, stage 2 download | 0 | 6 lines in `w_graph.one`, a rule in `d_net`, and an exception in `p_pop` |
| 2 | **Fixed queries run by code**, new rows put in the prompt as `GRAPH` lines with their record ids | existing edges | Whole chain on one screen | 0; about 2,500 characters | 20 lines: new `w_play` in p1, call in `b_state` |
| 3 | **Fix the silent errors:** compare edge to edge, join repeated variables, accept `HH:MM`, and raise an error for unknown names and functions | none | Correct answers | 0 | 15 lines in `w_graph.query` |
| 4 | **Keep history.** One registry node per host; a short list of (time, value, id) per edge; first 2 and last 2 ids; one `LOGON_FROM` edge per account | sysmon 13, 4698, 4624 | Re-planting, stolen account used | 0 | 8 lines in `n`, `e`, `one` |
| 5 | **Paths that only move forward in time** (on by default) | `first`, `last` | Real attack paths only | 0 | 3 lines in `walk` |
| 6 | `ENUMERATED` edge: source machine to target machine, with account | 4799 | Discovery: 31 hosts in one second, before each move | 0 | 1 line in `one` |
| 7 | Policy node named by its `{GUID}`, linked to the SYSVOL file and `gPLink`; `RUNS_FILE` from a command to a file name | 5137, 5136, sysmon 11 and 1 | Ransomware rollout; run A had 1 h 42 min between policy change and encryption | 0 | 5 lines in `one` |
| 8 | 4776 `workstation` as a machine, not a `ticket`; edges for 4768 and DNS server 256 | those events | Account used from a foothold | 0 | 3 lines in `one` |

**Details for no. 1**
- *Seen in all three attack captures* (the third is `data/20261223T124101Z-attack`): a SYSTEM program calls shared cloud addresses, and a host downloads `stage2.bin`. Program and domain differ each time, so match the behaviour, never the names.
- *Not normal:* in 7 normal days, `chrome.exe` was the only program with outside connections in sysmon 3 (44 records).
- *Why the agent skipped it:* `d_net` gives level 1 because the address is known, and `p_pop` refuses domains used on normal days.
- *Hint that it matters:* the direct-address block was scored `off_target` in both scorecards. In agent4 the attack went on after that block.
- *Not proven:* that a sinkhole of this domain evicts. The other explanation is an implant that stays in memory and plants itself again; the isolate step now being added to `p4_brain.py` assumes that one. Agent3 and agent5 evicted before any stage 2 was seen. Test it in one practice run; a wrong sinkhole has a low severity (0.2). The starter README prefers a sinkhole over a block for shared addresses.

**Details for no. 4**
- In A, 12 logons by 11 accounts from the foothold to the file server became one edge labelled `tchen2`. The attacker's `svc_srvadmin` logon is hidden and its id is not kept.
- 4,106 record ids are lost this way in A, 354 in B. Haiku must cite ids, so this can block a correct action.

**Queries for no. 2** (tested; under 0.1 s for all six)
```
MATCH (p:process)-[r:CONNECTED]->(x:address) WHERE x.outside = true AND NOT p.name IN ['chrome.exe','msedge.exe','firefox.exe'] RETURN p.host, p.name, x.name, r.n, r.first, r.last ORDER BY r.first
MATCH (p:process)-[r:SET_AUTOSTART]->(k:registry) RETURN p.host, r.n, r.value, r.first, r.last ORDER BY r.first
MATCH (w:process {name:'wmiprvse.exe'})-[r:CREATED]->(p:process) RETURN p.host, p.path, r.first ORDER BY r.first
MATCH (a:machine)-[r:RPC]->(b:machine) RETURN a.name, b.name, r.first ORDER BY r.first
MATCH (u:account)-[r:MADE_ACCOUNT|CHANGED_ACCOUNT|CHANGED_POLICY]->(x) RETURN u.name, r.rel, x.name, r.first ORDER BY r.first
MATCH (m:machine)-[r:HTTP_GET]->(u:url) RETURN m.name, u.name, r.first ORDER BY r.first
```
The attack uses other techniques on other seeds. Treat these as a screen beside the rules, not as a replacement. The last query was quiet because live web traffic had no paths; normal days do have them, so filter it by new URLs.

### Ideas, not tested

| # | Idea | Cost | Size |
|---|---|---|---|
| 9 | Machine and address state: `isolated`, `encrypted`, `blocked_at`, `cleaned_at`. Then ask "which foothold was active after we cut it?" | 0 | 8 lines, `feed` and the action code |
| 10 | `normal_days` count on the first 10 distinct names of a result, using the cached `W.base` | up to 1.0 per query | 8 lines, `w_t_graph` |
| 11 | Join logon to program by `logon_id` (source host, account and program in one row) | 0 | 4 lines, `one` |
| 12 | Tool text: add `RPC` and the properties, the time format, and three defender examples | 0 | text only |
| 13 | Log every read call with its query and row count, so the next review has data | 0 | 1 line in `decide` |

Do 13 with the first change; without it, nobody can tell if the graph helps.

## 6. Keep, and do not do

**Already good**
- Building is cheap and in memory: no range queries.
- One node per program per host. In both runs no `parent_process_id` matched a recorded process start (0 of 387), so nodes per process id would break the chains. For the same reason, do not rely on `process_tree` to climb to a parent.
- IP addresses become machine names, record ids come with rows, and there are limits on time and rows.

**Not worth doing**
- A full Cypher engine (`WITH`, `OPTIONAL MATCH`, `shortestPath`). Fixed queries cover the need.
- Loading the normal days into the graph: about 70,000 records a day, and `base()` answers the same question for 0.1.
- Nodes for file hashes: the programs planted through WMI had different hashes on the two hosts, in both runs.
- Moving the offline viewer graph into the agent. It already has `RESOLVES_TO`, normal-day counts and policy events, but it handles neither 4799, 5137 nor sysmon 13. Borrow the ideas only.

## 7. Not checked

- Whether any of these changes raises the score; no practice run was made.
- The re-planting after 01:55 on day 9 in agent4 (not recorded).
- Which version of the prompt each run used; `p4_brain.py` was saved again after agent5.
- Techniques not in these two runs, for example RDP, WinRM, web shells and Kerberos attacks.
