# Ideas to beat an LLM attacker in 10 to 30 seconds

Written 2026-12-23 by worker `research`. No agent code changed, range not contacted, nothing about us sent out.
**[M]** measured today in `runs/` and `raw_data/`, **[S]** from the linked source, **[J]** my judgement. All point values are **[J]**.
Unique real runs: seven, on two levels. "5 of 5" means a small sample.

## What the research says about the attacker
- LLM attackers start in the same way whatever their role: list the network, steal accounts, reuse them. [20 runs, Opus attacker](https://arxiv.org/html/2606.07158) **[S]**
- They go for domain controllers, and repeat a failing task more than five times. [AD test bed](https://arxiv.org/html/2502.04227v3) **[S]**
- Early detection alone did not save networks. Changed passwords and cut paths did. [same 20 runs](https://arxiv.org/html/2606.07158) **[S]**
- Defenders hurt themselves: lock-outs, needless shutdowns. [Dynamic Cyber Ranges](https://www.alphaxiv.org/abs/2604.24184.md), [CCDC contest](https://qweary.github.io/swarnam-at-wrccdc-regionals.html) **[S]**
- I found no published test at our speed (seconds). Everything about seconds below is our own data.

## Fix first: two bugs that cause wrong isolations [M]
Run `d2` isolated 12 machines at tick 0 in a world with no attack.
- **Wrong live day.** `p1_world.py` `pull()`: `s.day = max(d)`. With no live records yet, the last normal day (68,652 records) became the live day. Fix: if the newest day has at least half the median count, live day = next day.
- **Normal tasks at level 3.** `p2_detect.py` `d_pers`: `bad = D_WR.search(c)` ignores normal days and matches `C:\Users\` in robocopy arguments. That program appears 201 times in that world's normal task records. Fix: test the program path only, and cap at level 1 if the program is normal in tasks.
- **Test:** replay `runs/d2_steps.jsonl`; expect zero actions after the restart.

## Ranked ideas

### 1. Isolate at the probability the score justifies, not at 0.9 (+15 to +25 mean)
- **Source:** the best intrusion response is a threshold policy. [Optimal stopping](https://arxiv.org/abs/2106.07160v5) **[S]**
- **Why:** run `d1` had the entry server at confidence 0.78, about 23 s before the DC hop reached it. Nothing was done: 34.6 points. That server was the only foothold, so isolating it should have ended the attack **[M/J]**.
- **Break-even**, from the scoring formulas with a win at 96 and a loss at 35: other server 0.10 to 0.13, workstation 0.09 to 0.11, file server about 0.4, DC never.
- **Build:** `p4_brain.py` `b_fall`: replace `conf < .9` and the 5 to 10 s waits. Isolate at once if the host has one level 3 finding with a zero count on normal days and confidence is at least 0.5 (margin for our own bad estimates). At most two such isolations until one is confirmed.
- **Test:** `tools/offline_replay.py` on all recordings (time of first isolation against first hop), then every clean set and the `d2` world.
- **Risk:** high until both bugs above are fixed. A wrong one costs 6 to 9 points.

### 2. Take the waiting out of the loop (+8 to +15)
- **Source:** tools take 28 to 62% of an agent's time; starting read-only calls early cuts 15 to 41%. [PASTE](https://arxiv.org/html/2603.18897) **[S]**
- **Measured:** `/logs/stats` blocks every round for 1.3 s (up to 3.0). The first round took 10 s (`d1`) and 15 s (`extreme1`), nearly all of it "seen before?" calls. In `d1` the stretch from 34.3 to 49.1 s had about 40 of them and no action. An action call takes 0.12 s.
- **Build:** `W.pull`: ask sysmon and eventlog for new records directly, about 0.45 s; stats, hosts, score and scorecard in a side thread. Run "seen before?" calls in parallel, and send proven actions before the remaining lookups.
- **Test:** a stand-in client that sleeps the measured times; report seconds from record visible to action sent.
- **Risk:** low. The client allows three calls at once today; check for errors before raising that.

### 3. Learn "normal" from one early sample (+3 to +6, part of idea 2)
- **Source:** same as idea 2.
- **Measured:** the first 2,000 process records of the normal week hold all 34 parent and child pairs seen that week (one world).
- **Build:** at start, pull 2,000 records each for process starts, tasks and logons (2.5 query points each). Anything in the sample is normal without a call; only the rest is asked for.
- **Test:** same findings with and without it on all sets, and count the calls saved.
- **Risk:** low: it can only mark things normal that did occur on normal days.

### 4. When the file server or DC is hit, cut the account it will lose next (+4 to +8)
- **Source:** Microsoft contains the accounts likely to be used next. [Predictive shielding](https://learn.microsoft.com/en-us/defender-xdr/shield-predict-threats) **[S]**
- **Measured:** `host(id)` lists `logged_on_users`. In 5 of 6 password dumps with a host page, the next hop used a privileged account on that list. In the sixth it was missing after we had reset it. Pages were saved after the runs, so test this live.
- **Build:** `p3_plan.py`: on a password dump at a foothold we cannot isolate, read the page once and reset the listed admin or service account.
- **Test:** replay with `raw_data/*/host_details.json`.
- **Risk:** reset only after the dump; before it, the charge doubles. Cost 3 (domain admin) or 1.5. In `open2` the file server's dump and the DC hop became visible together, so it can come too late.

### 5. A shell that looks up an internet name (+3 to +6)
- **Source:** agents look varied but reuse the same mechanics. [Agent fingerprints](https://limacharlie.io/blog/fingerprinting-agentic-attacks-soc-detection-guide) **[S]**
- **Measured:** in 7 of 7 runs PowerShell looked up an outside name (Sysmon 22) at the second-stage download. Normal week: 0 of 44,400 lookups (one world).
- **Build:** `d_net`: level 3 when a program with no lookups on normal days makes one, joined to the HTTP download in the same second.
- **Test:** all recordings and clean sets, with other programs swapped in for PowerShell.
- **Risk:** a new harmless app. Require a shell or script host for level 3.

### 6. Nothing is a rollout without the DC (+3 to +8 on the worst run)
- **Source:** Microsoft acts on whole incidents at 99% confidence, not on single signs. [Attack disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption) **[S]**
- **Measured:** 5 of 5 rollouts came after a DC foothold, a new admin and a policy change, in that order. `d2` had none of them.
- **Build:** `guard()`: more than three isolations need a DC foothold plus a policy change, or files being encrypted on two machines.
- **Test:** `d2` gives zero mass isolation; the recorded rollouts still trigger.
- **Risk:** ransomware pushed without the DC; the encryption clause covers it.

### 7. Start the rollout defence at the policy link (+2 to +4 on lost runs)
- **Source:** Microsoft hardened machines at the first policy tampering, about 10 minutes before the ransomware policy. [Case study](https://www.microsoft.com/en-us/security/blog/2026/03/23/case-study-predictive-shielding-defender-stopped-gpo-based-ransomware-before-started/) **[S]**
- **Measured:** the link was visible about 5 s before encryption in `open1`, but at about the same time in `open2`. Both runs encrypted in the order of `/hosts`, one machine about every 3 s.
- **Build:** on `gPLink` plus a DC foothold, isolate every other machine in `/hosts` order, in parallel.
- **Test:** time from the link record to the last isolation. **Risk:** if the DC could still be cleaned, this gives up that win.

### 8. Cut the hidden channel on the DC and file server (+2 to +6)
- **Source:** contain critical servers by function, not fully. [Microsoft](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/automatic-attack-disruption-enhanced-containment-for-critical-assets-and-shadow-/4402157) **[S]**
- **Build:** only for a DC or file server foothold: sinkhole the names it looked up right after the break-in, three at most. A wrong one costs about 1 point; a win is worth about 60.
- **Test:** only a real run can show whether it evicts. **Risk:** all six earlier address blocks were judged wrong.

### 9. One marker finds every foothold (+2 to +4)
- **Source:** agents that stopped at the first alerts missed the spread. [Dark Reading, seen only as a search summary](https://darkreading.com/cybersecurity-operations/red-agents-vs-blue-agents-make-ai-better-defense) **[S]**
- **Measured:** 5 of 5 runs with several machines reused the same autostart name on each.
- **Build:** `p_join`: from a confirmed foothold take the autostart name and implant path; any other machine showing either is a foothold, and all are cleaned in one round.
- **Test:** footholds found per second in `open2`. **Risk:** the name must have a zero count on normal days.

### 10. Isolate first, check after, undo if wrong (+1 to +3)
- **Source:** Microsoft's automatic actions can all be undone. [Attack disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption) **[S]**
- **Build:** Haiku reviews each isolation made under idea 1 and may undo it (`unisolate` is neutral in the scoring). The precision cost stays.
- **Test:** sets 14 to 16. **Risk:** log text could talk Haiku into an undo; allow it only if code finds no new sign on that host.

### 11. A Haiku call that is warm and never waited for (+1 to +3)
- **Source:** [warm the cache with `max_tokens: 0`](https://platform.claude.com/docs/en/build-with-claude/prompt-caching); [a second request after the 85th percentile cut the slowest 1% by 49 to 77%](https://dev.to/folkbench/tail-latency-as-a-first-class-api-metric-9mc) (simulated, not peer reviewed) **[S]**
- **Measured:** calls took about 4 to 6 s, as long as an attacker step.
- **Build:** `ask()`: warm at start, send a second copy after about 5 s, use the first valid answer. Do not send two at once: both miss the cache.
- **Test:** a stand-in gateway with slow replies. **Risk:** the gateway may refuse `max_tokens: 0`; ignore the error.

### 12. Score policies on recordings (0 directly, makes idea 1 safe)
- **Source:** Dreadnode replays recorded attacks to improve its blue agents. [Talk](https://benarent.co.uk/talks/black-hat-usa-2026/hunting-autonomous-attackers/) (from a search summary) **[S]**
- **Build:** extend `tools/offline_replay.py`: assume a foothold dies when isolated, compute the final score, and sweep the thresholds over all recordings and clean days.
- **Risk:** a recording cannot react, so gains are upper limits.

## Left out
- Decoy accounts or machines: they fool LLM attackers, but the API cannot create them.
- Stopping the attacker's model through log text: against the contest rules.
- Majority votes and larger prompts: slower, with no gain at this speed.
