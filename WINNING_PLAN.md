# Winning plan

Written 2026-12-23 by the strategy reviewer. No code was changed and the range was not contacted. Test scripts and patched copies: `/Users/igalmaman/.claude/jobs/0470b673/tmp/winplan/`.

Labels: **[T]** tested offline today, **[C]** read from code, logs or scorecards, **[J]** judgement, **[G]** guess.

## Recommendation

1. **Upload `defender_agent.py` now, without waiting for the fixes below, once `python3 check_agent.py defender_agent.py` passes.** Nothing of ours is known to be uploaded. Compare the returned sha256 with `shasum -a 256 defender_agent.py`.
   - It is the only agent of ours with official scores: 93.5 and 97.0 when watching from the start **[C]**.
   - It acts without the model: with no key it evicted the replayed real attack in the simulator **[T]**. `agent.py` takes no action unless the model answers.
   - 141,943 bytes, parses **[T]**.
2. **Then build fixes 1 to 4 below (about two hours), rebuild, and upload again.**
3. **Do not combine the two agents.** The graph agent already has the one detection idea in the teammates' branch that matters (a server calling outside).

Our mean will be decided by runs like run 4 (attacker survives the clean-up), not by precision. One such run costs 40 to 90 points; a perfect precision fix gains 2.

## Where the points are lost [C]

| Run | Result | Points lost | Cause |
|---|---|---|---|
| 3 (`scorecard3`) | evicted, tick 0, 93.5 | 6.2 precision | 1 good action against a wrong block (0.2) and a Run key removal judged wrong (0.25) |
| 5 (`scorecard5`) | evicted, tick 1, 97.0 | 1.8 precision, 1.0 containment | 2 good actions against one wrong block |
| 4 (`agent4.log`) | not evicted in 169 s, rollout started | about 30 containment, more if left running | Attacker planted itself again after each clean-up; isolation came only at the rollout |
| 2 (`scorecard2`) | breached, 7.1 | everything | Joined late |

- **All 6 `block_ioc` actions in the three scorecards were judged off target**, including the three on the break-in address.
- Precision is good actions ÷ (good actions + wrong cost). A fast eviction has 1 or 2 good actions, so one wrong 0.2 action costs about 2 points.

## Ranked features

| # | Feature | Expected points, component | Effort | Risk | Evidence |
|---|---|---|---|---|---|
| 1 | Isolate the confirmed first workstation in the same round as the clean-up | About +30 containment on run-4 type runs (1 of 3 seen), −0.8 availability on the others; protects the worst run | 30 min | A wrong isolate costs 1.6 | **[C]** for the loss, **[J]** for the fix; never seen firing on the real range |
| 2 | No automatic host action without one level 3 finding on that host; an autostart entry cannot confirm a beacon | Up to +9 precision per run if harmless new apps appear; 0 otherwise | 20 min | Low | **[T]** wrong actions 15 → 0 on sets 14, 15 and held-out 22; footholds unchanged on 15 attacked sets. **[G]** that such apps appear at all |
| 3 | Never block a once-seen address while a clean-up or isolation is pending | +1.8 to +2.2 precision on each fast eviction | 15 min | If that block is what evicted runs 3 and 5, we lose a tick | **[C]** |
| 4 | Fix the prompt example that teaches Haiku the opposite; one model call while a case is hot | +1 to +2 precision; about 10 s on slow decisions | 20 min | Low | **[C]** |
| 5 | Log host page, timers and reads; let the practice run end so the scorecard exists | 0 directly; settles run 4 | 15 min | None | **[C]** |
| 6 | `p3_plan.py:360` keep the higher account score | Small, credential penalty | Already in the working tree | None | **[T]** in `ATTACK_COVERAGE.md` |
| 7 | 4799 sweep and 4776 admin signals as level 3 | Saves late-join and missed-entry runs | 1 h | Low | **[T]** in `ATTACK_COVERAGE.md` |
| 8 | Sinkhole the second-stage domain, restricted mode only | Possibly the +10 bonus | 1 h | Wrong 0.2 each | **[G]** until run B |

## Top five: what to change and how to verify

### 1. Isolate the first workstation with the clean-up
- **Why.** The implant is not in the host's process list (`host_details.json`, both real runs: every `kill_process` refused **[C][T]**). So "kill and remove" is not available. Only isolation or a C2 cut ends a foothold whose implant stays in memory. The real C2 after the first minute is a SYSTEM program (`MpCmdRun.exe` in run 4) calling shared addresses, which we cannot block safely.
- **Where.** `p4_brain.py` `b_fall`, the `fast` block that appends `isolate` with `"esc": True`.
- **Rule.** The wait is now 5 s after a clean-up, 10 s without one (2 s with several footholds). Change to 0 s when the host is a workstation with level 3 findings of two different kinds; keep the current waits otherwise. Send in this order: `remove_persistence`, then `isolate`. Send no block.
- **Servers.** Unchanged: other servers may be isolated; the file server only at a rollout; never the DC. Isolating the file server multiplies the containment bonus by 0.6.
- **Verify.** `ESCDBG=1 sh tools/sim_regression.sh /tmp/r1 "real_01 a" "07 a07" "02 a02" "07 clean07 clean"`: an `isolate` line in the same round as the removal, and zero actions on the clean day. Then real run A.

### 2. Stop treating harmless new apps as footholds (three small edits, all tested as `winplan/v3`)
- `p2_detect.py` `d_link`: add `"run_key","runkey"` to the kinds that cannot raise a beacon to level 3.
- `p2_detect.py` line 18: the command pattern `currentversion\\+run` from level 3 to 2. The Sysmon 13 finding `runkey` stays level 3; it is the one that fired in every real run **[C]**.
- `p3_plan.py` `fallback`, after the confidence test:
  `if a["act"] in("remove_persistence","kill_process","isolate") and not roll and not any(f.get("lvl",1)>=3 and p_id(w,f.get("h"))==a["args"].get("host") for f in (p_s(w).get("fs",{}).get(c["id"]) or ())):continue`
- **Result [T].** Set 14: 22 actions → 7, all on the attacker. Set 15: 18 → 3. Held-out set 22, checked once and not tuned on: 15 → 0. Sets 01, 02, 04, 05, 08, 11, 13: same footholds and action counts as before.
- **Left open.** Set 16: a harmless app on a machine that is also a real foothold is still hit.
- **Verify.** `python3 tools/score_sets_graph.py set_14 set_15 set_16 set_01 set_04 set_03`.

### 3. Hold the address block
- **Where.** `p4_brain.py` `b_fall` (`if fast and x["act"] == "block_ioc" and rp and not roll`) and the same test in `b_run`.
- **Bug [T].** The hold applies only when a removal is already known (`rp`). In the replay the block went out first, alone.
- **Rule.** Drop the `rp` condition. Hold a block of an address with fewer than 2 connections until 25 s have passed since the first action on that host, and send it only if the host shows a new level 3 finding after that. If `isolate` is denied (restricted mode), block at once as today.
- **Verify.** The simulator calls this block "effective" and ends the run on it, the opposite of the real range. Expect the simulator score to fall; do not read that as a regression. Only real run A verifies this.

### 4. Haiku: fix the example, keep it to one call
- **Where.** `p4_brain.py` `SYSTEM`, example A: it says block the address now and reject the isolation because "C2 cut is enough". The real range showed the reverse.
- **Change.** Example A: removal now, isolate the workstation now, block `wait until "<ip>"`. Add one line: "The first outside address is usually used once; blocking it is judged wrong."
- **One call.** In `decide`, while any case has conf ≥ 0.9 and is younger than 60 s, offer only `act` and `done` (no read tools) and do not ask again after a refusal. One call took 3 to 4 s, two took 14 to 17 s **[C]**.
- Haiku is not needed in the first seconds; the reflex path covers them. Its job is accounts, and saying "harmless" on cases with level 2 findings only.

### 5. Make the next real run answer the open questions
- In `b_fall`, right after the first successful clean-up on a host, call `host(id)` once (cost 0.2) and print process names, connections and autostart names.
- Print each escalation timer and each model read call.
- Let the run end on its own, so `scorecard()` returns the verdict of every action. Run 4 was stopped by hand and left no scorecard.

## Build order

| Time | Step |
|---|---|
| Now | Upload the current `defender_agent.py` |
| 0:00 to 0:40 | Fixes 2 and 6, rebuild, set benchmark |
| 0:40 to 1:20 | Fixes 3, 1 and 5, simulator with a clean day |
| 1:20 to 1:40 | Fix 4, `check_agent.py`, upload |
| After run A | Feature 7; feature 8 only if run B supports it |

## Real runs to ask the user for

| Run | Setup | Proves |
|---|---|---|
| A | Fixes 1 to 6, watching from before the start, run to its end | Whether the isolation fires and evicts; whether a run without the block still evicts; why one Run key removal was judged wrong |
| B | Same, with the isolation switched off and a sinkhole of the domain the SYSTEM program looked up after the break-in | Whether that domain is the real C2. This decides the restricted-toolkit path |
| C | First run after the range moves to `extreme` | Which assumptions below break |

About $0.08 to $0.80 each at the costs seen so far.

## Harder levels: assumptions that may break [G]

- One first machine, and a new program at the break-in. A stolen account or an entry on a server defeats fix 1; feature 7 is the cover.
- About 20 s per tick and 70 s to ransomware.
- A quiet live day. The organisers say each level defeats agents fitted to the one below, so harmless look-alikes are likely; fix 2 is the cover.
- The first address being used once.

## What to skip

- Combining `agent.py` and the graph agent, or porting Sigma rules.
- The graph query language fixes and new graph edges; no real run used a query.
- Best-first expansion, set cover and the other methods in `GRAPH_RESEARCH.md`.
- New detectors for certificates, delegation and DNS tunnels before run A.
- Query-cost tuning: we already score 9.7 to 9.8 of 10.
- The restricted-toolkit bonus before run B. Today that path behaves like run 4.

## Guesses and things not checked

- **Someone else edited `agent_src/p3_plan.py` (16:30) and `p4_brain.py` (16:41) and rebuilt while I worked.** My tests used the build of 16:33. Re-run the set benchmark after merging fix 2, and upload only a build that passed `check_agent.py`.

- Why runs 3 and 5 were evicted and run 4 was not is unknown. The second connection also appeared in run 5.
- Fix 1 and fix 3 are untested on the real range, and the simulator cannot test fix 3.
- The real Messages API path has never been run. The "no JSON tool call" failure in `agent4.log` came from the test transport, not from the agent.
- I read only the commit notes of `origin/claude-bugfixes`, not its `agent.py`.
- I did not run `check_agent.py` or a Python 3.9 interpreter.
- `extreme`, `stinger` and how the bonus run is started are unknown.
