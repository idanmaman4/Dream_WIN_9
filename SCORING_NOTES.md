# Scoring notes

Sources: Scoring Reference PDF, Team Briefing PDF, `starter_kit/README.md` §3-4, `CONTEST.md`, and the 4 real scorecards in `runs/` (extreme1, d1, open1, open2; all level `extreme`). "Measured" = seen in a real scorecard. "Doc" = stated by the organizers, not yet seen in one of our runs.

## Formula

`score = clamp(0..100, containment + encryption_avoided + availability + precision + query_efficiency - credential_exposure - reset_disruption)`

| Part | Formula |
|---|---|
| Containment (30) | evicted: `30 x (1 - tick/30) x availability at eviction`. Stalled (`done`): `30 x min(0.9, 0.35 x effective actions) x availability`. Breached, DC isolated or timeout: 0 |
| Encryption avoided (20) | `20 x (1 - crit of encrypted hosts / 38)`; crit: workstation 1, server 2, DC 3 |
| Availability (20) | `20 x min(run average, end state)`; after a breach it is at least the encryption-avoided share |
| Precision (20) | `20 x E / (E + S)`; E = effective actions, S = sum over wrong actions of severity x importance; 0 with no effective action |
| Query efficiency (10) | `10 / (1 + cost / (600 + 100 x ticks))` |
| Credential exposure | `min(25, 2 x sum of tiers)`: user 2, local admin or service 4, domain admin 6 per dumped account; a reset does not undo it |
| Reset disruption | `min(12, 1.5 x (tier - 1))` per distinct reset account; doubled, and off-target, if the account was not yet dumped |

## Fit to the real scorecards

| Run | What happened | Predicted | Card | Residual |
|---|---|---|---|---|
| extreme1 | workstation isolated at tick 1, 3 effective actions | containment 0.928 x 30 = 27.84, availability 19.2, precision 20, query 9.72: total 96.76 | 96.7 | 0.06 (card rounds each part) |
| d1 | breached; DC + file server encrypted, the other 29 isolated; 5 effective, S = 26.4 | 0 + 17.37 + 17.37 + 3.18 + 9.62 - 10 - 3 = 34.54 | 34.6 | 0.06 |
| open1 | no defender, all 31 encrypted, 2 accounts dumped | 9.13 - 10 = -0.87, clamped to 0 | 0.0 | 0 |
| open2 | no defender, all 31 encrypted, 8 accounts dumped | 9.04 - 24, clamped to 0 | 0.0 | 0 |

- Query efficiency fits all four to 0.001 with ticks = last tick (2, 5, 34, 38).
- Containment fits only with tick = tick of the evicting action (1), not the final tick (2).
- Read costs: the two watch runs fit exactly as 151 and 186 pulls of 2000 rows at 2.5 each, plus 13 reads at 0.1. For the two defended runs the read log explains 17.88 of 23.28 and 34.12 of 43.12. The gaps (5.4 and 9.0) are not explained; they equal 0.9 x 6 and 0.9 x 10. The effect on the score is under 0.1.

## Timing (measured, extreme)

- A tick is one attacker turn: 9 to 20 s before the encryption starts, about 3 s during it.
- Tick 0 lasts 14 to 19 s from the start. In open1 the entry record was visible at 9.8 s; the credential dump, sweep and persistence came at 18.8 s (tick 1).
- Breach came at tick 3 (d1), tick 4 (open1) and tick 8 (open2). The slow run lost 8 accounts (-24) instead of 2 (-10).
- The rollout encrypts 1 host per tick in a fixed order in all 3 runs: DC, file server, the other servers, then workstations by id.
- Eviction ends the run at once: in extreme1 the scorecard was open 1.3 s after the isolate.
- A breached run ends when every host is encrypted or isolated (d1: tick 5; open1: tick 34).

## Highest reachable score (query part taken as 9.8)

| Case | Best play | Score |
|---|---|---|
| Workstation entry | cut C2, or kill + remove persistence, at tick t | 99.8 - t - dumped accounts |
| Workstation entry | isolate at tick t | 97.8 - 0.96 t (measured 96.7 at t = 1) |
| Server entry, not the file server | isolate at tick t (doc: no availability cost) | 99.8 - t - dumped accounts |
| File server entry | surgical only; isolating costs 8 + 0.4 x (30 - t) = 20 at t = 0 | 99.8 - t, or 79.8 if isolated |
| DC already a foothold | C2 cut or kill + remove persistence on the DC, at tick 2 to 3, 2 accounts already dumped | about 87 |
| DC taken, eviction fails | breach, then isolate everything not yet encrypted in one tick | 34.6 measured |
| No defender | | 0.0 measured twice |

A server entry normally costs 4 (service account) at tick 1 and 6 more (domain admin) by tick 2, so tick 0 is the only clean window.

## What each thing costs

| Item | Cost in points |
|---|---|
| One tick of delay before eviction | 1.0 (0.96 if the eviction is a workstation isolate) |
| Isolating a real foothold workstation | 2.0 - 0.04 t (0.8 availability + 4% of containment) |
| Isolating the file server before a breach | 8 + 40% of containment |
| Isolating the DC before a breach | all availability, containment 0, outcome `contained` |
| Dumped account | 2 / 4 / 6, permanent |
| Reset of a dumped local admin / domain admin | 1.5 / 3; doubled plus off-target if not dumped; user tier free |
| Host encrypted after a breach | workstation 1.05, server 2.1, DC 3.2 (encryption + availability credit) |
| Reads | 0.1 point per 6 + 1 x ticks cost units; a count is 0.1 unit, a 100-row pull 0.6, a 2000-row pull 2.5 |

Wrong action, precision loss `20 x s / (E + s)`:

| Wrong action (s) | E = 1 | E = 3 | E = 5 |
|---|---|---|---|
| block_ioc, sinkhole (0.2) | 3.3 | 1.3 | 0.8 |
| remove_persistence (0.25) | 4.0 | 1.5 | 1.0 |
| kill_process on a workstation (0.4) | 5.7 | 2.4 | 1.5 |
| reset or disable of a user (0.5) | 6.7 | 2.9 | 1.8 |
| isolate a workstation (0.8), plus 0.8 availability | 8.9 | 4.2 | 2.8 |
| isolate a server (1.6) | 12.3 | 7.0 | 4.8 |
| isolate the DC (2.4) | 14.1 | 8.9 | 6.5 |

With no effective action precision is 0 whatever else is done, so a first action has no precision downside.

## Decisions

- **Eviction** means every foothold is dead: its C2 is blocked or sinkholed, or its process is killed and its persistence removed, or its host is isolated. Resets never evict. Measured: two `remove_persistence` at tick 0 did not evict (the process lived); the isolate at tick 1 did.
- **Evict without isolating?** It gains 2.0 on a workstation and costs 1.0 per tick of waiting. Do the surgical actions and the isolate in the same tick unless the surgical result is known inside that tick. Never wait a second tick. On a non-file server, isolate at once: it is free.
- **Reads.** None is free, but they are cheap: one tick of delay equals about 60 to 110 cost units. The agent now spends 23 to 43 per run (0.3 to 0.4 points). Anything that saves part of a tick is worth it; 2000-row pulls every round are not (0.9 lost in the watch runs).
- **Blocks.** A wrong block costs 0.8 to 1.3 with 3 to 5 effective actions. A right one evicts every foothold on that channel with no availability cost and is the only clean way out once the DC or file server is a foothold. Block when the address is more likely real than about 40% for a workstation foothold, and at about 5% when the DC or file server is the foothold.
- **After a breach**, isolate everything not yet encrypted in one tick, servers first, then workstations by id. Measured: +34.8 for hosts saved, -16.8 precision, net +18. Partial isolation is worse than all or nothing.
- **Stall (`done`).** With 3 or more effective actions it gives 27 of 30 with no time decay (doc), so up to about 96 minus dumped accounts. With no effective action: 0 containment.
- **Timeout (`in_progress`)** is scored as an error and retried by the eval (doc). `RUN_TIMEOUT` is not published.
- **Rank.** Mean of 6 runs (3 hidden seeds, twice each) at `stinger`. Ties: worst run, then precision, then query efficiency.
- **+10 bonus.** Needs 80+ on `extreme` with only reset, remove_persistence, block_ioc and sinkhole; the others return 403. Eviction is then possible only by cutting C2, with tick + dumped-account points at most about 19, or through a stall with 3 effective actions. No real run of ours has ever issued a block, so this is unproven. How the organizers trigger that mode is not stated. The agent needs: on a 403, switch to block + remove_persistence + reset.

## Open questions, one real run each

| Question | Cheapest experiment |
|---|---|
| Does blocking the C2 evict? Does kill + remove persistence evict? Is the result known within 1 to 2 s? | One defended run with a ladder at the first foothold: block, poll the scorecard for 1.5 s, kill + remove, poll 1.5 s, isolate. The step after which the run ends answers all three. |
| Is isolating a non-file server free on availability? | Any server-entry run: read `availability_now` from `/score` right after the isolate. |
| Does the restricted toolkit reach 80? | Same ladder run with isolate, kill and disable switched off in the agent. |
| What does `contained` score? Is isolating the DC at the first sign of the policy change better than breach + mass isolate (estimate 40 against 35)? | One run: isolate the DC when the policy change is seen, read the scorecard. |
| When does a stall end the run, and what is `RUN_TIMEOUT`? | One run: reset the dumped accounts, remove persistence, do not evict; record the tick at which the run ends. |
| Do repeated effective actions each count toward E? | Read the breakdown of any run with two blocks or two removals on one foothold (d1: two removals on the DC both counted). |
| What makes up the 0.9-unit read gaps? | Compare `query_cost_total` from the scorecard after a run with a known, short list of reads. |
| Rollout speed and tick length at `stinger`. | Not testable: practice is on `extreme`. |
