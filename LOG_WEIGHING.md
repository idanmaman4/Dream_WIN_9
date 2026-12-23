# Log weighing and pattern search

Branch `log-weighing`, on top of `main` at `cf97285`. It adds two linked abilities to the graph agent and fixes one freeze. Nothing in `main` was changed.

**Not tested:** the real Haiku and the real range. All results below are offline, without a model.

## What is on the branch

| Commit | Content | Can be taken alone |
|---|---|---|
| 1. Fix freeze when Haiku calls seen_before | 2 changed places in `agent_src/p1_world.py` | Yes, recommended: `git cherry-pick a2d3e8a` |
| 2. Add log weighing and the hunt tool | new `agent_src/p5_weigh.py`, small hooks in `p1`, `p2`, `p4`, `build_agent.py` | Needs commit 1 |
| 3. Explain the log weighing | this file | |

`defender_agent.py` is the built file. Never merge it by hand: merge `agent_src/`, then run `python3 build_agent.py`.

## 1. The freeze (bug in the current main)

When Haiku calls `seen_before`, `read()` holds the lock `w.tl` and starts look-ups in worker threads. The first look-up runs `_learn()`, which waits for the same lock. Both wait for ever, and then the detectors in the main loop hang too. We reproduced it offline on `cf97285`; with the fix the same script runs through.

Fix: `_learn()` has its own lock, `s.el`.

## 2. What the weighing does

**Regex set.** `h_P` holds 35 patterns in 9 attack steps: entry, run, passwords, look_around, move, stay, call_home, take_over, destroy. They describe behaviour (an Office program starts a shell, shadow copies are deleted) and contain no host names or addresses from any set. The range API filters by plain text only, so the patterns run locally on records the agent has already pulled. They do not make the pull faster; they decide what Haiku sees first.

**Weight of one record:**

```
weight = (P * K + N) * A * (1 + 0.25 * S)
```

| Part | Meaning |
|---|---|
| P | strongest matching pattern (0.5 to 6) + a quarter of the other matches |
| N | 1 to 4 if the program, address, domain or task was never seen on normal days, else 0. Something new today on a third of the machines (at least 4) does not count as new |
| K | 1.6 if new; 1 if not new but the pattern does not fire on normal days; 0.5 for patterns that also fire on normal days (`h_COMMON`) |
| A | 0.3 for an ordinary app install (section 3), else 1 |
| S | other attack steps with weight 3 or more on the same machine, at most 4 |

**Where Haiku meets it:**

- `hunt`: new read tool, the heaviest records of today, optionally for one step or host. Up to 2 extra rows, `new_here_but_no_known_pattern`, show things that are new but match no pattern, so an attacker who avoids the patterns can still surface.
- `search_logs`: returns the heaviest matches in time order, instead of the newest.
- Snapshot: up to 6 `HEAVY` lines with their EV rows. The prompt says they are leads, not proof.

## 3. The ordinary app discount: please review this one

This is the only part that lowers existing findings, so it can hide an attacker.

A program counts as an ordinary app when it sits in `AppData\Local\Programs\X\X.exe`, asks for a domain also named X, and was started by the user or its own setup. Then its records weigh 0.3, and `h_calm()` lowers its findings of the kinds in `H_SOFT` to level 1.

The discount ends as soon as that program starts another program, talks to a machine inside the network, opens another process, or is started by anything else.

We tested it against sets 02, 08 and 13 with the first implant renamed to look exactly like such an app:

| Disguise | Result |
|---|---|
| Name and domain only | found at the same check (3 minutes) as in `main`, with the same number of actions |
| Also started by the user | sets 08 and 13: the full response comes at the 10 minute check instead of 3. Set 02: at 20 instead of 3 |

We checked at 3, 10, 20 and 40 log minutes, so the exact delay is not known. A disguised implant that only calls home and does nothing else stays at level 1.

To switch the lowering off: in `detect()` (`p2_detect.py`) return the sorted list without `h_calm(w, ...)`.

## 4. Results

`main` against this branch, no model:

| Check | main | branch |
|---|---|---|
| Attack stages in the 25 rows shown first, sets 01-16 (of 98) | 69 (detectors or anomalies) | 85 |
| Actions, sets 14 / 15 / 16 | 22 / 18 / 21 | 7 / 3 / 9 |
| Actions on clean set 22 | 15 | 0 |
| Actions on set 19 | 18 | 3 |
| Footholds found, all sets | 45 of 47 | 45 of 47 |
| Sets 01-13 in `score_sets_graph.py` | | same result lines |

How far to trust this:

- The lower action counts come from harmless new apps made by **our own generator**, and the rule was built on sets 14-16. It is not independent proof.
- Sets 17-22 were kept aside, but have now been run several times as a regression check, and their false alarms showed up while we corrected the discount. Do not treat them as unseen any more.
- On set 17 the plain anomaly list shows one stage more than the weighing (8 against 7).
- The simulator was run once per set, on the version before the last correction of the discount: set 16 87.1 to 90.5, sets 04, 14 and 15 within 0.1. A single run is noisy.
- Extra cost: about 8 to 21 look-ups in the past per run and 2 to 5 seconds of computing at first use, offline.
- An attacker who learns the method can work with programs that exist here and look routine. The weight then stays low; the detectors and the graph still see it.

`check_agent.py`: the version before the last two small changes passed 51 of 51 once and 50 of 51 once (the slow-range check, because our look-ups delayed the first model call). We removed those look-ups before the first call, and that check then passed 2 of 2. Please run the full check once before uploading.

## 5. How to test it with your code

```
git fetch origin && git switch log-weighing
python3 build_agent.py
python3 check_agent.py defender_agent.py                       # about 3 min, no cost
python3 tools/score_sets_graph.py set_02 set_14 set_16 set_22   # no cost
```

To combine it with newer work, on a branch of your own:

```
git switch -c try-weighing <your branch>
git merge origin/log-weighing
# conflict in defender_agent.py: solve agent_src/ first, then
python3 build_agent.py && git add -A agent_src defender_agent.py
```

**Places we touch in your files:**

| File | Place |
|---|---|
| `p1_world.py` | `W.__init__` (lock), `_learn`, `w_t_search`, text of the `search_logs` tool, answer limit in `read()` |
| `p2_detect.py` | last line of `detect()` |
| `p4_brain.py` | two sentences in the system prompt, the HEAVY lines in the snapshot |
| `build_agent.py` | `p5_weigh.py` added between `p2` and `p3` |

**Before using it on the real range,** check in a run log that Haiku calls `hunt`, and that time to first action did not grow.

## 6. A separate patch exists

Another work thread of ours made a different patch for the same agent, and it is **not** on this branch:

- two extra detection signals: a web client name never seen on normal days, and a non-browser program talking to an outside address already known from normal days
- a fix in `p_done` (`p3_plan.py`): the planner reads `w.done` entries as tuples while the main loop stores dicts, so it does not know what the agent already did

We tried it on top of this branch. `p3_plan.py` applies cleanly. In `p2_detect.py` one hunk fails, at the end of `detect()`, because both change neighbouring lines. Keep both: their longer detector list, and our `return h_calm(w, ...)`. The two together were not tested. Ask us for the patch file.
