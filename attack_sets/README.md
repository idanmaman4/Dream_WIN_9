# Synthetic attack sets

22 four-hour live days built from the clean export in `Dream_WIN_9`. Seventeen contain an injected attacker, five do not (03, 06, 10, 21, 22).

| Sets | Network | Background |
|---|---|---|
| 01 to 13 | as exported | the clean live day |
| 14 to 16 | as exported | the clean live day, plus much harmless activity; hard to detect |
| 17 to 22 | another one each: hostnames, addresses, who sits where | four hours of another baseline day. 18, 20 and 22 are working hours, about 25,000 records |

- `sets/set_XX/`: what the agent may see. Same format as the export: `logs/`, `hosts.json`, `host_details/`.
- `answers/`: what the agent must never see. `set_XX.json` has the plot, footholds, C2, persistence, stolen accounts and encrypted hosts. `set_XX_records.csv` lists every injected record.
- `MITRE_MAPPING.md`: which ATT&CK techniques fit this network and which sets use them (sets 01 to 13). Set 17 adds T1190 and T1505.003, set 18 adds T1110.003.
- `worlds/`: the renaming and background hours of sets 17 to 22. Not for the agent.
- `ratings.json`: how easy each attack is to detect and how real it looks.

## Commands

- `python generate.py [set_05 ...]` rebuilds the sets.
- `python generate_hard.py [set_14 ...]` rebuilds sets 14 to 16.
- `python generate_worlds.py [set_17 ...]` rebuilds sets 17 to 22.
- `python check.py` checks the format and compares injected records with real ones.
- `python detect_check.py` runs the scoring rules of our `agent.py` over every set, or only the sets you name. No model calls, no cost. It needs the starter kit; set `KIT=<folder with agent.py>` if it is not found.
- `python materialize.py set_08 <folder>` adds the baseline week, giving a full 8-day export.

## Know before you trust a result

- We have never seen the organizers' real attack. The plots are our estimate.
- Sets 01 to 16 share one background day and one network. Use 17 to 22 to see whether the agent learned the attack or the network, and do not tune on them.
- Sets 17 to 22 hold record types that the real live day did not show (web server, DNS server, sign-outs), because their background is a baseline day. Our rules give fewer false alerts on them than on the real live day.
- The logs are a recording. Blocking or isolating changes nothing in them.
- Encrypted hosts keep their normal background activity after encryption.
- Sets 14 to 16 also replay about 125 harmless records from the baseline week, and new apps, a new web tool and IT work. The real live day we exported did not contain such activity, so these sets may be noisier than the range.
- The export has no service entries in any `host_details` file, so the format of the injected ones follows the run keys and tasks. It is a guess.
- There is no `manifest.json` in a set.
- `host_details` shows the state at the end of the set.
- The ratings are the author's own judgement, supported by `check.py` and `detect_check.py`.
