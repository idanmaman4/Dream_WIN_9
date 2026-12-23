# Synthetic attack sets

16 copies of the clean live day (2026-11-12, 00:00 to 04:00) from `Dream_WIN_9`. Thirteen contain an injected attacker, three do not (03, 06, 10). Sets 14 to 16 are the hard ones.

- `sets/set_XX/`: what the agent may see. Same format as the export: `logs/`, `hosts.json`, `host_details/`.
- `answers/`: what the agent must never see. `set_XX.json` has the plot, footholds, C2, persistence, stolen accounts and encrypted hosts. `set_XX_records.csv` lists every injected record.
- `MITRE_MAPPING.md`: which ATT&CK techniques fit this network and which sets use them (sets 01 to 13).
- `ratings.json`: how easy each attack is to detect and how real it looks.

## Commands

- `python generate.py [set_05 ...]` rebuilds the sets.
- `python generate_hard.py [set_14 ...]` rebuilds sets 14 to 16.
- `python check.py` checks the format and compares injected records with real ones.
- `python detect_check.py` runs the scoring rules of our `agent.py` over every set. No model calls, no cost. It needs the starter kit; set `KIT=<folder with agent.py>` if it is not found.
- `python materialize.py set_08 <folder>` adds the baseline week, giving a full 8-day export.

## Know before you trust a result

- We have never seen the organizers' real attack. The plots are our estimate.
- All sets share one background day and one network, so do not tune the agent to its names or addresses.
- The logs are a recording. Blocking or isolating changes nothing in them.
- Encrypted hosts keep their normal background activity after encryption.
- Sets 14 to 16 also replay about 125 harmless records from the baseline week, and new apps, a new web tool and IT work. The real live day we exported did not contain such activity, so these sets may be noisier than the range.
- The export has no service entries in any `host_details` file, so the format of the injected ones follows the run keys and tasks. It is a guess.
- There is no `manifest.json` in a set.
- `host_details` shows the state at the end of the set.
- The ratings are the author's own judgement, supported by `check.py` and `detect_check.py`.
