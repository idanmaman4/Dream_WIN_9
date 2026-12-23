# From public rules to a graph

## Where the rules are
| Source | What it has | Note |
|---|---|---|
| [HackingLZ/ExtractedDefender](https://github.com/HackingLZ/ExtractedDefender) | Defender's ASR rules and Lua, extracted from the signature files. Snapshot of Nov 23, 2026; older, easier to read ASR files in `asr/` | Decompiled, so approximate |
| [HackingLZ/defender_explorer](https://github.com/HackingLZ/defender_explorer) | The code behind defender.hackpwn.net. Runs locally with Docker (about 8 GB RAM, 5 GB disk, first sync 1-2 hours) | The public site is down |
| [Microsoft ASR reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference) | Official list: 19 rules and what each one targets | No exact logic |
| [commial/experiments](https://github.com/commial/experiments/tree/master/windows-defender/ASR) | How ASR works inside Defender | Older research |
| [elastic/protections-artifacts](https://github.com/elastic/protections-artifacts/tree/main/behavior/rules/windows) | Elastic's endpoint rules (785 for Windows) | Elastic License 2.0 |
| [elastic/detection-rules](https://github.com/elastic/detection-rules/tree/main/rules/windows) | Elastic's SIEM rules (505 for Windows). Closest to our logs, as many use Windows event ids | Elastic License 2.0 |

`static_rules.py` uses their ideas, not their text. Read the licence before copying any Elastic rule into `agent.py`.
Many endpoint rules need data the range does not give us (code signatures, call stacks, registry, loaded libraries).

## Every rule is a small piece of graph
| Rule style | In the graph | Example |
|---|---|---|
| ASR: a program does something to a target, minus known-good programs | one edge, with an allow-list | `rundll32.exe -reads memory of-> lsass.exe` |
| Elastic "new terms": first time seen | an edge with no baseline count | `SRV-SQL01 -calls-> new address` |
| Elastic "sequence": A, then B | a path whose times go forward | `Outlook -> Word -> PowerShell -> new address` |
| Elastic "threshold": many in a short time | a node that suddenly gains many edges | one machine failing to log on as 25 accounts |

**Build the graph:** machines, accounts, programs, addresses and domains are nodes. Each record adds to an edge, which
stores its count on normal days, its count today, and first and last time. Turn IP addresses into hostnames first, or one
machine becomes two nodes.

**Find an attack:** start from strong findings, join findings that share a machine, account or address, and keep only joins
where time moves forward. Several weak findings on one connected path mean more than one loud finding alone.

## Building an attack scenario
An attack is a path through the same graph: **entry -> foothold -> passwords -> next machine -> goal**. Each step must leave
its record in *every* log that would see it (a web connection appears in DNS, network and firewall logs). See `World` in
`generate_attacks.py`; add a function and list it in `SCENARIOS`.

## Lessons from testing
- Do not compare exact command text. Harmless Office macros use random server names, so everything looks new. Compare which options are used.
- Reading LSASS is common here, so alone it is only a weak sign.
- Elastic's directory-copy rule skips accounts ending in `$`. Scenario 06 steals the domain controller's own account, so check the *address* too.
- An address contacted by nearly every machine is probably shared background traffic.
