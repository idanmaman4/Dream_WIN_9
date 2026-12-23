"""Score agent.py's rules on the generated attacks in attack_sets/, against their answer keys. No model calls.

    python score_sets.py [set_01 ...]       # all sets by default; about 20-60 s and 1.5 GB of memory each run

Per set: attack stages with at least one lead, footholds with a lead, attacker addresses that reach the
evidence, false leads, and read cost. Don't tune rules on sets 17 to 22 (see attack_sets/README.md).
"""
import collections
import csv
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
SETS = HERE / "attack_sets"
sys.path[:0] = [str(HERE), str(SETS)]

import agent                                                                        # noqa: E402
import local_range                                                                  # noqa: E402
import worlds                                                                       # noqa: E402


class Engine(agent.LeadEngine):
    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.raised = []

    def _raise(self, rule, key, event):
        self.raised.append((rule, event))
        super()._raise(rule, key, event)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    agent.MAX_PAGES = 99                                    # the whole live day in one round
    rules = agent.all_rules()
    week = {k: rows for k, rows in worlds.week().items() if k in agent.FEEDS}       # what the agent reads
    for name in sys.argv[1:] or sorted(p.name for p in (SETS / "sets").iterdir()):
        other, world = worlds.info(name), local_range.LocalRange(hosts=read(SETS / "sets" / name / "hosts.json"))
        base = week
        if other:                                           # another network: rename, and drop the hours reused as live
            base = {k: json.loads(worlds.rename(json.dumps([r for r in rows if not worlds.inside(r, other)]),
                                                other["names"])) for k, rows in week.items()}
        for kind in base:
            world.rows[kind] = base[kind] + read(SETS / "sets" / name / "logs" / f"{kind}.json")
        key = read(SETS / "answers" / f"{name}.json")
        with open(SETS / "answers" / f"{name}_records.csv", encoding="utf-8-sig") as f:
            stage = {r["_id"]: r["stage"] for r in csv.DictReader(f) if r["attacker"] == "1"}
        engine = Engine(rules, say=lambda m: None)
        evidence = agent.compact(engine.poll(world))
        hits, false = collections.defaultdict(set), []
        for rule, event in engine.raised:
            if event["id"] in stage:
                hits[stage[event["id"]]].add(rule.title)
            else:
                false.append(f"{event['host']}: {rule.title}")
        machines = {f["hostname"] for f in key["footholds"]}
        seen = {e["host"] for _, e in engine.raised if e["id"] in stage}
        c2 = {c["value"] for c in key["c2"]}
        stages = set(stage.values())
        print(f"{name} {key['level']:<9} stages {len(hits)}/{len(stages)}  footholds {len(machines & seen)}/{len(machines)}"
              f"  addresses {sum(c in evidence for c in c2)}/{len(c2)}  false leads {len(false)}"
              f"  cost {world.cost:.0f}  no lead for: {', '.join(sorted(stages - set(hits))) or '-'}", flush=True)
        for line in false:
            print("    false: " + line)


if __name__ == "__main__":
    main()
