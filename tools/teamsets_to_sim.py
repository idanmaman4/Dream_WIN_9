"""Turn attack_sets/ into scenarios range_sim.py can replay, in attack_holdout/ (not committed).
python3 tools/teamsets_to_sim.py [set_01 ...]      the baseline week is shared through links"""
import csv, json, os, pathlib, sys
R = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(R / "attack_sets")]
import worlds
from engine import BASE, DAY, SOURCES, load
OUT = R / "attack_holdout"; B = OUT / ".baseline"; B.mkdir(parents=True, exist_ok=True)
page = lambda p, rows: p.write_text(json.dumps({"results": rows}, separators=(",", ":")))
week = {s: [r for r in load(os.path.join(BASE, "logs", s + ".json")) if r["timestamp"] < DAY] for s in SOURCES}
for s in SOURCES: page(B / (s + ".json"), week[s])
for n in sys.argv[1:] or sorted(p.name for p in (R / "attack_sets/sets").iterdir()):
    src, a, o, w = R / "attack_sets/sets" / n, json.loads((R / "attack_sets/answers" / (n + ".json")).read_text()), OUT / n, worlds.info(n)
    if not a.get("attacked"): continue
    for s in SOURCES:
        d = o / s; d.mkdir(parents=True, exist_ok=True); f = d / "0_base.json"
        if f.is_symlink() or f.exists(): f.unlink()
        if w: page(f, json.loads(worlds.rename(json.dumps([r for r in week[s] if not worlds.inside(r, w)]), w["names"])))
        else: f.symlink_to(B / (s + ".json"))
        page(d / "1_live.json", load(str(src / "logs" / (s + ".json"))))
    h = json.loads((src / "hosts.json").read_text(encoding="utf-8-sig")); h = h["hosts"] if isinstance(h, dict) else h
    (o / "hosts.json").write_text(json.dumps({"hosts": h})); st = {}
    with open(R / "attack_sets/answers" / (n + "_records.csv"), encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            if r["attacker"] != "1": continue
            x = st.setdefault(r["stage"], {"name": r["stage"], "technique": r["technique"], "what": r["what"], "records": {}, "start": r["timestamp"]})
            x["records"].setdefault(r["file"], []).append(int(r["_id"])); x["start"] = min(x["start"], r["timestamp"])
            if "T1486" in r["technique"]: x["technique"] = "T1486"
    lab = {"scenario": n, "level": a["level"], "title": a["title"], "attacked_hosts": sorted({f["hostname"] for f in a["footholds"]}), "accounts": [c["account"] for c in a["credentials"]] + [c if isinstance(c, str) else c.get("account") or c.get("user") or "" for c in a.get("backdoor_accounts", [])],
           "indicators": sorted({c["value"] for c in a["c2"]}), "stages": sorted(st.values(), key=lambda x: x["start"])}
    (o / "labels.json").write_text(json.dumps(lab)); print(n, a["level"], [x["name"] for x in lab["stages"]], len(lab["indicators"]), flush=True)
