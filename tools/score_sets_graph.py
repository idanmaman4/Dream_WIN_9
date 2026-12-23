"""The attack_sets/ benchmark (see score_sets.py) for defender_agent.py: whole live day at once, no model, no actions.
python3 tools/score_sets_graph.py [set_01 ...]      AGENT=merged_agent scores the merged agent"""
import csv, importlib, json, os, pathlib, sys
R = pathlib.Path(__file__).resolve().parent.parent; sys.path[:0] = [str(R), str(R / "attack_sets")]; sys.dont_write_bytecode = True
import local_range, worlds
a = importlib.import_module(os.environ.get("AGENT", "defender_agent"))
S = R / "attack_sets"; read = lambda p: json.loads(p.read_text(encoding="utf-8-sig")); week = worlds.week()
for n in sys.argv[1:] or sorted(p.name for p in (S / "sets").iterdir()):
    o, w0 = worlds.info(n), local_range.LocalRange(hosts=read(S / "sets" / n / "hosts.json"))
    base = week if not o else {k: json.loads(worlds.rename(json.dumps([r for r in v if not worlds.inside(r, o)]), o["names"])) for k, v in week.items()}
    for k in base: w0.rows[k] = base[k] + read(S / "sets" / n / "logs" / (k + ".json"))
    det = {d["id"]: d for d in (read(p) for p in (S / "sets" / n / "host_details").glob("*.json")) if "id" in d} or {p.stem: read(p) for p in (S / "sets" / n / "host_details").glob("*.json")}
    w0.host = lambda i: det[i]
    key = read(S / "answers" / (n + ".json")); bad = {}
    with open(S / "answers" / (n + "_records.csv"), encoding="utf-8-sig") as f: bad = {r["_id"]: r["stage"] for r in csv.DictReader(f) if r["attacker"] == "1"}
    w = a.W(w0, say=lambda *x: None)
    for _ in range(99):
        if not w.pull(): break
    F = a.detect(w); C = a.plan(w, F, []); hit = {bad[str(i)] for f in F if f["lvl"] > 1 for i in f["ids"] if str(i) in bad}; st = set(bad.values())
    foot = {f["hostname"] for f in key.get("footholds", [])}; seen = {h for c in C if c["conf"] >= .6 for h, d in c["hosts"].items() if d["foot"]}; c2 = {c["value"] for c in key.get("c2", [])}
    ioc = {str(x) for f in F for x in f["ioc"]}; act = [(x["act"], *x["args"].values()) for x in a.fallback(w, C)]
    fl = sorted({"%s:%s" % (f["h"], f["k"]) for f in F if f["lvl"] > 2 and not any(str(i) in bad for i in f["ids"])})
    print("%s %-9s stages %d/%d footholds %d/%d addresses %d/%d | wrong footholds %s | strong false findings %s | actions without a model %d | cost %.0f | missed: %s | err %s" % (n, key.get("level", "clean"), len(hit), len(st), len(foot & seen), len(foot), len(c2 & ioc), len(c2), sorted(seen - foot - {e["hostname"] for e in key.get("encrypted_hosts", [])}) or 0, fl or 0, len(act), w0.cost, ", ".join(sorted(st - hit)) or "-", (getattr(w, "d_err", 0) or 0, getattr(w, "p_err", 0) or 0)), flush=True)
    if not key.get("attacked"): print("   no attack here, actions:", act)
