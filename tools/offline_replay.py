"""Feeds recorded real attacks to defender_agent.py step by step (no range, no model, nothing is sent): which findings and actions come when.
python3 tools/offline_replay.py [NAME ...]     NAME: a folder raw_data/NAME, a run in runs/NAME_seen.jsonl, or part of either; default: all. AGENT=module changes the agent. V=1 shows level 2 findings too.
The baseline week is another world's week renamed to this world's hosts, addresses and users (as in real_attack_to_sim.py), so 'never seen before' is only as good as that week."""
import glob, importlib, json, os, pathlib, sys, time
R = pathlib.Path(__file__).resolve().parent.parent; sys.path[:0] = [str(R), str(R / "attack_sets")]; sys.dont_write_bytecode = True
sys.path.insert(0, str(R / "tools")); import leanrange
from engine import BASE
a = importlib.import_module(os.environ.get("AGENT", "defender_agent"))
KIND = {"zeek": "network", "security": "eventlog", "weblog": "weblogs"}
def sources():
    o = {}
    for d in sorted((R / "raw_data").glob("real_attack_*")): o[d.name] = d
    for f in sorted((R / "runs").glob("*_seen.jsonl")): o[f.name[:-11]] = f
    return o
def rows(p):
    if p.is_dir():
        L = json.loads((p / "live_records.json").read_text()); t0 = min(r["timestamp"] for r in L)
        return [dict({k: v for k, v in r.items() if k != "_file"}, _at=None) for r in L]
    return [{k: v for k, v in json.loads(l).items() if k != "_file"} for l in p.read_text().splitlines()]
def world(p, live):
    if p.is_dir(): hosts = json.loads((p / "state.json").read_text())["hosts"]; det = json.loads((p / "host_details.json").read_text()) if (p / "host_details.json").exists() else {}
    else:
        d = json.loads(p.with_name(p.name.replace("_seen.jsonl", "_pulse.jsonl")).read_text().splitlines()[0])["pulse"]["hosts"]; det = {}; ip = {}
        q = p.with_name(p.name.replace("_seen.jsonl", "_hosts.json")); ip = json.loads(q.read_text()) if q.exists() else {}
        hosts = [dict(h, ip=ip.get(h["hostname"]) or next((r.get("source_ip") for r in live if r.get("host") == h["hostname"] and r.get("source_ip")), "0.0.0.0")) for h in d]
    old = json.loads((pathlib.Path(BASE) / "hosts.json").read_text()); old = {h["id"]: h for h in (old["hosts"] if isinstance(old, dict) else old)}; names = {}
    for h in hosts:
        for k in ("hostname", "ip") + (("user",) if h["role"] == "workstation" else ()):
            if h["id"] in old: names.setdefault(old[h["id"]][k], h[k])
    w = leanrange.LeanRange(hosts=[dict(h, isolated=False, encrypted=False) for h in hosts], names=names)
    w.host = lambda i: next((d for n, d in det.items() if i in (n, d.get("id"))), {"id": i, "processes": [], "autoruns": [], "services": [], "scheduled_tasks": [], "logged_on_users": []})
    return w
def replay(name, p, say=print):
    L = rows(p); w0 = world(p, L); timed = L[0]["_at"] is not None; L.sort(key=lambda r: (r["_at"] or 0, r["timestamp"]) if timed else r["timestamp"])
    if timed: st = sorted({r["_at"] for r in L}); key = lambda r: r["_at"]
    else: st = sorted({r["timestamp"][:15] for r in L}); key = lambda r: r["timestamp"][:15]
    st = [x for i, x in enumerate(st) if not timed or i == len(st) - 1 or st[i + 1] - x > 1]; say("== %s: %d records, %d steps" % (name, len(L), len(st)))
    w = a.W(w0, say=lambda *x: None); seen, act, i, t0 = set(), set(), 0, time.time()
    for x in st:
        n = i
        while i < len(L) and key(L[i]) <= x: r = {k: v for k, v in L[i].items() if k != "_at"}; w0.rows.setdefault(KIND.get(r["source"], r["source"]), []).append(r); i += 1
        if n == i or not w.pull(): continue
        F = a.detect(w); C = a.plan(w, F, a.anom(w) if os.environ.get("AN") else [])
        for f in F:
            k = (f["k"], f["h"], f["lvl"])
            if k not in seen and f["lvl"] > (1 if os.environ.get("V") else 2): seen.add(k); say("  %s  L%d %-12s %-12s %s" % (x, f["lvl"], f["k"], f["h"], f["why"][:130]))
        for y in a.fallback(w, C):
            k = (y["act"], json.dumps(y["args"], sort_keys=True))
            if k not in act: act.add(k); say("  %s      ACT %s %s conf %s: %s" % (x, y["act"], k[1], y["conf"], y["why"][:90]))
        for h, d in {h: d for c in C for h, d in c["hosts"].items() if d["foot"]}.items():
            if ("foot", h) not in seen: seen.add(("foot", h)); say("  %s      FOOTHOLD %s %.2f" % (x, h, d["conf"]))
    say("   errors %s %s, %.0f s" % (getattr(w, "d_err", None), getattr(w, "p_err", None), time.time() - t0)); return w
if __name__ == "__main__":
    S = sources(); q = sys.argv[1:]
    for n, p in S.items():
        if not q or any(x in n for x in q): replay(n, p)
