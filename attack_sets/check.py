"""Checks the sets: format, counters, and whether anything other than behaviour gives injected records away."""
import collections, csv, json, math, os, sys
import worlds
from engine import HERE, SOURCES, TICK, FILE_OF, world, secs

def ks(a, b):
    """Two-sample Kolmogorov-Smirnov p-value."""
    a, b = sorted(a), sorted(b)
    i = j = 0; d = 0.0
    while i < len(a) and j < len(b):
        v = min(a[i], b[j])
        while i < len(a) and a[i] <= v: i += 1
        while j < len(b) and b[j] <= v: j += 1
        d = max(d, abs(i / len(a) - j / len(b)))
    n = math.sqrt(len(a) * len(b) / (len(a) + len(b)))
    x = (n + .12 + .11 / n) * d
    return min(1, max(0, 2 * sum((-1) ** (k - 1) * math.exp(-2 * k * k * x * x) for k in range(1, 60)))) if x > .2 else 1.0

W = world(); problems = 0
shapes = collections.defaultdict(set)
for r in W["live"]: shapes[(r["source"], r.get("event_id") or r.get("log"))].add(tuple(r))
for k, r in W["shapes"].items(): shapes[k].add(tuple(r))
types = {(k, f): type(v) for k, r in W["shapes"].items() for f, v in r.items()}
wide = collections.defaultdict(set)                    # every layout in the whole export, for the sets with another background
for rows_ in list(worlds.week().values()) + [W["live"]]:
    for r in rows_: wide[(r["source"], r.get("event_id") or r.get("log"))].add(tuple((f, type(v).__name__) for f, v in r.items()))
pool = collections.defaultdict(lambda: ([], []))
for name in sorted(os.listdir(os.path.join(HERE, "sets"))):
    rows = []
    for s in SOURCES:
        part = json.load(open(os.path.join(HERE, "sets", name, "logs", s + ".json"), encoding="utf-8"))
        if any((a["timestamp"], a["_id"]) >= (b["timestamp"], b["_id"]) for a, b in zip(part, part[1:])): print(name, s, "NOT SORTED"); problems += 1
        if any(FILE_OF[r["source"]] != s for r in part): print("wrong file"); problems += 1
        rows += part
    rows.sort(key=lambda r: r["_id"])
    inj = {int(r["_id"]): r for r in csv.DictReader(open(os.path.join(HERE, "answers", name + "_records.csv"), encoding="utf-8-sig"))}
    ids = [r["_id"] for r in rows]
    if len(set(ids)) != len(ids): print(name, "DUPLICATE IDS"); problems += 1
    other = worlds.info(name)
    if other:
        for r in rows:
            k = (r["source"], r.get("event_id") or r.get("log"))
            if tuple((f, type(v).__name__) for f, v in r.items()) not in wide[k]: print(name, "SHAPE", k, r); problems += 1; break
        old = [n for n in other["names"] if n not in other["names"].values()]
        text = "".join(open(os.path.join(d, f), encoding="utf-8").read() for d, _, fs in os.walk(os.path.join(HERE, "sets", name)) for f in fs)
        for n in old:
            if n in text: print(name, "OLD NAME LEFT", n); problems += 1
        print("%s  records %5d  injected %4d  other network and day" % (name, len(rows), len(inj)))
        continue
    if len(rows) - len(inj) != len(W["live"]): print(name, "BACKGROUND LOST"); problems += 1
    drop = ("_id", "process_id", "source_process_id", "parent_process_id")
    back = [{k: v for k, v in r.items() if k not in drop} for r in rows if r["_id"] not in inj]
    if back != [{k: v for k, v in r.items() if k not in drop} for r in W["live"]]: print(name, "BACKGROUND CHANGED"); problems += 1
    for r in rows:
        k = (r["source"], r.get("event_id") or r.get("log"))
        if tuple(r) not in shapes[k]: print(name, "SHAPE", k, tuple(r)); problems += 1; break
        if any(type(v) is not types[(k, f)] and not (isinstance(v, (int, float)) and types[(k, f)] in (int, float)) for f, v in r.items()): print(name, "TYPE", k, r); problems += 1; break
    prev_pid = prev_id = None; top = 0
    for r in rows:
        g = pool["x"]; side = 0 if r["_id"] in inj else 1
        def put(f, v): pool[f][side].append(v)
        top = max(top, secs(r["timestamp"]) // TICK)
        put("seconds inside the 2-minute step", secs(r["timestamp"]) % TICK)
        put("lag behind the record order (steps)", top - secs(r["timestamp"]) // TICK)
        if prev_id: put("gap in record id", r["_id"] - prev_id)
        prev_id = r["_id"]
        if "process_id" in r and r.get("event_id") != 3 and side == 0 and inj[r["_id"]]["stage"].startswith("command"): pass
        elif r.get("event_id") == 1:
            if prev_pid and r["process_id"] > prev_pid: put("process id step", min(r["process_id"] - prev_pid, 400))
            prev_pid = r["process_id"]
        for f in ("src_port", "source_port", "id.orig_p"):
            if f in r: put("source port", r[f])
        if "logon_id" in r and r["logon_id"] != "0x3e7": put("logon id", int(r["logon_id"], 16))
        if "uid" in r: put("uid letters", sum(map(ord, r["uid"][1:])))
    print("%s  records %5d  injected %4d  ok" % (name, len(rows), len(inj)))
print("\nCan format alone tell injected from real? (p below 0.001 = yes)")
for f, (a, b) in pool.items():
    if a and b: print("  %-40s injected %6d real %6d  medians %9.1f %9.1f  p=%.3f" % (f, len(a), len(b), sorted(a)[len(a)//2], sorted(b)[len(b)//2], ks(a, b)))
print("problems:", problems)
