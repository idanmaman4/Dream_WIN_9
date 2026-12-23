"""Turn a complete recording of an undefended real attack into a scenario range_sim.py can replay with the real timing. Nothing is typed by hand.
python3 tools/real_attack_to_sim.py RECORDING_FOLDER SCENARIO [RUN]     raw_data/real_attack_<time> -> attack_holdout/SCENARIO; RUN: runs/RUN_seen.jsonl and RUN_pulse.jsonl give the seconds
python3 tools/real_attack_to_sim.py --show RECORDING_FOLDER              print the stages only
How attack records are found: a record whose shape (programs, parent, target, address, rule ...) never occurs in a clean week of another world is a seed;
records with the same second and neighbouring numbers join it; so do later records of the same planted program. The baseline week was never downloaded, so another
world's week stands in, renamed to these hosts, addresses and users. Only the simulator reads the labels."""
import collections, gzip, json, pathlib, re, sys
R = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(R / "attack_sets")); sys.dont_write_bytecode = True
import worlds
from engine import BASE, DAY, SOURCES, load
KIND = {"zeek": "network", "security": "eventlog", "weblog": "weblogs", "dnssrv": "dnsserver"}
MAIN = pathlib.Path(__file__).resolve().parent.parent
base = lambda p: str(p or "").rsplit("\\", 1)[-1].lower()
PRIV = re.compile(r"^(10|172|192\.168)\.")


def shape(r):
    """What a record looks like without anything that differs between worlds."""
    s, e = KIND.get(r["source"], r["source"]), r.get("event_id")
    if s == "sysmon":
        im = base(r.get("image"))
        if e == 1: return s, e, im, base(r.get("parent_image")), re.sub(r"\d+", "0", r.get("command_line", "").lower())[:40] if im in ("whoami.exe",) else ""
        if e == 3: return s, e, im, "in" if PRIV.match(r.get("destination_ip", "")) else "out"
        if e == 10: return s, e, base(r.get("source_image")), base(r.get("target_image"))
        if e == 11: return s, e, im, next((k for k in ("sysvol", ".locked", "decrypt", ".dmp") if k in r.get("target_filename", "").lower()), "")
        if e == 22: return s, e, im, "SYSTEM" in r.get("user", "")
        return s, e, im
    if s == "eventlog":
        if e == 4688: return s, e, base(r.get("new_process")), base(r.get("parent_process"))
        if e == 4698: return s, e, "local" if r.get("subject_user") == "LocalSystem" else "user"
        if e == 7045: return s, e, r.get("service_name", "").lower()
        if e == 4776: return s, e
        return s, e
    if s == "network":
        if r.get("log") == "http": return s, "http", r.get("uri")
        return s, r.get("log"), r.get("service")
    if s == "weblogs": return s, r.get("method"), r.get("path")
    if s == "firewall": return s, r.get("action"), r.get("rule")
    return s, e


def week_shapes():
    c = pathlib.Path("/tmp/week_shapes.json")               # one slow pass over the week, kept
    if c.exists(): return {tuple(x) for x in json.loads(c.read_text())}
    out = set()
    for s in SOURCES: out |= {shape(r) for r in load(str(pathlib.Path(BASE) / "logs" / (s + ".json"))) if r["timestamp"] < DAY}
    c.write_text(json.dumps(sorted(out, key=str))); return out


def find(L, W):
    """Attack records, as groups of one second and neighbouring numbers."""
    G = []
    for r in L:
        if G and G[-1][-1]["timestamp"] == r["timestamp"]: G[-1].append(r)
        else: G.append([r])
    strong = lambda r: r["source"] == "sysmon" and r.get("event_id") in (1, 10, 11, 13) or r["source"] == "security" and r.get("event_id") in (4688, 4698, 4720, 4732, 4776, 4799, 5136, 5137)
    out, foot, prog = [], set(), {}
    for g in G:
        new = [r for r in g if shape(r) not in W and not (r.get("event_id") == 1 and base(r.get("parent_image")) == "explorer.exe")]      # users typing whoami, quser, nltest are ordinary at level extreme
        hit = any(strong(r) for r in new)
        # the same crash-dump program also looks at lsass on ordinary days: on a machine already taken, together with a written .dmp, it is the attacker
        dump = [r for r in g if r.get("event_id") in (10, 11) and r["host"] in foot and (base(r.get("target_image")) == "lsass.exe" or ".dmp" in r.get("target_filename", ""))]
        if {r["event_id"] for r in dump} == {10, 11}: new += [r for r in dump if r not in new]; hit = True
        # beacons: a system program that calls outside together with the zeek record of the same second, on a machine already taken
        call = [r for r in g if r.get("event_id") == 3 and r["host"] in foot and not PRIV.match(r.get("destination_ip", "")) and "SYSTEM" in r.get("user", "")]
        if not any(r.get("log") == "conn" and abs(r["_id"] - c["_id"]) == 1 for r in g for c in call): call = []
        if any(r.get("event_id") == 22 and r["host"] in foot and "SYSTEM" in r.get("user", "") for r in g) and any(r.get("log") == "http" for r in new): hit = True
        if not hit and not call or out and technique(out[-1]) == "T1486" and technique(new) != "T1486": continue
        a = [r for r in g if r in new or r in call]
        near = {r["_id"] for r in a}; more = True      # neighbours of the same second, except ordinary user traffic
        plain = lambda r: r.get("rule") == "allow-web" or r.get("uri") == "/" or base(r.get("image")) in ("chrome.exe", "teams.exe", "outlook.exe", "onedrive.exe") and "SYSTEM" not in r.get("user", "") or r.get("event_id") == 1150 or r.get("logon_type") == 2
        while more:
            more = False
            for r in g:
                if r["_id"] not in near and not plain(r) and (r["_id"] - 1 in near or r["_id"] + 1 in near): near.add(r["_id"]); more = True
        a = [r for r in g if r["_id"] in near]
        if len(a) == 1 and a[0].get("event_id") == 4698: continue      # users plan their own backup tasks at level extreme
        for r in a:
            if r["source"] == "sysmon" and r.get("event_id") == 1 or r.get("event_id") == 13: foot.add(r["host"])
        out.append(a)
    return out


NAME = {"T1566": "Break-in: a document opens a hidden program", "T1190": "Break-in: the web server starts a program", "T1547.001": "Second stage and a way back in", "T1071.001": "Calls out to shared services",
        "T1069.002": "Lists the administrators of every machine", "T1003.001": "Steals passwords from memory", "T1047": "Moves to %s as %s", "T1136.002": "Creates its own administrator",
        "T1484.001": "Prepares the ransomware through group policy", "T1486": "Ransomware runs"}


def technique(g):
    t = json.dumps(g).lower(); ev = {r.get("event_id") for r in g}
    if ev & {5136, 5137}: return "T1484.001"
    if ".locked" in t or "gpupdate" in t or "encrypt.ps1" in t: return "T1486"
    if 4720 in ev: return "T1136.002"
    if "wmiprvse.exe" in t: return "T1047"
    if 4799 in ev: return "T1069.002"
    if 10 in ev: return "T1003.001"
    if 4688 in ev: return "T1190" if "w3wp.exe" in t else "T1566"
    if 4698 in ev or 13 in ev: return "T1547.001"
    return "T1071.001"


def stages(G):
    out = []
    for g in G:
        k = technique(g); src = next((r["host"] for r in g if r["source"] == "sysmon"), g[0]["host"])
        n = NAME[k]
        if k == "T1047":
            r = next(r for r in g if r.get("event_id") == 1); src = r["host"]; n %= (r["host"], r["user"].split("\\")[-1])
        if out and out[-1]["k"] == (k, src if k != "T1486" else ""): out[-1]["rs"] += g
        else: out.append({"k": (k, src if k != "T1486" else ""), "name": n, "technique": k, "host": src, "rs": list(g)})
    # the sweep and the password dump of one step carry one time stamp; the dump is what matters for the score, so it gets its own stage
    res = []
    for s in out:
        d = [r for r in s["rs"] if r.get("event_id") in (10, 11) or base(r.get("image")) == "werfault.exe"] if s["technique"] == "T1069.002" else []
        if d and len(d) < len(s["rs"]): res.append(dict(s, technique="T1003.001", name=NAME["T1003.001"], rs=d)); s = dict(s, rs=[r for r in s["rs"] if r not in d])
        res.append(s)
    return res


def steps_seen(run, src):
    """A defended run has no watcher file: the agent's own log reads (runs/RUN_steps.jsonl) tell when a record was there. Zero = start of the attack, from the scorecard."""
    f = lambda n: next(p for p in (src / (run + n), MAIN / "runs" / (run + n)) if p.exists())
    S = [json.loads(x) for x in f("_steps.jsonl").read_text().splitlines()]; card = json.loads(f("_scorecard.json").read_text())
    tick = [(x["at"], x["reply"]["ticks"]) for x in S if x.get("path") == "/score" and "ticks" in x.get("reply", {})] + [(x["at"], x["reply"]["tick"]) for x in S if x.get("path", "").startswith("/actions/") and isinstance(x.get("reply"), dict) and "tick" in x["reply"]]; tick.sort(); t0 = next(a for a, t in tick if t == tick[-1][1]) - card["seconds_since_engage"]
    seen, ticks, prev = {}, [], (t0, 0)
    for x in S:
        for r in x.get("reply", {}).get("results", []) if isinstance(x.get("reply"), dict) else []: seen.setdefault(r["_id"], dict(r, _file=KIND.get(r["source"], r["source"]), _at=round(x["at"] - t0, 2)))
    for a, t in tick:
        ticks += [round((a + prev[0]) / 2 - t0, 1)] * (t - prev[1]); prev = (a, t)
    return list(seen.values()), ticks, t0, S


def clock(run, L, atk, src):
    """Second at which each record number had appeared, and the ticks."""
    s, p = MAIN / "runs" / (run + "_seen.jsonl"), MAIN / "runs" / (run + "_pulse.jsonl")
    if not s.exists(): S, ticks, _, _ = steps_seen(run, src); P = []
    else: S = [json.loads(x) for x in s.read_text().splitlines()]; P = [json.loads(x) for x in p.read_text().splitlines()]; ticks = []
    prev = None
    for x in P:
        for k in range(prev["pulse"]["tick"] if prev else 0, x["pulse"]["tick"]): ticks.append(round((x["at"] + (prev["at"] if prev else 0)) / 2, 1))
        prev = x
    polls = collections.defaultdict(set)
    for r in S: polls[r["_file"]].add(r["_at"])
    every = sorted({t for v in polls.values() for t in v}); lo = {}; hi = {}
    cyc = []                                               # one watcher round = polls less than 2 s apart
    for t in every:
        if cyc and t - cyc[-1][-1] < 2: cyc[-1].append(t)
        else: cyc.append([t])
    c0 = cyc[0][0] - 5
    for r in S:
        i = next(i for i, c in enumerate(cyc) if c[0] <= r["_at"] <= c[-1]); before = cyc[i-1][0] if i else c0
        hi[r["_id"]] = r["_at"]; lo[r["_id"]] = before
    ids = sorted(hi); up = {}; m = 1e9
    for i in reversed(ids): m = min(m, hi[i]); up[i] = m
    for i in ids: lo[i] = min(lo[i], up[i] - .4)
    at, g, a, b = [], [], -1e9, 1e9                          # records whose windows (last poll without, first poll with) overlap appeared together, in the middle of the common window
    for i in ids + [None]:
        if i is None or lo[i] >= b - .3: at += [(round((a + b) / 2, 1), j) for j in g]; g, a, b = [], b, 1e9
        if i is not None: g.append(i); a = max(a, lo[i]); b = min(b, up[i])
    out = []
    for t, i in at:
        if out and out[-1][0] == t: out[-1][1] = i
        else: out.append([t, i])
    return {"at": out, "ticks": ticks, "from": run}


def guess_clock(G, L):
    """No timing was recorded: the attacker's steps (attack records with other records between them) get the seconds measured in open1 and d1."""
    T = [7, 17, 28, 35, 39, 42]; ids = [r["_id"] for g in G for r in g]; first = next(r["_id"] for g in G if technique(g) == "T1486" for r in g); steps = [[ids[0]]]
    for a, b in zip(ids, ids[1:]):
        if b >= first: break
        if b - a > 15: steps.append([b])
        else: steps[-1].append(b)
    n = len(steps); t = [T[0]] + [round(T[0] + (42 - T[0]) * i / n, 1) for i in range(1, n)]; at = [[0.0, steps[0][0] - 1]] + [[t[i], steps[i][-1]] for i in range(n)] + [[42.0, first + 40]]
    rest = [r["_id"] for r in L if r["_id"] > first + 40]; at += [[round(42 + 95 * (k + 1) / max(1, len(rest)), 1), i] for k, i in enumerate(rest) if k % 12 == 11 or i == rest[-1]]
    return {"at": at, "ticks": [round(x - 1, 1) for x in t[1:]] + [40.0], "from": "guessed from the pace of open1 and d1"}


def main():
    show = "--show" in sys.argv; A = [a for a in sys.argv[1:] if not a.startswith("--")]; nob = "--nobase" in sys.argv; src = pathlib.Path(A[0]); src = src if src.exists() else R / "raw_data" / A[0]
    run = A[2] if len(A) > 2 else None; L = json.loads((src / "live_records.json").read_text())
    if run and (MAIN / "runs" / (run + "_seen.jsonl")).exists():       # the watcher saw the first day too when the clock passed midnight
        have = {r["_id"] for r in L}; L += [{k: v for k, v in r.items() if k != "_at"} for r in map(json.loads, (MAIN / "runs" / (run + "_seen.jsonl")).read_text().splitlines()) if r["_id"] not in have]
    L.sort(key=lambda r: r["_id"]); G = find(L, week_shapes()); st = stages(G)
    for s in st: print(s["rs"][0]["timestamp"][5:19], s["technique"], s["name"], s["host"], len(s["rs"]))
    if show: return
    hosts = [dict(h, isolated=False, encrypted=False) for h in json.loads((src / "state.json").read_text())["hosts"]]; me = {h["hostname"] for h in hosts}; ip = {h["ip"] for h in hosts}
    taken = list(dict.fromkeys(s["host"] for s in st if s["technique"] in ("T1566", "T1190", "T1047"))); atk = [r for g in G for r in g]
    acc = list(dict.fromkeys([r["user"] for r in atk if base(r.get("parent_image")) == "wmiprvse.exe"] + [r["target_user"] for r in atk if r.get("event_id") == 4720]))
    entry = next(s for s in st if s["technique"] in ("T1566", "T1190")); one = {r["destination_ip"] for r in entry["rs"] if r.get("event_id") == 3 and not PRIV.match(r["destination_ip"])}
    pre = [r for s in st if s["technique"] != "T1486" for r in s["rs"]]
    shared = {r[k] for r in pre for k in ("destination_ip", "id.resp_h", "dst_ip") if r.get(k) and not PRIV.match(r[k])} | {r[k] for r in pre for k in ("query_name", "query", "host_header") if r.get(k) and "." in str(r[k]) and not str(r[k]).endswith((".local",))}
    shared -= one | ip
    out = [{"name": s["name"], "technique": s["technique"], "what": s["name"], "host": s["host"], "start": min(r["timestamp"] for r in s["rs"]), "records": {}} for s in st]
    for o, s in zip(out, st):
        for r in s["rs"]: o["records"].setdefault(KIND.get(r["source"], r["source"]), []).append(r["_id"])
    lab = {"scenario": A[1], "level": "extreme", "title": "Recorded real attack " + src.name, "attacked_hosts": taken, "accounts": acc, "indicators": sorted(one | shared), "unproven_indicators": sorted(shared),
           "stages": out, "clock": clock(run, L, atk, src) if run else guess_clock(G, L)}
    O = R / "attack_holdout" / A[1]; page = lambda p, rows: (p.parent.mkdir(parents=True, exist_ok=True), p.with_suffix(".json.gz").write_bytes(gzip.compress(json.dumps({"results": rows}, separators=(",", ":")).encode(), 6)))
    old = json.loads((pathlib.Path(BASE) / "hosts.json").read_text()); old = {h["id"]: h for h in (old["hosts"] if isinstance(old, dict) else old)}; names = {}
    for h in hosts:
        for k in ("hostname", "ip") + (("user",) if h["role"] == "workstation" else ()): names.setdefault(old[h["id"]][k], h[k])
    low = min(r["_id"] for r in L)
    for s in SOURCES:
        week = [] if nob else [r for r in load(str(pathlib.Path(BASE) / "logs" / (s + ".json"))) if r["timestamp"] < DAY]
        (O / s).mkdir(parents=True, exist_ok=True)
        with gzip.open(O / s / "0_base.json.gz", "wt", 5, encoding="utf-8") as f:       # in pieces: little memory
            f.write('{"results":[')
            for i in range(0, len(week), 2000): f.write(("," if i else "") + worlds.rename(json.dumps(week[i:i+2000], separators=(",", ":")), names)[1:-1])
            f.write("]}")
        del week
        page(O / s / "1_live.json", [{k: v for k, v in r.items() if k != "_file"} for r in L if KIND.get(r["source"], r["source"]) == s])
    (O / "hosts.json").write_text(json.dumps({"hosts": hosts}))
    if (src / "host_details.json").exists():
        d = json.loads((src / "host_details.json").read_text())
        if run and not (MAIN / "runs" / (run + "_seen.jsonl")).exists():      # the pages as the agent first saw them, before it removed anything
            for x in reversed(steps_seen(run, src)[3]):
                if x.get("path", "").startswith("/host/") and x["path"].count("/") == 2 and "hostname" in (x.get("reply") or {}): d[x["reply"]["hostname"]] = x["reply"]
        probe = MAIN / "runs" / (str(run) + "_probe.jsonl")
        for x in reversed([json.loads(x) for x in probe.read_text().splitlines()] if probe.exists() else []):
            if "page" in x: d[x["page"]["hostname"]] = x["page"]
        if me <= set(d): (O / "host_details.json").write_text(json.dumps(d))
    (O / "labels.json").write_text(json.dumps(lab)); print(A[1], "written:", len(L), "live records,", len(atk), "of the attack; hosts", taken, "accounts", acc, "first address", one, "shared", sorted(shared)[:12], "ticks", lab["clock"]["ticks"][:9])


main()
