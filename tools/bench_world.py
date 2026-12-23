"""Light offline range for the decision benchmark: the baseline week is one memory-mapped text file per source (shared by all processes), names are translated in the question instead of in the data.
Truth (attack_sets/answers, hand-written keys of real runs) is read by the benchmark only, never by the agent."""
import collections, json, mmap, os, pathlib, re, sys
R = pathlib.Path(__file__).resolve().parent.parent; sys.path[:0] = [str(R), str(R / "attack_sets")]; sys.dont_write_bytecode = True
IDX = pathlib.Path(os.environ.get("BENCH_IDX", "/tmp/dreamwin_bench")); MAIN = pathlib.Path("/Users/igalmaman/Dream_WIN_9")
KIND = {"zeek": "network", "security": "eventlog", "firewall": "firewall", "defender": "defender", "dnssrv": "dnsserver", "weblog": "weblogs"}
SRC = ("defender", "dnsserver", "eventlog", "firewall", "linux", "network", "sysmon", "weblogs"); DAY = "2026-11-12"
rd = lambda p: json.loads(pathlib.Path(p).read_text(encoding="utf-8-sig"))
txt = lambda r: json.dumps(r, ensure_ascii=False).replace("\\\\", "\\").replace('\\"', '"').lower()
def index():
    IDX.mkdir(exist_ok=True)
    for s in SRC:
        f = IDX / (s + ".idx")
        if f.exists(): continue
        with open(str(f) + ".tmp", "w") as o:
            for r in rd(R / "data/20261223T120259Z/logs" / (s + ".json")):
                if r["timestamp"] < DAY: o.write("%s\x01%s\x01%s\x01%s\n" % (r["timestamp"], r.get("event_id", ""), str(r.get("host", "")).lower(), txt(r).replace("\n", " ")))
        os.rename(str(f) + ".tmp", str(f))
class Range:
    """RangeClient stand-in: rows = today's visible records {source: [..]}, names = {baseline name: name in this world}"""
    def __init__(s, hosts, det, names, cache, skip=None, day=DAY):
        s.H, s.det, s.day, s.skip, s.rows, s.acts, s.miss = [dict(h, isolated=False, encrypted=False) for h in hosts], det, day, skip, collections.defaultdict(list), [], 0
        s.names = {k.lower(): v.lower() for k, v in names.items() if k and v}; s.back = {v: k for k, v in s.names.items()}; s.cf = pathlib.Path(cache); s.c = json.loads(s.cf.read_text()) if s.cf.exists() else {}; s.mm = {}
    def save(s):
        if s.miss: t = str(s.cf) + ".%d" % os.getpid(); pathlib.Path(t).write_text(json.dumps(s.c)); os.replace(t, s.cf)
    def tr(s, t, d):
        if not d: return t
        return re.sub(r"(?<![a-z0-9.])(?:%s)(?![a-z0-9])" % "|".join(re.escape(k) for k in sorted(d, key=len, reverse=True)), lambda m: d[m.group(0)], t)
    def lines(s, k, ev, con, host):
        if k not in s.mm: f = open(IDX / (k + ".idx"), "rb"); s.mm[k] = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) if (IDX / (k + ".idx")).stat().st_size else b""
        m = s.mm[k]; q = (con or "").lower().encode(); p = ("\x01%s\x01" % (ev if ev is not None else "")).encode(); i = 0
        while True:
            j = m.find(q or (p if ev is not None else b"\n"), i)
            if j < 0: return
            a = m.rfind(b"\n", 0, j) + 1; b = m.find(b"\n", j); b = len(m) if b < 0 else b; i = b + (1 if q or ev is not None else 1); L = m[a:b]; x = L.split(b"\x01", 3)
            if len(x) < 4 or (ev is not None and x[1] != str(ev).encode()) or (q and q not in x[3]) or (host and x[2] != host.lower().encode()): continue
            if s.skip and s.skip[0] <= x[0].decode() < s.skip[1]: continue
            yield x
    def past(s, k, ev, con, host, by):
        key = json.dumps([k, ev, con, host, by])
        if key not in s.c:
            s.miss += 1; con2, host2 = s.tr((con or "").lower(), s.back), s.tr((host or "").lower(), s.back); n = 0; g = collections.Counter()
            for x in s.lines(k, ev, con2, host2):
                n += 1
                if by: g[x[0][11:13].decode() if by == "hour" else x[2].decode() if by == "host" else x[1].decode() if by == "event_id" else (re.search(('"%s": "?([^",}]*)' % by).encode(), x[3]) or [b"", b""])[1].decode()] += 1
            up = {h["hostname"].lower(): h["hostname"] for h in s.H}; s.c[key] = [n, {up.get(s.tr(a, s.names), s.tr(a, s.names)): c for a, c in g.items()} if by else None]
        return s.c[key]
    def hosts(s): return s.H
    def host(s, i):
        d = next((d for n, d in s.det.items() if i in (n, d.get("id"))), None); return json.loads(json.dumps(d or {"id": i, "processes": [], "autoruns": [], "services": [], "scheduled_tasks": [], "logged_on_users": []}))
    def stats(s): return {"by_day": dict({"2026-11-%02d" % d: 10 ** 6 for d in range(5, 12)}, **{s.day: sum(map(len, s.rows.values()))})}
    def logs(s, k, event_id=None, contains=None, count_only=False, group_by=None, offset=0, limit=100, since=None, until=None, host=None, **u):
        cnt = str(count_only).lower() == "true"
        if until and until[:10] <= s.day and until[11:19] in ("", "00:00:00"):
            n, g = s.past(k, event_id, contains, host, group_by); return {"count": n, "groups": g} if group_by else {"count": n}
        R = [r for r in s.rows[k] if (event_id is None or r.get("event_id") == event_id) and (not host or r.get("host") == host) and (not contains or contains.lower() in txt(r)) and (not since or r["timestamp"] >= since) and (not until or r["timestamp"] <= until)]
        if cnt: return {"count": len(R)}
        if group_by: return {"count": len(R), "groups": dict(collections.Counter(str(r.get(group_by)) for r in R))}
        return {"count": len(R), "returned": len(R[offset:offset + limit]), "results": R[offset:offset + limit]}
    def _act(s, n, *a): s.acts.append((n,) + a); return {"ok": True}
    def __getattr__(s, n):
        if n in ("block_ioc", "sinkhole", "remove_persistence", "kill_process", "disable_account", "reset_credentials", "isolate", "unisolate", "declare", "report_ai_usage"): return lambda *a, **k: s._act(n, *a)
        raise AttributeError(n)
def real(n): return n if (R / "raw_data" / n).is_dir() else next(d.name for d in sorted((MAIN / "raw_data").glob("real_attack_*")) if (d / (n + "_seen.jsonl")).exists() or (d / (n + "_scorecard.json")).exists() or n in d.name)
def load(name):
    """-> (Range, [(order, record)]) with nothing visible yet; order = second it appeared, else the log time"""
    if name.startswith("set_"):
        p = R / "attack_sets/sets" / name; wo = R / "attack_sets/worlds" / (name + ".json"); o = rd(wo) if wo.exists() else None; h = rd(p / "hosts.json"); h = h["hosts"] if isinstance(h, dict) else h; names = dict(o["names"]) if o else {}
        L = []
        for s in SRC: L += [(r["timestamp"], s, r) for r in rd(p / "logs" / (s + ".json"))]
        det = {f.stem: rd(f) for f in (p / "host_details").glob("*.json")}
        if o:
            base = {x["id"]: x for x in (lambda z: z["hosts"] if isinstance(z, dict) else z)(rd(R / "data/20261223T120259Z/hosts.json"))}
            for x in h: names[base[x["id"]]["ip"]] = x["ip"]
            names = {k: v for k, v in names.items() if not k.endswith(".")}
        c = Range(h, det, names, IDX / (name + ".json"), (o["from"], o["to"]) if o else None)
    else:
        p = MAIN / "raw_data" / real(name); h = rd(p / "state.json")["hosts"]; f = p / "host_details.json"; det = rd(f) if f.exists() else {}; z = next(iter(p.glob("*_seen.jsonl")), None)
        L = [json.loads(l) for l in z.read_text().splitlines()] if z else rd(p / "live_records.json"); L = [(r.pop("_at", None) if z else r["timestamp"], KIND.get(r["source"], r["source"]), r) for r in L]
        for _, _, r in L: r.pop("_file", None); r.pop("_at", None)
        old = rd(R / "data/20261223T120259Z/hosts.json"); old = {x["id"]: x for x in (old["hosts"] if isinstance(old, dict) else old)}; names = {}
        for x in h:
            for k in ("hostname", "ip") + (("user",) if x["role"] == "workstation" else ()):
                if x["id"] in old: names.setdefault(old[x["id"]][k], x[k])
        c = Range(h, det, names, IDX / (name + ".json"), None, max(r["timestamp"][:10] for _, _, r in L) if False else min(r["timestamp"][:10] for _, _, r in L))
    L.sort(key=lambda t: (t[0], t[2]["timestamp"])); return c, L
def show(c, L, i, cut):  # make everything up to cut visible
    while i < len(L) and L[i][0] <= cut: c.rows[L[i][1]].append(L[i][2]); i += 1
    return i
if __name__ == "__main__": index()
