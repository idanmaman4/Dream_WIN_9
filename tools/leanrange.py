"""LeanRange: local_range.LocalRange whose normal week stays on disk (about 150 MB, one shared copy in /tmp/dreamwin_base) instead of 700 MB of objects per process.
Questions are translated into the week's own names (hosts, addresses, users) and records back, so every world shares the copy."""
import collections, glob, json, mmap, os, pathlib, re, sys, time
R = pathlib.Path(__file__).resolve().parent.parent; sys.path[:0] = [str(R), str(R / "attack_sets")]
import local_range
from engine import BASE, DAY, SOURCES
D = pathlib.Path("/tmp/dreamwin_base"); L = pathlib.Path(BASE) / "logs"; TS = re.compile(rb'"timestamp": ?"([^"]{10,20})"'); HO = re.compile(rb'"host": ?"([^"]*)"')
def build():
    if (D / "ok").exists(): return
    D.mkdir(exist_ok=True); lock = D / "lock"
    try: lock.mkdir()
    except FileExistsError:
        for _ in range(240):
            if (D / "ok").exists(): return
            time.sleep(1)
        raise SystemExit("base copy is stuck: remove %s" % lock)
    n = {}
    for s in SOURCES:
        f = {}
        for r in json.loads((L / (s + ".json")).read_text()):
            if r["timestamp"] >= DAY: continue
            e = str(r.get("event_id"))
            if e not in f: f[e] = open(D / ("%s_%s.low" % (s, e)), "w")
            f[e].write(local_range.LocalRange.text(r).replace("\n", " ") + "\n"); n["%s_%s" % (s, e)] = n.get("%s_%s" % (s, e), 0) + 1
        for x in f.values(): x.close()
    (D / "n.json").write_text(json.dumps(n)); (D / "ok").write_text("1"); lock.rmdir()
class LeanRange(local_range.LocalRange):
    def __init__(s, hosts=(), names=None):
        super().__init__(hosts=hosts); build(); s.n = json.loads((D / "n.json").read_text()); s.m = {}; names = names or {}
        s.fw = {k: v for k, v in names.items() if k and v and k != v}; bw = {v.lower(): k.lower() for k, v in s.fw.items()}
        rx = lambda d: re.compile(r"(?<![A-Za-z0-9.])(?:%s)(?![A-Za-z0-9])" % "|".join(map(re.escape, sorted(d, key=len, reverse=True)))) if d else None
        a, b = rx(s.fw), rx(bw); s.new = lambda t: a.sub(lambda m: s.fw[m.group(0)], t) if a else t; s.old = lambda t: b.sub(lambda m: bw[m.group(0)], t) if b else t; s.rows = {k: [] for k in SOURCES}
    def _parts(s, kind, ev): return [k for k in s.n if (k == "%s_%s" % (kind, ev) if ev is not None else k.startswith(kind + "_"))]
    def _mm(s, k):
        if k not in s.m: f = open(D / (k + ".low"), "rb"); s.m[k] = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        return s.m[k]
    def _lines(s, k, t):
        m, p = s._mm(k), 0
        while 1:
            p = m.find(t, p) if t else p
            if p < 0 or p >= len(m): return
            a, e = m.rfind(b"\n", 0, p) + 1, m.find(b"\n", p); yield m[a:e]; p = e + 1
    def _count(s, kind, ev, t, since, until):
        full = not since and (not until or until >= DAY); c = 0
        for k in s._parts(kind, ev):
            if full and not t: c += s.n[k]; continue
            for x in s._lines(k, t):
                if full: c += 1
                else: q = TS.search(x).group(1).decode().upper(); c += (not since or q >= since) and (not until or q <= until)
        return c
    def stats(s):
        s._charge("stats", .1)
        if not hasattr(s, "_bd"): s._bd = collections.Counter(TS.search(x).group(1)[:10].decode() for k in s.n for x in s._lines(k, b""))
        c = collections.Counter(s._bd); c.update(r["timestamp"][:10] for v in s.rows.values() for r in v); return {"by_day": dict(c)}
    def logs(s, kind, event_id=None, contains=None, count_only=False, group_by=None, offset=0, limit=100, since=None, until=None, host=None, **bad):
        if bad: raise ValueError("LeanRange can't do %s" % bad)
        base = not since or since < DAY; t = (contains or "").lower(); hl = (host or "").lower()
        live = [r for r in s.rows.get(kind, ()) if (event_id is None or r.get("event_id") == event_id) and (not since or r["timestamp"] >= since) and (not until or r["timestamp"] <= until) and (not host or r.get("host") == host) and (not t or t in s.text(r))]
        o = s.old(t).encode(); oh = ('"host": "%s"' % s.old(hl)).encode() if host else b""
        if group_by:
            s._charge("group", .2); g = collections.Counter(); f = dict(host=lambda r: r.get("host"), hour=lambda r: r["timestamp"][:13], day=lambda r: r["timestamp"][:10], event_id=lambda r: str(r.get("event_id")))[group_by]; g.update(map(f, live)); nm = {k.lower(): v for k, v in s.fw.items()}
            if base:
                for k in s._parts(kind, event_id):
                    for x in s._lines(k, o):
                        if oh and oh not in x: continue
                        q = TS.search(x).group(1).decode().upper()
                        if (since and q < since) or (until and q > until): continue
                        if group_by == "host": h = HO.search(x).group(1).decode(); g[nm.get(h, h.upper())] += 1
                        else: g[q[:13] if group_by == "hour" else q[:10] if group_by == "day" else k.rsplit("_", 1)[1]] += 1
            return {"count": sum(g.values()), "groups": dict(g)}
        if base and (count_only or not host): n = s._count(kind, event_id, o, since, until) if not oh else sum(oh in x for k in s._parts(kind, event_id) for x in s._lines(k, o))
        elif base: n = sum(oh in x for k in s._parts(kind, event_id) for x in s._lines(k, o))
        else: n = 0
        if count_only: s._charge("count", .1); return {"count": n + len(live)}
        s._charge("pull", min(3, .5 + limit / 1000)); limit = min(limit, s.page_cap); page = []
        if n > offset:
            i = 0
            with open(L / (kind + ".json"), encoding="utf-8") as f:
                for x in f:
                    x = x.strip().rstrip(",")
                    if len(x) < 5 or event_id is not None and '"event_id": %s' % event_id not in x and '"event_id":%s' % event_id not in x: continue
                    r = json.loads(x)
                    if r["timestamp"] >= DAY or event_id is not None and r.get("event_id") != event_id or since and r["timestamp"] < since or until and r["timestamp"] > until or o and o.decode() not in s.text(r) or host and s.new(r["host"]) != host: continue
                    i += 1
                    if i > offset: page.append(json.loads(s.new(x)))
                    if len(page) >= limit: break
        page += live[max(0, offset - n):][:limit - len(page)]; return {"count": n + len(live), "returned": len(page), "results": page}
if __name__ == "__main__":
    t = time.time(); r = LeanRange(); print("ready %.1f s" % (time.time() - t))
    for q in (dict(kind="sysmon", contains="chrome.exe", event_id=1), dict(kind="sysmon", contains="stage2", event_id=1), dict(kind="network", contains="10."), dict(kind="eventlog", contains="administrator", event_id=4624)): t = time.time(); print(q, r.logs(count_only=True, until=DAY, **q), "%.3f s" % (time.time() - t))
    t = time.time(); y = r.logs("sysmon", event_id=1, since=DAY[:8] + "11T10:00:00Z", until=DAY, limit=3); print(y["count"], y["results"][0], "%.2f s" % (time.time() - t)); print(r.stats())
