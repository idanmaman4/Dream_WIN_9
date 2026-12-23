W_KINDS = ("sysmon", "eventlog", "defender", "dnsserver", "network", "firewall", "weblogs", "linux")
W_ALIAS = {"security": "eventlog", "zeek": "network", "dnssrv": "dnsserver", "dns": "dnsserver", "weblog": "weblogs", "web": "weblogs"}
W_SENSOR = ("dnsserver", "network", "firewall", "weblogs")
W_IPF = ("id.orig_h", "src_ip", "client_ip", "ip_address", "client_address", "remote_ip")
W_OV, W_UNKNOWN, W_CUR = 25, 999, [None]


def w_bn(p): return re.split(r"[\\/]", str(p or "").strip().strip('"').rstrip("\\/"))[-1].lower()


def w_ts(s):
    if isinstance(s, (int, float)): return float(s)
    try: return datetime.datetime.strptime((str(s)[:19] + "T00:00:00"[len(str(s)[:19]) - 10:] if len(str(s)) < 19 else str(s)[:19]).replace(" ", "T"), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
    except Exception: return 0.0


def w_out(ip, w=None):
    w = w or W_CUR[0]
    if not re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", str(ip or "")) or (w and ip in w.ip): return False
    a, b = [int(x) for x in ip.split(".")[:2]]
    return not (a in (0, 10, 127) or a >= 224 or (a == 172 and 16 <= b < 32) or (a, b) in ((192, 168), (169, 254)))


def w_zone(q):
    p = str(q or "").rstrip(".").lower().split(".")
    return ".".join(p[-3:] if len(p) > 2 and len(p[-1]) == 2 and len(p[-2]) <= 3 else p[-2:])


def w_med(v):
    v = sorted(v)
    return float(v[len(v) // 2]) if v else 0.0


def w_counts(x):
    def one(v):
        if isinstance(v, dict) and v and all(isinstance(n, (int, float)) for n in v.values()): return {str(k): int(n) for k, n in v.items()}
        o = {}
        for r in v if isinstance(v, list) else ():
            if isinstance(r, dict):
                c = next((k for k in ("count", "n", "doc_count") if isinstance(r.get(k), int)), None); l = next((k for k in r if k != c), None)
                if c and l: o[str(r[l])] = r[c]
        return o
    if not isinstance(x, dict): return one(x)
    for v in [x.get("groups")] + list(x.values()):
        o = one(v)
        if o: return o
    return one({k: v for k, v in x.items() if k not in ("count", "returned", "offset", "next_offset", "total", "limit", "group_by")})


def w_who(w, r):
    for f in W_IPF:
        if r.get(f) in w.ip: return w.ip[r[f]]
    return r.get("host") if r.get("host") in w.hosts else None


def w_host(w, x):
    x = str(x or "").strip()
    return x if x in w.hosts else w.ip.get(x) or next((n for n, h in w.hosts.items() if x.lower() in (n.lower(), str(h.get("id")).lower())), None)


class W:
    def __init__(s, client, say=print):
        s.c, s.say, s.lock, s.tl, s.el, s.cost = client, say, threading.RLock(), threading.RLock(), threading.RLock(), 0.0
        s.denied, s.done, s.shown, s.cand, s.hosts, s.ip = set(), [], set(), set(), {}, {}
        s.clear(); W_CUR[0] = s

    def clear(s):
        s.day, s.now, s.nd = "", "", 0
        s.rec, s.new, s.tot, s.n, s.seen, s.slack, s.bad = collections.defaultdict(list), [], {}, collections.Counter(), set(), collections.Counter(), set()
        s.g = w_graph(); s.idx, s._b, s._g, s._box, s._enc, s._an = {}, {}, {}, {}, None, None
        s.shown.clear()

    def byid(s, i): return s.idx.get(str(i).strip().lstrip("#"))

    def q(s, fn, *a, **k):
        f = {x: ("true" if v is True else v) for x, v in k.items() if v is not None}
        with s.lock: s.cost += .1 if fn in ("stats", "hosts") or "count_only" in f else .2 if fn == "host" or "group_by" in f else .5 + int(f.get("limit") or 100) / 1000.0
        try: return getattr(s.c, fn)(*a, **f)
        except Exception as e:
            s.say("[world] %s %s failed: %s" % (fn, a[:1], str(e)[:160])); return None

    def many(s, fns):
        def go(f):
            try: return f()
            except Exception as e: s.say("[world] %r" % (e,))
        fns = list(fns)
        if len(fns) < 2: return [go(f) for f in fns]
        with concurrent.futures.ThreadPoolExecutor(3) as p: return list(p.map(go, fns))

    def pull(s):
        W_CUR[0] = s; s.new = []
        try:
            h = s.q("hosts"); h = h.get("hosts") if isinstance(h, dict) else h; other = False
            h = [x for x in h or [] if isinstance(x, dict) and x.get("hostname")]
            if h:
                new = {x["hostname"]: x for x in h}; other = bool(s.hosts) and set(new) != set(s.hosts)
                s.hosts, s.ip = new, {x.get("ip"): n for n, x in new.items() if x.get("ip")}
            st = s.q("stats") or {}; by = w_counts(st.get("by_source")); tot = collections.Counter()
            for k, n in by.items(): tot[W_ALIAS.get(k, k)] += n
            if other or (by and any(tot[k] < n for k, n in s.tot.items() if n)): s.say("[world] range restarted"); s.clear()
            d = {k[:10]: n for k, n in w_counts(st.get("by_day")).items() if re.match(r"\d{4}-\d\d-\d\d", k)}
            if d and not s.day: s.day = max(d)
            if not s.day: return []
            if d: s.nd = sum(k < s.day for k in d)
            odd = any(k not in W_KINDS for k in tot); T = {k: tot[k] if k in tot else None if odd or not by else 0 for k in W_KINDS}
            go = [k for k in W_KINDS if T[k] is None or k in s.bad or T[k] != s.tot.get(k, 0)]
            if not s.n and not s.tot: go = [k for k in go if k in ("sysmon", "eventlog")] or go
            for k, ok in zip(go, s.many([lambda k=k: s._one(k, T[k]) for k in go])):
                if ok: s.tot[k] = T[k]; s.bad.discard(k)
                else: s.bad.add(k)
            s.new.sort(key=lambda r: r["timestamp"])
            if s.new: s.now = max(s.now, s.new[-1]["timestamp"])
        except Exception as e: s.say("[world] pull: %r" % (e,))
        return s.new

    def _add(s, k, rows):
        with s.lock:
            for r in rows or []:
                if not isinstance(r, dict) or not re.match(r"\d{4}-\d\d-\d\dT", str(r.get("timestamp"))) or r["timestamp"][:10] < s.day: continue
                i = (k, r.get("_id") or json.dumps(r, sort_keys=True))
                if i in s.seen: continue
                s.seen.add(i); s.n[k] += 1
                if "_id" not in r or str(r["_id"]) in s.idx: r["_id"] = "%s:%s" % (k, r.get("_id", len(s.seen)))
                s.idx[str(r["_id"])] = r; L = s.rec[(k, r.get("event_id", r.get("log")))]; L.append(r); s.new.append(r)
                if len(L) > 1 and L[-2]["timestamp"] > r["timestamp"]: L.sort(key=lambda x: x["timestamp"])

    def _one(s, k, tot):
        since = s.day + "T00:00:00Z"; first = k not in s.tot and not s.n[k]
        if first:
            c = s.q("logs", k, since=since, count_only=True)
            if c is None: return False
            left = c.get("count", 0)
            if not left: return True
        else: left = W_OV + (tot - s.tot[k] if tot is not None and s.tot.get(k) is not None else 150)
        off = max(0, s.n[k] + s.slack[k] - W_OV); n = 0
        for _ in range(80):
            x = s.q("logs", k, since=since, offset=off, limit=max(1, min(2000, left + 15)))
            if x is None: return False
            g = x.get("results") or []; s._add(k, g); off += len(g); n = x.get("count") or off; left = n - off
            if left <= 0 or not g: break
        o = n
        while n > s.n[k] + s.slack[k] and o > 0:              # late records behind the tail: walk back
            o = max(0, o - 2000); x = s.q("logs", k, since=since, offset=o, limit=2000)
            if x is None: return False
            s._add(k, x.get("results"))
        s.slack[k] += max(0, n - s.n[k] - s.slack[k])
        return True

    def _cnt(s, source, text=None, event_id=None, host=None):
        x = s.q("logs", source, count_only=True, contains=text or None, event_id=event_id, host=host, until=s.day + "T00:00:00Z")
        return x.get("count") if isinstance(x, dict) else None

    def _learn(s):                                            # own lock: read() holds tl while its look-ups run in other threads
        with s.el:
            if not s._enc:
                a = [s._cnt("sysmon", t, 1) for t in ("C:\\Windows", "C:\\\\Windows", "EXPLORER.EXE")]
                e = ("raw" if a[0] else "json" if a[1] else None, bool(a[2]))
                if None in a: return e
                s._enc = e
            return s._enc

    def _forms(s, t):
        b, ci = s._learn()
        if re.search(r'[\\"]|[^\x20-\x7e]', t):
            if b == "json" and t.isascii(): t = json.dumps(t)[1:-1]
            elif b != "raw" or '"' in t: t = max(re.split(r'[\\"]+|[^\x20-\x7e]+', t)[-2:], key=len)
        if ci: return [t]
        o = {t: 1, t.lower(): 1}                              # exact case only: learn spellings from today
        for r in list(s.idx.values()):
            for x in r.values():
                i = x.lower().find(t.lower()) if isinstance(x, str) else -1
                if i >= 0: o[x[i:i + len(t)]] = 1
        return list(o)[:5]

    def base(s, source, contains, event_id=None, host=None):
        source = W_ALIAS.get(source, source); t = str(contains or "").strip()
        if source not in W_KINDS or not s.nd: return 0
        event_id = int(event_id) if str(event_id).isdigit() and source not in W_SENSOR[1:] else None
        if host and source in W_SENSOR: t = t or (s.hosts.get(host) or {}).get("ip") or ""; host = None
        key = (source, t.lower(), event_id, host)
        if key not in s._b:
            try: v = [s._cnt(source, x, event_id, host) for x in (s._forms(t) if t else [None])]
            except Exception: v = [None]
            if None in v: return W_UNKNOWN
            s._b[key] = sum(v)
        return s._b[key]

    def basem(s, qs):
        qs = [(tuple(q) + (None,) * 4)[:4] for q in qs]; u = list(dict.fromkeys(qs)); r = dict(zip(u, s.many([lambda q=q: s.base(*q) for q in u])))
        return [W_UNKNOWN if r[q] is None else r[q] for q in qs]

    def group(s, source, by, contains=None, event_id=None, host=None):
        key = (source, by, contains, event_id, host)
        if key not in s._g:
            x = s.q("logs", source, group_by=by, contains=s._forms(contains)[0] if contains else None, event_id=event_id, host=host, until=s.day + "T00:00:00Z") if s.nd else None
            if x is None: return {}
            s._g[key] = w_counts(x)
        return s._g[key]

    def box(s, hostname, fresh=False):
        h = w_host(s, hostname) or hostname
        if h not in s._box or fresh:
            x = s.q("host", (s.hosts.get(h) or {}).get("id") or h)
            if isinstance(x, dict): s._box[h] = x
        return s._box.get(h) or {}


W_NEW = [("new_program", "sysmon", 1, lambda r: w_bn(r.get("image"))), ("new_domain", "sysmon", 22, lambda r: w_zone(r.get("query_name"))), ("new_service", "eventlog", 7045, lambda r: r.get("service_name")),
         ("new_lsass_reader", "sysmon", 10, lambda r: w_bn(r.get("source_image"))), ("new_ticket_type", "eventlog", 4769, lambda r: r.get("ticket_encryption")),
         ("new_outside_ip", "network", "conn", lambda r: r.get("id.resp_h") if w_out(r.get("id.resp_h")) else None)]


def w_gaps(ts):
    ts = sorted(set(ts)); g = sorted(b - a for a, b in zip(ts, ts[1:]) if b - a > 1)
    return (w_med(g), (g[len(g) * 3 // 4] - g[len(g) // 4]) / max(w_med(g), 1.0), len(g)) if len(g) > 4 else None


W_IMP = [(r"\\ntds\.dit|\\config\\(sam|system|security)(\.|$)|lsass.*\.dmp|\.dmp$", 5, "password store or memory dump"), (r"\\sysvol\\|\\policies\\\{", 5, "group policy files"), (r"\\start menu\\programs\\startup\\", 4.5, "startup folder"),
         (r"\\windows\\system32\\(drivers|tasks|wbem|spool)\\", 4, "drivers, tasks or WMI folder"), (r"\\(inetpub|wwwroot|htdocs)\\.*\.(as[hpm]x?|php|jsp|config)$", 4.5, "web server code"), (r"\\windows\\(system32|syswow64)\\[^\\]+\.(exe|dll|sys|ps1|bat|vbs)$", 4, "program in System32"),
         (r"\\(admin\$|c\$)\\", 3.5, "admin share"), (r"\\(users\\public|programdata|perflogs|windows\\temp)\\.*\.(exe|dll|scr|ps1|bat|vbs|js|hta)$", 3, "program in a writable folder"), (r"\.(kdbx|pfx|ppk|pem|ovpn|rdg)$", 3, "keys or saved passwords")]
W_VOL = [("sysmon", 3, "connections"), ("sysmon", 1, "programs started"), ("sysmon", 11, "files written"), ("sysmon", 22, "DNS lookups"), ("eventlog", 4624, "logons"), ("eventlog", 4769, "Kerberos tickets"), ("eventlog", 5140, "share opens")]


def w_habit(w, A):
    """volume peaks, working hours, usual accounts, important writes: everything against this network's own past"""
    mask = lambda f: re.sub(r"\d+", "#", w_bn(f))
    by = collections.defaultdict(list)
    for r in w.rec.get(("sysmon", 11), ()):
        p = str(r.get("target_filename") or "").lower(); c = next(((s, t) for x, s, t in W_IMP if re.search(x, p)), None)
        if c: by[(r.get("host"), mask(p), c)].append(r)
    L = sorted(by.items(), key=lambda x: -x[0][2][0])[:30]
    for ((h, f, (s, t)), R), b in zip(L, w.basem([("sysmon", max(re.split(r"\d+", w_bn(R[0]["target_filename"])), key=len), 11) for _, R in L]) if L and w.nd else []):
        if not b: A("important_write", h, s, "%s writes %s (%s), %dx, never on normal days" % (w_bn(R[0].get("image")), R[0]["target_filename"], t, len(R)), R)
    if not w.nd: return
    for s, e, t in W_VOL:
        T = w.rec.get((s, e), ())
        if len(T) < 40: continue
        hb, hh = w.group(s, "host", event_id=e), w.group(s, "hour", event_id=e); tot = float(sum(hh.values()) or 0)
        if not tot or not hb: continue
        share = {k[-2:] if len(k) > 2 and k[-2:].isdigit() else k.zfill(2): n / tot for k, n in hh.items()}; o = collections.defaultdict(list)
        for r in T: o[(r.get("host"), r["timestamp"][11:13])].append(r)
        av = w_med(list(hb.values())); ex = {k: hb.get(k[0], av) / float(w.nd) * share.get(k[1], 0) for k in o}; m = [len(o[k]) / ex[k] for k in o if ex[k] > .5]; f = max(.2, min(5, w_med(m) if len(m) > 7 else 1))
        for k, R in o.items():
            x = ex[k] * f; z = (len(R) - x) / math.sqrt(x + 1)
            if z > 6 and len(R) >= 12 and len(R) > 3 * x: A("volume_peak", k[0], min(6, 1 + math.log(z)), "%d %s in hour %s:00, about %.1f expected here at that hour" % (len(R), t, k[1], x), R)
    ac = collections.defaultdict(list)
    for r in w.rec.get(("eventlog", 4624), ()):
        u = str(r.get("target_user") or ""); n = u.split("\\")[-1]
        if n and not n.endswith("$") and str(r.get("logon_type")) in ("2", "3", "10", "11") and re.search(r"(?i)adm|svc|sql|backup|root", n): ac[n].append(r)
    for n, T in sorted(ac.items(), key=lambda x: len(x[1]))[:8]:
        g = w.group("eventlog", "hour", contains=n, event_id=4624); tot = float(sum(g.values()) or 0); q = collections.defaultdict(list)
        for r in T: q[r["timestamp"][11:13]].append(r)
        for hr, R in q.items():
            if tot >= 40 and sum(v for k, v in g.items() if k[-2:].zfill(2) in (hr, "%02d" % ((int(hr) + 1) % 24), "%02d" % ((int(hr) - 1) % 24))) == 0: A("odd_hours", w_who(w, R[0]) or R[0].get("host"), 3, "%s logs on at %s:00, never active around that hour in %d earlier logons" % (n, hr, tot), R)
    ops = collections.defaultdict(lambda: collections.defaultdict(list))
    for e, t in ((11, "files written"), (1, "programs started")):
        for r in w.rec.get(("sysmon", e), ()):
            if "\\" in str(r.get("user")) and "AUTHORITY" not in str(r.get("user")): ops[t][(r.get("host"), r.get("user"))].append(r)
    for t, d in ops.items():
        v = [len(x) for x in d.values()]; md = w_med(v); mad = max(1.0, w_med([abs(x - md) for x in v]))
        for (h, u), R in d.items():
            if len(v) > 9 and len(R) >= 15 and (len(R) - md) / mad > 12: A("many_operations", h, 2 + math.log(len(R) / (md + 1)), "%s: %d %s today, typical account has %.0f" % (u, len(R), t, md), R)


def anom(w):
    W_CUR[0] = w; key = (w.day, sum(w.n.values()))
    if w._an and w._an[0] == key: return w._an[1]
    out = []; A = lambda k, h, s, y, R: out.append({"k": k, "h": h, "score": round(min(12.0, s), 2), "why": y[:240], "ids": [r["_id"] for r in (R[:4] + R[-8:] if len(R) > 12 else R)]})
    try:
        lim = max(4, len(w.hosts) / 3.0)
        for kind, s, e, fn in W_NEW:
            by = collections.defaultdict(list)
            for r in w.rec.get((s, e), ()):
                v = fn(r)
                if v: by[str(v)].append(r)
            c = [(v, R, {w_who(w, r) for r in R}) for v, R in by.items()]; c = sorted([x for x in c if len(x[2]) < lim], key=lambda x: len(x[1]))[:80]
            new = [x for x, b in zip(c, w.basem([(s, x[0], e if e != "conn" else None) for x in c])) if not b] if w.nd else []
            for v, R, hs in new:
                for h in hs:
                    q = [r for r in R if w_who(w, r) == h]; sc = 1.4 * math.log((max(20, len(by)) + 1.0) / len(new)) * (1 if len(hs) < 4 else .5)
                    g = w_gaps([w_ts(r["timestamp"]) for r in q]) if kind in ("new_domain", "new_outside_ip") else None
                    if g and g[1] < 1 and g[0] * g[2] > 600: A("beacon", h, sc + 5 - 3 * g[1], "%s: %d contacts every %.0fs, spread %.2f, none on normal days" % (v, len(q), g[0], g[1]), q)
                    else: A(kind, h, sc, "%s: %dx today on %d machine(s), 0 on normal days" % (v, len(q), len(hs)), q)
        by = collections.defaultdict(list)
        for r in w.rec.get(("dnsserver", 256), ()):
            q = str(r.get("query_name")); z = w_zone(q)
            if len(q) - len(z) > 24: by[(w_who(w, r), z)].append(r)
        for (h, z), R in by.items():
            n = len({r["query_name"] for r in R})
            if n >= 5: A("dns_names", h, 2 + 1.3 * math.log(n), "%s: %d long one-time names" % (z, n), R)
        by = collections.defaultdict(list)
        for e in (4625, 4769, 4662, 5140, 4776):
            for r in w.rec.get(("eventlog", e), ()): by[(e, w_who(w, r), r["timestamp"][:16])].append(r)
        for (e, h, t), R in by.items():
            if len(R) >= 12 and h: A("burst", h, 1 + math.log(len(R)), "eventlog %s: %d in the minute %s" % (e, len(R), t[11:]), R)
        w_habit(w, A)
    except Exception as x: w.say("[anom] %r" % (x,))
    out.sort(key=lambda a: -a["score"]); w._an = (key, out[:60])
    return w._an[1]


def w_ids(w, R, n=3):
    R = list(R)[-n:]; w.cand.update(r["_id"] for r in R)
    return " ".join("#%s" % r["_id"] for r in R)


W_SKIP = {"_id", "source", "host", "timestamp", "channel", "event_id", "log", "uid", "hashes", "logon_id", "logon_process", "privileges", "source_port", "src_port", "id.orig_p", "source_ip"}


def w_row(w, r, n=210, live=True):
    return ("%s %s %s %s %s" % (w_ids(w, [r]) if live else "normal", r["timestamp"][11 if live else 5:19], r.get("host"), r.get("event_id", r.get("log")) or "", " ".join("%s=%s" % (k, w.ip.get(str(v), str(v)[:110])) for k, v in r.items() if k not in W_SKIP and v not in ("", "-", None))))[:n]


def w_find(w, a, txt=""):
    src = W_ALIAS.get(a.get("source"), a.get("source")); ev = a.get("event_id"); ev = int(ev) if str(ev).isdigit() else ev; h = w_host(w, a.get("host")); ip = (w.hosts.get(h) or {}).get("ip"); t = txt.lower(); o = []
    if a.get("host") and not h: raise ValueError("unknown host; machines: " + ", ".join(w.hosts))
    S, U = [w.day + "T" + str(a[k]) if a.get(k) and len(str(a[k])) < 10 else str(a.get(k) or "") for k in ("since", "until")]
    for (s, e), L in list(w.rec.items()):
        if (src and s != src) or (ev is not None and e != ev): continue
        for r in L:
            if (not h or r.get("host") == h or ip in r.values()) and r["timestamp"] >= S and (not U or r["timestamp"][:len(U)] <= U) and (not t or t in "\n".join(map(str, r.values())).lower()): o.append(r)
    return sorted(o, key=lambda r: r["timestamp"]), src, ev, h


def w_t_search(w, a):
    t = str(a.get("contains") or ""); R, src, ev, h = w_find(w, a, t)
    return {"matches_today": len(R), "matches_normal_days": w.base(src, t, ev, h) if src else "give a source", "rows_newest_last": [w_row(w, r) for r in h_first(w, R, min(25, int(a.get("limit") or 12)))]}


def w_t_seen(w, a):
    T = a.get("texts") or a.get("contains") or []; T = [T] if isinstance(T, str) else T[:8]; o = {}
    for t in T:
        R = w_find(w, a, str(t))[0]; S = [a["source"]] if a.get("source") else ["sysmon", "eventlog", "network", "dnsserver"]
        o[str(t)] = {"normal_days": dict(zip(S, w.basem([(s, t) for s in S]))), "today": len(R), "machines": sorted({str(w_who(w, r)) for r in R})[:6], "ids": w_ids(w, R)}
    return o


def w_t_tree(w, a):
    R, _, _, h = w_find(w, {"host": a.get("host"), "source": "sysmon", "event_id": 1}); P = {r.get("process_id"): r for r in R}; t = str(a.get("process") or "").lower()
    keep = {p for p, r in P.items() if str(p) == t or (t and t in (str(r.get("image")) + str(r.get("command_line"))).lower())}
    for _ in range(5): keep |= {P[p].get("parent_process_id") for p in keep if p in P} | {p for p, r in P.items() if r.get("parent_process_id") in keep}; keep &= set(P)
    return {"host": h, "starts": [w_row(w, r, 300) for r in R if r.get("process_id") in keep][:15], "actions": [w_row(w, r, 170) for r in w_find(w, {"host": h, "source": "sysmon"})[0] if r.get("event_id") != 1 and r.get("process_id", r.get("source_process_id")) in keep][-10:]}


def w_t_detail(w, a):
    h = w_host(w, a.get("host")); d = w.box(h or "", True) if h else {}
    if not d: raise ValueError("unknown host or no answer; machines: " + ", ".join(w.hosts))
    today = {str(r.get("task_name") or r.get("service_name")): r for e in (4698, 7045) for r in w.rec.get(("eventlog", e), ()) if r.get("host") == h}
    L = [x for k in ("autoruns", "services", "scheduled_tasks") for x in d.get(k) or []]; L.sort(key=lambda x: (x.get("name") not in today, not re.search(r"(?i)users|temp|public|powershell|cmd|http", str(x.get("command")))))
    return {"host": h, "id": w.hosts[h].get("id"), "role": d.get("role"), "isolated": d.get("isolated"), "logged_on": d.get("logged_on_users"), "processes": ["pid %s %s %s %s" % (p.get("pid"), p.get("path"), p.get("user"), str(p.get("command_line"))[-90:]) for p in (d.get("processes") or [])[-14:]],
            "persistence": ["%s %s %s -> %s %s" % (x.get("artifact_id"), x.get("type"), x.get("name"), str(x.get("command"))[:90], "CREATED TODAY " + w_ids(w, [today[x["name"]]]) if x.get("name") in today else "") for x in L[:14]]}


def w_t_time(w, a):
    R, _, _, h = w_find(w, a); g = {}
    for r in R:
        if r.get("event_id") in (1, 10, 11, 4625, 4648, 4698, 7045, 4720, 4724, 4732, 5136, 5140, 1102, 4662): g.setdefault((r["event_id"], w_bn(r.get("image")), str(r.get("target_user")), str(r.get("service_name"))), []).append(r)
    return {"host": h, "rows": [w_row(w, q[0], 190) + " x%d" % len(q) for q in sorted(sorted(g.values(), key=len)[:16], key=lambda q: q[0]["timestamp"])]}


def w_t_talks(w, a):
    t = str(a.get("target") or ""); h = w_host(w, t); g = collections.defaultdict(list); x = w.hosts[h]["ip"] if h else t
    for s in ("network", "firewall", "dnsserver", "weblogs"):
        for r in w_find(w, {"source": s}, x)[0]: g[str(w_who(w, r) or r.get("remote_ip"))].append(r)
    return {"target": t, "normal_days": w.base("network", x), "who": {k: {"n": len(R), "first": R[0]["timestamp"][11:19], "last": R[-1]["timestamp"][11:19], "gap_spread": w_gaps([w_ts(r["timestamp"]) for r in R]), "ids": w_ids(w, R)} for k, R in sorted(g.items(), key=lambda y: -len(y[1]))[:12]}}


def w_t_acct(w, a):
    u = str(a.get("account") or "").split("\\")[-1]; R = w_find(w, {"source": "eventlog"}, "\\" + u)[0]; g = w.group("eventlog", "host", contains=u); H = collections.Counter(r.get("host") for r in R)
    return {"account": u, "today": len(R), "machines": dict(H.most_common(8)), "events": {str(k): n for k, n in collections.Counter(r.get("event_id") for r in R).items()}, "new_machines": [h for h in H if h not in g][:8], "normal_machines": dict(sorted(g.items(), key=lambda x: -x[1])[:8]), "rows_newest_last": [w_row(w, r, 180) for r in R[-8:]]}


def w_t_anom(w, a):
    h = w_host(w, a.get("host")); return {"note": "leads, not proof", "rows": ["%s %s %s: %s %s" % (x["score"], x["h"], x["k"], x["why"], w_ids(w, [w.byid(i) for i in x["ids"]])) for x in anom(w) if not h or x["h"] == h][:14]}


def w_p(d, t="string"): return {"type": t, "description": d}


W_H = {"host": w_p("machine name, id or address")}
W_F = dict(W_H, source={"type": "string", "enum": list(W_KINDS)}, event_id=w_p("for example 1 or 4624", "integer"), since=w_p("HH:MM"), until=w_p("HH:MM"))

W_REL = {(1, "RAN"), (1, "CREATED"), (1, "ON")}


class w_graph:
    """entities and typed, counted edges of today; fed with small batches"""
    def __init__(s): s.N, s.E, s.at, s.lk = {}, {}, 0, threading.RLock()

    def n(s, t, name, **k):
        name = str(name or "")
        if name in ("", "-", "None"): return None
        i = t + ":" + (k.get("host", "") + "|" if t in ("process", "service", "task") else "") + name.lower()
        x = s.N.setdefault(i, {"id": i, "type": t, "name": name}); x.update({a: b for a, b in k.items() if b}); return i

    def e(s, a, rel, b, r, **k):
        if not a or not b or a == b: return
        x = s.E.setdefault((a, rel, b), {"rel": rel, "n": 0, "first": r["timestamp"], "last": r["timestamp"], "ids": []})
        x["n"] += 1; x["first"] = min(x["first"], r["timestamp"]); x["last"] = max(x["last"], r["timestamp"]); x.update({a: b for a, b in k.items() if b})
        if len(x["ids"]) < 4: x["ids"].append(r["_id"])

    def path(s, p, r):
        q = [c for c in re.split(r"[\\/]+", str(p or "").strip('"')) if c]; a = None
        for i, c in enumerate(q):
            b = s.n("file" if i == len(q) - 1 and i else "folder" if i else "drive", "\\".join(q[:i + 1]), label=c); s.e(a, "CONTAINS", b, r); a = b
        return a

    def proc(s, h, im, r, **k):
        return s.n("process", w_bn(im), host=h, path=im, **k) if im and h else None

    def feed(s, w):
        with s.lk:
            for r in list(w.idx.values())[s.at:]:
                s.at += 1
                try: s.one(w, r)
                except Exception: pass

    def one(s, w, r):
        h, e, k = r.get("host"), r.get("event_id"), r.get("log"); H = lambda x: w.ip.get(x) if x in w.ip else None
        ent = lambda x: s.n("machine", H(x), role=w.hosts[H(x)].get("role")) if H(x) else s.n("address", x, outside=w_out(x, w)) if re.match(r"\d+\.\d+\.\d+\.\d+$", str(x or "")) else None
        M = s.n("machine", h, role=w.hosts[h].get("role")) if h in w.hosts else None; im = r.get("image")
        U = s.n("account", r.get("user") or r.get("target_user"))
        if r.get("source") == "sysmon" or "Sysmon" in str(r.get("channel")):
            P = s.proc(h, im or r.get("source_image"), r); s.e(P, "ON", M, r)
            if U and P: s.e(U, "RAN", P, r)
            if e == 1: s.e(s.proc(h, r.get("parent_image"), r), "CREATED", P, r, cmd=str(r.get("command_line"))[:300]); s.e(P, "IMAGE", s.path(im, r), r)
            elif e == 3: s.e(P, "CONNECTED", ent(r.get("destination_ip")), r, port=r.get("destination_port"))
            elif e == 22: s.e(P, "DNS", s.n("domain", r.get("query_name") or r.get("query")), r)
            elif e == 11: s.e(P, "WROTE", s.path(r.get("target_filename"), r), r)
            elif e == 10: s.e(P, "READ_MEMORY", s.proc(h, r.get("target_image"), r), r, access=r.get("granted_access"))
            elif e in (12, 13, 14): s.e(P, "SET_AUTOSTART" if re.search(r"(?i)\\run|winlogon|services", str(r.get("target_object"))) else "SET_REGISTRY", s.n("registry", r.get("target_object"), value=r.get("details")), r, value=r.get("details"))
        elif e in (4624, 4625, 4778):
            a = ent(r.get("ip_address") or r.get("client_address")); T = str(r.get("logon_type")); v = "FAILED_LOGON" if e == 4625 else "RDP" if T == "10" or e == 4778 else "LOGON"
            s.e(U, v, M, r, type=T); s.e(a, v + "_FROM", M, r, account=r.get("target_user"))
        elif e == 4688: s.e(s.proc(h, r.get("parent_process_name"), r), "CREATED", s.proc(h, r.get("new_process_name"), r), r, cmd=str(r.get("command_line"))[:300])
        elif e in (4768, 4769, 4776): s.e(U, "KERBEROS" if e != 4776 else "NTLM", s.n("ticket", r.get("service_name") or r.get("workstation")), r, enc=r.get("ticket_encryption"))
        elif e == 7045: s.e(M, "INSTALLED_SERVICE", s.n("service", r.get("service_name"), host=h, cmd=r.get("image_path") or r.get("service_file_name")), r)
        elif e == 4698: s.e(s.n("account", r.get("subject_user")), "CREATED_TASK", s.n("task", r.get("task_name"), host=h, cmd=str(r.get("task_content") or r.get("command") or "")[:200]), r)
        elif e == 5140: s.e(s.n("account", r.get("subject_user") or r.get("target_user")), "OPENED_SHARE", s.n("share", "%s %s" % (h, r.get("share_name"))), r); s.e(ent(r.get("ip_address")), "SMB", M, r)
        elif e in (4720, 4728, 4732, 4756, 4726, 4724): s.e(s.n("account", r.get("subject_user")), "MADE_ACCOUNT" if e == 4720 else "CHANGED_ACCOUNT", s.n("account", r.get("target_user") or r.get("member"), group=r.get("group") or r.get("group_name")), r)
        elif e in (5136, 5137): s.e(s.n("account", r.get("subject_user")), "CHANGED_POLICY", s.n("policy", r.get("object_dn")), r)
        elif r.get("query") and (k == "dns" or r.get("source") in ("dnssrv", "dnsserver")): s.e(ent(r.get("id.orig_h") or r.get("client_ip")), "DNS", s.n("domain", r.get("query")), r)
        elif r.get("id.orig_h") or r.get("src_ip"):
            p = r.get("id.resp_p") or r.get("dst_port"); v = {445: "SMB", 3389: "RDP", 21: "FTP", 22: "SSH", 80: "HTTP", 443: "HTTPS", 1433: "SQL", 389: "LDAP", 88: "KERBEROS", 53: "DNS", 5985: "WINRM", 135: "RPC"}.get(int(p or 0), "CONNECTED")
            if k == "http": v = "HTTP_" + str(r.get("method", "GET"))
            a, b = ent(r.get("id.orig_h") or r.get("src_ip")), ent(r.get("id.resp_h") or r.get("dst_ip")); s.e(a, v, b, r, port=p)
            if k == "http" and r.get("uri"):
                q = s.n("site", r.get("host_header") or r.get("host") or r.get("id.resp_h")); s.e(b, "HOSTS", q, r); c = q
                for i, seg in enumerate([z for z in str(r["uri"]).split("?")[0].split("/") if z][:6]): d = s.n("url", c.split(":", 1)[1] + "/" + seg, label=seg); s.e(c, "CONTAINS", d, r); c = d
                s.e(a, v, c, r, status=r.get("status_code"))

    def query(s, q, cap=60):
        m = re.match(r"(?is)\s*match\s+(.+?)(?:\s+where\s+(.+?))?\s+return\s+(.+?)(?:\s+order\s+by\s+(.+?))?(?:\s+limit\s+(\d+))?\s*;?\s*$", q)
        if not m: raise ValueError("use: MATCH (a:type {name:'x'})-[r:REL|REL2*1..3]->(b:type) WHERE a.name CONTAINS 'x' AND r.n < 3 RETURN a.name, r, b.name ORDER BY r.first DESC LIMIT 20")
        pt, wh, rt, od, lim = m.groups(); tok = re.findall(r"\(([^)]*)\)|(<?-(?:\[[^\]]*\])?->?)", pt); vs, es = [], []
        for a, b in tok:
            if b:
                g = re.match(r"<?-(?:\[\s*(\w*)\s*(?::\s*([\w|: ]+?))?\s*(?:\*\s*(\d*)\s*(\.\.)?\s*(\d*))?\s*\])?->?$", b); st = "*" in b
                es.append((g.group(1) or "_e%d" % len(es), {z.strip(" :").upper() for z in (g.group(2) or "").split("|") if z.strip(" :")}, int(g.group(3) or 1) if st else 1, min(int(g.group(5) or (g.group(3) if g.group(3) and not g.group(4) else 5)), 6) if st else 1, b[0] == "<", b[-1] == ">"))
            else:
                g = re.match(r"\s*(\w*)\s*(?::\s*([\w|]+))?\s*(?:\{(.*)\})?\s*$", a)
                if not g: raise ValueError("bad node (%s)" % a)
                vs.append((g.group(1) or "_n%d" % len(vs), set((g.group(2) or "").lower().split("|")) - {""}, [(k, v) for k, v in re.findall(r"(\w+)\s*:\s*['\"]([^'\"]*)['\"]", g.group(3) or "")]))
        if len(vs) != len(es) + 1: raise ValueError("pattern must be one chain (a)-[r]->(b)-[s]->(c)")
        val = lambda env, x: (lambda o: None if o is None else o.get(x.split(".", 1)[1]) if "." in x and isinstance(o, dict) else o.get("name", o.get("id")) if isinstance(o, dict) else o)(env.get(x.split(".")[0]))
        def lit(x): x = x.strip(); return x[1:-1] if x[:1] in "'\"" else float(x) if re.match(r"-?\d+(\.\d+)?$", x) else {"true": True, "false": False}.get(x.lower(), x)
        def cond(env):
            if not wh: return True
            def one(c):
                c = c.strip(); neg = bool(re.match(r"(?i)not\s", c)); c = re.sub(r"(?i)^not\s+", "", c).strip("() ")
                g = re.match(r"(?is)([\w.]+)\s*(=~|<>|!=|<=|>=|=|<|>|contains|starts\s+with|ends\s+with|in)\s*(.+)$", c)
                if not g: raise ValueError("bad condition: " + c)
                a, o, b = val(env, g.group(1)), g.group(2).lower().split()[0], g.group(3)
                if o == "in": z = str(a).lower() in [str(lit(t)).lower() for t in re.findall(r"'[^']*'|\"[^\"]*\"|[\w.]+", b)]
                elif a is None: z = o in ("<>", "!=")
                else:
                    b = lit(b); x, y = (float(a), b) if isinstance(b, float) and re.match(r"-?\d+(\.\d+)?$", str(a)) else (str(a).lower(), str(b).lower())
                    z = {"=": lambda: x == y, "<>": lambda: x != y, "!=": lambda: x != y, "<": lambda: x < y, ">": lambda: x > y, "<=": lambda: x <= y, ">=": lambda: x >= y, "contains": lambda: str(y) in str(x), "starts": lambda: str(x).startswith(str(y)), "ends": lambda: str(x).endswith(str(y)), "=~": lambda: str(y).replace(".*", "") in str(x)}[o]()
                return z != neg
            sp = lambda k, t: re.split(r"(?i)\s+%s\s+(?=(?:[^']*'[^']*')*[^']*$)" % k, t)
            return any(all(one(c) for c in sp("and", o)) for o in sp("or", wh))
        with s.lk: N, E = dict(s.N), dict(s.E)
        out, inn = collections.defaultdict(list), collections.defaultdict(list)
        for (a, r, b), x in E.items(): out[a].append((r, b, x)); inn[b].append((r, a, x))
        ok = lambda i, v: (not v[1] or N[i]["type"] in v[1]) and all(str(z).lower() in (str(N[i].get(k, "")).lower(), w_bn(N[i].get(k, ""))) for k, z in v[2]); res, left, stop = [], [200000], time.time() + 2
        def walk(i, k, env):
            if left[0] <= 0 or time.time() > stop or len(res) > 5000: return
            if k == len(es):
                if cond(env): res.append(env)
                return
            nm, ty, lo, hi, L, R = es[k]; fr = [(i, [], {i})]
            for d in range(1, hi + 1):
                nx = []
                for u, tr, sn in fr:
                    for r, t, x in ([] if L and not R else out[u]) + ([] if R and not L else inn[u]):
                        left[0] -= 1
                        if left[0] <= 0: return
                        if (ty and r not in ty) or t in sn: continue
                        q2 = tr + [(r, t, x)]
                        if d >= lo and ok(t, vs[k + 1]): walk(t, k + 1, dict(env, **{vs[k + 1][0]: N[t], nm: x if hi == 1 else {"rel": " > ".join("%s %s" % (a, N[b]["name"]) for a, b, _ in q2), "n": min(z["n"] for _, _, z in q2), "first": q2[0][2]["first"], "last": q2[-1][2]["last"], "ids": [c for _, _, z in q2 for c in z["ids"][:1]]}}))
                        nx.append((t, q2, sn | {t}))
                fr = nx[:4000]
        for i in list(N):
            if ok(i, vs[0]): walk(i, 0, {vs[0][0]: N[i]})
        cols = [c.strip() for c in re.split(r",(?![^(]*\))", re.sub(r"(?i)^\s*distinct\s+", "", rt))]
        if od:
            for c in reversed(od.split(",")): z = c.split(); res.sort(key=lambda e: (lambda v: (v is None, v if isinstance(v, (int, float)) else 0, str(v)))(val(e, z[0])), reverse=len(z) > 1 and z[1].lower() == "desc")
        cn = [c for c in cols if re.match(r"(?i)count\(", c)]
        if cn:
            g = collections.Counter(tuple(str(val(e, c)) for c in cols if c not in cn) for e in res); return {"rows": [list(k) + [n] for k, n in g.most_common(int(lim or cap))], "total": len(res)}
        def show(e, c):
            v = e.get(c)
            if isinstance(v, dict): return {k: (" ".join("#%s" % i for i in x) if k == "ids" else x) for k, x in v.items() if k not in ("id", "label")}
            v = val(e, c); return " ".join("#%s" % i for i in v) if isinstance(v, list) else v
        rows, sn = [], set()
        for e in res:
            x = [show(e, c) for c in cols]; ev = " ".join("#%s" % i for a in es for i in (e.get(a[0]) or {}).get("ids", [])[:2]); k = json.dumps(x, default=str)
            if k in sn: continue
            sn.add(k); rows.append(x + ([ev] if ev and "#" not in k else []))
            if len(rows) >= int(lim or cap): break
        return {"columns": cols + ["evidence"], "rows": rows, "total": len(res), "stopped_early": left[0] <= 0 or time.time() > stop}


def w_t_graph(w, a):
    w.g.feed(w); q = str(a.get("query") or "")
    if re.search(r"(?i)schema|^\s*$", q[:12]):
        t, r = collections.Counter(x["type"] for x in w.g.N.values()), collections.Counter(k[1] for k in w.g.E); return {"nodes": t, "edges": r}
    o = w.g.query(q); w.cand.update(int(i) for i in re.findall(r"#(\d+)", json.dumps(o, default=str))); return o


W_TOOLS = [(w_t_graph, "graph_query", "Free Cypher-style query on the live graph of today (no cost, any size of path). Example: MATCH (a:process)-[r:CREATED|CONNECTED*1..3]->(b:address) WHERE b.outside = true AND r.n < 20 RETURN a.host, a.name, r, b.name ORDER BY r.first LIMIT 30. Nodes: machine account process file folder address domain registry service task share site url policy ticket. Edges: CREATED RAN ON IMAGE CONNECTED DNS WROTE READ_MEMORY SET_AUTOSTART LOGON RDP FAILED_LOGON LOGON_FROM RDP_FROM KERBEROS NTLM SMB HTTP_GET HTTP_POST HTTP HTTPS SQL LDAP WINRM SSH FTP INSTALLED_SERVICE CREATED_TASK OPENED_SHARE MADE_ACCOUNT CHANGED_ACCOUNT CHANGED_POLICY CONTAINS. Edge fields: n first last ids cmd port. Use query=schema for counts.", {"query": w_p("the query")}, ["query"]),
           (w_t_search, "search_logs", "Today's log records, the most suspicious matches in time order with #id to cite, and the number of matches on normal days.", dict(W_F, contains=w_p("text, any case"), limit=w_p("1-25", "integer")), []),
           (w_t_seen, "seen_before", "How often texts occur on normal days and where today. 0 means new.", {"texts": {"type": "array", "items": {"type": "string"}}, "source": W_F["source"]}, ["texts"]),
           (w_t_tree, "process_tree", "Parents, children and actions of a process.", dict(W_H, process=w_p("pid, name or part of the command")), ["host", "process"]),
           (w_t_detail, "host_detail", "Processes with pid and autostart entries with artifact_id.", W_H, ["host"]),
           (w_t_time, "timeline", "Rarest events of one machine today in time order.", dict(W_H, since=W_F["since"], until=W_F["until"]), ["host"]),
           (w_t_talks, "who_talks_to", "Machines that contacted an address, domain or machine.", {"target": w_p("address, domain or machine")}, ["target"]),
           (w_t_acct, "account_activity", "What an account did today and its normal machines.", {"account": w_p("account name")}, ["account"]),
           (w_t_anom, "anomalies", "Statistical outliers of today.", W_H, [])]
READ_TOOLS = [t[1:] for t in W_TOOLS]


def read(w, name, args):
    W_CUR[0] = w
    with w.tl:
        w.cand = set()
        try:
            a = json.loads(args or "{}") if isinstance(args, str) else dict(args or {}); f = {t[1]: t[0] for t in W_TOOLS}.get(name)
            if not f: return {"error": "unknown tool; use " + ", ".join(t[1] for t in W_TOOLS)}
            o = json.loads(json.dumps(f(w, a), default=str))
            while len(json.dumps(o)) > (12000 if name == "graph_query" else 4600 if name == "hunt" else 2950):
                k = max(o, key=lambda k: len(json.dumps(o[k]))); v = o[k]
                if isinstance(v, list) and v: v.pop(0 if "newest_last" in k else -1)
                elif isinstance(v, dict) and v: v.pop(list(v)[-1])
                else: o[k] = str(v)[:200]
            got = set(re.findall(r"#([\w:]+)", json.dumps(o))); w.shown.update(i for i in w.cand if str(i) in got)
            return o
        except Exception as e: return {"error": "%s: %s" % (name, str(e)[:700])}
