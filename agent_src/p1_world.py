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
        s._low = False; s.denied, s.done, s.shown, s.cand, s.hosts, s.ip = set(), [], set(), set(), {}, {}
        s.clear(); W_CUR[0] = s

    def clear(s):
        s.day, s.now, s.nd = "", "", 0
        s.rec, s.new, s.tot, s.n, s.seen, s.slack, s.bad = collections.defaultdict(list), [], {}, collections.Counter(), set(), collections.Counter(), set()
        s.g = w_graph(); s.idx, s._b, s._g, s._box, s._enc, s._an = {}, {}, {}, {}, None, None
        s.shown.clear(); s._y, s._yt, s._rd = {}, None, 0

    def _yest(s):
        """One look at yesterday: what is common there needs no question to the range later (0.3 to 0.6 s each)."""
        y = (datetime.date.fromisoformat(s.day) - datetime.timedelta(1)).isoformat(); Y = s._y
        def go(k, e, h):
            x = s.q("logs", k, since="%sT%s:00:00Z" % (y, h), until=s.day + "T00:00:00Z", event_id=e, limit=2000)
            if isinstance(x, dict) and Y is s._y: Y[(k, e)] = "\n".join(" ".join(map(str, r.values())) for r in x.get("results") or [] if isinstance(r, dict)).lower()
        with concurrent.futures.ThreadPoolExecutor(3) as p: list(p.map(lambda a: go(*a), (("sysmon", 1, "10"), ("eventlog", 7045, "00"), ("sysmon", 22, "10"), ("sysmon", 3, "10"), ("eventlog", 4698, "00"), ("sysmon", 13, "00"), ("sysmon", 10, "06"))))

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
            s._rd += 1; full = not s.day or s._rd % 12 == 0      # /logs/stats takes 1.3 s: ask it for the day at the start, and now and then to notice a restart
            st = (s.q("stats") or {}) if full else {}; by = w_counts(st.get("by_source")); tot = collections.Counter()
            for k, n in by.items(): tot[W_ALIAS.get(k, k)] += n
            if other or s._low or (by and any(tot[k] < n for k, n in s.tot.items() if n)): s.say("[world] range restarted"); s.clear(); s._low = False
            d = {k[:10]: n for k, n in w_counts(st.get("by_day")).items() if re.match(r"\d{4}-\d\d-\d\d", k)}
            if d and not s.day:
                k = sorted(d); v = sorted(d[x] for x in k[:7]); m = v[len(v) // 2] / 2.0; s.day = k[-1]
                if len(k) > 7 and all(d[x] > m for x in k[:7]): s.day = k[7]      # 7 normal days, then the live day. The newest date is wrong once log time is past midnight
                elif len(d) > 2 and d[s.day] > m:      # a full last day is still a normal day: nothing live yet, the live day comes next
                    s.day = (datetime.date.fromisoformat(s.day) + datetime.timedelta(1)).isoformat()
            if not s.day: return []
            if d: s.nd = sum(k < s.day for k in d)
            if s.nd and s._yt is None: s._yt = threading.Thread(target=s._yest, daemon=True); s._yt.start()
            T = {k: None for k in W_KINDS}
            go = [k for k in W_KINDS if k in ("sysmon", "eventlog") or k in s.bad or s._rd % 2 == 0 and k in ("network", "defender", "dnsserver") or s._rd % 4 == 0]
            for k, ok in zip(go, s.many([lambda k=k: s._one(k, T[k]) for k in go])):
                if ok: s.tot[k] = s.n[k] + s.slack[k]; s.bad.discard(k)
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
        if first: left = 400
        else: left = W_OV + (tot - s.tot[k] if tot is not None and s.tot.get(k) is not None else 150)
        off = max(0, s.n[k] + s.slack[k] - W_OV); n = 0
        for _ in range(80):
            x = s.q("logs", k, since=since, offset=off, limit=max(1, min(2000, left + 15)))
            if x is None: return False
            g = x.get("results") or []; s._add(k, g); off += len(g); n = x.get("count") or 0; left = n - off
            if n < s.tot.get(k, 0): s._low = True; return True      # fewer records than before: another world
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
        if key not in s._b and not host and t and s._yt:
            if (source, event_id) in (("sysmon", 1), ("eventlog", 7045), ("sysmon", 22), ("sysmon", 3), ("eventlog", 4698), ("sysmon", 13), ("sysmon", 10)): s._yt.join(6)
            n = s._y.get((source, event_id), "").count(t.lower())
            if n: s._b[key] = n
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

W_STRUCT = {"CONTAINS", "IMAGE", "ON", "HOSTS", "RESOLVES", "RAN", "HAS_FILE", "USED_PORT", "SENT_USER_AGENT"}
W_NT = "machine account process file folder drive address domain registry service task share site url policy container ticket port agent"
W_RL = ("CREATED RAN ON IMAGE CONNECTED USED_PORT DNS RESOLVES WROTE WROTE_POLICY RUNS_FILE READ_MEMORY INJECTED SET_AUTOSTART SET_REGISTRY LOGON RDP FAILED_LOGON LOGON_FROM RDP_FROM FAILED_LOGON_FROM AUTHENTICATED_AS PRIVILEGED_ON LISTED_ADMINS_OF KERBEROS NTLM "
        "SMB RPC HTTP_GET HTTP_POST HTTP HTTPS SQL LDAP WINRM SSH FTP SENT_USER_AGENT HOSTS INSTALLED_SERVICE CREATED_TASK OPENED_SHARE MADE_ACCOUNT CHANGED_ACCOUNT CHANGED_POLICY LINKED_TO HAS_FILE CONTAINS")
W_BQ = {"process": ("sysmon", 1), "domain": ("dnsserver", None), "address": ("network", None), "service": ("eventlog", 7045), "task": ("eventlog", 4698), "file": ("sysmon", 11), "account": ("eventlog", None), "agent": ("network", None), "registry": ("sysmon", 13), "policy": ("eventlog", None), "site": ("network", None)}
W_GUID = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f-]{27}\}")
W_IPS = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
W_FN = re.compile(r"(?i)[\w$~-][\w.$~-]*\.(?:ps1|bat|cmd|dll|exe|vbs|js|hta|rsp|xml|dmp|bin|dat|tmp|inf|sct|msi|py|zip|7z|ocx|cpl|scr|lnk)\b")


def w_sn(a): return str(a or "").replace("/", "\\").rsplit("\\", 1)[-1].split("@")[0].strip().lower()


def w_role(w, h):
    d = w.hosts.get(h) or {}; r = str(d.get("role", "")).lower()
    return "dc" if r == "dc" else "ws" if r == "workstation" else "file" if "FILE" in (str(h) + str(d.get("id"))).upper() else "srv"


def w_tier(w, a):
    a = w_sn(a)
    if a in ("administrator", "krbtgt") or re.search(r"(^|[._-])(da|domadm|domainadmin|adm)([._-]|$)|domain.?admin", a): return 3
    return 2 if a.startswith("svc") or a.endswith("$") or a in ("system", "localsystem", "local service", "network service") or a in {w_sn(d.get("user")) for h, d in w.hosts.items() if w_role(w, h) != "ws"} else 1


class w_graph:
    """entities and typed, counted edges of today; fed with small batches. E key: (from, REL, to) or (from, REL, to, discriminator)"""
    def __init__(s): s.N, s.E, s.at, s.lk, s.fb, s.day, s.w = {}, {}, 0, threading.RLock(), {}, "", None

    def n(s, t, name, **k):
        name = str(name or "")
        if name in ("", "-", "None"): return None
        i = t + ":" + (k.get("host", "") + "|" if t in ("process", "service", "task", "registry") else "") + name.lower()
        x = s.N.setdefault(i, {"id": i, "type": t, "name": name}); x.update({a: b for a, b in k.items() if b}); return i

    def e(s, a, rel, b, r, kk=None, **k):
        if not a or not b or a == b: return {}
        t, i = r["timestamp"], r["_id"]; x = s.E.setdefault((a, rel, b) if kk is None else (a, rel, b, kk), {"rel": rel, "n": 0, "first": t, "last": t, "ids": []})
        x["n"] += 1; x["first"] = min(x["first"], t); x["last"] = max(x["last"], t); v = k.get("value") or k.get("cmd")
        if v and (not x.get("hist") or x["hist"][-1][1] != str(v)[:120]) and len(x.setdefault("hist", [])) < 6: x["hist"].append((t[11:19], str(v)[:120], "#%s" % i))
        x.update({a: b for a, b in k.items() if b})
        if len(x["ids"]) < 4: x["ids"].append(i)
        else: x["ids"][2:] = [x["ids"][3], i]                 # first two and last two
        if rel != "CONTAINS":
            for j in (a, b):
                y = s.N[j]; y["n"] = y.get("n", 0) + 1; y["first"] = min(y.get("first", t), t); y["last"] = max(y.get("last", t), t)
        return x

    def path(s, p, r):
        q = [c for c in re.split(r"[\\/]+", str(p or "").strip('"')) if c]; a = None
        for i, c in enumerate(q):
            b = s.n("file" if i == len(q) - 1 and i else "folder" if i else "drive", "\\".join(q[:i + 1]), label=c); s.e(a, "CONTAINS", b, r); a = b
        return a

    def proc(s, h, im, r, **k):
        return s.n("process", w_bn(im), host=h, path=im, **k) if im and h else None

    def feed(s, w):
        with s.lk:
            s.w, s.day = w, w.day
            for r in list(w.idx.values())[s.at:]:
                s.at += 1
                try: s.one(w, r)
                except Exception: pass
            for h, d in w.hosts.items():
                x = s.N[s.n("machine", h, role=d.get("role"))]; x["imp"] = {"dc": 3, "ws": 1}.get(w_role(w, h), 2); x["isolated"], x["encrypted"] = bool(d.get("isolated")), bool(d.get("encrypted"))

    def one(s, w, r):
        h, e, k = r.get("host"), r.get("event_id"), r.get("log"); H = lambda x: w.ip.get(x) if x in w.ip else None; e = int(e) if str(e).isdigit() else e
        mac = lambda n: s.n("machine", n, role=w.hosts[n].get("role"))
        ent = lambda x: mac(H(x)) if H(x) else s.n("address", x, outside=w_out(x, w)) if re.match(r"\d+\.\d+\.\d+\.\d+$", str(x or "")) else None
        acc = lambda u: s.n("account", u, tier=w_tier(w, u)) if u and u != "-" else None
        M = mac(h) if h in w.hosts else None; im = r.get("image"); U = acc(r.get("user") or r.get("target_user")); S = acc(r.get("subject_user"))
        if r.get("source") == "sysmon" or "Sysmon" in str(r.get("channel")):
            P = s.proc(h, im or r.get("source_image"), r); s.e(P, "ON", M, r)
            if U and P: s.e(U, "RAN", P, r)
            if e == 1:
                c = str(r.get("command_line")); s.e(s.proc(h, r.get("parent_image"), r), "CREATED", P, r, cmd=c[:300], account=r.get("user")); s.e(P, "IMAGE", s.path(im, r), r)
                for f in {x.lower() for x in W_FN.findall(c)} - {w_bn(im)}:
                    if (h, f) in s.fb: s.e(P, "RUNS_FILE", s.fb[(h, f)], r, cmd=c[:300])
            elif e == 3:
                s.e(P, "CONNECTED", ent(r.get("destination_ip")), r, port=r.get("destination_port"), account=r.get("user")); s.e(P, "USED_PORT", s.n("port", r.get("destination_port")), r)
            elif e == 22:
                D = s.n("domain", r.get("query_name") or r.get("query")); s.e(P, "DNS", D, r)
                for x in W_IPS.findall(str(r.get("query_results") or ""))[:4]: s.e(D, "RESOLVES", ent(x), r)
            elif e == 11:
                t = str(r.get("target_filename") or ""); f = s.path(t, r); s.e(P, "WROTE", f, r); s.fb[(h, w_bn(t))] = f; g = W_GUID.search(t)
                if g and re.search(r"(?i)sysvol|\\policies\\", t): p = s.n("policy", g.group(0).upper()); s.e(P, "WROTE_POLICY", p, r, file=t, account=r.get("user")); s.e(p, "HAS_FILE", f, r)
            elif e == 8: s.e(P, "INJECTED", s.proc(h, r.get("target_image"), r), r, account=r.get("user"))
            elif e == 10: s.e(P, "READ_MEMORY", s.proc(h, r.get("target_image"), r), r, access=r.get("granted_access"), account=r.get("user"))
            elif e in (12, 13, 14):
                o = str(r.get("target_object")); s.e(P, "SET_AUTOSTART" if re.search(r"(?i)\\run|winlogon|services|image file execution|\\shell", o) else "SET_REGISTRY", s.n("registry", o, host=h, value=r.get("details")), r, value=r.get("details"), account=r.get("user"))
        elif e in (4624, 4625, 4778):
            a = ent(r.get("ip_address") or r.get("client_address")); T = str(r.get("logon_type")); v = "FAILED_LOGON" if e == 4625 else "RDP" if T == "10" or e == 4778 else "LOGON"
            s.e(U, v, M, r, type=T); s.e(a, v + "_FROM", M, r, kk=w_sn(r.get("target_user")), account=r.get("target_user"), type=T)
        elif e == 4672:
            if s.e(U, "PRIVILEGED_ON", M, r, value=r.get("privileges")): s.N[U]["priv"] = True
        elif e == 4688: s.e(s.proc(h, r.get("parent_process_name"), r), "CREATED", s.proc(h, r.get("new_process_name"), r), r, cmd=str(r.get("command_line"))[:300], account=r.get("subject_user"))
        elif e in (4768, 4769, 4776):
            x = r.get("workstation"); m = w_host(w, x) if e == 4776 and x else None; a = mac(m) if m else ent(x if e == 4776 else r.get("ip_address"))
            s.e(U, "KERBEROS" if e != 4776 else "NTLM", a if e == 4776 and a else s.n("ticket", r.get("service_name") or x), r, enc=r.get("ticket_encryption"))
            if a and a != M: s.e(a, "AUTHENTICATED_AS", U, r, via="ntlm" if e == 4776 else "kerberos", status=r.get("status") or r.get("result_code"), at=h)
        elif e == 4799: s.e(ent(r.get("caller_machine_ip")) or M, "LISTED_ADMINS_OF", M, r, kk=w_sn(r.get("subject_user")), account=r.get("subject_user"), process=r.get("caller_process"), group=r.get("group_name"))
        elif e == 7045: s.e(M, "INSTALLED_SERVICE", s.n("service", r.get("service_name"), host=h, cmd=r.get("image_path") or r.get("service_file_name")), r, account=r.get("subject_user"), start=r.get("start_type"))
        elif e == 4698: s.e(S, "CREATED_TASK", s.n("task", r.get("task_name"), host=h, cmd=str(r.get("task_content") or r.get("command") or "")[:200]), r)
        elif e == 5140: s.e(S or U, "OPENED_SHARE", s.n("share", "%s %s" % (h, r.get("share_name"))), r); s.e(ent(r.get("ip_address")), "SMB", M, r)
        elif e in (4720, 4728, 4732, 4756, 4726, 4724):
            t = acc(r.get("target_user") or r.get("member")); g = r.get("group") or r.get("group_name"); s.e(S, "MADE_ACCOUNT" if e == 4720 else "CHANGED_ACCOUNT", t, r, group=g, event=e)
            if t and e == 4720: s.N[t]["made"] = r["timestamp"]
            if t and g: s.N[t]["group"] = g
        elif e in (5136, 5137):
            o, v = str(r.get("object_dn")), str(r.get("value") or ""); g = W_GUID.search(v) or W_GUID.search(o); p = s.n("policy", g.group(0).upper() if g else o)
            s.e(S, "CHANGED_POLICY", p, r, attribute=r.get("attribute") or r.get("object_class"), value=v[:200])
            if g and not W_GUID.search(o): s.e(p, "LINKED_TO", s.n("container", o), r, attribute=r.get("attribute"))
        elif r.get("query") and (k == "dns" or r.get("source") in ("dnssrv", "dnsserver")):
            D = s.n("domain", r.get("query")); s.e(ent(r.get("id.orig_h") or r.get("client_ip")), "DNS", D, r)
            for x in W_IPS.findall(str(r.get("answers") or r.get("answer") or ""))[:4]: s.e(D, "RESOLVES", ent(x), r)
        elif r.get("id.orig_h") or r.get("src_ip"):
            p = r.get("id.resp_p") or r.get("dst_port"); v = {445: "SMB", 3389: "RDP", 21: "FTP", 22: "SSH", 80: "HTTP", 443: "HTTPS", 1433: "SQL", 389: "LDAP", 88: "KERBEROS", 53: "DNS", 5985: "WINRM", 135: "RPC"}.get(int(p or 0), "CONNECTED")
            if k == "http": v = "HTTP_" + str(r.get("method", "GET"))
            a, b = ent(r.get("id.orig_h") or r.get("src_ip")), ent(r.get("id.resp_h") or r.get("dst_ip")); x = s.e(a, v, b, r, port=p, agent=r.get("user_agent"))
            if x and str(r.get("orig_bytes", "")).isdigit(): x["bytes"] = x.get("bytes", 0) + int(r["orig_bytes"])
            if p and k != "http": s.e(a, "USED_PORT", s.n("port", p), r)
            if k == "http" and r.get("user_agent"): s.e(a, "SENT_USER_AGENT", s.n("agent", r["user_agent"]), r)
            if k == "http" and r.get("uri"):
                q = s.n("site", r.get("host_header") or r.get("host") or r.get("id.resp_h")); s.e(b, "HOSTS", q, r); c = q
                for i, seg in enumerate([z for z in str(r["uri"]).split("?")[0].split("/") if z][:6]): d = s.n("url", c.split(":", 1)[1] + "/" + seg, label=seg); s.e(c, "CONTAINS", d, r); c = d
                s.e(a, v, c, r, status=r.get("status_code"), agent=r.get("user_agent"))

    def basef(s, x, left=None):
        """records on the normal days that hold this node's name (W.base, cached there); None when unknown or over the budget"""
        if "base" not in x and s.w is not None and x.get("type") in W_BQ:
            if left is not None:
                if left[0] <= 0: return None
                left[0] -= 1
            src, ev = W_BQ[x["type"]]; t = x["name"]; t = w_bn(t) if x["type"] in ("file", "task", "registry", "process") else w_sn(t) if x["type"] == "account" else t
            b = s.w.base(src, t, ev)
            if b is None or b >= W_UNKNOWN: return None
            x["base"] = b
        return x.get("base")

    def query(s, q, cap=60):
        m = re.match(r"(?is)\s*match\s+(.+?)(?:\s+where\s+(.+?))?\s+return\s+(.+?)(?:\s+order\s+by\s+(.+?))?(?:\s+limit\s+(\d+))?\s*;?\s*$", q)
        if not m or re.search(r"(?i)\b(with|optional\s+match|shortestpath|exists|unwind)\b", re.sub(r"(?i)'[^']*'|\"[^\"]*\"|(starts|ends)\s+with", "", q)): raise ValueError("one MATCH chain only (no WITH, OPTIONAL MATCH, EXISTS, shortestPath). Use: MATCH (a:type {name:'x'})-[r:REL|REL2*1..3]->(b:type) WHERE a.name CONTAINS 'x' AND r.n < 3 AND r.first >= '07:00' RETURN a.name, r, b.name ORDER BY r.first DESC LIMIT 20")
        pt, wh, rt, od, lim = m.groups(); tok = re.findall(r"\(([^)]*)\)|(<?-(?:\[[^\]]*\])?->?)", pt); vs, es = [], []
        with s.lk: N, E = dict(s.N), dict(s.E)
        NT, RL = set(W_NT.split()) | {x["type"] for x in N.values()}, set(W_RL.split()) | {k[1] for k in E}; PK = {"base", "new", "rel", "hist"} | {k for x in list(N.values()) + list(E.values()) for k in x}
        for a, b in tok:
            if b:
                g = re.match(r"<?-(?:\[\s*(\w*)\s*(?::\s*([\w|: ]+?))?\s*(?:\*\s*(\d*)\s*(\.\.)?\s*(\d*))?\s*\])?->?$", b); st = "*" in b
                if not g: raise ValueError("bad edge " + b)
                ty = {z.strip(" :").upper() for z in (g.group(2) or "").split("|") if z.strip(" :")}
                if ty - RL: raise ValueError("unknown edge %s; edges: %s" % (", ".join(ty - RL), " ".join(sorted(RL))))
                es.append((g.group(1) or "_e%d" % len(es), ty, int(g.group(3) or 1) if st else 1, min(int(g.group(5) or (g.group(3) if g.group(3) and not g.group(4) else 5)), 6) if st else 1, b[0] == "<", b[-1] == ">"))
            else:
                g = re.match(r"\s*(\w*)\s*(?::\s*([\w|]+))?\s*(?:\{(.*)\})?\s*$", a)
                if not g: raise ValueError("bad node (%s)" % a)
                ty = set((g.group(2) or "").lower().split("|")) - {""}
                if ty - NT: raise ValueError("unknown node type %s; types: %s" % (", ".join(ty - NT), " ".join(sorted(NT))))
                vs.append((g.group(1) or "_n%d" % len(vs), ty, [(k, v) for k, v in re.findall(r"(\w+)\s*:\s*['\"]([^'\"]*)['\"]", g.group(3) or "")]))
        if len(vs) != len(es) + 1: raise ValueError("pattern must be one chain (a)-[r]->(b)-[s]->(c)")
        names = {v[0] for v in vs} | {x[0] for x in es}; bl = [12]
        def val(env, x):
            x = x.strip(); g = re.match(r"(?i)type\(\s*(\w+)\s*\)$", x)
            if g: x = g.group(1) + ".rel"
            v, _, p = x.partition(".")
            if v not in names: raise ValueError("unknown variable %s; variables: %s" % (v, ", ".join(sorted(n for n in names if n[0] != "_"))))
            o = env.get(v)
            if not p: return o.get("name", o.get("rel")) if isinstance(o, dict) else o
            if p not in PK: raise ValueError("unknown property %s; properties: %s" % (p, " ".join(sorted(PK))))
            if p in ("base", "new") and isinstance(o, dict) and "type" in o: b = s.basef(o, bl); return b if p == "base" or b is None else b == 0
            return o.get(p) if isinstance(o, dict) else None
        isv = lambda b: bool(re.match(r"(?i)type\(\s*\w+\s*\)$", b)) or (bool(re.match(r"[A-Za-z_]\w*(\.\w+)?$", b)) and b.split(".")[0] in names)
        def lit(x): x = x.strip(); return x[1:-1] if x[:1] in "'\"" else float(x) if re.match(r"-?\d+(\.\d+)?$", x) else {"true": True, "false": False}.get(x.lower(), x)
        num = lambda v: (isinstance(v, (int, float)) and not isinstance(v, bool)) or bool(re.match(r"-?\d+(\.\d+)?$", str(v))); DT = r"\d{4}-\d\d-\d\d[tT]"
        def cond(env):
            if not wh: return True
            def one(c):
                c = c.strip(); neg = bool(re.match(r"(?i)not\s", c)); c = re.sub(r"(?i)^not\s+", "", c).strip(); c = c[1:-1].strip() if c[:1] == "(" and c[-1:] == ")" else c
                g = re.match(r"(?is)(type\(\s*\w+\s*\)|[\w.]+)\s+is\s+(not\s+)?null$", c)
                if g: return ((val(env, g.group(1)) is None) != bool(g.group(2))) != neg
                g = re.match(r"(?is)(type\(\s*\w+\s*\)|[\w.]+)\s*(=~|<>|!=|<=|>=|=|<|>|contains\b|starts\s+with\b|ends\s+with\b|in\b)\s*(.+)$", c)
                if not g: raise ValueError("bad condition: %s (supported: = <> < > <= >= CONTAINS, STARTS WITH, ENDS WITH, IN [..], =~ 'regex', IS NULL; joined by AND / OR; NOT in front)" % c)
                a, o, b = val(env, g.group(1)), g.group(2).lower().split()[0], g.group(3).strip()
                if o == "in": z = str(a).lower() in [str(lit(t)).lower() for t in re.findall(r"'[^']*'|\"[^\"]*\"|[\w.]+", b)]
                elif a is None: z = o in ("<>", "!=")
                else:
                    b = val(env, b) if isv(b) else lit(b)
                    if b is None: return neg
                    if o == "=~": z = re.fullmatch(str(b), str(a), re.I | re.S) is not None
                    else:
                        if re.match(r"\d\d:\d\d", str(b)) and re.match(DT, str(a)): b = s.day + "T" + str(b)
                        x, y = (float(a), float(b)) if num(a) and num(b) else (str(a).lower(), str(b).lower())
                        if isinstance(x, str) and re.match(DT, x) and re.match(DT, y) and o in ("=", "<=", ">", "<>", "!="): x = x[:len(y)]
                        z = {"=": lambda: x == y, "<>": lambda: x != y, "!=": lambda: x != y, "<": lambda: x < y, ">": lambda: x > y, "<=": lambda: x <= y, ">=": lambda: x >= y, "contains": lambda: str(y) in str(x), "starts": lambda: str(x).startswith(str(y)), "ends": lambda: str(x).endswith(str(y))}[o]()
                return z != neg
            sp = lambda k, t: re.split(r"(?i)\s+%s\s+(?=(?:[^']*'[^']*')*[^']*$)" % k, t)
            return any(all(one(c) for c in sp("and", o)) for o in sp("or", wh))
        out, inn = collections.defaultdict(list), collections.defaultdict(list)
        for k, x in E.items(): out[k[0]].append((k[1], k[2], x)); inn[k[2]].append((k[1], k[0], x))
        ok = lambda i, v: (not v[1] or N[i]["type"] in v[1]) and all(str(z).lower() in (str(N[i].get(k, "")).lower(), w_bn(N[i].get(k, ""))) for k, z in v[2]); res, left, stop = [], [200000], time.time() + 2
        def walk(i, k, env, tm):
            if left[0] <= 0 or time.time() > stop or len(res) > 5000: return
            if k == len(es):
                if cond(env): res.append(env)
                return
            nm, ty, lo, hi, L, R = es[k]; fr = [(i, [], {i}, tm)]; fw = R and not L
            for d in range(1, hi + 1):
                nx = []
                for u, tr, sn, t0 in fr:
                    for r, t, x in ([] if L and not R else out[u]) + ([] if R and not L else inn[u]):
                        left[0] -= 1
                        if left[0] <= 0: return
                        if (ty and r not in ty) or t in sn: continue
                        ev = fw and r not in W_STRUCT
                        if ev and x["last"] < t0: continue          # a path only moves forward in time
                        t1 = max(t0, x["first"]) if ev else t0; q2 = tr + [(r, t, x)]; b = vs[k + 1][0]
                        if d >= lo and ok(t, vs[k + 1]) and (b not in env or env[b] is N[t]): walk(t, k + 1, dict(env, **{b: N[t], nm: x if hi == 1 else {"rel": " > ".join("%s %s" % (a, N[c]["name"]) for a, c, _ in q2), "n": min(z["n"] for _, _, z in q2), "first": q2[0][2]["first"], "last": q2[-1][2]["last"], "ids": [c for _, _, z in q2 for c in z["ids"][:1]]}}), t1)
                        nx.append((t, q2, sn | {t}, t1))
                fr = nx[:4000]
        for i in list(N):
            if ok(i, vs[0]): walk(i, 0, {vs[0][0]: N[i]}, "")
        cols = []; cm = lambda t: re.split(r",(?![^(]*\))", t or "")
        for c in cm(re.sub(r"(?i)^\s*distinct\s+", "", rt)):
            g = re.match(r"(?is)\s*(.+?)(?:\s+as\s+(\w+))?\s*$", c); cols.append((g.group(1), g.group(2) or g.group(1)))
        ag = [re.match(r"(?is)(count|sum|min|max|avg|collect)\(\s*(distinct\s+)?(.+?)\s*\)$", c) for c, _ in cols]; early = left[0] <= 0 or time.time() > stop or len(res) > 5000
        for c, g in zip(cols, ag):
            if not g and "(" in c[0] and not re.match(r"(?i)type\(", c[0]): raise ValueError("unknown function in %s; functions: count sum min max avg collect type" % c[0])
        key = lambda v: (v is None, v if num(v) and not isinstance(v, str) else 0, str(v))
        def order(rows, get):
            for c in reversed(cm(od)):
                z = c.split()
                if z: rows.sort(key=lambda e: key(get(e, z[0])), reverse=len(z) > 1 and z[1].lower() == "desc")
        if any(ag):
            G = {}
            for e in res: G.setdefault(tuple(str(val(e, c)) for (c, _), g in zip(cols, ag) if not g), []).append(e)
            def agg(g, L):
                f, ds, x = g.group(1).lower(), g.group(2), g.group(3); V = [1 if x == "*" else e[x].get("id", id(e[x])) if f == "count" and isinstance(e.get(x), dict) else val(e, x) for e in L]; V = [v for v in V if v is not None]
                V = list(dict.fromkeys(V)) if ds else V
                if f == "count": return len(V)
                if f == "collect": return V[:12]
                nv = [float(v) for v in V if num(v)]
                return None if not V else min(V) if f == "min" else max(V) if f == "max" else None if not nv else (lambda v: int(v) if v == int(v) else v)(sum(nv)) if f == "sum" else round(sum(nv) / len(nv), 2)
            rows = []
            for k, L in G.items(): it = iter(k); rows.append([agg(g, L) if g else next(it) for g in ag])
            ix = {n.lower(): i for i, c in enumerate(cols) for n in c}
            if od:
                bad = [c.split()[0] for c in cm(od) if c.split() and c.split()[0].lower() not in ix]
                if bad: raise ValueError("ORDER BY %s: with count/sum, order by a returned column or its AS name" % bad[0])
                order(rows, lambda e, c: e[ix[c.lower()]])
            else: j = [bool(g) for g in ag].index(True); rows.sort(key=lambda e: -(e[j] if num(e[j]) and not isinstance(e[j], str) else 0))
            return {"columns": [c[1] for c in cols], "rows": rows[:int(lim or cap)], "total": len(res), "stopped_early": early}
        al = {c[1]: c[0] for c in cols}; order(res, lambda e, c: val(e, al.get(c, c)))
        def show(e, c):
            v = e.get(c)
            if isinstance(v, dict): return {k: (" ".join("#%s" % i for i in x) if k == "ids" else x) for k, x in v.items() if k not in ("id", "label")}
            v = val(e, c); return " ".join("#%s" % i for i in v) if isinstance(v, list) and c.endswith("ids") else v
        rows, sn = [], set()
        for e in res:
            x = [show(e, c) for c, _ in cols]; ev = " ".join("#%s" % i for a in es for i in (e.get(a[0]) or {}).get("ids", [])[:2]); k = json.dumps(x, default=str)
            if k in sn: continue
            sn.add(k); rows.append(x + ([ev] if ev and "#" not in k else []))
            if len(rows) >= int(lim or cap): break
        return {"columns": [c[1] for c in cols] + ["evidence"], "rows": rows, "total": len(res), "stopped_early": early}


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
