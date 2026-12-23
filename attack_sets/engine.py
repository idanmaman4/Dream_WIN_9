"""Injects attacker (or unusual but harmless) activity into the clean live day of the range export.

Every injected record is built on the exact field layout of a real record of the same kind. Record ids and
process ids are renumbered so injected records take their natural place in the range's own counters.
"""
import base64, collections, copy, csv, hashlib, json, os, random, string

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = next((p for p in (os.path.join(HERE, "..", "data"), os.path.join(HERE, "..", "Dream_WIN_9", "data")) if os.path.isdir(p)), "")
BASE = os.path.join(DATA, "20261223T120259Z")      # complete week, used as the baseline
LIVE = os.path.join(DATA, "20261223T120903Z")      # same world, longest live day
DAY, CUT = "2026-11-12", 4 * 3600                  # live day kept until 04:00; the last hour is dropped
TICK = 120                                         # the range writes the live day in 2-minute steps
SOURCES = ("defender", "dnsserver", "eventlog", "firewall", "linux", "network", "sysmon", "weblogs")
FILE_OF = {"sysmon": "sysmon", "security": "eventlog", "zeek": "network", "firewall": "firewall",
           "defender": "defender", "dnssrv": "dnsserver", "weblog": "weblogs"}
SYS = "NT AUTHORITY\\SYSTEM"
S32 = "C:\\Windows\\System32\\"
PS = S32 + "WindowsPowerShell\\v1.0\\powershell.exe"
OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\"
CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36"
SERVERS = ("SRV-FILE", "SRV-WEB", "SRV-SQL", "SRV-PRINT", "SRV-MGMT")


def load(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def dump_rows(rows, path):
    with open(path, "w", encoding="utf-8", newline="\r\n") as f:
        f.write("[\n" + ",\n".join(json.dumps(r) for r in rows) + "\n]\n" if rows else "[\n\n]\n")


def dump_pretty(obj, path):
    with open(path, "w", encoding="utf-8", newline="\r\n") as f:
        json.dump(obj, f, indent=1)


def secs(ts):
    return int(ts[11:13]) * 3600 + int(ts[14:16]) * 60 + int(ts[17:19])


def stamp(t):
    t = int(t)
    return "%sT%02d:%02d:%02dZ" % (DAY, t // 3600, t % 3600 // 60, t % 60)


def leaf(path):
    return path.split("\\")[-1]


class Pid:
    """A process id that gets its number when it first appears in the log stream."""
    value = None


_cache = {}


def world():
    if not _cache:
        live = []
        for s in SOURCES:
            live += [r for r in load(os.path.join(LIVE, "logs", s + ".json"))
                     if r["timestamp"] >= DAY and secs(r["timestamp"]) < CUT]
        live.sort(key=lambda r: r["_id"])
        shapes, extra = {}, []
        for r in live:
            shapes.setdefault((r["source"], r.get("event_id") or r.get("log")), r)
        for r in load(os.path.join(BASE, "logs", "eventlog.json")):
            shapes.setdefault((r["source"], r["event_id"]), r)
        hashes = {}
        for r in load(os.path.join(BASE, "logs", "sysmon.json")):
            if r["event_id"] == 1:
                hashes.setdefault(leaf(r["image"]).lower(), r["hashes"]["SHA256"])
        for r in live:
            if r["source"] == "security" and r["event_id"] == 4624 and "logon_id" in r:
                shapes[("security", 4624)] = r
        hosts = load(os.path.join(BASE, "hosts.json"))
        details = {h["id"]: load(os.path.join(BASE, "host_details", h["id"] + ".json")) for h in hosts}
        lids = [int(r["logon_id"], 16) for r in live if r.get("logon_id", "0x3e7") != "0x3e7"]
        ports = [r[k] for r in live for k in ("id.orig_p", "src_port", "source_port") if r.get(k, 0) >= 49152]
        starts = [r["process_id"] for r in live if r.get("event_id") == 1]
        steps = [b - a for a, b in zip(starts, starts[1:]) if 0 < b - a < 400]
        _cache.update(lids=lids, ports=ports, steps=steps, live=live, shapes=shapes, hosts=hosts, details=details, hashes=hashes)
    return _cache


class Foothold:
    def __init__(self, hid, user, lid, image, pid, t):
        self.hid, self.user, self.lid, self.image, self.pid, self.t = hid, user, lid, image, pid, t


class Sim:
    def __init__(self, name, seed):
        w = world()
        self.name, self.r, self.w = name, random.Random(seed), w
        self.host = {h["id"]: dict(h) for h in w["hosts"]}
        self.details = copy.deepcopy(w["details"])
        self.used_art = {int(x["artifact_id"][4:]) for d in self.details.values()
                         for k in ("autoruns", "services", "scheduled_tasks") for x in d[k]}
        self.inj, self.cluster, self.t = [], 0, 0.0
        self.salt = str(seed)
        self.facts = dict(footholds=[], c2=[], persistence=[], credentials=[], backdoor_accounts=[],
                          encrypted_hosts=[], harmless_changes=[])
        self.stage = ("", "", "")

    # ---- small helpers -------------------------------------------------------------------------
    def pick(self, *a):
        return self.r.choice(a)

    def wait(self, lo, hi):
        """Attacker thinks for lo..hi ticks, mostly on the short side."""
        self.t += TICK * (lo + (hi - lo) * self.r.random() ** 1.7)
        return self.t

    def few(self, lo=2, hi=40):
        self.t += self.r.uniform(lo, hi)
        return self.t

    def ip(self, hid):
        return self.host[hid]["ip"]

    def hn(self, hid):
        return self.host[hid]["hostname"]

    def lid(self):
        """Drawn near a real one, so sizes follow the range's own spread."""
        return hex(min(0xffffff, max(0xfa0, int(self.r.choice(self.w["lids"]) * self.r.uniform(.93, 1.07)))))

    def port(self):
        return min(65535, max(49152, self.r.choice(self.w["ports"]) + self.r.randint(-40, 40)))

    def uid(self):
        return "C" + "".join(self.r.choice(string.ascii_letters + string.digits) for _ in range(12))

    def word(self, n):
        return "".join(self.r.choice(string.ascii_lowercase) for _ in range(n))

    def sha(self, image, own=False):
        n = leaf(image).lower()
        if n in self.w["hashes"] and not own:
            return self.w["hashes"][n]
        return hashlib.sha256((leaf(image) + (self.salt if own else "")).encode()).hexdigest()

    def set(self, stage, tech, note):
        """What the following records are, for the answer file only."""
        self.stage = (stage, tech, note)
        self.cluster += 1

    # ---- records -------------------------------------------------------------------------------
    def emit(self, src, kind, optional=(), t=None, **f):
        shape = self.w["shapes"][(src, kind)]
        rec = {}
        for k in shape:
            if k in f:
                rec[k] = f.pop(k)
            elif k in ("source", "channel", "event_id", "log"):
                rec[k] = shape[k]
            elif k in ("timestamp", "_id"):
                rec[k] = None
            elif k in optional:
                continue
            else:
                raise KeyError("%s %s misses %s" % (src, kind, k))
        if f:
            raise KeyError("unknown fields %s" % list(f))
        self.inj.append(dict(t=self.t if t is None else t, rec=rec, cluster=self.cluster, stage=self.stage))
        return rec

    def proc(self, hid, parent, image, cmd, user, lid, ppid=None, own=False, t=None):
        pid = Pid()
        self.emit("sysmon", 1, t=t, host=self.hn(hid), image=image, parent_image=parent, command_line=cmd, user=user,
                  process_id=pid, parent_process_id=ppid or Pid(), hashes={"SHA256": self.sha(image, own)},
                  logon_id="0x3e7" if user == SYS else lid)
        return pid

    def file(self, hid, image, path, user, pid, t=None):
        self.emit("sysmon", 11, t=t, host=self.hn(hid), image=image, target_filename=path, user=user, process_id=pid)

    def lsass(self, hid, image, access, user, pid):
        self.emit("sysmon", 10, host=self.hn(hid), source_image=image, target_image=S32 + "lsass.exe",
                  granted_access=access, user=user, source_process_id=pid)

    def conn(self, src, dst, port, out, inn, dur, service=None, t=None):
        self.emit("zeek", "conn", t=t, **{
            "host": "zeek-sensor", "uid": self.uid(), "id.orig_h": src, "id.orig_p": self.port(), "id.resp_h": dst,
            "id.resp_p": port, "proto": "tcp", "service": service or {443: "ssl", 445: "smb"}.get(port, "-"),
            "duration": round(dur, 2), "orig_bytes": int(out), "resp_bytes": int(inn), "conn_state": "SF"})

    def net(self, hid, image, user, pid, dst, port, t=None):
        self.emit("sysmon", 3, t=t, host=self.hn(hid), image=image, process_id=pid, user=user, protocol="tcp",
                  source_ip=self.ip(hid), source_port=self.port(), destination_ip=dst, destination_port=port)

    def fw(self, hid, dst, port=443, rule="allow-web", t=None):
        self.emit("firewall", None, t=t, host="fw-01", action="allow", src_ip=self.ip(hid), src_port=self.port(),
                  dst_ip=dst, dst_port=port, protocol="tcp", direction="outbound", rule=rule, application="ssl")

    def dns(self, hid, image, user, pid, name, answer, t=None, qtype="A"):
        self.emit("sysmon", 22, t=t, host=self.hn(hid), image=image, query_name=name, query_results=answer,
                  user=user, process_id=pid)
        self.emit("zeek", "dns", t=t, **{"host": "zeek-sensor", "uid": self.uid(), "id.orig_h": self.ip(hid),
                                        "query": name, "qtype_name": qtype, "answers": answer})

    def http(self, hid, dst, name, uri="/", status=200, method="GET", t=None):
        self.emit("zeek", "http", t=t, **{"host": "zeek-sensor", "uid": self.uid(), "id.orig_h": self.ip(hid),
                                         "id.resp_h": dst, "host_header": name, "uri": uri, "method": method,
                                         "user_agent": UA, "status_code": status})

    def logon(self, hid, user, kind, src="-", lid=None):
        f = dict(host=self.hn(hid), target_user=user, logon_type=kind, ip_address=src,
                 logon_process="User32" if kind == 10 else "NtLmSsp")
        if lid:
            f["logon_id"] = lid
        self.emit("security", 4624, optional=("logon_id",), **f)

    def priv(self, hid, user, lid):
        self.emit("security", 4672, host=self.hn(hid), target_user=user, logon_id=lid,
                  privileges="SeDebugPrivilege,SeTcbPrivilege,SeBackupPrivilege")

    def ticket(self, user, service, src, enc="0x12", t=None):
        self.emit("security", 4769, t=t, host=self.hn("DC01"), target_user=user, service_name=service,
                  ip_address=src, result_code="0x0", ticket_encryption=enc)

    def service(self, hid, name, path, by, start="demand start"):
        self.emit("security", 7045, host=self.hn(hid), service_name=name, image_path=path,
                  service_type="user mode service", start_type=start, subject_user=by)

    def task(self, hid, name, cmd, by):
        self.emit("security", 4698, host=self.hn(hid), task_name=name, command=cmd, subject_user=by)

    # ---- host state (what c.host() would show) ---------------------------------------------------
    def artifact(self, hid, section, name, path, cmd, bad=True):
        while True:                                   # a free number between the existing ones
            n = self.r.randint(min(self.used_art), max(self.used_art))
            if n not in self.used_art:
                break
        self.used_art.add(n)
        kind = {"autoruns": "run_key", "scheduled_tasks": "scheduled_task", "services": "service"}[section]
        item = {"artifact_id": "art-%d" % n, "type": kind, "name": name, "path": path, "command": cmd}
        rows = self.details[hid][section]
        rows.insert(self.r.randint(0, len(rows)), item)
        fact = dict(host=hid, hostname=self.hn(hid), artifact_id=item["artifact_id"], type=kind, name=name,
                    command=cmd, time=stamp(self.t))
        self.facts["persistence" if bad else "harmless_changes"].append(fact)

    def running(self, hid, image, user, cmd, pid, remote=None):
        rows = self.details[hid]["processes"]
        rows.insert(self.r.randint(0, len(rows)), {"pid": pid, "name": leaf(image), "path": image, "user": user,
                                                 "command_line": cmd})
        if remote:
            rows = self.details[hid]["network_connections"]
            rows.insert(self.r.randint(3, len(rows)), {
                "proto": "TCP", "local_addr": self.ip(hid), "local_port": self.port(), "remote_addr": remote,
                "remote_port": 443, "state": "ESTABLISHED", "pid": pid, "process": leaf(image)})

    def foothold(self, hid, user, lid, image, pid, cmd):
        f = Foothold(hid, user, lid, image, pid, self.t)
        f.cmd = cmd
        self.facts["footholds"].append(dict(host=hid, hostname=self.hn(hid), user=user, process=image, pid=pid,
                                            time=stamp(self.t)))
        return f

    def stolen(self, account, tier, hid):
        if account not in [c["account"] for c in self.facts["credentials"]]:
            self.facts["credentials"].append(dict(account=account, tier=tier, dumped_on=hid, time=stamp(self.t)))

    # ---- assembly ------------------------------------------------------------------------------
    def build(self, start=None):
        r = self.r
        live = copy.deepcopy(self.w["live"])
        ticks, top = [], 0
        for x in live:
            top = max(top, secs(x["timestamp"]) // TICK)
            ticks.append(top)
        by_tick = collections.defaultdict(list)
        for i, k in enumerate(ticks):
            by_tick[k].append(i)
        self.inj, late = [x for x in self.inj if x["t"] < CUT], {}
        groups = collections.defaultdict(lambda: collections.OrderedDict())
        for x in sorted(self.inj, key=lambda x: x["t"]):
            k = x["cluster"]
            if k not in late:                         # a few real records are written one step late
                late[k] = int(r.random() < .09)
            groups[min(int(x["t"]) // TICK + late[k], CUT // TICK - 1)].setdefault(k, []).append(x)
        before = collections.defaultdict(list)        # position in the live list -> injected records
        for k, clusters in groups.items():
            slots = by_tick.get(k) or by_tick[max(j for j in by_tick if j < k)]
            spots = sorted(r.randint(slots[0], slots[-1] + 1) for _ in clusters)
            for spot, recs in zip(spots, clusters.values()):
                before[spot] += recs
        stream = []
        for i in range(len(live) + 1):
            stream += [(x["rec"], x) for x in before.get(i, ())]
            if i < len(live):
                stream.append((live[i], None))
        shift, pid, old = 0, None, None
        last = live[0]["_id"] - 1

        def step(d):
            nonlocal pid
            pid += d
            if pid > 30000:
                pid = r.randint(1500, 2200)

        for rec, x in stream:
            fields = [k for k in ("process_id", "source_process_id", "parent_process_id") if k in rec]
            if x is None:
                rec["_id"] += shift
                for k in fields:
                    if pid is None:
                        pid = rec[k]
                    else:
                        d = rec[k] - old
                        step(d if d >= 0 else r.randint(1, 60))
                    old, rec[k] = rec[k], pid
            else:
                shift += 1
                rec["_id"] = last + 1
                rec["timestamp"] = stamp(x["t"])
                for k in fields:
                    p = rec[k]
                    if p.value is None:
                        if pid is None:
                            pid = 12700
                        step(max(1, r.choice(self.w["steps"]) // 3))
                        p.value = pid
                    rec[k] = p.value
            last = rec["_id"]
        out = {s: [] for s in SOURCES}
        for rec, _ in stream:
            out[FILE_OF[rec["source"]]].append(rec)
        for rows in out.values():
            rows.sort(key=lambda z: (z["timestamp"], z["_id"]))
        self.stream = stream
        return out

    def write(self, root, answers, title, level, outcome, summary):
        out = self.build()
        folder = os.path.join(root, self.name)
        os.makedirs(os.path.join(folder, "logs"), exist_ok=True)
        os.makedirs(os.path.join(folder, "host_details"), exist_ok=True)
        os.makedirs(answers, exist_ok=True)
        fix = lambda o: json.loads(json.dumps(o, default=lambda p: p.value))
        for s, rows in out.items():
            dump_rows(rows, os.path.join(folder, "logs", s + ".json"))
        dump_pretty(list(self.host.values()), os.path.join(folder, "hosts.json"))
        for hid, d in self.details.items():
            dump_pretty(fix(d), os.path.join(folder, "host_details", hid + ".json"))
        attack = [x for x in self.inj if x["stage"][0] != "harmless"]
        stages, seen = [], {}
        for x in sorted(self.inj, key=lambda x: x["rec"]["_id"]):
            k = x["stage"]
            if k not in seen:
                seen[k] = dict(stage=k[0], technique=k[1], what=k[2], first=x["rec"]["timestamp"], last="", records=0)
                stages.append(seen[k])
            seen[k]["last"] = max(seen[k]["last"], x["rec"]["timestamp"])
            seen[k]["first"] = min(seen[k]["first"], x["rec"]["timestamp"])
            seen[k]["records"] += 1
        stages.sort(key=lambda s: s["first"])
        first = min((x["rec"]["timestamp"] for x in attack), default=None)
        dump_pretty(fix(dict(
            set=self.name, attacked=bool(attack), title=title, level=level, outcome=outcome, summary=summary,
            attack_start=first, attack_records=len(attack), harmless_injected=len(self.inj) - len(attack),
            tick_seconds=TICK, live_day_until=stamp(CUT), **self.facts, stages=stages)),
            os.path.join(answers, self.name + ".json"))
        with open(os.path.join(answers, self.name + "_records.csv"), "w", encoding="utf-8-sig", newline="") as f:
            c = csv.writer(f)
            c.writerow(["_id", "file", "timestamp", "attacker", "stage", "technique", "what"])
            for x in sorted(self.inj, key=lambda x: x["rec"]["_id"]):
                c.writerow([x["rec"]["_id"], FILE_OF[x["rec"]["source"]], x["rec"]["timestamp"],
                            int(x["stage"][0] != "harmless"), *x["stage"]])
        return out
