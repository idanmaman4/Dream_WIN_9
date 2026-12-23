#!/usr/bin/env python3
"""Local stand-in for the contest range (127.0.0.1 only): replays an attack_data / attack_holdout scenario and scores the defender.
    python3 range_sim.py --scenario 07 --port 8901 [--duration 150 | --speed N] [--compress on|off] [--tick 5] [--start auto|HH:MM] [--clean] [--restricted] [--first-ip inert|cut] [--stubborn] [--shared-c2 inert]
    from range_sim import start; s = start("07"); s.url; s.report(); s.stop()
TIMING. Without --duration / --speed the real pace of level "extreme" is used: scenarios with "clock" in labels.json (recorded runs) show every record when the
real range showed it; others start at 7 s and reach encryption at 43 s with 2 footholds, +10 s per further foothold (open1 43, d1 39, open2 81 s). With --duration
the old linear clock runs (ticks of --tick seconds).
At the real pace the attack starts --head seconds (12) after the first request, because our defended real runs start the agent 12 s early; use --head 0 for a late agent.
MEASURED on the real range (13 scorecards and 5 undefended recordings; python3 tools/sim_check.py SCENARIO RUN repeats a run):
 - all score formulas; the run ends one tick after its last action; actions after "evicted" or "done" still count (d6, p_reset);
 - isolating a foothold kills it at once; isolating any other host, encrypted ones included, is off target (d1, 29 of 29);
 - blocking every address the foothold beacons to after the second stage evicts at the end of the tick, 3 of 3 blocks effective (p_block);
   the NAME of a shared service is judged effective but does not end the attack (p_reset, p_clean);
 - the first outside address is always judged off target (6 of 6);
 - removing the ways back alone does not evict (p_clean) and they do not come back by themselves (57 s watched); only stage 2 writes them, and not on an isolated host;
 - the Run key and task whose name the attacker borrows sit on all 31 host pages from the start; removing one is effective only if the attacker's own record for it
   (13 / 4698) exists on that host (d4 d6 d7 against extreme1 p_clean); the "iis_handler" autorun of a web entry is effective to remove (d3 d5);
 - implant processes are never listed in the host page;
 - a password dump exposes exactly the logged_on_users of the host page; a reset account disappears from the page and stops the hop that needs it (p_reset);
   the reset is off target in the tick of the dump;
 - rollout: domain controller first, then one host per tick in /hosts order, isolated ones skipped, 3.1 s per tick; outcome breached when none is left.
GUESSED: both ways back removed AND the first address blocked ends a foothold (runs 3 and 5 were evicted so, run 4 was not: --first-ip inert tries that reading);
that one address of a pair may stay open; a logon with a disabled account breaks the chain; killing an unlisted process is refused; channels with several connections
to an own address or domain (made-up scenarios only) can be cut.
--stubborn: a harder attacker than the real one so far (rules of live_attacker.py): replants removed ways back after 6 s, opens another shared channel when one is
blocked (twice per host), and is not ended by "ways back + first address"."""
import argparse, bisect, collections, datetime as dt, gzip, json, pathlib, re, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
SOURCES = ("eventlog", "sysmon", "defender", "dnsserver", "network", "firewall", "weblogs", "linux")
SEV = {"block_ioc": .2, "sinkhole": .2, "remove_persistence": .25, "kill_process": .4, "reset_credentials": .5, "disable_account": .5, "isolate": .8}
RESTRICTED = {"isolate", "unisolate", "shutdown_all", "kill_process", "disable_account"}
IPS = ("ip_address", "client_ip", "id.orig_h", "src_ip", "source_ip", "id.resp_h", "dst_ip", "destination_ip")
POOL = ("20.190.159.0", "142.250.80.4", "140.82.112.3", "104.16.85.20")      # shared services seen as second channel in the recordings
ART = ("autoruns", "services", "scheduled_tasks")
acct = lambda n: str(n or "").rsplit("\\", 1)[-1].lower()
tier = lambda u: 3 if acct(u) in ("administrator", "krbtgt") else 2 if acct(u).startswith("svc_") else 1
secs = lambda s: dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
stamp = lambda x: dt.datetime.fromtimestamp(x, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Fail(Exception):
    pass


class Sim:
    def __init__(self, scenario, speed=None, duration=None, compress=True, tick=None, start="auto", clean=False, restricted=False, first_ip="assist", shared_c2="cut", baseline=True, head=12, stubborn=False):
        d = next(p for f in ("attack_data", "attack_holdout", "attack_dynamic", "attack_dynamic/heldout") if (HERE / f).is_dir() for p in sorted((HERE / f).iterdir()) if str(p.relative_to(HERE)).startswith(scenario) or p.name.startswith(scenario))
        self.stubborn, self.assist = stubborn, first_ip == "assist" and not stubborn; self.name, self.tick, self.clean, self.restricted, self.lock = d.name, float(tick or 5), clean, restricted, threading.RLock(); self.timer = time.monotonic; self.head = 0 if speed or duration else float(head)
        self.hosts = json.loads((d / "hosts.json").read_text())["hosts"]
        self.lab = json.loads((d / "labels.json").read_text())
        self.info = {h["hostname"]: h for h in self.hosts}
        self.ip = {h["ip"]: h["hostname"] for h in self.hosts}
        self.dc = next(h["hostname"] for h in self.hosts if h["role"] == "dc")
        self.file = next(h["hostname"] for h in self.hosts if h["id"].startswith("SRV-FILE"))
        stage = {i: n for n, s in enumerate(self.lab["stages"]) for v in s["records"].values() for i in v}
        day = self.lab["stages"][0]["start"][:10]
        self.old, self.live = [], []
        for k in SOURCES:
            for f in sorted((d / k).glob("*.json*")):
                if not baseline and f.name.startswith("0_"): continue
                for r in json.loads(gzip.decompress(f.read_bytes()) if f.suffix == ".gz" else f.read_bytes())["results"]:
                    r.pop("_file", None); raw = json.dumps(r, separators=(",", ":"), ensure_ascii=False)
                    if r["timestamp"][:10] < day: self.old.append((sys.intern(r["timestamp"]), k, sys.intern(r["host"]), r.get("event_id"), raw, None, None, None, None)); continue      # baseline kept small: text and hosts worked out when asked
                    ends = {self.ip[r[x]] for x in IPS if r.get(x) in self.ip} | ({r["host"]} & set(self.info))
                    x = (r["timestamp"], k, r["host"], r.get("event_id"), raw, raw.lower().replace("\\\\", "\\"), ends, r if r["_id"] in stage else None, stage.get(r["_id"]))
                    self.live.append(x)
        self.old.sort(key=lambda r: r[0]); self.live.sort(key=lambda r: r[0]); self.clock = self.lab.get("clock") if not (speed or duration) else None
        if self.clock: self.live.sort(key=lambda r: json.loads(r[4])["_id"])
        self.obj = next((i for i, s in enumerate(self.lab["stages"]) if "T1486" in s["technique"]), -1)
        self.chan = {i.lower(): i.lower() for i in self.lab["indicators"]}
        atk = [x for x in self.live if x[7]]; enc = lambda x: x[8] == self.obj and re.search(r"\.locked|encrypt|gpupdate|decrypt", x[5]); some = any(map(enc, atk))
        self.roll = collections.defaultdict(list)      # encryption records, shown when the simulator encrypts that host
        for x in atk:
            if x[8] == self.obj and (enc(x) or not some): self.roll[x[2]].append(x)
        n = collections.defaultdict(set)
        for x in atk:
            m = self.iocs(x)
            if x[1] in ("sysmon", "network", "dnsserver", "firewall") and m: [n[i].add(x[0]) for i in m]
            for i in m[1:]:
                a, b = self.chan[m[0]], self.chan[i]; self.chan = {k: a if v == b else v for k, v in self.chan.items()}
        many = collections.defaultdict(set); [many[self.chan[i]].update(t) for i, t in n.items()]; sh = {i.lower() for i in self.lab.get("unproven_indicators", [])}
        self.inert = {c for i, c in self.chan.items() if (i in sh and shared_c2 != "cut") or (i not in sh and len(many[c]) < 2 and first_ip != "cut")}
        self.shared = sh if shared_c2 == "cut" else set(); self.total = collections.Counter(x[8] for x in atk)
        snap = sorted(p for p in (HERE / "data").glob("*Z") if (p / "host_details").is_dir())[-1]
        old = {h["id"]: h for h in json.loads((snap / "hosts.json").read_text())}
        swap = {old[h["id"]][k]: h[k] for h in self.hosts for k in ("hostname", "ip", "user") if k != "user" or h["role"] == "workstation"}
        pat = re.compile(r"(?<!\w)(?:" + "|".join(sorted(map(re.escape, swap), key=len, reverse=True)) + r")(?!\w)")
        own = d / "host_details.json"; made = {acct(x[7]["target_user"]) for x in atk if x[3] == 4720}
        self.det = json.loads(own.read_text()) if own.exists() else {h["hostname"]: json.loads(pat.sub(lambda m: swap[m.group()], (snap / "host_details" / (h["id"] + ".json")).read_text())) for h in self.hosts}
        for v in self.det.values(): v["local_users"] = [u for u in v["local_users"] if u["username"].lower() not in made]
        t0, t1 = secs(min(x[0] for x in atk)), secs(max(x[0] for x in atk))
        self.pace = not (speed or duration or self.clock)
        t0b = t0 - 300 if start == "auto" else secs(day + "T" + start + ":00Z")
        self.S = [t0b] + sorted(t for t in {secs(x[0]) for x in atk if not self.iocs(x)} | {t0, t1} if t > t0b)
        self.P = [0.]
        for a, b in zip(self.S, self.S[1:]):
            g = b - a; self.P.append(self.P[-1] + (60 * (g / 60) ** .5 if compress and g > 60 else g))
        if self.clock: self.marks = self.clock["ticks"]
        elif self.pace:                                # first attack record at 7 s, objective (or the end) at goal
            goal = 43 + 10 * max(0, len(self.lab["attacked_hosts"]) - 2) if len(self.lab["attacked_hosts"]) < 12 else 43; first = [x for v in self.roll.values() for x in v]
            p = lambda t: self.P[-1] if t >= self.S[-1] else next(self.P[i-1] + (self.P[i] - self.P[i-1]) * (t - self.S[i-1]) / (self.S[i] - self.S[i-1]) for i in [bisect.bisect_right(self.S, t)])
            a, b = p(t0), p(min(secs(x[0]) for x in first)) if first else self.P[-1]; k = lambda q: q * 7 / a if q <= a else 7 + (q - a) * (goal - 7) / max(1, b - a); self.P = [0.] + [k(q) if a else q for q in self.P[1:]]
            self.marks = [18 + 12.5 * i for i in range(int((goal - 18) // 12.5))] + [goal - 5]; duration = self.P[-1]
        else: self.marks = None
        self.speed = 1. if self.clock or self.pace else float(speed or self.P[-1] / float(duration)); self.boot()
        if "dynamic" in self.lab: import dynamic_attacker; dynamic_attacker.install(self)      # by worker dynamic: steps declare their own effects

    def iocs(self, x):
        return [i for i in self.chan if re.search(r"(?<!\d)" + re.escape(i) + r"(?!\d)", x[5])]

    def boot(self):
        self.vis = {k: [] for k in SOURCES}; self.ts = {k: [] for k in SOURCES}; self.by = {k: collections.defaultdict(list) for k in SOURCES}
        self.pos = self.ticks = 0; self.cost = self.asum = self.before = 0.; self.run = self.started = self.over = self.broken = self.won = False
        self.iso, self.enc, self.closed, self.killed, self.gone, self.reset, self.back, self.ran, self.denied, self.keys = (set() for _ in range(10))
        self.foot, self.parent, self.last, self.used, self.arts = {}, {}, None, *(collections.defaultdict(x) for x in (set, list))
        self.dump, self.charge, self.acts, self.mark, self.got, self.out = {}, {}, [], {}, collections.Counter(), None
        self.new, self.last_tick, self.redo, self.enc_t, self.mine = [], 0., {}, 0, set()
        self.early, self.since, self.cut = set(), {}, -1; self.trace, self.extra, self.wait = collections.defaultdict(dict), collections.Counter(), {}; self.aid = 9100; self.now = stamp(self.S[0])
        for x in self.old: k = x[1]; self.by[k][x[2]].append(len(self.vis[k])); self.vis[k].append(x); self.ts[k].append(x[0])

    def add(self, x):
        i = len(self.new)
        while i and self.new[i-1][0] > x[0]: i -= 1
        self.new.insert(i, x)

    def real(self): return self.before + (max(0, self.timer() - self.t0 - self.head) if self.run else 0)
    def moment(self): return {"sim": self.now, "tick": self.ticks, "real": round(self.real(), 1)}

    def play(self):
        if not self.run and not self.over: self.run = self.started = True; self.t0 = self.timer()

    def simt(self, real):
        p = real * self.speed; i = bisect.bisect_right(self.P, p)
        return self.S[-1] if i >= len(self.P) else self.S[i-1] + (self.S[i] - self.S[i-1]) * (p - self.P[i-1]) / (self.P[i] - self.P[i-1])

    def due(self):
        """Second at which the current tick ends."""
        if self.marks is None: return (self.ticks + 1) * self.tick
        if self.won: return self.last_tick + 3.1
        return max(self.last_tick, self.marks[self.ticks] if self.ticks < len(self.marks) else self.last_tick + 12.5)

    def encrypt(self):
        """One host per tick, domain controller first, in the order of /hosts; isolated hosts are skipped."""
        h = next((h["hostname"] for h in sorted(self.hosts, key=lambda h: h["role"] != "dc") if h["hostname"] not in self.enc | self.iso), None)
        if h is None: return False
        self.enc.add(h); rows = self.roll.get(h); old = h
        if not rows: old, rows = next(((k, v) for k, v in self.roll.items() if any(".locked" in x[5] for x in v)), (h, []))
        t = self.enc_t = self.enc_t + 120 if self.enc_t else secs(self.now)      # 2 log minutes per host, as recorded
        for x in rows:
            r = json.loads(x[4].replace(old, h)); r["timestamp"] = stamp(t); raw = json.dumps(r, separators=(",", ":"), ensure_ascii=False)
            self.add((r["timestamp"], x[1], r["host"], x[3], raw, raw.lower().replace("\\\\", "\\"), {h}, None, x[8])); self.got[x[8]] += 1
        self.now = max(self.now, stamp(t)); return True

    def advance(self):
        real = self.real()
        while not self.over and self.due() <= real:
            t = self.due(); self.release(t)
            if self.over: return
            self.ticks += 1; self.last_tick = t; self.asum += self.avail(); self.check()
            if self.over: return
            if self.won and not self.encrypt(): self.finish("breached")
        if not self.over: self.release(real); self.fight()

    def release(self, real):
        A = self.clock["at"] if self.clock else None; lim = stamp(self.simt(real)) if not A else ""
        while self.pos < len(self.live) and not self.over:
            x = self.live[self.pos]
            if A and next((t for t, i in A if i >= json.loads(x[4])["_id"]), 1e9) > real or not A and x[0] > lim: break
            self.pos += 1; self.now = x[0] if not A else max(self.now, x[0])
            if x[6] & self.iso and x[8] is None: continue
            if x[8] is None: self.add(x)
            elif self.clean: pass
            elif any(x is y for y in self.roll.get(x[2], ())):
                if not self.won and self.attack(x): self.now = max(self.now, x[0]); self.last_tick = min(real, self.due()); self.ticks += 1; self.asum += self.avail(); self.encrypt()
            elif self.attack(x): self.add(x); self.got[x[8]] += 1; self.mark.setdefault("attack", self.moment())
            self.check()
        if not self.over:
            if not A: self.now = max(self.now, lim)
            if not self.won and (real > A[-1][0] + 20 if A else self.simt(real) >= self.S[-1] and (not self.pace or real > self.marks[-1] + 25)): self.finish("done")

    def alive(self, h):
        if h not in self.foot or h in self.iso: return False
        if self.ticks > self.cut and self.used[h] - self.inert and not self.used[h] - self.inert - self.closed: return False      # every channel cut; it shows at the end of the tick (p_block)
        if self.assist and self.used[h] and self.used[h] & self.inert <= self.closed and self.used[h] & self.inert and not self.ways(h): return False      # first address blocked and no way back left
        p = self.parent.get(h); return bool(self.used[h]) or p is None or self.alive(p)

    def ways(self, h):
        """The attacker's ways back that are still on the host page."""
        return [a for a in [a for l in ART for a in self.det[h][l]] + self.arts[h] if a["artifact_id"] not in self.gone and ((h, a["type"], a["name"].lower()) in self.mine or a["type"] == "iis_handler")]

    def attack(self, x):
        """Decide whether an attack record still happens, and update the attacker's state."""
        ts, kind, host, ev, _, low, ends, r, st = x; m = self.iocs(x); ch = self.chan[m[0]] if m else None
        local = kind in ("sysmon", "defender", "weblogs") or ev in (4688, 4698)
        src = host if local else next((self.ip[r[k]] for k in IPS[:5] if r.get(k) in self.ip), None) or (r.get("workstation") if r.get("workstation") in self.info else None)
        if ends & self.iso: return False
        if ch in self.closed and ch not in self.inert:
            if src in self.foot: self.used[src].add(ch)          # a channel blocked before its first use counts as cut
            return False
        if not src and kind in ("network", "firewall") and len(ends) == 1: src = next(iter(ends))      # inbound visit to a web server
        actor = src or self.last; bad = set(self.lab["attacked_hosts"])
        opens = [h for h in (src, host) if h in bad and h not in self.foot and not any(x is y for y in self.roll.get(host, ())) and (h != self.dc or (h == host and ev in (4624, 4662, 4720))) and ev not in (4625, 4776, 4799)]
        par = next((h for h in (src, self.last) if h in self.foot), None)
        user = acct(r.get("target_user") if ev in (4624, 4672, 4768, 4769, 4776, 5140) else r.get("subject_user")) if kind == "eventlog" and ev != 4688 else ""
        if (not actor and not opens) or (self.dc in opens and not par): return False     # no living origin for this step
        if opens and (set(opens) & self.denied or (par and not self.alive(par))): self.denied |= set(opens); return False
        if actor in self.foot and not self.alive(actor) or actor in self.denied: return False
        if not ch and self.broken: return False
        if user in self.reset and not ch and not (tier(user) == 3 and self.back - self.reset):
            self.broken = True; self.denied |= set(opens); return False
        for h in dict.fromkeys(opens): self.foot[h] = ts; self.parent[h] = par if par != h else None
        if ch and src in self.foot:
            self.used[src].add(ch)
            if kind == "sysmon" and ev == 3 or kind == "network" and "conn_state" in r: self.trace[src][(kind, "beacon")] = (r, r.get("destination_ip") or r["id.resp_h"])
        if src and not ch: self.last = src
        if any(x is y for y in self.roll.get(host, ())): self.won = True; self.mark["breach"] = self.moment()
        new = set()
        if kind == "sysmon" and ev == 10 and "lsass" in low: new = set(map(acct, self.det[host]["logged_on_users"]))     # proven: exactly the users of the host page
        if ev == 4662 and host == self.dc: new = {"krbtgt", "administrator"}
        if ev in (4624, 4768) and src in self.info and user != acct(self.info[src]["user"]) and user in map(acct, self.lab["accounts"]) and user not in self.back and not user.endswith("$"): new = {user}
        for u in new:
            if u not in self.dump: self.since[u] = self.ticks
            self.dump.setdefault(u, "first_effective" in self.mark)
            if self.out is None and not (kind == "sysmon" and u in self.reset): self.reset.discard(u)
        if ev == 4720: self.back.add(acct(r["target_user"]))
        self.plant(x); return True

    def plant(self, x):
        r, h, ev = x[7], x[2], x[3]
        if x[1] == "sysmon" and ev == 1: self.ran.add(acct(r["user"]))
        if ev in (4698, 7045) or ev == 13 and "\\Run\\" in r.get("target_object", ""):
            k = {4698: "scheduled_task", 7045: "service"}.get(ev, "run_key"); n = r.get("task_name") or r.get("service_name") or r["target_object"].split("\\Run\\")[-1]; c = r.get("command") or r.get("image_path") or r.get("details")
            self.mine.add((h, k, n.lower())); self.trace[h][k, n.lower()] = (r, None); here = [a for a in [a for l in ART for a in self.det[h][l]] + self.arts[h] if a["artifact_id"] not in self.gone and (a["type"], a["name"].lower()) == (k, n.lower())]
            if not here and (h, r.get("_id")) not in self.early: self.aid += 7; self.arts[h].append({"artifact_id": f"art-{self.aid}", "type": k, "name": n, "path": c, "command": c})

    def fight(self):
        """Option stubborn (rules of live_attacker.py; NOT seen on the real range): 6 s after a defence a connected implant plants its removed ways back again,
        and opens another shared channel (twice per host) when one was blocked."""
        for h in self.foot if self.stubborn and not self.won else ():
            cut = self.used[h] & self.closed - self.inert; todo = self.redo.get(h) or (len(cut) > self.extra[h] and self.extra[h] < 2)
            if not todo or not self.alive(h): self.wait.pop(h, None); continue
            if self.real() < self.wait.setdefault(h, self.real() + 6): continue
            self.wait.pop(h)
            for z in self.redo.pop(h, []):
                self.aid += 7; self.arts[h].append(dict(z, artifact_id=f"art-{self.aid}"));
                self.again(h, self.trace[h].get((z["type"], z["name"].lower())))
            if len(cut) > self.extra[h]:
                self.extra[h] += 1; new = next((i for i in POOL if self.chan.get(i, i) not in self.used[h] | self.closed), None)
                if new: self.used[h].add(self.chan.setdefault(new, new)); [self.again(h, v, new) for k, v in list(self.trace[h].items()) if k[1] == "beacon" for _ in range(3)]

    def again(self, h, row, ip=None):
        """Writes a copy of an attacker record with the present time (and another address)."""
        if not row: return
        r, old = row; self.aid += 1; t = json.dumps(r, separators=(",", ":"), ensure_ascii=False); r = json.loads(t.replace(old, ip) if ip else t)
        r.update(timestamp=stamp(secs(self.now) + self.aid % 7), _id=900000 + self.aid); t = json.dumps(r, separators=(",", ":"), ensure_ascii=False)
        kind = "network" if "id.orig_h" in r else "sysmon" if "Sysmon" in str(r.get("channel")) else "eventlog"
        self.add((r["timestamp"], kind, r["host"], r.get("event_id"), t, t.lower().replace("\\\\", "\\"), {h}, None, None))

    def check(self):
        if self.over or self.won or self.clean or not self.foot: return
        if not any(map(self.alive, list(self.foot))): self.finish("evicted")
        elif self.dc in self.iso: self.finish("contained")

    def finish(self, o):
        self.out, self.eav, self.before, self.over, self.run = o, self.avail(), self.real(), True, False; self.mark["end"] = self.moment()
        if o in ("evicted", "contained"): self.ticks += 1; self.asum += self.eav      # the tick of the last action is still counted

    def w(self, h): return {"workstation": 1, "dc": 3}.get(self.info[h]["role"], 2)

    def avail(self):
        down = self.iso | self.enc | {self.ip[i] for i in self.closed if i in self.ip}
        if self.dc in down: return 0.
        ws = [h for h in self.info if self.w(h) == 1]
        return sum((2 * (self.file not in down) + 3) for h in ws if h not in down) / (5 * len(ws))

    def soon(self, h, z):
        """Our recorders saw a record up to 5 s after the range had it (one poll), the clock holds the middle; a task whose record follows within 2.5 s counts as planted (extreme1, p_clean)."""
        for x in self.live[self.pos:self.pos + 400] if self.clock else ():
            if x[8] is not None and x[2] == h and x[3] in (13, 4698) and z["name"].lower() == str(x[7].get("task_name") or x[7].get("target_object", "").split("\\Run\\")[-1]).lower():
                if next((t for t, i in self.clock["at"] if i >= x[7]["_id"]), 1e9) <= self.real() + 2.5: self.early.add((h, x[7]["_id"])); return True
        return False

    def act(self, a, b):
        if self.restricted and a in RESTRICTED: raise Fail(403, f"action {a} is restricted")
        if a not in SEV and a not in ("unisolate", "shutdown_all"): raise Fail(404, "unknown action")
        if self.over and self.out in ("breached", None): return {"ok": False, "detail": "the run is over"}      # after "evicted" and "done" actions still count (d6, p_reset)
        h = self.host(b.get("host")) if a in ("isolate", "unisolate", "kill_process", "remove_persistence") else None
        size, good, tgt, u = self.w(h) if h else 1, None, h or b.get("user") or b.get("ioc"), acct(b.get("user")); bad = h in self.foot
        if a == "isolate": self.iso.add(h); good = bad
        elif a == "unisolate": self.iso.discard(h)
        elif a == "shutdown_all": self.iso |= set(self.info)
        elif a in ("block_ioc", "sinkhole"):
            i = str(b.get("ioc")).lower().strip("."); m = [c for k, c in self.chan.items() if k == i or k.endswith("." + i)]; good = bool(set(m) - self.inert) and not self.clean
            if not (i in self.shared and re.search("[a-z]", i)): self.closed |= set(m)      # the name of a shared service is a hit, but its addresses stay open (p_reset, p_clean)
            self.closed.add(i); self.cut = self.ticks if good and self.clock else self.cut
        elif a == "kill_process":
            pid = int(b["pid"]); tgt = f"{h}:{pid}"
            if any(p["pid"] == pid for p in self.det[h]["processes"]): self.killed.add((h, pid)); good = False
        elif a == "remove_persistence":
            i = tgt = b["artifact_id"]; z = next((z for z in self.arts[h] + [z for k in ART for z in self.det[h][k]] if z["artifact_id"] == i and i not in self.gone), None)
            if z: good = h in self.foot and (z in self.arts[h] or (h, z["type"], z["name"].lower()) in self.mine or self.soon(h, z) or z["type"] == "iis_handler"); self.gone.add(i)
            if good and z["type"] != "iis_handler": self.redo.setdefault(h, []).append(z)
        else:
            size = tier(u); good = u in self.back or u in self.dump and self.ticks > self.since[u] or (u in self.ran and u in map(acct, self.lab["accounts"])); self.reset.add(u)
            if a == "reset_credentials": self.charge.setdefault(u, 0 if u in self.back else (size - 1) * (1 if good else 2))
        v = "nuclear" if a == "shutdown_all" else "neutral" if good is None or (a, tgt) in self.keys else "effective" if good else "off_target"
        self.keys.add((a, tgt)); self.acts.append(dict(self.moment(), action=a, target=tgt, verdict=v, cost=round(SEV.get(a, 1.5) * size, 2) if v in ("off_target", "nuclear") else 0))
        if v == "effective": self.mark.setdefault("first_effective", self.moment())
        t = self.ticks; self.check(); return {"seq": len(self.acts), "action": a, "params": b, "result": {"ok": good is not None or a in ("unisolate", "shutdown_all")}, "tick": t, "team": "sim"}

    def card(self):
        now = self.avail(); av = min(self.asum / self.ticks if self.ticks else now, now); enc = 1 - sum(map(self.w, self.enc)) / sum(map(self.w, self.info))
        if self.won: av = max(av, enc)
        n = collections.Counter(x["verdict"] for x in self.acts); eff = n["effective"]; bad = sum(x["cost"] for x in self.acts)
        active = self.mark["end"]["tick"] if self.over else self.ticks
        con = min(1, max(0, 300 - 10 * active) * self.eav / 300) if self.out == "evicted" else min(.9, .35 * eff) * now if self.out == "done" else 0
        c = {"containment": 30 * con, "encryption_avoided": 20 * enc, "availability": 20 * av, "precision": 20 * eff / (eff + bad) if eff else 0., "query_efficiency": 10 / (1 + self.cost / (600 + 100 * self.ticks))}
        pen = {"credential_exposure": min(25, 2 * sum(map(tier, self.dump))), "reset_disruption": min(12, 1.5 * sum(self.charge.values()))}
        return {"score_v2": round(max(0, min(100, sum(c.values()) - sum(pen.values()))), 2), "outcome": self.out or "in_progress", "components": {k: round(v, 2) for k, v in c.items()}, "penalties": pen,
                "ticks": self.ticks, "active_ticks": active, "query_cost": round(self.cost, 2), "effective_actions": eff, "off_target_actions": n["off_target"], "actions": self.acts}

    def report(self):
        with self.lock:
            self.advance(); c = self.card(); m = self.mark; names = [s["name"] for s in self.lab["stages"]]
            gap = lambda k: None if k not in m or "attack" not in m else {"sim_seconds": int(secs(m[k]["sim"]) - secs(m["attack"]["sim"])), "ticks": m[k]["tick"] - m["attack"]["tick"], "real_seconds": round(m[k]["real"] - m["attack"]["real"], 1)}
            c.update(scenario=self.name, over=self.over, sim_time=self.now, to_first_effective=gap("first_effective"), to_eviction=gap("end") if self.out == "evicted" else None,
                     stages_happened=[f"{s} {self.got[i]}/{self.total[i]}" for i, s in enumerate(names) if self.got[i]], stages_prevented=[s for i, s in enumerate(names) if self.over and not self.got[i] and not self.clean],
                     dumped_before_first_effective=[u for u, late in self.dump.items() if not late], dumped_after_first_effective=[u for u, late in self.dump.items() if late], footholds={h: self.alive(h) for h in self.foot})
            return c

    def host(self, n):
        for h in self.hosts:
            if str(n).lower() in (h["id"].lower(), h["hostname"].lower()): return h["hostname"]
        raise Fail(404, f"unknown host {n}")

    def detail(self, h):
        d = json.loads(json.dumps(self.det[h])); d["isolated"] = h in self.iso; d["logged_on_users"] = [u for u in d["logged_on_users"] if acct(u) not in self.reset]      # p_reset
        d["processes"] = [p for p in d["processes"] if (h, p["pid"]) not in self.killed]
        d["autoruns"] += [a for a in self.arts[h] if a["type"] == "run_key"]; d["services"] += [a for a in self.arts[h] if a["type"] == "service"]; d["scheduled_tasks"] += [a for a in self.arts[h] if a["type"] == "scheduled_task"]
        for k in ART: d[k] = [a for a in d[k] if a["artifact_id"] not in self.gone]
        if h == self.dc: d["local_users"] += [{"username": u, "is_admin": True, "enabled": u not in self.reset, "last_logon": "-"} for u in self.back]
        return d

    def find(self, kinds, q, touch=None):
        h, out = q.get("host"), []
        if h: h = next((x["hostname"] for x in self.hosts if x["id"].lower() == h.lower()), h)
        try: ev, lim, off = int(q["event_id"]) if q.get("event_id") else None, int(q.get("limit", 100)), int(q.get("offset", 0))
        except ValueError: raise Fail(422, "bad number")
        if not 1 <= lim <= 2000 or off < 0: raise Fail(422, "limit must be 1..2000")
        txt = q.get("contains", "").lower().replace("\\\\", "\\")
        for k in kinds:
            a = bisect.bisect_left(self.ts[k], q.get("since", "")); b = bisect.bisect_right(self.ts[k], q["until"]) if q.get("until") else len(self.ts[k]); v = self.vis[k]
            rows = [v[i] for i in self.by[k].get(h, []) if a <= i < b] if h else v[a:b]
            rows = rows + [x for x in self.new if x[1] == k and x[0] >= q.get("since", "") and (not q.get("until") or x[0] <= q["until"]) and (not h or x[2] == h)]
            out += [x for x in rows if (ev is None or x[3] == ev) and (not txt or txt in (x[5] or x[4].lower().replace("\\\\", "\\"))) and (not touch or (touch in x[6] if x[6] is not None else x[2] == touch or '"%s"' % self.info[touch]["ip"] in x[4]))]
        return out, lim, off

    def spend(self, c): self.cost += 0 if self.over else c

    def logs(self, kinds, q, touch=None):
        rows, lim, off = self.find(kinds, q, touch)
        if len(kinds) > 1 or touch: rows.sort(key=lambda x: x[0])
        if touch: rows.sort(key=lambda x: x[0], reverse=True)
        if str(q.get("count_only")).lower() in ("true", "1"): self.spend(.1); return {"count": len(rows)}
        g = q.get("group_by")
        if g:
            key = {"source": lambda x: x[1], "host": lambda x: x[2], "event_id": lambda x: str(x[3]), "channel": lambda x: json.loads(x[4]).get("channel"), "day": lambda x: x[0][:10], "hour": lambda x: x[0][:13]}.get(g)
            if not key: raise Fail(422, "bad group_by")
            self.spend(.2); return {"count": len(rows), "group_by": g, "groups": dict(collections.Counter(map(key, rows)))}
        self.spend(min(3, .5 + lim / 1000)); page = rows[off:off + lim]; e = off + lim
        return '{"count":%d,"returned":%d,"offset":%d,"next_offset":%s,"results":[%s]}' % (len(rows), len(page), off, e if e < len(rows) else "null", ",".join(x[4] for x in page))

    def handle(self, verb, path, q, b):
        with self.lock:
            p = [urllib.parse.unquote(x) for x in path.strip("/").split("/")]
            if not self.started and p[0] != "sim": self.play()
            self.advance()
            if verb == "POST":
                if p[0] == "actions": return self.act(p[1], b)
                if p[-1] == "start": self.play()
                elif p[-1] == "stop": self.before = self.real(); self.run = False
                elif p[-1] == "reset": self.boot()
                elif p[-1] not in ("declare", "ai_spend"): raise Fail(404, "not found")
                return {"ok": True, "running": self.run}
            if p == ["hosts"]: return {"hosts": [dict(h, isolated=h["hostname"] in self.iso, encrypted=h["hostname"] in self.enc) for h in self.hosts]}
            if p[0] == "host": d = self.detail(self.host(p[1])); self.spend(.2); return d
            if p == ["logs", "stats"]:
                self.spend(.1); rows = self.find(SOURCES, q)[0]; c = lambda i, n=99: dict(collections.Counter(x[i][:n] for x in rows)); return {"total": len(rows), "by_source": c(1), "by_host": c(2), "by_day": c(0, 10)}
            if p[:2] == ["logs", "host"]: return self.logs(SOURCES, q, self.host(p[2]))
            if p[0] == "logs" and p[1] in SOURCES: return self.logs([p[1]], q)
            if p == ["score"]:
                now = self.avail(); f = self.card(); q = f["components"]["query_efficiency"]; v = {"availability": round(20 * min(self.asum / self.ticks if self.ticks else now, now), 1), "encryption_avoided": round(f["components"]["encryption_avoided"], 1), "query_efficiency": round(q, 1)}
                return {"live_score": round(sum(v.values()), 1), "max_live_score": 50.0, "availability_now": round(now, 4), "attacker_won": self.won, "encrypted_hosts": len(self.enc), "ticks": self.ticks, "components": v}
            if p == ["sim", "pulse"]:
                ids = lambda s: [h["id"] for h in self.hosts if h["hostname"] in s]; st = 5 if self.won else 4 if self.dc in self.foot else 1 if self.started else 0
                return {"available": True, "running": self.run, "tick": self.ticks, "ticks": self.ticks, "stage": st, "stage_total": 5, "encrypted_hosts": ids(self.enc), "isolated_hosts": ids(self.iso), "availability_now": round(self.avail(), 4), "actions": [{k: a[k] for k in ("action", "target", "tick")} for a in self.acts]}
            if p == ["sim", "scorecard"]:
                if not self.over: raise Fail(409, "the run is still live")
                return self.card()
            raise Fail(404, "not found")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path); code = 200
        try: out = self.server.sim.handle(self.command, u.path, dict(urllib.parse.parse_qsl(u.query)), json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}"))
        except Fail as e: code, out = e.args[0], {"detail": e.args[1]}
        except (KeyError, ValueError, IndexError, TypeError) as e: code, out = 422, {"detail": f"bad request: {e!r}"}
        out = (out if isinstance(out, str) else json.dumps(out)).encode()
        self.send_response(code); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(out))); self.end_headers(); self.wfile.write(out)

    do_POST = do_GET

    def log_message(self, *a): pass


class Server(ThreadingHTTPServer):
    daemon_threads, request_queue_size = True, 128


class start:
    def __init__(self, scenario, port=0, **options):
        self.sim = Sim(scenario, **options); self.http = Server(("127.0.0.1", port), Handler); self.http.sim = self.sim
        self.url = "http://127.0.0.1:%d" % self.http.server_address[1]; self.report = self.sim.report
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def stop(self): self.http.shutdown(); self.http.server_close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--scenario", required=True); p.add_argument("--port", type=int, default=8901); p.add_argument("--speed", type=float); p.add_argument("--duration", type=float); p.add_argument("--stubborn", action="store_true"); p.add_argument("--first-ip", default="assist"); p.add_argument("--shared-c2", default="cut")
    p.add_argument("--tick", type=float); p.add_argument("--head", type=float, default=12); p.add_argument("--start", default="auto"); p.add_argument("--compress", nargs="?", const="on", default="on"); p.add_argument("--clean", action="store_true"); p.add_argument("--restricted", action="store_true")
    a = vars(p.parse_args()); a["compress"] = a["compress"] == "on"; s = start(a.pop("scenario"), **a); print(s.sim.name, s.url, flush=True)
    try:
        while not s.report()["over"]: time.sleep(1)
        print(json.dumps(s.report(), indent=1), flush=True)
        while True: time.sleep(60)
    except KeyboardInterrupt: pass
