#!/usr/bin/env python3
"""Local stand-in for the contest range (127.0.0.1 only): replays an attack_data scenario and scores the defender.
    python3 range_sim.py --scenario 07 --port 8901 [--duration 150 | --speed N] [--compress on|off] [--tick 5] [--start auto|HH:MM] [--clean] [--restricted]
    from range_sim import start; s = start("07", duration=60); s.url; s.report(); s.stop()
Rules: indicators in one record are one C2 channel, blocking either closes it. A foothold (attacked host, from its first record) is dead if
isolated, or all its channels are closed, or its labelled processes are killed and its task/service removed, or (no own channel) its parent
is dead. Records of dead footholds, closed channels and isolated hosts do not appear. A logon by a reset/disabled account breaks the chain:
only C2 goes on. T1486 stage = breached, then 3 hosts encrypted per tick. Clock starts at the first request; ticks are real seconds.
Assumed: Administrator/krbtgt domain admin, svc_* local admin, others user; group_by shape {"count","groups"}; since/until inclusive.
"""
import argparse, bisect, collections, datetime as dt, json, pathlib, re, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
SOURCES = ("eventlog", "sysmon", "defender", "dnsserver", "network", "firewall", "weblogs", "linux")
SEV = {"block_ioc": .2, "sinkhole": .2, "remove_persistence": .25, "kill_process": .4, "reset_credentials": .5, "disable_account": .5, "isolate": .8}
RESTRICTED = {"isolate", "unisolate", "shutdown_all", "kill_process", "disable_account"}
IPS = ("ip_address", "client_ip", "id.orig_h", "src_ip", "source_ip", "id.resp_h", "dst_ip", "destination_ip")
ART = ("autoruns", "services", "scheduled_tasks")
acct = lambda n: str(n or "").rsplit("\\", 1)[-1].lower()
tier = lambda u: 3 if acct(u) in ("administrator", "krbtgt") else 2 if acct(u).startswith("svc_") else 1
secs = lambda s: dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
stamp = lambda x: dt.datetime.fromtimestamp(x, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Fail(Exception):
    pass


class Sim:
    def __init__(self, scenario, speed=None, duration=150, compress=True, tick=5, start="auto", clean=False, restricted=False):
        d = next(p for f in ("attack_data", "attack_holdout") if (HERE / f).is_dir() for p in sorted((HERE / f).iterdir()) if str(p.relative_to(HERE)).startswith(scenario) or p.name.startswith(scenario))
        self.name, self.tick, self.clean, self.restricted, self.lock = d.name, float(tick), clean, restricted, threading.RLock()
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
            for f in sorted((d / k).glob("*.json")):
                for r in json.loads(f.read_bytes())["results"]:
                    raw = json.dumps(r, separators=(",", ":"), ensure_ascii=False)
                    ends = {self.ip[r[x]] for x in IPS if r.get(x) in self.ip} | ({r["host"]} & set(self.info))
                    x = (r["timestamp"], k, r["host"], r.get("event_id"), raw, raw.lower().replace("\\\\", "\\"), ends, r if r["_id"] in stage else None, stage.get(r["_id"]))
                    (self.old if x[0][:10] < day else self.live).append(x)
        self.old.sort(key=lambda r: r[0]); self.live.sort(key=lambda r: r[0])
        self.obj = next((i for i, s in enumerate(self.lab["stages"]) if "T1486" in s["technique"]), -1)
        self.chan = {i.lower(): i.lower() for i in self.lab["indicators"]}
        atk = [x for x in self.live if x[7]]
        for x in atk:
            m = self.iocs(x)
            for i in m[1:]:
                a, b = self.chan[m[0]], self.chan[i]; self.chan = {k: a if v == b else v for k, v in self.chan.items()}
        self.end = len(self.lab["stages"])
        self.total = collections.Counter(x[8] for x in atk)
        snap = sorted(p for p in (HERE / "data").glob("*Z") if (p / "host_details").is_dir())[-1]
        old = {h["id"]: h for h in json.loads((snap / "hosts.json").read_text())}
        swap = {old[h["id"]][k]: h[k] for h in self.hosts for k in ("hostname", "ip", "user") if k != "user" or h["role"] == "workstation"}
        pat = re.compile(r"(?<!\w)(?:" + "|".join(sorted(map(re.escape, swap), key=len, reverse=True)) + r")(?!\w)")
        self.det = {h["hostname"]: json.loads(pat.sub(lambda m: swap[m.group()], (snap / "host_details" / (h["id"] + ".json")).read_text())) for h in self.hosts}
        t0, t1 = secs(atk[0][0]), secs(atk[-1][0])
        t0b = t0 - 300 if start == "auto" else secs(day + "T" + start + ":00Z")
        self.S = [t0b] + sorted(t for t in {secs(x[0]) for x in atk if not self.iocs(x)} | {t0, t1} if t > t0b)
        self.P = [0.]
        for a, b in zip(self.S, self.S[1:]):
            g = b - a; self.P.append(self.P[-1] + (60 * (g / 60) ** .5 if compress and g > 60 else g))
        self.speed = float(speed or self.P[-1] / float(duration)); self.boot()

    def iocs(self, x):
        return [i for i in self.chan if re.search(r"(?<!\d)" + re.escape(i) + r"(?!\d)", x[5])]

    def boot(self):
        self.vis = {k: [] for k in SOURCES}; self.ts = {k: [] for k in SOURCES}; self.by = {k: collections.defaultdict(list) for k in SOURCES}
        self.pos = self.ticks = 0; self.cost = self.asum = self.before = 0.; self.run = self.started = self.over = self.broken = self.won = False
        self.iso, self.enc, self.closed, self.killed, self.gone, self.reset, self.back, self.ran, self.denied, self.hit, self.keys = (set() for _ in range(11))
        self.foot, self.parent, self.last, self.used, self.procs, self.arts = {}, {}, None, *(collections.defaultdict(x) for x in (set, list, list))
        self.dump, self.charge, self.acts, self.mark, self.got, self.out = {}, {}, [], {}, collections.Counter(), None
        self.first = None; self.aid = 9100; self.now = stamp(self.S[0])
        for x in self.old: self.add(x)

    def add(self, x):
        k = x[1]; self.by[k][x[2]].append(len(self.vis[k])); self.vis[k].append(x); self.ts[k].append(x[0])

    def real(self): return self.before + (time.monotonic() - self.t0 if self.run else 0)
    def moment(self): return {"sim": self.now, "tick": self.ticks, "real": round(self.real(), 1)}

    def play(self):
        if not self.run and not self.over: self.run = self.started = True; self.t0 = time.monotonic()

    def simt(self, real):
        p = real * self.speed; i = bisect.bisect_right(self.P, p)
        return self.S[-1] if i >= len(self.P) else self.S[i-1] + (self.S[i] - self.S[i-1]) * (p - self.P[i-1]) / (self.P[i] - self.P[i-1])

    def advance(self):
        real = self.real()
        while not self.over and (self.ticks + 1) * self.tick <= real:
            self.release(self.simt((self.ticks + 1) * self.tick))
            if self.over: return
            self.ticks += 1
            if self.won:
                left = [h for h in sorted(self.info, key=lambda h: self.w(h)) if h not in self.enc | self.iso]
                self.enc.update(left[:3])
                if len(left) <= 3: self.finish("breached")
            self.asum += self.avail()
        if not self.over: self.release(self.simt(real))

    def release(self, t):
        lim = stamp(t)
        while self.pos < len(self.live) and self.live[self.pos][0] <= lim and not self.over:
            x = self.live[self.pos]; self.pos += 1; self.now = x[0]
            if x[6] & self.iso and x[8] is None: continue
            if x[8] is None: self.add(x)
            elif not self.clean and self.attack(x): self.add(x); self.got[x[8]] += 1; self.mark.setdefault("attack", self.moment())
            self.check()
        if not self.over:
            self.now = max(self.now, lim)
            if t >= self.S[-1] and not self.won: self.finish("done")

    def alive(self, h):
        if h not in self.foot or h in self.iso: return False
        need = [(h, p["pid"]) for p in self.procs[h] if p["name"] not in ("cmd.exe", "curl.exe")] or [(h, p["pid"]) for p in self.procs[h]]
        need += [a["artifact_id"] for a in self.arts[h]]
        if need and all(n in self.killed or n in self.gone for n in need): return False
        if self.used[h]: return bool(self.used[h] - self.closed)
        p = self.parent.get(h); return p is None or self.alive(p)

    def attack(self, x):
        """Decide whether an attack record still happens, and update the attacker's state."""
        ts, kind, host, ev, _, low, ends, r, st = x; m = self.iocs(x); ch = self.chan[m[0]] if m else None
        local = kind in ("sysmon", "defender", "weblogs") or ev in (4688, 4698)
        src = host if local else next((self.ip[r[k]] for k in IPS[:5] if r.get(k) in self.ip), None) or (r.get("workstation") if r.get("workstation") in self.info else None)
        if st == self.obj and self.won:
            if ends & self.iso: return False
            self.hit |= ends; self.plant(x); return True
        if ends & self.iso: return False
        if ch in self.closed:
            if src in self.foot: self.used[src].add(ch)          # a channel blocked before its first use counts as cut
            return False
        actor = src or self.last; bad = set(self.lab["attacked_hosts"])
        opens = [h for h in (src, host) if h in bad and h not in self.foot and st != self.obj and (h != self.dc or (h == host and ev in (4624, 4662, 4720))) and ev not in (4625, 4776, 4799)]
        par = next((h for h in (src, self.last) if h in self.foot), None)
        user = acct(r.get("target_user") if ev in (4624, 4672, 4768, 4769, 4776, 5140) else r.get("subject_user")) if kind == "eventlog" and ev != 4688 else ""
        if (not actor and not opens) or (self.dc in opens and not par): return False     # no living origin for this step
        if opens and (set(opens) & self.denied or (par and not self.alive(par))): self.denied |= set(opens); return False
        if actor in self.foot and not self.alive(actor) or actor in self.denied: return False
        if not ch and self.broken: return False
        if user in self.reset and not ch and not (tier(user) == 3 and self.back - self.reset):
            self.broken = True; self.denied |= set(opens); return False
        for h in dict.fromkeys(opens): self.foot[h] = ts; self.parent[h] = par if par != h else None
        if ch and src in self.foot: self.used[src].add(ch)
        if src and not ch: self.last = src
        if st == self.obj: self.won = True; self.mark["breach"] = self.moment()
        new = set()
        if kind == "sysmon" and ev == 10: new = {acct(self.info[host]["user"]), "administrator"}
        if ev == 4662: new = {"krbtgt", "administrator"}
        if ev in (4624, 4768) and src in self.info and user != acct(self.info[src]["user"]) and user in map(acct, self.lab["accounts"]) and user not in self.back and not user.endswith("$"): new = {user}
        for u in new: self.dump.setdefault(u, "first_effective" in self.mark); self.reset.discard(u)
        if ev == 4720: self.back.add(acct(r["target_user"]))
        self.plant(x); return True

    def plant(self, x):
        r, h, ev = x[7], x[2], x[3]
        if x[1] == "sysmon" and ev == 1:
            self.procs[h].append({"pid": r["process_id"], "name": r["image"].rsplit("\\", 1)[-1], "path": r["image"], "user": r["user"], "command_line": r["command_line"]}); self.ran.add(acct(r["user"]))
        if ev in (4698, 7045):
            self.aid += 7; c = r.get("command") or r.get("image_path")
            self.arts[h].append({"artifact_id": f"art-{self.aid}", "type": "scheduled_task" if ev == 4698 else "service", "name": r.get("task_name") or r.get("service_name"), "command": c, "path": c})

    def check(self):
        if self.over or self.won or self.clean or not self.foot: return
        if not any(map(self.alive, list(self.foot))): self.finish("evicted")
        elif self.dc in self.iso: self.finish("contained")

    def finish(self, o):
        self.out, self.eav, self.before, self.over = o, self.avail(), self.real(), True; self.run = False; self.mark["end"] = self.moment()

    def w(self, h): return {"workstation": 1, "dc": 3}.get(self.info[h]["role"], 2)

    def avail(self):
        down = self.iso | self.enc | {self.ip[i] for i in self.closed if i in self.ip}
        if self.dc in down: return 0.
        ws = [h for h in self.info if self.w(h) == 1]
        return sum((2 * (self.file not in down) + 3) for h in ws if h not in down) / (5 * len(ws))

    def act(self, a, b):
        if self.restricted and a in RESTRICTED: raise Fail(403, f"action {a} is restricted")
        if a not in SEV and a not in ("unisolate", "shutdown_all"): raise Fail(404, "unknown action")
        if self.over: return {"ok": False, "detail": "the run is over"}
        h = self.host(b.get("host")) if a in ("isolate", "unisolate", "kill_process", "remove_persistence") else None
        size, good, tgt, u = self.w(h) if h else 1, None, h or b.get("user") or b.get("ioc"), acct(b.get("user")); bad = h in self.foot or h in self.hit
        if a == "isolate": self.iso.add(h); good = bad
        elif a == "unisolate": self.iso.discard(h)
        elif a == "shutdown_all": self.iso |= set(self.info)
        elif a in ("block_ioc", "sinkhole"):
            i = str(b.get("ioc")).lower().strip("."); m = [c for k, c in self.chan.items() if k == i or k.endswith("." + i)]; good = bool(m) and not self.clean; self.closed |= set(m) | {i}
        elif a == "kill_process":
            pid = int(b["pid"]); tgt = f"{h}:{pid}"
            if any(p["pid"] == pid for p in self.procs[h] + self.det[h]["processes"]): self.killed.add((h, pid)); good = bad
        elif a == "remove_persistence":
            i = tgt = b["artifact_id"]; mine = any(x["artifact_id"] == i for x in self.arts[h])
            if mine or any(x["artifact_id"] == i for k in ART for x in self.det[h][k]): self.gone.add(i); good = mine
        else:
            size = tier(u); good = u in self.back or u in self.dump or (u in self.ran and u in map(acct, self.lab["accounts"])); self.reset.add(u)
            if a == "reset_credentials": self.charge.setdefault(u, 0 if u in self.back else (size - 1) * (1 if good else 2))
        v = "nuclear" if a == "shutdown_all" else "neutral" if good is None or (a, tgt) in self.keys else "effective" if good else "off_target"
        self.keys.add((a, tgt)); self.acts.append(dict(self.moment(), action=a, target=tgt, verdict=v, cost=round(SEV.get(a, 1.5) * size, 2) if v in ("off_target", "nuclear") else 0))
        if v == "effective": self.mark.setdefault("first_effective", self.moment())
        self.check(); return {"ok": good is not None or a in ("unisolate", "shutdown_all"), "action": a}

    def card(self):
        now = self.avail(); av = min(self.asum / self.ticks if self.ticks else now, now); enc = 1 - sum(map(self.w, self.enc)) / sum(map(self.w, self.info))
        if self.won: av = max(av, enc)
        n = collections.Counter(x["verdict"] for x in self.acts); eff = n["effective"]; bad = sum(x["cost"] for x in self.acts)
        active = self.ticks - self.mark["attack"]["tick"] if "attack" in self.mark else 0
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
        d = json.loads(json.dumps(self.det[h])); d["isolated"] = h in self.iso
        d["processes"] = [p for p in d["processes"] + self.procs[h] if (h, p["pid"]) not in self.killed]
        d["services"] += [a for a in self.arts[h] if a["type"] == "service"]; d["scheduled_tasks"] += [a for a in self.arts[h] if a["type"] != "service"]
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
            out += [x for x in rows if (ev is None or x[3] == ev) and (not txt or txt in x[5]) and (not touch or touch in x[6])]
        return out, lim, off

    def spend(self, c): self.cost += 0 if self.over else c

    def logs(self, kinds, q, touch=None):
        rows, lim, off = self.find(kinds, q, touch)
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
                c = self.card()["components"]; v = {k: c[k] for k in ("availability", "encryption_avoided", "query_efficiency")}
                return dict(v, live_score=round(sum(v.values()), 2), max_live_score=50, availability_now=round(self.avail(), 4), ticks=self.ticks, attacker_won=self.won)
            if p == ["sim", "pulse"]: return {"running": self.run, "ticks": self.ticks}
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
    p.add_argument("--scenario", required=True); p.add_argument("--port", type=int, default=8901); p.add_argument("--speed", type=float); p.add_argument("--duration", type=float, default=150)
    p.add_argument("--tick", type=float, default=5); p.add_argument("--start", default="auto"); p.add_argument("--compress", nargs="?", const="on", default="on"); p.add_argument("--clean", action="store_true"); p.add_argument("--restricted", action="store_true")
    a = vars(p.parse_args()); a["compress"] = a["compress"] == "on"; s = start(a.pop("scenario"), **a); print(s.sim.name, s.url, flush=True)
    try:
        while not s.report()["over"]: time.sleep(1)
        print(json.dumps(s.report(), indent=1), flush=True)
        while True: time.sleep(60)
    except KeyboardInterrupt: pass
