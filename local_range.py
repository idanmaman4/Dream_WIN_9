"""Test agent.py on captured logs, offline: no range, no token, no budget. Never uploaded.

    python local_range.py check                    # every rule: hits in the capture, and does it fire?
    python local_range.py check --rule bcdedit     # one rule (part of its title), with matching records
    python local_range.py run                      # the whole agent.py against the capture, ransomware planted
    python local_range.py run --plant none         # the capture as it is: anything raised is a false positive
    python local_range.py run --real-model         # let Claude decide (ANTHROPIC_* must be set; costs money)

--data picks a capture folder made by fetch_logs.py; the default is the newest complete one.
Planted activity is the MALICIOUS samples of test_agent.py, dressed as records of this capture.

LocalRange copies what we measured on the real range: `contains` ignores case and searches the whole
record, a page holds at most 2000 records, and every call has the price in the scoring reference. It does
NOT simulate the attacker: actions are recorded, but change nothing, and there is no real grade.
"""
import argparse
import collections
import copy
import json
import os
import pathlib
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

HERE = pathlib.Path(__file__).resolve().parent
TICKS = 10          # the query budget is 600 + 100 per tick; a run here is priced as this many ticks


class LocalRange:
    """The reading half of RangeClient, over records in memory."""

    def __init__(self, folder=None, hosts=(), days=None):
        self.folder, self._hosts, self.days = folder, list(hosts), days
        self.rows, self.until, self.page_cap = {}, None, 2000
        self.calls, self.cost, self.actions = collections.Counter(), 0.0, []
        self.planted = []
        self._streams, self._lock, self._texts = {}, threading.Lock(), {}
        if folder:
            manifest = folder / "manifest.json"
            manifest = json.loads(manifest.read_text(encoding="utf-8")) if manifest.exists() else {}
            if manifest.get("base"):        # a capture of the live day only: the baseline is in another one
                for f in sorted((folder.parent / manifest["base"] / "logs").glob("*.json")):
                    self.rows[f.stem] = [r for r in json.loads(f.read_text(encoding="utf-8"))
                                         if r["timestamp"] < manifest["since"]]
            self._hosts = json.loads((folder / "hosts.json").read_text(encoding="utf-8"))
            for f in sorted((folder / "logs").glob("*.json")):
                self.rows.setdefault(f.stem, []).extend(json.loads(f.read_text(encoding="utf-8")))

    def add(self, *events):
        """Add (kind, event id, record) at the end of their logs."""
        for kind, event_id, record in events:
            record = dict(record, event_id=event_id, _id=f"local-{sum(map(len, self.rows.values()))}")
            self.rows.setdefault(kind, []).append(record)
        self._streams.clear()

    def sort(self):
        for rows in self.rows.values():
            rows.sort(key=lambda r: r["timestamp"])
        self._streams.clear()

    @staticmethod
    def text(record):
        return json.dumps(record, ensure_ascii=False).replace("\\\\", "\\").replace('\\"', '"').lower()

    def _text(self, record):
        if id(record) not in self._texts:
            self._texts[id(record)] = self.text(record)
        return self._texts[id(record)]

    def _find(self, kind, event_id=None, contains=None):
        key = (kind, event_id, (contains or "").lower())
        if key not in self._streams:
            self._streams[key] = [
                r for r in (self._find_all(kind, event_id) if contains else self.rows.get(kind, []))
                if (event_id is None or r.get("event_id") == event_id) and (not contains or key[2] in self._text(r))]
        rows = self._streams[key]
        return [r for r in rows if r["timestamp"] <= self.until] if self.until else rows

    def _find_all(self, kind, event_id):
        self._find(kind, event_id)
        return self._streams[(kind, event_id, "")]

    def _charge(self, what, price):
        self.calls[what] += 1
        self.cost += price

    def hosts(self):
        return self._hosts

    def host(self, host):
        self._charge("host", 0.2)
        return json.loads((self.folder / "host_details" / f"{host}.json").read_text(encoding="utf-8"))

    def stats(self):
        self._charge("stats", 0.1)
        return {"by_day": self.days or dict(collections.Counter(
            r["timestamp"][:10] for k in self.rows for r in self._find(k)))}

    def logs(self, kind, event_id=None, contains=None, count_only=False, group_by=None, offset=0, limit=100,
             since=None, until=None, **unsupported):
        if unsupported or group_by not in (None, "event_id"):
            raise ValueError(f"LocalRange can't do {unsupported or group_by}")
        with self._lock:
            rows = [r for r in self._find(kind, event_id, contains)
                    if (not since or r["timestamp"] >= since) and (not until or r["timestamp"] <= until)]
            if count_only:
                self._charge("count", 0.1)
                return {"count": len(rows)}
            if group_by:
                self._charge("group", 0.2)
                return {"count": len(rows), "groups": dict(collections.Counter(
                    str(r.get("event_id")) for r in rows))}
            self._charge("pull", min(3, 0.5 + limit / 1000))
            page = rows[offset:offset + min(limit, self.page_cap)]
            return {"count": len(rows), "returned": len(page), "results": page}

    def live_day(self):
        import agent
        days = sorted(self.stats()["by_day"])
        return days[agent.BASELINE_DAYS] if len(days) > agent.BASELINE_DAYS else days[-1]

    def efficiency(self):
        return 10 / (1 + self.cost / (600 + 100 * TICKS))


# == planting =============================================================================
FIELDS = {"Image": "image", "ParentImage": "parent_image", "CommandLine": "command_line", "TargetFilename": "target_filename"}


def plant(world, spread=True):
    """Add every MALICIOUS sample to the live day. Returns {(host, rule id start): how sure the format is}."""
    import test_agent
    live = world.live_day()
    templates = {eid: [r for r in world.rows["sysmon"] if r.get("event_id") == eid and r["timestamp"] >= live]
                 for eid in (1, 11)}
    names = [h["hostname"] for h in world.hosts()]
    planted = {}
    for i, (rule_id, events) in enumerate(test_agent.MALICIOUS.items()):
        for kind, eid, sample in events:
            pool = templates.get(eid) if kind == "sysmon" else None
            at = -1 - i * len(templates[1]) // (2 * len(test_agent.MALICIOUS)) if spread else -1
            if pool:                                # edit a copy of a real record
                record = copy.deepcopy(pool[max(at, -len(pool))])
                record.update((FIELDS.get(k, k), v) for k, v in sample.items() if k in FIELDS or k in record and k not in (
                    "host", "timestamp", "event_id"))
            else:                                   # the capture has no such event: field names are a guess
                record = dict(sample, host=names[i % len(names)], timestamp=templates[1][at]["timestamp"])
            world.add((kind, eid, record))
            world.planted.append((kind, dict(record, event_id=eid)))
            planted[(record["host"], test_agent.TITLES[rule_id])] = "real format" if pool else "GUESSED format"
    world.sort()
    return planted


# == check ================================================================================
def matches(rules, records):
    """Slow and simple: every rule on every record -> {rule id: [records]}. The engine must agree with this."""
    import agent
    index, hits = collections.defaultdict(list), collections.defaultdict(list)
    for r in rules:
        for kind, eid in r.streams:
            index[(agent.FEEDS[kind][0], eid)].append(r)
    for (log, eid), some in index.items():
        for record in records(log, eid):
            event = agent._normalise(record)
            for r in some:
                if r.matches(event):
                    hits[r.id].append(record)
    return hits


def check(world, only):
    import agent
    problems = []
    rules = [r for r in agent.all_rules(problems.append) if only.lower() in r.title.lower()]
    if not rules:
        sys.exit(f"no loaded rule matches {only!r}")
    import our_rules
    ours = {r["title"] for r in our_rules.RULES}
    listed = rules if only else [r for r in rules if r.title in ours]
    live = world.live_day()

    def engine_run():
        engine, before = agent.LeadEngine(rules, say=lambda m: None), world.cost
        engine.poll(world)
        while any(engine.cursor[k] < len(world._find(k)) for k in ("sysmon", "eventlog") if k in engine.cursor):
            engine.poll(world)                          # a long live day takes more than one round
        return {(h, r) for r, h in engine.leads}, engine, world.cost - before

    before = matches(listed, lambda log, eid: [r for r in world._find(log, eid) if r["timestamp"] < live])
    leads, engine, cost = engine_run()
    planted = {k: v for k, v in plant(world).items() if k[1] in {r.id for r in rules}}
    after, engine2, _ = engine_run()
    now = matches(rules, lambda log, eid: [r for r in world._find(log, eid) if r["timestamp"] >= live])
    print(f"capture {world.folder.name}: {sum(map(len, world.rows.values())):,} records, live day {live}, "
          f"{len(rules)} rules\n")
    print(f"{'rule':<62} {'baseline':>8} {'leads':>5}  planted sample")
    failed = 0
    for r in listed:
        mine = {k: v for k, v in planted.items() if k[1] == r.id}
        ok = set(mine) <= after and bool(mine or r.title not in ours)
        failed += not ok
        verdict = f"{'caught' if ok else 'MISSED'} ({next(iter(mine.values()))})" if mine else "no sample"
        print(f"{r.title[:62]:<62} {len(before[r.id]):>8} {sum(1 for _, i in leads if i == r.id):>5}  {verdict}")
        if only:
            for x in (before[r.id] + now[r.id])[-5:]:
                print("    " + json.dumps(x, ensure_ascii=False)[:400])
    print("\nleads on the capture as it is: " + ("; ".join(f"{h}: {r}" for h, r in sorted(leads)) or "none"))
    print("dropped as routine: " + ("; ".join(f"{r} x{n}" for r, n in engine.routine.items()) or "none"))
    # Every live record a rule matches must have been noticed by the engine.
    lost = {(r, x["host"]) for r in now for x in now[r] if (r, x["host"]) not in engine2.leads
            and r not in engine2.routine and (r, x["host"]) not in engine2.pending}
    print(f"engine agrees with trying every rule on every live record: {'yes' if not lost else 'NO, lost ' + str(lost)}")
    print(f"startup read cost: {cost:.1f} points")
    if failed or lost or problems:
        sys.exit(f"FAILED: {failed} rule(s) missed their sample; {len(lost)} lost; {problems}")


# == run ==================================================================================
def serve(world, steps):
    """Serve `world` over HTTP. Each GET /score (once per agent round) moves the live day one step on."""
    state = {"round": 0, "model_calls": 0}
    world.until = steps[0]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, body, code=200):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            url = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            try:
                if url.path == "/hosts":
                    self.reply({"hosts": world.hosts()})
                elif url.path.startswith("/host/"):
                    self.reply(world.host(unquote(url.path[6:])))
                elif url.path == "/logs/stats":
                    self.reply(world.stats())
                elif url.path.startswith("/logs/"):
                    q.update((k, int(q[k])) for k in ("event_id", "offset", "limit") if k in q)
                    q["count_only"] = q.get("count_only", "").lower() == "true"
                    self.reply(world.logs(url.path[6:], **q))
                elif url.path == "/score":
                    state["round"] += 1
                    world.until = steps[min(state["round"], len(steps) - 1)]
                    self.reply({"live_score": round(40 + world.efficiency(), 1), "max_live_score": 50,
                                "availability_now": 1.0})
                elif url.path == "/sim/scorecard" and state["round"] > len(steps):
                    self.reply({"score_v2": "n/a (local)", "outcome": "end of capture"})
                else:
                    self.reply({"detail": "still live"}, 409)
            except (ValueError, OSError) as e:
                self.reply({"detail": str(e)}, 422)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            if self.path == "/v1/messages":
                state["model_calls"] += 1
                self.reply({"usage": {}, "content": []})        # the stand-in model never acts
                return
            if self.path.startswith(("/actions/", "/declare")):
                world.actions.append((self.path.split("/")[-1], body))
            self.reply({"ok": True})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}", state


def run(world, planting, rounds, real_model):
    planted = plant(world) if planting == "all" else {}
    live = world.live_day()
    world.calls.clear()
    world.cost = 0.0
    times = sorted(r["timestamp"] for rows in world.rows.values() for r in rows if r["timestamp"] >= live)
    steps = [times[(len(times) - 1) * i // rounds] for i in range(rounds + 1)]
    url, state = serve(world, steps)
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    if not real_model:
        env.update(ANTHROPIC_BASE_URL=url, ANTHROPIC_API_KEY="local")
    started, raised = time.time(), set()
    agent = subprocess.Popen([sys.executable, "-u", str(HERE / "agent.py"), "--api", url, "--api-key", "local",
                              "--token", "local", "--interval", "0.5", "--iterations", str(rounds + 5)],
                             cwd=HERE, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             encoding="utf-8")
    for line in agent.stdout:
        print("  " + line.rstrip()[:150])
        if line.startswith("[lead]"):
            raised.add((line.split()[2].rstrip(":"), line.split(": ", 1)[1].split(" (rule by")[0]))
    code = agent.wait()
    import agent as module
    expected = set(planted)
    # Packed rules may fire on the planted records too; that is right, not a false positive.
    also = {(x["host"], r.title) for kind, x in world.planted for r in module.all_rules()
            if (kind, x["event_id"]) in r.streams and r.matches(module._normalise(x))}
    others = sorted(raised - expected - also)
    print(f"\nagent exit code {code}, {time.time() - started:.0f}s")
    print(f"planted {len(expected)}, caught {len(expected & raised)}, missed {sorted(expected - raised) or 'none'}")
    print(f"packed rules that also fired on planted records: {len((raised & also) - expected)}")
    print(f"leads on the capture's own records: {others or 'none'}")
    print(f"read cost {world.cost:.1f} points {dict(world.calls)} -> about {world.efficiency():.1f}/10 "
          f"query efficiency over {TICKS} ticks")
    print("model: " + ("Claude" if real_model else f"stand-in, asked {state['model_calls']} time(s), never acts"))
    print("actions: " + ("; ".join(f"{a} {json.dumps(b)}" for a, b in world.actions) or "none"))
    attack = json.loads((world.folder / "manifest.json").read_text(encoding="utf-8")).get("base")
    if code or expected - raised or (others and not attack):    # a capture without an attack must stay quiet
        sys.exit("FAILED")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("check", "run"))
    p.add_argument("--data", type=pathlib.Path, help="capture folder")
    p.add_argument("--rule", default="", help="check: only rules whose title contains this")
    p.add_argument("--plant", choices=("all", "none"), default="all", help="run: add ransomware activity?")
    p.add_argument("--rounds", type=int, default=6, help="run: agent rounds the live day is spread over")
    p.add_argument("--real-model", action="store_true", help="run: use ANTHROPIC_BASE_URL instead of a stand-in")
    a = p.parse_args()
    folder = a.data or max((m.parent for m in (HERE / "data").glob("*/manifest.json")
                            if not json.loads(m.read_text(encoding="utf-8"))["errors"]), default=None)
    if not folder:
        sys.exit("no complete capture in data/; use --data, or make one with fetch_logs.py")
    world = LocalRange(folder)
    if a.command == "check":
        check(world, a.rule)
    else:
        run(world, a.plant, a.rounds, a.real_model)


if __name__ == "__main__":
    main()
