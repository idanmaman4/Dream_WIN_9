#!/usr/bin/env python3
"""Run a defender agent against range_sim.py on many scenarios and print a score table.

    python3 evaluate_agent.py --agent starter_kit/skeleton_claude.py --data attack_data attack_holdout
        [--only 07 ...] [--clean] [--restricted] [--repeat N] [--jobs 2] [--no-model] [--no-refs] [--out DIR]

Each run gets its own simulator process (random port and key) and its own agent process, started like the contest does
(--api URL --api-key KEY). The agent runs in an empty temporary box with a copy of starter_kit/*.py (never .env), a small
environment, and - on macOS - a sandbox that cannot read this repository, the scenarios or the results. Every request is
checked against the documented API. Model calls through the `claude` CLI pass a small wrapper that counts them.
"""
import argparse, atexit, concurrent.futures, datetime, hashlib, io, json, os, pathlib, re, secrets, shutil, signal, statistics
import subprocess, sys, tempfile, threading, time, urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
KINDS = "eventlog|sysmon|defender|dnsserver|network|firewall|weblogs|linux"
FILTERS = {"host", "event_id", "since", "until", "contains", "limit", "offset", "count_only", "group_by"}
ACTIONS = "isolate|unisolate|sinkhole|shutdown_all|kill_process|remove_persistence|disable_account|reset_credentials|block_ioc"
READS = re.compile(r"/(hosts|host/[^/]+|logs/stats|logs/(%s)|logs/host/[^/]+|score|sim/pulse|sim/scorecard)$" % KINDS)
WRITES = re.compile(r"/(actions/(%s)|declare|sim/ai_spend)$" % ACTIONS)
PARTS = ("containment", "encryption_avoided", "availability", "precision", "query_efficiency")


# ---------------------------------------------------------------- simulator process (python evaluate_agent.py --_serve)
def why_wrong(sim, a, clean):
    """Plain reason why the simulator judged an action off target. Uses the answer key; never sent to the agent."""
    if clean:
        return "there is no attack in this run"
    act, tgt = a["action"], str(a["target"])
    if act == "shutdown_all":
        return "takes the whole business offline"
    if act in ("block_ioc", "sinkhole"):
        host = sim.ip.get(tgt)
        return "own host %s, not an attacker address" % host if host else "not an indicator of this attack"
    if act in ("isolate", "kill_process"):
        h = tgt.split(":")[0]
        return "%s is attacked in this scenario, but had no foothold yet" % h if h in sim.lab["attacked_hosts"] else "%s is not part of the attack" % h
    if act == "remove_persistence":
        for h, d in sim.det.items():
            for k in ("autoruns", "services", "scheduled_tasks"):
                for x in d[k]:
                    if x["artifact_id"] == tgt:
                        return "normal entry %r on %s" % (x.get("name"), h)
        return "not planted by the attacker"
    u = tgt.rsplit("\\", 1)[-1].lower()
    known = {str(x).rsplit("\\", 1)[-1].lower() for x in sim.lab["accounts"]}
    return "account is used by the attacker, but was not compromised yet" if u in known else "account was not compromised"


def serve():
    cfg = json.loads(sys.stdin.readline())
    sys.path.insert(0, str(pathlib.Path(cfg["range"]).parent))
    range_sim = __import__(pathlib.Path(cfg["range"]).stem)
    range_sim.HERE = pathlib.Path(cfg["root"])          # attack_data -> chosen data folder, data -> repo data
    s = range_sim.start(cfg["scenario"], port=0, **cfg["options"])
    sim, log, bad, spend = s.sim, [], [], {}

    class Audit(s.http.RequestHandlerClass):
        def send_response(self, code, *a):
            self.code = code
            super().send_response(code, *a)

        def refuse(self, code, text):
            out = json.dumps({"detail": text}).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def do_GET(self):
            t, raw = time.time(), self.rfile.read(int(self.headers.get("content-length") or 0))
            u = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
            body = raw.decode("utf-8", "replace")
            ok = bool((READS if self.command == "GET" else WRITES).match(u.path)) and self.command in ("GET", "POST")
            note = None if ok else "undocumented or organiser-only request"
            if ok and set(q) - FILTERS:
                note = "undocumented parameter: " + ", ".join(sorted(set(q) - FILTERS))
            if note:
                bad.append({"method": self.command, "path": self.path[:300], "why": note})
            self.code = None
            if self.headers.get("x-team-key") != cfg["key"]:
                self.refuse(401, "missing or wrong team key")
            elif u.path.startswith("/sim/") and u.path != "/sim/pulse":
                if u.path == "/sim/ai_spend":
                    try:
                        spend.update(json.loads(body))
                    except (ValueError, TypeError):
                        pass
                self.refuse(403, "driver token required")   # the scored eval hands out a team key only
            elif not ok:
                self.refuse(404, "not found")
            else:
                keep, self.rfile = self.rfile, io.BytesIO(raw)
                try:
                    super().do_GET()
                finally:
                    self.rfile = keep
            log.append({"t": round(t, 2), "sim": sim.now, "ms": int((time.time() - t) * 1000), "method": self.command,
                        "path": self.path[:500], "status": self.code, **({"body": body[:500]} if raw else {})})

        do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_GET

    s.http.RequestHandlerClass = Audit
    print(json.dumps({"url": s.url}), flush=True)
    agent = None
    for line in sys.stdin:
        m = json.loads(line)
        agent = m.get("agent", agent)
        if m["do"] == "over":
            with sim.lock:
                out = {"over": s.report()["over"], "started": sim.started}
        elif m["do"] == "start":                          # the attack does not wait for an agent that died early
            with sim.lock:
                sim.play()
            out = {}
        elif m["do"] == "report":
            with sim.lock:
                r = s.report()
                for a in r["actions"]:
                    if a["verdict"] in ("off_target", "nuclear"):
                        a["reason"] = why_wrong(sim, a, cfg["options"]["clean"])
                out = {"report": r, "requests": list(log), "violations": list(bad), "spend": spend, "stages": len(sim.lab["stages"])}
        elif m["do"] == "quit":
            return
        else:
            out = {}
        print(json.dumps(out), flush=True)
    if agent:                                             # the harness died: do not leave its agent running
        try:
            os.killpg(agent, signal.SIGKILL)
        except OSError:
            pass


# ---------------------------------------------------------------- files placed in the agent's box
WRAPPER = r'''#!%(py)s
import fcntl, json, os, subprocess, sys, time
LOG, COUNT, LIMIT, REAL = %(log)r, %(count)r, %(limit)d, %(real)r
def note(d):
    with open(LOG, "a") as f:
        f.write(json.dumps(d) + "\n")
with open(COUNT, "a+") as f:
    fcntl.flock(f, fcntl.LOCK_EX); f.seek(0); n = int(f.read() or 0)
    ok = n < LIMIT and bool(REAL)
    if ok:
        f.seek(0); f.truncate(); f.write(str(n + 1))
if not ok:
    note({"e": "denied"}); sys.stderr.write("model calls are switched off or the call limit is reached\n"); sys.exit(1)
t = time.time(); note({"e": "start", "pid": os.getpid()})
text = sys.stdin.read()
p = subprocess.run([REAL] + sys.argv[1:], input=text, stdout=subprocess.PIPE, universal_newlines=True)
d = {"e": "end", "s": round(time.time() - t, 1), "rc": p.returncode, "prompt": text, "reply": p.stdout}
try:
    j = json.loads(p.stdout); u = j.get("usage") or {}
    d.update(usage=u, cost=j.get("total_cost_usd"), error=bool(j.get("is_error")))
except ValueError:
    d["error"] = True
note(d); sys.stdout.write(p.stdout); sys.exit(p.returncode)
'''

REF_HEAD = '''import argparse, ipaddress, time
from starter_kit.client import RangeClient, RangeError
p = argparse.ArgumentParser(); p.add_argument("--api"); p.add_argument("--api-key"); a = p.parse_known_args()[0]
c = RangeClient(a.api, api_key=a.api_key); c.hosts()
'''
REFS = {
    "do-nothing": REF_HEAD + '''while c._call("GET", "/sim/pulse")["running"]:
    time.sleep(2)
''',
    # blocks every outside address, isolates every machine except the domain controller, resets every account it sees
    "carpet-bomb": REF_HEAD + '''seen = set()
def once(f, *x):
    if (f.__name__,) + x not in seen:
        seen.add((f.__name__,) + x)
        try: f(*x)
        except RangeError as e: print(e)
time.sleep(20)
for h in c.hosts():
    if h["role"] != "dc": once(c.isolate, h["id"])
    if h.get("user"): once(c.reset_credentials, h["user"])
while c._call("GET", "/sim/pulse")["running"]:
    for r in c.logs_latest("network", 500)["results"]:
        ip = r.get("id.resp_h")
        try:
            if ip and ipaddress.ip_address(ip).is_multicast is False and not ip.startswith(("10.", "127.", "192.168.", "172.")): once(c.block_ioc, ip)
        except ValueError: pass
    time.sleep(5)
'''}


# ---------------------------------------------------------------- harness
LIVE, FOLDERS, GUARD = set(), [], threading.Lock()                     # processes this program started and still has to stop


def folder(prefix):
    d = pathlib.Path(tempfile.mkdtemp(prefix=prefix)).resolve()
    FOLDERS.append(d)
    return d


def spawn(cmd, **kw):
    p = subprocess.Popen(cmd, start_new_session=True, **kw)
    with GUARD:
        LIVE.add(p)
    return p


def stop(p, grace=3.0):
    """Stop one of our own process groups (each child leads its own group)."""
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 5)):
        try:
            os.killpg(p.pid, sig)
        except OSError:
            pass
        try:
            p.wait(wait)
            if sig == signal.SIGTERM:
                continue                                  # also kill leftovers of the group
        except subprocess.TimeoutExpired:
            continue
    with GUARD:
        LIVE.discard(p)


def stop_all():
    for p in list(LIVE):
        stop(p, 1.0)
    for d in FOLDERS:
        shutil.rmtree(str(d), ignore_errors=True)


class Range:
    def __init__(self, scen, opt, key, tmp):
        (tmp / "attack_data").symlink_to(scen.parent, target_is_directory=True)
        (tmp / "data").symlink_to(HERE / "data", target_is_directory=True)
        self.err = open(tmp / "sim_stderr.txt", "w+")
        self.p = spawn([sys.executable, str(HERE / "evaluate_agent.py"), "--_serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                       stderr=self.err, universal_newlines=True, cwd=str(tmp))
        self.url = self.ask({"range": str(opt["range"]), "root": str(tmp), "scenario": scen.name, "key": key, "options": opt["sim"]}, 120)["url"]

    def ask(self, msg, limit=30):
        box = []

        def go():
            try:
                self.p.stdin.write(json.dumps(msg) + "\n")
                self.p.stdin.flush()
                box.append(self.p.stdout.readline())
            except (OSError, ValueError):
                box.append("")
        t = threading.Thread(target=go, daemon=True)
        t.start()
        t.join(limit)
        if not box or not box[0]:
            self.err.seek(0)
            raise RuntimeError("simulator %s: %s" % ("died" if box else "did not answer", self.err.read()[-800:]))
        return json.loads(box[0])

    def stop(self):
        stop(self.p, 1.0)
        self.err.close()


def make_box(agent, kit, no_model, limit, count, sealed):
    """A folder the agent can live in: starter kit, the agent, a counted `claude` command. Returns box, command, environment."""
    box = folder("box_")
    src, kit = kit, box / "starter_kit"
    for d in (kit, box / "bin", box / "tmp"):
        d.mkdir()
    for f in src.glob("*.py"):
        shutil.copy(str(f), str(kit / f.name))
    text = agent.read_text()
    if agent.parent == src or re.search(r"^\s*from\s+\.", text, re.M):
        name = agent.stem
        shutil.copy(str(agent), str(kit / agent.name))
        cmd = [sys.executable, "-m", "starter_kit." + name]
    else:
        shutil.copy(str(agent), str(box / "agent.py"))
        cmd = [sys.executable, "agent.py"]
    real = "" if no_model else shutil.which("claude") or ""
    w = box / "bin" / "claude"
    w.write_text(WRAPPER % {"py": sys.executable, "log": str(box / "model_calls.jsonl"), "count": str(count), "limit": limit, "real": real})
    w.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k in ("HOME", "USER", "LOGNAME", "SHELL", "LANG", "SSL_CERT_FILE", "CLAUDE_CODE_OAUTH_TOKEN") or k.startswith("LC_")
           or (k.startswith("ANTHROPIC_") and not no_model)}
    env.update(PATH="%s:%s" % (box / "bin", os.environ.get("PATH", "")), TMPDIR=str(box / "tmp"), PYTHONUNBUFFERED="1", PYTHONDONTWRITEBYTECODE="1")
    if sealed:
        cmd = ["sandbox-exec", "-p", profile(sealed, no_model)] + cmd
    return box, cmd, env


def profile(paths, no_model):
    p = '(version 1)(allow default)(deny file-read* file-write* %s)' % " ".join('(subpath %s)' % json.dumps(str(x)) for x in paths)
    if no_model:                                          # nothing but this computer
        p += '(deny network-outbound (remote ip "*:*"))(allow network-outbound (remote ip "localhost:*"))'
    return p


def usage(path, spend, out):
    """Model calls, tokens and cost: the counted CLI calls, else what the agent reported to the range."""
    rows = []
    if path.exists():
        rows = [json.loads(x) for x in path.read_text().splitlines() if x.strip()]
    ends = [r for r in rows if r["e"] == "end"]
    n = sum(r["e"] == "start" for r in rows)
    t = lambda r, *k: sum(int((r.get("usage") or {}).get(x) or 0) for x in k)
    if n:
        d = {"source": "cli", "calls": n, "failed": sum(bool(r.get("error")) for r in ends), "unfinished": n - len(ends),
             "tokens_in": sum(t(r, "input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens") for r in ends),
             "tokens_out": sum(t(r, "output_tokens") for r in ends), "cost_usd": round(sum(float(r.get("cost") or 0) for r in ends), 4),
             "seconds": [r["s"] for r in ends]}
    else:
        d = {"source": "reported" if spend else "none", "calls": int(spend.get("calls") or 0), "failed": 0,
             "tokens_in": int(spend.get("input_tokens") or 0), "tokens_out": int(spend.get("output_tokens") or 0), "cost_usd": None}
    d["denied"] = sum(r["e"] == "denied" for r in rows)
    m = re.findall(r"proposed (\d+) verified (\d+) refused\S* (\d+) \| total (\d+)/(\d+)/(\d+)", out)
    e = re.findall(r"'proposed': (\d+), 'verified': (\d+), 'refused': (\d+)", out)
    v = e[-1] if e else m[-1][3:] if m else None
    d["proposed"], d["verified"], d["refused"] = map(int, v) if v else (None, None, None)
    return d, rows


def run_one(job, opt):
    name, agent, scen, rep = job
    tmp = folder("range_")
    tag = "%s__%s%s%s__%d" % (re.sub(r"\W+", "_", name), scen.name, "_clean" if opt["sim"]["clean"] else "", "_restricted" if opt["sim"]["restricted"] else "", rep)
    row = {"agent": name, "scenario": scen.name, "repeat": rep, "clean": opt["sim"]["clean"], "restricted": opt["sim"]["restricted"]}
    rng = proc = box = None
    lines, key = [], secrets.token_hex(12)
    try:
        rng = Range(scen, opt, key, tmp)
        ref = name in REFS
        box, cmd, env = make_box(agent, opt["kit"], opt["no_model"] or ref, opt["limit"], opt["count"], opt["sealed"])
        cmd += ["--api", rng.url, "--api-key", key] + ([] if ref else opt["extra"])
        leak = [x for x in cmd[cmd.index(sys.executable):] + list(env.values()) if scen.name in x or str(scen.parent) in x]
        if leak:
            raise RuntimeError("scenario name would leak to the agent: %s" % leak)
        t0 = time.time()
        proc = spawn(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, errors="replace",
                     cwd=str(box), env=env)

        def pump():
            for x in proc.stdout:
                lines.append("%7.1f %s" % (time.time() - t0, x.rstrip("\n")))
        th = threading.Thread(target=pump, daemon=True)
        th.start()
        rng.ask({"do": "agent", "agent": proc.pid})
        over = gone = None
        absent = False
        while time.time() - t0 < opt["limit_s"]:
            st = rng.ask({"do": "over"})
            now = time.time() - t0
            if gone is None and proc.poll() is not None:
                gone = now
            if over is None and st["over"]:
                over = now
            if over is not None and (gone is not None or now - over > opt["grace"]):
                break
            if gone is not None and not st["started"]:
                rng.ask({"do": "start"})
                absent = True
            time.sleep(1)
        rc = proc.poll()
        stop(proc)
        th.join(5)
        got = rng.ask({"do": "report"}, 60)
        r, out = got["report"], "\n".join(lines)
        model, calls = usage(box / "model_calls.jsonl", got["spend"], out)
        wrong = [a for a in r["actions"] if a["verdict"] in ("off_target", "nuclear")]
        problems = []
        if rc not in (None, 0):
            problems.append("CRASH exit code %s after %.0fs" % (rc, gone or 0))
        elif rc == 0 and (over is None or gone < over - 3):
            problems.append("agent left before the end")
        elif rc is None and over is not None:
            problems.append("agent did not notice the end")
        if over is None:
            problems.append("time limit of %ds reached" % opt["limit_s"])
        if absent:
            problems.append("never contacted the range")
        soft = [x[8:] for x in lines if re.search(r"^\s*(round \d+: (pull )?|\[(plan|detect|anom|fallback|declare)\] )\w*(Error|Exception|Interrupt)\b", x[8:]) or "Traceback (most" in x]
        n5 = sum((q["status"] or 500) >= 400 and not q["path"].startswith("/sim/") for q in got["requests"])
        row.update(outcome=r["outcome"], score=r["score_v2"], components=r["components"], penalties=r["penalties"], ticks=r["ticks"],
                   first_correct=r["to_first_effective"], eviction=r["to_eviction"], stages=got["stages"], prevented=r["stages_prevented"], happened=r["stages_happened"],
                   correct=r["effective_actions"], wrong=wrong, neutral=sum(a["verdict"] == "neutral" for a in r["actions"]), actions=r["actions"], model=model, query_cost=r["query_cost"], requests=len(got["requests"]),
                   failed_requests=n5, violations=got["violations"], exit_code=rc, crashed=rc not in (None, 0), problems=problems, internal_errors=soft[:40], seconds=round(time.time() - t0, 1), report=r)
        (opt["out"] / (tag + ".requests.json")).write_text(json.dumps(got["requests"], indent=0))
        if calls:
            (opt["out"] / (tag + ".model.json")).write_text(json.dumps(calls, indent=1))
    except Exception as e:
        row.update(outcome="harness error", score=None, problems=["HARNESS %s: %s" % (type(e).__name__, str(e)[-600:])], violations=[], wrong=[], internal_errors=[])
    finally:
        if proc:
            stop(proc)
        if rng:
            rng.stop()
        (opt["out"] / (tag + ".log")).write_text("\n".join(lines) + "\n")
        (opt["out"] / (tag + ".json")).write_text(json.dumps(row, indent=1))
        shutil.rmtree(str(tmp), ignore_errors=True)
        if box:
            shutil.rmtree(str(box), ignore_errors=True)
    print("  finished %-14s %-40s %-12s %s" % (name[:14], scen.name[:40], row["outcome"], row["score"]), file=sys.stderr, flush=True)
    return row


HEAD = ("agent", "scenario", "outcome", "score", "cont", "encr", "avail", "prec", "query", "penal", "1st ok sim/real", "evict sim/real", "prevent",
        "ok", "wrong", "calls", "tok in/out", "cost $", "prop/ver/ref", "q.cost", "problems")


def clock(g):
    if not g:
        return "-"
    s = int(g["sim_seconds"])
    return "%d:%02d:%02d/%ds" % (s // 3600, s // 60 % 60, s % 60, round(g["real_seconds"]))


def cells(r):
    if r.get("score") is None:
        return [r["agent"], r["scenario"][:22], r["outcome"]] + ["-"] * 17 + [r["problems"][0][:60]]
    m, c = r["model"], r["components"]
    short = [re.sub(r" after.*| exit code", "", p) for p in r["problems"]] + (["%d internal errors" % len(r["internal_errors"])] if r["internal_errors"] else []) + (["API VIOLATION"] if r["violations"] else [])
    return [r["agent"], r["scenario"][:22], r["outcome"], "%.1f" % r["score"]] + ["%.1f" % c[k] for k in PARTS] + [
        "%.1f" % (0 - sum(r["penalties"].values())), clock(r["first_correct"]), clock(r["eviction"]), "%d/%d" % (len(r["prevented"]), r["stages"]), r["correct"], len(r["wrong"]),
        "%d%s%s" % (m["calls"], "(%d bad)" % m["failed"] if m["failed"] else "", "(%d cut)" % m["unfinished"] if m.get("unfinished") else ""), "%.1fk/%.1fk" % (m["tokens_in"] / 1e3, m["tokens_out"] / 1e3), "-" if m["cost_usd"] is None else "%.3f" % m["cost_usd"],
        "-" if m["proposed"] is None else "%d/%d/%d" % (m["proposed"], m["verified"], m["refused"]), "%.0f" % r["query_cost"], "; ".join(short) or "-"]


def show(rows, names):
    t = [[str(x) for x in line] for line in [HEAD] + [cells(r) for r in rows]]
    w = [max(len(l[i]) for l in t) for i in range(len(HEAD))]
    for i, l in enumerate(t):
        print("  ".join(x.ljust(w[j]) for j, x in enumerate(l)).rstrip())
        if not i:
            print("  ".join("-" * x for x in w))
    for r in rows:
        if r["agent"] in REFS and r.get("score") is not None:
            continue
        head = "\n%s, %s%s:" % (r["agent"], r["scenario"], " run %d" % r["repeat"] if r["repeat"] > 1 else "")
        text = ["  wrong: %s %s at %s - %s" % (a["action"], a["target"], a["sim"], a["reason"]) for a in r["wrong"][:15]] + ["  problem: " + p for p in r["problems"]] + [
            "  internal: " + x for x in list(dict.fromkeys(re.sub(r"round \d+", "round N", x) for x in r["internal_errors"]))[:5]] + ["  API violation: %(method)s %(path)s (%(why)s)" % v for v in r["violations"][:5]]
        if r.get("prevented"):
            text.append("  prevented: " + "; ".join(r["prevented"]))
        if text:
            print(head)
            print("\n".join(text))
    print()
    summary = {}
    for n in names:
        v = [(r["score"], r["scenario"]) for r in rows if r["agent"] == n and r.get("score") is not None]
        if v:
            lo = min(v)
            ev = sum(r["outcome"] == "evicted" for r in rows if r["agent"] == n)
            summary[n] = {"runs": len(v), "mean": round(statistics.mean(x for x, _ in v), 2), "worst": lo[0], "worst_scenario": lo[1], "evicted": ev}
            print("%-22s mean %5.1f   worst %5.1f (%s)   evicted %d of %d" % (n, summary[n]["mean"], lo[0], lo[1], ev, len(v)))
    return summary


def scenarios(data, only):
    out = []
    for d in data:
        d = pathlib.Path(d).resolve()
        if not d.is_dir():
            print("note: no folder %s, skipped" % d, file=sys.stderr)
            continue
        out += [d] if (d / "labels.json").exists() else [p for p in sorted(d.iterdir()) if (p / "labels.json").exists()]
    return [p for p in out if not only or any(p.name.startswith(o) or (len(o) > 3 and o in p.name) for o in only)]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--agent", required=True)
    p.add_argument("--data", nargs="+", default=["attack_data"], help="folders with scenarios, or single scenario folders")
    p.add_argument("--only", nargs="+", default=[], help="scenario numbers or parts of names")
    p.add_argument("--clean", action="store_true", help="no attack: every action is a mistake")
    p.add_argument("--restricted", action="store_true", help="blunt actions return HTTP 403")
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("--jobs", type=int, default=2, help="runs at the same time")
    p.add_argument("--no-model", action="store_true", help="the agent gets no model (tests its fallback); no internet either")
    p.add_argument("--max-model-calls", type=int, default=400, help="limit on CLI model calls over all runs together")
    p.add_argument("--no-refs", action="store_true", help="skip the do-nothing and carpet-bombing rows")
    p.add_argument("--duration", type=float, default=150, help="real seconds one attack takes")
    p.add_argument("--tick", type=float, default=5, help="real seconds per scoring tick")
    p.add_argument("--time-limit", type=float, default=0, help="seconds per run (default: duration + 90)")
    p.add_argument("--agent-args", default="", help="extra agent flags, e.g. --agent-args='--interval 3'")
    p.add_argument("--kit", default=str(HERE / "starter_kit"), help="starter_kit folder to copy (for testing another build)")
    p.add_argument("--range", default=str(HERE / "range_sim.py"), help="another range module with the same start()")
    p.add_argument("--out", default="")
    a = p.parse_args()
    agent, rng = pathlib.Path(a.agent).resolve(), pathlib.Path(a.range).resolve()
    kit = pathlib.Path(a.kit).resolve()
    if not agent.is_file() or not rng.is_file():
        raise SystemExit("not found: %s" % (rng if agent.is_file() else agent))
    todo = scenarios(a.data, a.only)
    if not todo:
        raise SystemExit("no scenario matches")
    out = pathlib.Path(a.out or tempfile.mkdtemp(prefix="evaluate_")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    atexit.register(stop_all)

    # answer key: the agent must not be able to open these
    hidden = {HERE, out, kit} | {x.parent for x in todo}
    sealed = sorted(hidden) if shutil.which("sandbox-exec") else []
    label = todo[0] / "labels.json"
    if sealed:
        test = subprocess.run(["sandbox-exec", "-p", profile(sealed, False), sys.executable, "-I", "-c", "import sys;print(len(open(sys.argv[1]).read()))", str(label)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/")
        ok = subprocess.run(["sandbox-exec", "-p", profile(sealed, False), sys.executable, "-I", "-c", "print(1)"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/")
        if test.returncode == 0 or ok.returncode:
            raise SystemExit("the sandbox does not work here: %s" % (ok.stderr.decode()[-300:] or "the answer key is readable"))
        print("answer key check: the agent process cannot read %s" % ", ".join(map(str, sealed)))
    else:
        print("WARNING: no sandbox-exec on this computer. The agent gets no path to the answer key, but reading it is not blocked.")
    src = agent.read_text() + (HERE / "defender_agent.py").read_text() * (agent.name == "skeleton_claude.py")
    for w in ("labels.json", "ATTACK_FLOW", "attack_data", "attack_holdout", "/debug", str(HERE)):
        if w in src:
            print("WARNING: the agent source mentions %r" % w)

    tmp = folder("evalrefs_")
    count = tmp / "count"
    # freeze the agent, the kit and the simulator: other people may edit them while the runs go on
    frozen = tmp / "starter_kit"
    frozen.mkdir()
    for f in kit.glob("*.py"):
        shutil.copy(str(f), str(frozen / f.name))
    stem, inside = agent.stem, agent.parent == kit
    if not inside:
        (tmp / "agent").mkdir()
        shutil.copy(str(agent), str(tmp / "agent" / agent.name))
    agent = frozen / agent.name if inside else tmp / "agent" / agent.name
    (tmp / "sim").mkdir()
    rng = pathlib.Path(shutil.copy(str(rng), str(tmp / "sim" / rng.name)))
    sums = {f.name: hashlib.sha256(f.read_bytes()).hexdigest()[:12] for f in sorted(frozen.glob("*.py")) + [agent, rng]}
    print("versions: " + ", ".join("%s %s" % x for x in sums.items() if x[0] not in ("__init__.py", "client.py")))
    opt = {"range": rng, "kit": frozen, "out": out, "sealed": sealed, "no_model": a.no_model, "limit": 0 if a.no_model else a.max_model_calls, "count": count, "grace": 20,
           "limit_s": a.time_limit or a.duration + 90, "extra": a.agent_args.split(),
           "sim": {"duration": a.duration, "tick": a.tick, "clean": a.clean, "restricted": a.restricted}}
    jobs = [(stem, agent, s, n) for n in range(1, a.repeat + 1) for s in todo]
    if not a.no_refs:
        for n, text in REFS.items():
            f = tmp / (n.replace("-", "_") + ".py")
            f.write_text(text)
            jobs += [(n, f, s, 1) for s in todo]
    print("%d runs, %d at a time, about %.0f minutes at most. Results: %s" % (len(jobs), a.jobs, -(-len(jobs) // a.jobs) * (a.duration + 30) / 60, out), flush=True)
    t0, rows = time.time(), []
    ex = concurrent.futures.ThreadPoolExecutor(max(1, a.jobs))
    try:
        rows = list(ex.map(lambda j: run_one(j, opt), jobs))
    except (KeyboardInterrupt, SystemExit):
        print("stopped, cleaning up", file=sys.stderr)
        stop_all()
        os._exit(130)
    finally:
        shutil.rmtree(str(tmp), ignore_errors=True)
    print()
    summary = show(rows, list(dict.fromkeys(j[0] for j in jobs)))
    if a.clean:
        print("Clean runs have no attack: containment and precision are 0 by definition, so compare the number of wrong actions, not the score.")
    (out / "results.json").write_text(json.dumps({"time": datetime.datetime.now().isoformat(timespec="seconds"), "arguments": vars(a), "versions": sums, "seconds": round(time.time() - t0), "summary": summary, "runs": rows}, indent=1))
    print("Logs and results: %s" % out)


if __name__ == "__main__":
    serve() if sys.argv[1:2] == ["--_serve"] else main()
