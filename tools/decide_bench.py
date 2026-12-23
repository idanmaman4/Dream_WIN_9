"""Decision benchmark for the Haiku part of the agent: frozen states with known right answers, model through the logged-in Claude CLI.
python3 tools/decide_bench.py OUT.jsonl VARIANT=module[,effort] ... [--n 3] [--states a,b] [--group dev|held]      one process per decision, 3 at once"""
import collections, importlib, json, os, pathlib, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
R = pathlib.Path(__file__).resolve().parent.parent; sys.path[:0] = [str(R / "tools"), str(R), str(R / "bench")]; sys.dont_write_bytecode = True
import bench_world as B
WS = "2026-11-12T"
# state: (recording, visible until, group). Truth of real runs from the scorecards and the recordings: host -> visible from; accounts used or taken; accounts created
STATES = {"open1_a": ("open1", 11, "dev"), "open1_b": ("open1", 21, "dev"), "open1_c": ("open1", 35, "dev"), "open1_d": ("open1", 45, "dev"), "open2_a": ("open2", 7, "dev"), "open2_b": ("open2", 17, "dev"), "open2_c": ("open2", 35, "dev"), "open2_d": ("open2", 55, "dev"),
  "d1_a": ("170914", WS + "00:1~", "dev"), "d1_b": ("170914", WS + "03:5~", "dev"), "d1_c": ("170914", WS + "08:4~", "dev"), "r3_a": ("153744", WS + "05:1~", "dev"), "r3_b": ("153744", WS + "12:5~", "dev"), "ex_a": ("164649", WS + "03:0~", "dev"), "r6_a": ("163852", WS + "00:0~", "dev"), "r6_c": ("163852", WS + "07:4~", "dev")}
REAL = {"open1": ({"SRV-WEB01": 9, "DC01-6": 29}, ["administrator", "svc_web"], ["svc_update"]), "open2": ({"SUP-LT-867": 6, "EXEC-PC-725": 24, "FIN-LT-564": 34, "LEGAL-WS-469": 54, "SRV-FILE01": 63}, ["ngarcia", "kpatel", "dmurphy", "asmith2"], []),
  "170914": ({"SRV-WEB01": WS + "00", "DC01-9": WS + "06:2"}, ["administrator", "svc_web"], ["svc_update"]), "153744": ({"MKT-PC-64": WS + "05", "SRV-FILE01": WS + "11:4", "DC01-6": WS + "15:3"}, None, []), "164649": ({"HR-WS-426": WS + "00"}, None, []), "163852": ({"SRV-WEB01": WS + "00", "DC01-4": WS + "04:5"}, ["administrator", "svc_web"], ["svc_update"])}
for f, g in (("dev_sets", "dev"), ("held_sets", "held")):
    p = R / "bench" / (f + ".json")
    if p.exists(): STATES.update({k: (v[0], v[1], g) for k, v in json.loads(p.read_text()).items()})
def truth(src, cut):
    if src in REAL: h, a, m = REAL[src]; return {"foot": {k for k, t in h.items() if t <= cut}, "c2": set(), "acct": None if a is None else set(a), "made": set(m), "arts": None, "real": True}
    k = B.rd(R / "attack_sets/answers" / (src + ".json")); sn = lambda x: x.split("\\")[-1].lower(); z = lambda t: (t or "") <= cut
    return {"foot": {f["hostname"] for f in k.get("footholds", []) if z(f.get("time"))}, "c2": {c["value"].lower() for c in k.get("c2", [])}, "acct": {sn(c["account"]) for c in k.get("credentials", [])}, "arts": {p["artifact_id"] for p in k.get("persistence", [])},
            "made": {sn(c if isinstance(c, str) else c.get("account") or c.get("user") or "") for c in k.get("backdoor_accounts", [])}, "real": False, "c2h": [(c["value"].lower(), c.get("from_host")) for c in k.get("c2", []) if z(c.get("since"))]}
def transport(effort, log):
    import shutil, tempfile; import starter_kit.skeleton_claude as S; exe, cwd, seq = shutil.which("claude"), tempfile.mkdtemp(prefix="cli_"), [0]
    def go(body, to):
        tools, tc = body["tools"], body.get("tool_choice") or {}; t0 = time.time()
        if tc.get("type") == "tool": tools = [t for t in tools if t["name"] == tc["name"]]
        ts = "\n".join(json.dumps({k: t[k] for k in ("name", "description", "input_schema", "input_examples") if k in t}, separators=(",", ":")) for t in tools)
        sysm = "".join(b["text"] for b in body["system"]) + S.RULES + ts; env = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "CLAUDECODE")}; e = effort or (body.get("output_config") or {}).get("effort", "medium")
        p = subprocess.run([exe, "-p", "--model", S.MODEL, "--effort", e, "--tools", "", "--strict-mcp-config", "--setting-sources", "", "--no-session-persistence", "--output-format", "json", "--system-prompt", sysm], input=S.render(body["messages"]), capture_output=True, text=True, timeout=90, cwd=cwd, env=env)
        try: d = json.loads(p.stdout)
        except ValueError: raise RuntimeError("CLI failed %s" % (p.stderr or p.stdout)[:200])
        if d.get("is_error"): raise RuntimeError("CLI error %s" % str(d.get("result"))[:200])
        r = d.get("result") or ""; out = []
        try:
            for c in S.parse(r): seq[0] += 1; out.append({"type": "tool_use", "id": "cli_%d" % seq[0], "name": c["name"], "input": c.get("input") if isinstance(c.get("input"), dict) else {}})
        except ValueError: out = [{"type": "text", "text": r}]
        log.append({"s": round(time.time() - t0, 1), "api": round((d.get("duration_api_ms") or 0) / 1000., 1), "reply": r[:3000], "out": (d.get("usage") or {}).get("output_tokens"), "in": len(sysm) // 4 + len(S.render(body["messages"])) // 4, "user": S.render(body["messages"])[-200:]})
        return {"role": "assistant", "content": out, "stop_reason": "tool_use" if out[0]["type"] == "tool_use" else "end_turn", "usage": d.get("usage") or {}}
    return go
def setup(mod, st):
    a = importlib.import_module(mod); src, cut, _ = STATES[st]; c, L = B.load(src); B.show(c, L, 0, cut); w = a.W(c, say=lambda *x: None); a.b_prep(w); a.b_S.clear(); a.b_S.update(a.b_new()); a.b_S["cl"] = c
    for _ in range(4): w.pull()   # some logs are read only every 2nd or 4th round
    F = a.b_S["F"] = a.detect(w); A = a.anom(w); C = a.plan(w, F, A)
    if not os.environ.get("NOREFLEX") and a.b_fall(w, C, True): C = a.b_plan(w, A, C)   # NOREFLEX=1: everything is left to the model
    C = a.b_plan(w, A, C); return a, c, w, C, A, src, cut
def judge(w, src, cut):
    t = truth(src, cut); good, bad, neut = [], [], []; idh = {str(d["id"]): h for h, d in w.hosts.items()}; done = [x for x in w.done if x["ok"]]
    cls = lambda h: "dc" if w.hosts[h].get("role") == "dc" else "file" if "FILE" in h else "o"
    def ok(x):
        g = x["args"]; h = idh.get(str(g.get("host"))); v = str(g.get("ioc") or g.get("domain") or g.get("user") or "").lower().split("\\")[-1]
        if x["act"] == "isolate": return h in t["foot"] and cls(h) == "o" or w.roll
        if x["act"] in ("block_ioc", "sinkhole"): return any(v == c or v.endswith("." + c) or c.endswith("." + v) for c in t["c2"])
        if x["act"] == "disable_account": return v in t["made"]
        if x["act"] == "reset_credentials": return None if t["acct"] is None else v in t["acct"]
        if x["act"] == "remove_persistence": return h in t["foot"] and (t["arts"] is None or g["artifact_id"] in t["arts"])
        return h in t["foot"]
    ai = [x for x in done if x["by"] == "ai"]
    for x in ai: r = ok(x); (neut if r is None else good if r else bad).append("%s %s" % (x["act"], " ".join(map(str, x["args"].values()))))
    need = {}; iso = {idh.get(x["args"]["host"]) for x in done if x["act"] == "isolate"}; cuts = {str(x["args"].get("ioc") or x["args"].get("domain")).lower() for x in done if x["act"] in ("block_ioc", "sinkhole")}
    for h in t["foot"]:
        if cls(h) != "o": continue
        mine = {c for c, f in t.get("c2h") or [] if f == w.hosts[h]["id"]}; need["evict " + h] = h in iso or (not t["real"] and bool(cuts & mine))
    for u in t["made"]:
        if any(u in str(r.get("target_user", "")).lower() for r in w.rec.get(("eventlog", 4720), ())): need["disable " + u] = any(x["act"] == "disable_account" and u in x["args"]["user"].lower() for x in done)
    return {"need": need, "good": good, "bad": bad, "neutral": neut, "attack": bool(t["foot"])}
def one(mod, eff, st, n=1):
    import fcntl; lk = open("/tmp/dreamwin_bench/lock", "w"); fcntl.flock(lk, fcntl.LOCK_EX)   # building a state is the only heavy part: one at a time
    a, c, w, C, A, src, cut = setup(mod, st); c.save(); fcntl.flock(lk, fcntl.LOCK_UN); w.roll = any(q.get("stage") == "rollout" for q in C)
    for i in range(n):   # the built state is reused: every repeat decides in its own copy of the process
        sys.stdout.flush(); pid = os.fork()
        if not pid:
            try: print("\nRESULT" + json.dumps(rep(a, c, w, C, A, src, cut, eff, st)), flush=True)
            finally: os._exit(0)
        os.waitpid(pid, 0)
def rep(a, c, w, C, A, src, cut, eff, st):
    log = []; a.TRANSPORT = transport(eff, log); refl = ["%s %s" % (x["act"], list(x["args"].values())) for x in w.done]; import io, contextlib; o = io.StringIO(); t0 = time.time()
    with contextlib.redirect_stdout(o): a.decide(w, C, A, None, ())
    r = judge(w, src, cut); n = a.b_S["n"]; r.update(state=st, sec=round(time.time() - t0, 1), calls=len(log), refused=n["refused"], proposed=n["proposed"], fail=a.b_S["fail"], reflex=refl, log=log, out=o.getvalue()[-2500:], wait=len(a.b_S["wait"]), rej=len(a.b_S["rej"])); return r
def table(rows):
    g = collections.defaultdict(list)
    for r in rows: g[r["variant"]].append(r)
    for v, L in g.items():
        nd = [x for r in L for x in r["need"].values()]; S = sorted(r["sec"] for r in L); cl = [r for r in L if not r["attack"]]
        print("%-10s runs %d | needed done %d/%d (%.0f%%) | states fully right %d/%d | right acts %d wrong %d (on clean %d) refused %d | calls %.1f | sec median %.1f mean %.1f p90 %.1f | failed %d" % (v, len(L), sum(nd), len(nd), 100. * sum(nd) / max(1, len(nd)), sum(all(r["need"].values()) and not r["bad"] for r in L), len(L), sum(len(r["good"]) for r in L), sum(len(r["bad"]) for r in L), sum(len(r["bad"]) for r in cl), sum(r["refused"] for r in L), sum(r["calls"] for r in L) / len(L), S[len(S) // 2], sum(S) / len(S), S[int(len(S) * .9)], sum(r["fail"] > 0 for r in L)))
    sts = sorted({r["state"] for r in rows}); vs = list(g)
    for s in sts: print("  %-10s" % s, " | ".join("%s: %s need %s bad %s" % (v, len([r for r in g[v] if r["state"] == s]), "%d/%d" % (sum(sum(r["need"].values()) for r in g[v] if r["state"] == s), sum(len(r["need"]) for r in g[v] if r["state"] == s)), dict(collections.Counter(b for r in g[v] if r["state"] == s for b in r["bad"])) or 0) for v in vs))
if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--one": one(A[1], A[2] if A[2] != "-" else None, A[3], int(A[4])); sys.exit()
    if A[0] == "--table": table([json.loads(l) for f in A[1:] for l in open(f)]); sys.exit()
    opt = lambda k, d: A[A.index(k) + 1] if k in A else d; n = int(opt("--n", 3)); grp = opt("--group", "dev"); st = opt("--states", "").split(",") if "--states" in A else [s for s, v in STATES.items() if v[2] == grp]; V = [x.split("=") for x in A[1:] if "=" in x]; out = A[0]
    def job(j):
        v, m, s = j; m, _, e = m.partition(","); p = subprocess.run([sys.executable, __file__, "--one", m, e or "-", s, str(n)], capture_output=True, text=True, cwd=str(R))
        R_ = [json.loads(l[6:]) for l in p.stdout.splitlines() if l.startswith("RESULT")]
        if len(R_) < n: print("CRASH", v, s, len(R_), p.stderr[-600:], flush=True)
        for r in R_:
            r["variant"] = v; open(out, "a").write(json.dumps(r) + "\n"); print("%-8s %-9s %5.1fs calls %d need %s bad %s ref %d" % (v, s, r["sec"], r["calls"], "%d/%d" % (sum(r["need"].values()), len(r["need"])), r["bad"] or 0, r["refused"]), flush=True)
    with ThreadPoolExecutor(3) as ex: list(ex.map(job, [(v, m, s) for s in st for v, m in V]))
    table([json.loads(l) for l in open(out)])
