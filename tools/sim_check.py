"""Replays the actions of a defended real run in the simulator at the same seconds and compares with the official scorecard (no agent, no waiting).
python3 tools/sim_check.py SCENARIO [RUN]      RUN: runs/RUN_steps.jsonl + RUN_scorecard.json; without RUN nobody defends. The query cost is taken from the scorecard."""
import json, pathlib, sys
R = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(R)); sys.dont_write_bytecode = True
import range_sim
scen, run = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None; opt = dict(a.split("=") for a in sys.argv[3:])
s = range_sim.Sim(scen, baseline=False, head=0, **opt); now = [0.0]; s.timer = lambda: now[0]; s.play(); acts = []
if run:
    f = R / "runs" / (run + "_steps.jsonl"); probe = R / "runs" / (run + "_probe.jsonl"); S = [json.loads(x) for x in (f if f.exists() else probe).read_text().splitlines()]; card = json.loads((R / "runs" / (run + "_scorecard.json")).read_text())
    if not f.exists(): acts = [(x["at"], x["result"]["action"], x["result"]["params"]) for x in S if "act" in x and "action" in x["result"]]      # probe scripts write seconds since the start
    else:
      tick = [(x["at"], x["reply"]["ticks"]) for x in S if x.get("path") == "/score" and "ticks" in x.get("reply", {})] + [(x["at"], x["reply"]["tick"]) for x in S if x.get("path", "").startswith("/actions/") and "tick" in (x.get("reply") or {})]; tick.sort(); t0 = next(a for a, t in tick if t == tick[-1][1]) - card["seconds_since_engage"]
      acts = [(x["at"] - t0, x["path"].split("/")[-1], x["body"] or {}) for x in S if x.get("method") == "POST" and x["path"].startswith("/actions/")]
    s.cost = card["query_cost_total"]

out = []
for t, a, b in acts:
    while now[0] < t and not s.over: now[0] = min(t, now[0] + .5); s.advance()
    try: s.act(a, b)
    except range_sim.Fail as e: print("refused", a, b, e.args)
while not s.over and now[0] < 400: now[0] += .5; s.advance()
c = s.report(); print(scen, run or "undefended", "->", c["outcome"], "score", c["score_v2"], "ticks", c["ticks"], "end %.0f s" % now[0], "encrypted", len(s.enc)); print("  marks", {k: (v["tick"], v["real"]) for k, v in s.mark.items()}, "foot", c["footholds"])
if run:
    o = card["components_v2"]; m = dict(c["components"], **{k: -v for k, v in c["penalties"].items()}); print("  %-22s %9s %9s" % ("", "official", "simulator"))
    for k in o: print("  %-22s %9.1f %9.1f" % (k, o[k], m[k]))
    print("  %-22s %9.1f %9.1f" % ("score", card["score_v2"], c["score_v2"])); print("  %-22s %9s %9s" % ("outcome", card["outcome"], c["outcome"]))
    A = [(b["action"], b["verdict"]) for b in card["breakdown"]]; B = [(x["action"], x["verdict"]) for x in c["actions"]]; import collections as C
    print("  verdicts official", dict(C.Counter(A))); print("  verdicts simulator", dict(C.Counter(B)))
else: print("  ", c["components"], c["penalties"], c["stages_happened"])
