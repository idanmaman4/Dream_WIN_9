"""python3 tools/bench_scan.py NAME [steps]: cases and open acts after every visible step (agent of AGENT=module)"""
import importlib, os, sys, time, pathlib
sys.path[:0] = [str(pathlib.Path(__file__).resolve().parent), str(pathlib.Path(__file__).resolve().parent.parent)]
import bench_world as B
a = importlib.import_module(os.environ.get("AGENT", "defender_agent"))
def steps(L, n=14):
    k = sorted({x[0] for x in L}) if not isinstance(L[0][0], str) else sorted({x[0][:15] + "~" for x in L})
    k = [x for i, x in enumerate(k) if isinstance(x, str) or i == len(k) - 1 or k[i + 1] - x > 1]; return k
if __name__ == "__main__":
    c, L = B.load(sys.argv[1]); w = a.W(c, say=lambda *x: None); i = 0; last = ""; t0 = time.time()
    for x in steps(L):
        i = B.show(c, L, i, x); w.pull(); F = a.detect(w); C = a.plan(w, F, [])
        o = "\n".join(["   %s %.2f %s | %s" % (q["id"], q["conf"], q["stage"], " ".join("%s%s:%.2f" % (h, "*" if d["foot"] else "", d["conf"]) for h, d in q["hosts"].items())) + "".join("\n      %s %s %.2f ev%s" % (y["act"], list(y["args"].values()), y["conf"], len(y["ev"])) for y in q["acts"][:7]) for q in C[:4]])
        if o != last: print("@", x, len(c.rows["sysmon"]), "miss", c.miss, "%.0fs" % (time.time() - t0)); print("   L3:", sorted({f["k"] + "@" + f["h"] for f in F if f["lvl"] > 2})); print(o); last = o
    print(getattr(w, "d_err", None), getattr(w, "p_err", None)); c.save()
