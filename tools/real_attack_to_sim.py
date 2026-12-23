"""Turn the recorded real attack into a scenario range_sim.py can replay: attack_holdout/real_01 (not committed).
python3 tools/real_attack_to_sim.py
The live day is the recording, unchanged. Its baseline week was never downloaded, so another world's week stands in, renamed to these
hosts, addresses and users. The stage labels were written by hand from the record ids; only the simulator reads them."""
import json, pathlib, sys
R = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(R / "attack_sets"))
import worlds
from engine import BASE, DAY, SOURCES, load
SRC, OUT = R / "raw_data/real_attack_20261223T153744", R / "attack_holdout/real_01"
KIND = {"zeek": "network", "security": "eventlog"}
st = json.loads((SRC / "state.json").read_text())
hosts = [dict(h, isolated=False, encrypted=False) for h in st["hosts"]]
old = json.loads((pathlib.Path(BASE) / "hosts.json").read_text())
old = {h["id"]: h for h in (old["hosts"] if isinstance(old, dict) else old)}
names = {}
for h in hosts:
    o = old[h["id"]]
    for k in ("hostname", "ip") + (("user",) if h["role"] == "workstation" else ()):
        names.setdefault(o[k], h[k])
live = {s: [] for s in SOURCES}
for r in json.loads((SRC / "live_records.json").read_text()):
    s = KIND.get(r["source"], r["source"])
    live[s].append(r)
page = lambda p, rows: (p.parent.mkdir(parents=True, exist_ok=True), p.write_text(json.dumps({"results": rows}, separators=(",", ":"))))
for s in SOURCES:
    week = [r for r in load(str(pathlib.Path(BASE) / "logs" / (s + ".json"))) if r["timestamp"] < DAY]
    page(OUT / s / "0_base.json", json.loads(worlds.rename(json.dumps(week), names)))
    page(OUT / s / "1_live.json", live[s])
span = lambda a, b: set(range(a, b + 1))
STAGES = [("Break-in: Outlook starts odbcconf.exe, which calls out", "T1566", span(487695, 487698)),
          ("Second hidden connection and a way back in", "T1547.001", span(487699, 487716)),
          ("Lists the administrators of every machine", "T1069.002", span(487717, 487779) | span(487845, 487907) | span(488017, 488079)),
          ("Steals passwords from memory", "T1003.001", span(487780, 487781)),
          ("Moves to the file server with svc_srvadmin", "T1047", span(487908, 487926)),
          ("Digs in on the file server and steals passwords", "T1003.001", span(487927, 487946)),
          ("Moves to the domain controller as Administrator", "T1047", span(488080, 488085)),
          ("Digs in on the domain controller", "T1053.005", span(488086, 488103)),
          ("Creates its own administrator, svc_update", "T1136.002", span(488104, 488105)),
          ("Prepares the ransomware through group policy", "T1484.001", span(488178, 488181)),
          ("Ransomware runs", "T1486", span(488182, 488195))]
out = []
for name, tech, ids in STAGES:
    rec, start = {}, "9"
    for s, rs in live.items():
        for r in rs:
            if r["_id"] in ids:
                rec.setdefault(s, []).append(r["_id"]); start = min(start, r["timestamp"])
    assert sum(map(len, rec.values())) == len(ids), (name, len(ids), rec)
    out.append({"name": name, "technique": tech, "what": name, "records": rec, "start": start})
out.sort(key=lambda x: x["start"])
(OUT / "hosts.json").write_text(json.dumps({"hosts": hosts}))
(OUT / "labels.json").write_text(json.dumps({"scenario": "real_01", "level": "very_hard", "title": "Recorded real attack, 2026-12-23 15:37",
    "attacked_hosts": ["MKT-PC-64", "SRV-FILE01", "DC01-6"], "accounts": ["CORP\\svc_srvadmin", "CORP\\Administrator", "CORP\\svc_update"],
    "indicators": ["193.42.253.29", "104.16.85.20", "20.190.159.0"], "stages": out}))
print("real_01:", {s: len(v) for s, v in live.items()}, [(x["start"][11:16], x["name"][:30]) for x in out])
