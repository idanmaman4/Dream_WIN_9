#!/usr/bin/env python3
"""Static detection rules for the range logs. Standard library only.

    python3 static_rules.py raw_data/<time>          # findings for one data folder
    python3 static_rules.py --evaluate attack_data   # score the rules against the answer keys

The last day in the folder is checked against the earlier days. Three kinds of rule:
  shape   one program does something to one target, minus known-good cases  (idea: Microsoft ASR)
  new     something that never happened on the earlier days                 (idea: Elastic "new terms")
  count   many related events in a short time                               (idea: Elastic threshold/sequence)
A finding carries graph edges (from, relation, to), so findings that share a node can be joined.
The rules are written from scratch; `idea` names the public rule that inspired each one.
"""
import argparse
import json
import pathlib
import re
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime

OFFICE = {"winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "onenote.exe", "msaccess.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe"}
SERVERS = {"w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "tomcat9.exe", "php-cgi.exe", "java.exe"}
SYSTEM_TOOLS = SHELLS | {"svchost.exe", "lsass.exe", "services.exe", "msdtc.exe", "taskhostw.exe", "vssadmin.exe", "curl.exe", "spoolsv.exe", "dllhost.exe"}
LSASS_OK = {"msmpeng.exe", "werfaultsecure.exe", "mrt.exe", "svchost.exe", "wmiprvse.exe", "csrss.exe", "wininit.exe"}
STRONG, MEDIUM, WEAK = 3, 2, 1
RULES = []


def rule(name, technique, kind, idea):
    def add(fn):
        RULES.append((fn.__name__, name, technique, kind, idea, fn)); return fn
    return add


def base(path):
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def options(cmd):
    """How a command is used, without its values: the set of -options and /options."""
    return tuple(sorted(set(re.findall(r"(?:^|\s)([-/][a-z]+)\b", str(cmd or "").lower()))))


def secs(r):
    return datetime.fromisoformat(r["timestamp"].replace("Z", "")).timestamp()


class Data:
    def __init__(self, folder, hosts=None):
        folder = pathlib.Path(folder); self.logs = {}
        for d in sorted(p for p in folder.iterdir() if p.is_dir()):
            self.logs[d.name] = [r for f in sorted(d.glob("*.json")) for r in json.loads(f.read_bytes()).get("results", [])]
        rows = [r for v in self.logs.values() for r in v]
        self.day = max(r["timestamp"] for r in rows)[:10]
        f = folder / "hosts.json"
        if not f.exists():
            f = sorted((pathlib.Path(__file__).resolve().parent / "data").glob("*Z"))[-1] / "hosts.json"
        h = json.loads(f.read_text()); h = h["hosts"] if isinstance(h, dict) else h
        self.hosts = h
        self.host = {x["ip"]: x["hostname"] for x in h}; self.role = {x["hostname"]: x["role"] for x in h}
        self.old, self.now = defaultdict(list), defaultdict(list)
        for k, v in self.logs.items():
            for r in v: (self.now if r["timestamp"][:10] == self.day else self.old)[(k, r.get("event_id", r.get("log")))].append(r)

    def name(self, ip):
        return self.host.get(ip, ip)

    def new(self, key, fn):
        """Today's records whose fn(record) never occurred on the earlier days."""
        seen = {fn(r) for r in self.old[key]}; return [r for r in self.now[key] if fn(r) not in seen]


def windows(rows, key, seconds, what, least):
    """Groups with at least `least` distinct what(r) inside `seconds`; yields (key, all records in such windows)."""
    groups = defaultdict(list)
    for r in rows: groups[key(r)].append((secs(r), r))
    for k, g in groups.items():
        g.sort(key=lambda x: x[0]); hit, left, live = set(), 0, Counter()
        for i, (t, r) in enumerate(g):
            live[what(r)] += 1
            while g[left][0] < t - seconds:
                old = what(g[left][1]); live[old] -= 1; left += 1
                if not live[old]: del live[old]
            if len(live) >= least: hit.update(range(left, i + 1))
        if hit: yield k, [g[i][1] for i in sorted(hit)]


def found(level, host, edges, rows, note):
    return {"level": level, "host": host, "edges": edges, "ids": [r["_id"] for r in rows], "start": min(r["timestamp"] for r in rows), "end": max(r["timestamp"] for r in rows), "note": note}


# -- programs and files ----------------------------------------------------------------------
@rule("Office starts a script tool in a new way", "T1204.002", "shape + new", "ASR d4f940ab, 26190899; Elastic: Suspicious MS Office Child Process")
def office_child(d):
    for r in d.new(("sysmon", 1), lambda r: (base(r["parent_image"]), base(r["image"]), options(r["command_line"]))):
        if base(r["parent_image"]) in OFFICE and base(r["image"]) in SHELLS:
            yield found(MEDIUM, r["host"], [(base(r["parent_image"]), "starts", base(r["image"]))], [r], r["command_line"])


@rule("Password memory read by an unexpected program", "T1003.001", "shape + new", "ASR 9e6c4e1f; Elastic: LSASS Memory Dump Handle Access")
def lsass_read(d):
    seen = {base(r["source_image"]) for r in d.old["sysmon", 10]}
    for r in d.now["sysmon", 10]:
        b = base(r["source_image"])
        if base(r["target_image"]) == "lsass.exe" and b not in LSASS_OK and b != "werfault.exe":
            yield found(WEAK if b in seen else STRONG, r["host"], [(b, "reads memory of", "lsass.exe")], [r], b + (" (also happens on normal days)" if b in seen else " never did this before"))


@rule("Remote tool PsExec starts a shell", "T1569.002", "shape + new", "ASR d1e49aac")
def psexec_child(d):
    for r in d.new(("sysmon", 1), lambda r: (base(r["parent_image"]), base(r["image"]))):
        if base(r["parent_image"]) == "psexesvc.exe": yield found(STRONG, r["host"], [("psexesvc.exe", "starts", base(r["image"]))], [r], r["command_line"])


@rule("System tool name running from the wrong folder", "T1036.005", "shape", "ASR c0033c00; Elastic: Potential Masquerading as Svchost")
def wrong_folder(d):
    for r in d.now["sysmon", 1]:
        if base(r["image"]) in SYSTEM_TOOLS and not re.match(r"(?i)c:\\windows\\(system32|syswow64)\\", r["image"]):
            yield found(STRONG, r["host"], [(base(r["parent_image"]), "starts", r["image"])], [r], r["image"])


@rule("Web or database server starts a shell", "T1190", "shape", "Elastic: Execution via MSSQL xp_cmdshell")
def server_shell(d):
    for r in d.now["sysmon", 1]:
        if base(r["parent_image"]) in SERVERS and base(r["image"]) in SHELLS: yield found(STRONG, r["host"], [(base(r["parent_image"]), "starts", base(r["image"]))], [r], r["command_line"])


@rule("Program never seen before, in a user-writable folder", "T1204", "new", "ASR 01443614 (prevalence)")
def unknown_program(d):
    seen = {r["image"].lower() for r in d.old["sysmon", 1]}
    for r in d.now["sysmon", 1]:
        if r["image"].lower() not in seen and re.search(r"(?i)\\(users|programdata|temp)\\", r["image"]): yield found(MEDIUM, r["host"], [(r["host"], "runs", r["image"])], [r], r["image"])


@rule("Server program writes a web script", "T1505.003", "shape", "ASR a8f5898e; Elastic: Potential IIS Web Shell File Creation")
def web_script(d):
    for r in d.now["sysmon", 11]:
        if d.role.get(r["host"]) != "workstation" and re.search(r"(?i)\.(aspx?|ashx|php|jspx?)$", r["target_filename"]): yield found(STRONG, r["host"], [(base(r["image"]), "writes", r["target_filename"])], [r], r["target_filename"])


@rule("Many files rewritten with a new ending", "T1486", "count + new", "ASR c1db55ab")
def mass_rewrite(d):
    ext = lambda r: base(r["target_filename"]).rsplit(".", 1)[-1]
    for h, g in windows(d.new(("sysmon", 11), ext), lambda r: r["host"], 300, lambda r: r["target_filename"], 10): yield found(STRONG, h, [(base(g[0]["image"]), "rewrites files on", h)], g, f"{len(g)} files ending in .{ext(g[0])}")


@rule("Backup copies deleted", "T1490", "shape", "Elastic: Volume Shadow Copy Deleted via VssAdmin")
def shadow_delete(d):
    for r in d.now["sysmon", 1]:
        if re.search(r"(?i)(vssadmin|wmic|wbadmin).*(delete|resize)", r["command_line"]): yield found(STRONG, r["host"], [(base(r["parent_image"]), "deletes backups on", r["host"])], [r], r["command_line"])


@rule("Same new scheduled task on many machines", "T1484.001", "count + new", "Elastic: Scheduled Task Execution at Scale via GPO")
def task_everywhere(d):
    for c, g in windows(d.new(("eventlog", 4698), lambda r: r["command"]), lambda r: r["command"], 1800, lambda r: r["host"], 5):
        for r in g: yield found(STRONG, r["host"], [(c, "scheduled on", r["host"])], [r], c)


@rule("New scheduled task runs from a user-writable folder", "T1053.005", "shape + new", "Elastic: Remote Scheduled Task Creation")
def odd_task(d):
    for r in d.new(("eventlog", 4698), lambda r: r["command"]):
        if re.search(r"(?i)\\(users|programdata|temp)\\", r["command"]): yield found(MEDIUM, r["host"], [(r["task_name"], "runs", r["command"])], [r], r["command"])


# -- accounts and the directory ---------------------------------------------------------------
@rule("One machine fails to log on as many accounts", "T1110.003", "count", "Elastic: Multiple Logon Failure Followed by Logon Success")
def spray(d):
    for ip, g in windows([r for r in d.now["eventlog", 4625] if r["ip_address"] != "-"], lambda r: r["ip_address"], 3600, lambda r: r["target_user"], 8): yield found(STRONG, d.name(ip), [(d.name(ip), "fails logon as", u) for u in sorted({r["target_user"] for r in g})], g, f"{len({r['target_user'] for r in g})} accounts")


@rule("Weakly encrypted service tickets", "T1558.003", "new + count", "Elastic: Newly Observed RC4 Kerberos Service Ticket Request")
def weak_tickets(d):
    weak = lambda r: (r["target_user"], r["service_name"], r["ticket_encryption"])
    for (u, ip), g in windows([r for r in d.new(("eventlog", 4769), weak) if r["ticket_encryption"] in ("0x17", "0x18")], lambda r: (r["target_user"], r["ip_address"]), 60, lambda r: r["service_name"], 3): yield found(STRONG, d.name(ip), [(u, "asks weak ticket for", r["service_name"]) for r in g], g, f"{len(g)} tickets")


@rule("Directory copied by something that is not a domain controller", "T1003.006", "shape", "Elastic: Potential Credential Access via DCSync")
def dcsync(d):
    # Elastic skips accounts ending in $. We check the address instead, or a stolen DC account slips through.
    groups = defaultdict(list)
    for r in d.now["eventlog", 4662]:
        if "Replication-Get-Changes" in r.get("access", "") and d.role.get(d.name(r.get("ip_address"))) != "dc": groups[r["ip_address"], r["subject_user"]].append(r)
    for (ip, u), g in groups.items(): yield found(STRONG, d.name(ip), [(d.name(ip), "copies directory as", u)], g, u)


@rule("Machine account used from another machine", "T1550", "shape", "Elastic: Potential Computer Account NTLM Relay Activity")
def borrowed_machine(d):
    groups = defaultdict(list)
    for k in (4768, 4769, 4624):
        for r in d.now["eventlog", k]:
            u = r["target_user"].split("\\")[-1]
            if u.endswith("$") and r["ip_address"] in d.host and d.host[r["ip_address"]] != u[:-1]: groups[r["ip_address"], u].append(r)
    for (ip, u), g in groups.items(): yield found(STRONG, d.name(ip), [(d.name(ip), "acts as", u)], g, u)


@rule("Computer takes a domain controller's name", "T1649", "shape", "our own, from the Sophos ARTEX lab report")
def takes_dc_name(d):
    dcs = {h.lower() for h, x in d.role.items() if x == "dc"}
    for r in d.now["eventlog", 5136]:
        if r.get("attribute") == "dNSHostName" and r["value"].split(".")[0].lower() in dcs: yield found(STRONG, r["host"], [(r["subject_user"], "renames", r["object_name"]), (r["object_name"], "claims to be", r["value"])], [r], f"{r['object_name']} -> {r['value']}")


@rule("Password reset by a non-administrator", "T1098", "shape", "Elastic: Account Password Reset Remotely")
def user_reset(d):
    for r in d.now["eventlog", 4724]:
        if not re.search(r"(?i)admin|svc_", r["subject_user"]): yield found(MEDIUM, r["host"], [(r["subject_user"], "resets password of", r["target_user"])], [r], r["target_user"])


@rule("New account made administrator", "T1136.002", "count", "Elastic: account creation and group change rules")
def new_admin(d):
    made = {r["target_user"]: r for r in d.now["eventlog", 4720]}
    for r in d.now["eventlog", 4732]:
        if r["target_user"] in made: yield found(STRONG, r["host"], [(r["subject_user"], "creates admin", r["target_user"])], [made[r["target_user"]], r], r["target_user"])


@rule("Security log cleared", "T1070.001", "shape", "Elastic: event log cleared rules")
def log_cleared(d):
    for r in d.now["eventlog", 1102]: yield found(STRONG, r["host"], [(r["subject_user"], "clears log on", r["host"])], [r], r["subject_user"])


@rule("Burst of directory queries", "T1087.002", "count", "our own, from reported AI-agent speed")
def query_burst(d):
    rows = [r for r in d.now["eventlog", 4769] if r["service_name"].startswith("LDAP/")]
    for (u, ip), g in windows(rows, lambda r: (r["target_user"], r["ip_address"]), 30, lambda r: r["_id"], 10): yield found(MEDIUM, d.name(ip), [(u, "queries fast", "directory")], g, f"{len(g)} queries")


@rule("Account opens file shares for the first time", "T1039", "new", "Elastic new-terms approach")
def new_share_user(d):
    groups = defaultdict(list)
    for r in d.new(("eventlog", 5140), lambda r: r["target_user"]): groups[r["target_user"], r["ip_address"]].append(r)
    for (u, ip), g in groups.items(): yield found(MEDIUM, d.name(ip), [(u, "opens", r["share_name"]) for r in g], g, u)


# -- network ------------------------------------------------------------------------------------
def outside(d):
    """Today's connections to outside addresses that no machine contacted on earlier days."""
    seen = {r["id.resp_h"] for r in d.old["network", "conn"]}
    return [r for r in d.now["network", "conn"] if r["id.resp_h"] not in seen and r["id.resp_h"] not in d.host]


@rule("Regular check-ins to a new outside address", "T1071.001", "count + new", "Elastic beaconing approach")
def beacon(d):
    groups, users = defaultdict(list), defaultdict(set)
    for r in outside(d): groups[r["id.orig_h"], r["id.resp_h"]].append(r); users[r["id.resp_h"]].add(r["id.orig_h"])
    for (src, dst), g in groups.items():
        t = sorted(secs(r) for r in g); gaps = sorted(b - a for a, b in zip(t, t[1:]))
        if len(g) < 12 or len(users[dst]) > 5 or t[-1] - t[0] < 1800: continue
        mid = gaps[len(gaps) // 2]; spread = (gaps[len(gaps) * 3 // 4] - gaps[len(gaps) // 4]) / max(mid, 1)
        yield found(STRONG if spread < .7 else MEDIUM, d.name(src), [(d.name(src), "keeps calling", dst)], g, f"{len(g)} connections, usually {mid:.0f}s apart, spread {spread:.2f}")


@rule("Server calls a new outside address", "T1105", "new", "Elastic new-terms approach")
def server_out(d):
    groups = defaultdict(list)
    for r in outside(d):
        if d.role.get(d.name(r["id.orig_h"]), "workstation") != "workstation": groups[r["id.orig_h"], r["id.resp_h"]].append(r)
    for (src, dst), g in groups.items(): yield found(STRONG, d.name(src), [(d.name(src), "calls", dst)], g, dst)


@rule("Large upload to a new outside address", "T1041", "count + new", "our own")
def upload(d):
    groups = defaultdict(list)
    for r in outside(d): groups[r["id.orig_h"], r["id.resp_h"]].append(r)
    for (src, dst), g in groups.items():
        mb = sum(r["orig_bytes"] for r in g) / 1e6
        if mb > 100: yield found(STRONG, d.name(src), [(d.name(src), "uploads to", dst)], g, f"{mb:,.0f} MB")


@rule("One machine tries many new internal ports", "T1046", "count + new", "Elastic port scan rules")
def scan(d):
    rows = [r for r in d.new(("network", "conn"), lambda r: (r["id.orig_h"], r["id.resp_h"], r["id.resp_p"])) if r["id.resp_h"] in d.host]
    for src, g in windows(rows, lambda r: r["id.orig_h"], 600, lambda r: (r["id.resp_h"], r["id.resp_p"]), 8): yield found(STRONG, d.name(src), [(d.name(src), "probes", d.name(x)) for x in sorted({r["id.resp_h"] for r in g})], g, f"{len(g)} tries")


@rule("Long one-time names under one domain", "T1071.004", "count", "Elastic: Potential DNS Exfiltration via Excessive Chunked Queries")
def dns_tunnel(d):
    rows = [r for r in d.now["dnsserver", 256] if len(r["query_name"].split(".")[0]) >= 30]
    for (ip, zone), g in windows(rows, lambda r: (r["client_ip"], r["query_name"].split(".", 1)[-1]), 3600, lambda r: r["query_name"], 20): yield found(STRONG, d.name(ip), [(d.name(ip), "sends data by DNS to", zone)], g, f"{len(g)} names")


@rule("One visitor floods the website", "T1595", "count", "Elastic web scan rules")
def web_flood(d):
    groups = defaultdict(list)
    for r in d.now["weblogs", None]:
        if r["remote_ip"] not in d.host: groups[r["remote_ip"]].append(r)
    for ip, g in groups.items():
        missing = sum(r["status"] == 404 for r in g)
        if len(g) >= 100 or (missing >= 15 and missing / len(g) > .5): yield found(MEDIUM, g[0]["host"], [(ip, "floods", g[0]["host"])], g, f"{len(g)} requests, {missing} not found")


def run(d):
    out = []
    for key, name, tech, kind, idea, fn in RULES: out += [dict(f, rule=key, name=name, technique=tech) for f in fn(d)]
    return sorted(out, key=lambda f: f["start"])


def verdicts(findings):
    """A machine is flagged by one strong finding, or by two different weaker rules that include a medium one."""
    by = defaultdict(lambda: defaultdict(int))
    for f in findings: by[f["host"]][f["rule"]] = max(by[f["host"]][f["rule"]], f["level"])
    return {h: sum(r.values()) for h, r in by.items() if max(r.values()) == STRONG or (len(r) >= 2 and max(r.values()) == MEDIUM)}


def score(folder):
    d = Data(folder); L = json.loads((folder / "labels.json").read_text()); fs = run(d); ours = {i for s in L["stages"] for v in s["records"].values() for i in v}
    rules = Counter(); wrong = Counter(); hit = set()
    for f in fs:
        good = bool(ours & set(f["ids"])); (rules if good else wrong)[f["rule"]] += 1
        if good: hit |= set(f["ids"])
    missed = [f"{s['stage']}. {s['name']}" for s in L["stages"] if not hit & {i for v in s["records"].values() for i in v}]
    flagged, real = set(verdicts(fs)), {h for h in L["attacked_hosts"]}; strong = [f["start"] for f in fs if f["level"] == STRONG and ours & set(f["ids"])]
    return dict(name=folder.name, stages=len(L["stages"]), missed=missed, right=len(flagged & real), real=len(real), extra=sorted(flagged - real), rules=rules, wrong=wrong,
                began=min(s["start"] for s in L["stages"])[11:16], first=min(strong)[11:16] if strong else "-", weak_wrong=sum(1 for f in fs if f["level"] == WEAK and not ours & set(f["ids"])))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("folder", type=pathlib.Path); p.add_argument("--evaluate", action="store_true"); p.add_argument("--json", action="store_true", help="print findings as JSON")
    a = p.parse_args()
    if a.evaluate:
        with ProcessPoolExecutor(3) as pool: res = list(pool.map(score, sorted(x for x in a.folder.iterdir() if (x / "labels.json").exists())))
        good, bad = Counter(), Counter()
        for r in res:
            good += r["rules"]; bad += r["wrong"]
            print(f"\n{r['name']}\n  steps noticed {r['stages'] - len(r['missed'])}/{r['stages']}   attacked machines flagged {r['right']}/{r['real']}   began {r['began']}, first strong finding {r['first']}\n  other machines flagged: {', '.join(r['extra']) or 'none'}")
            if r["missed"]: print("  steps missed: " + "; ".join(r["missed"]))
        print("\nfindings per rule (correct / wrong)")
        for key, name, *_ in RULES: print(f"  {good[key]:>4} / {bad[key]:<4} {name}")
        return
    d = Data(a.folder); fs = run(d)
    if a.json: print(json.dumps(fs, indent=1)); return
    print(f"checking {d.day} against the earlier days\n")
    c = Counter((f["level"], f["name"]) for f in fs)
    for (lv, n), k in sorted(c.items(), reverse=True): print(f"  {({3: 'strong', 2: 'medium', 1: 'weak'})[lv]:<7}{k:>5}  {n}")
    print("\nmachines flagged:", ", ".join(f"{h} ({s})" for h, s in sorted(verdicts(fs).items(), key=lambda x: -x[1])) or "none")
    for f in [f for f in fs if f["level"] > WEAK][:25]: print(f"  {f['start'][11:19]} {f['host']:<14}{f['name']}: {f['note'][:90]}")


if __name__ == "__main__":
    main()
