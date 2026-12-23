"""Builds all evaluation sets.   python generate.py [set_05 ...]

Reads the clean export in ../Dream_WIN_9/data, writes sets/ (what an agent may see) and answers/ (what it may not).
"""
import os, sys
from engine import HERE, stamp, SYS, S32, PS, TICK, CUT, Pid, SERVERS
from moves import Range, ADMIN

MIN = 60
WK = ["WKS%02d" % i for i in range(25)]


def rest(s, *skip):
    order = [h for h in WK + list(SERVERS) if h not in skip]
    s.r.shuffle(order)
    return order + ["DC01"]


def phishing_to_gpo(s):
    s.t = s.r.uniform(8, 25) * MIN
    ep = s.endpoint()
    a = s.phish("WKS07", "word", ep)
    s.c2(a, ep, "web", (1, 2.5))
    s.wait(1, 4); s.look(a, 5)
    s.wait(1, 4); s.persist(a, "run")
    s.wait(2, 6); s.dump(a, "comsvcs", [(a.user, "user"), (ADMIN, "domain_admin")])
    s.wait(1, 4); s.sweep(a, ["SRV-FILE", "SRV-SQL", "DC01"])
    s.wait(2, 5); b = s.move(a, "SRV-FILE", ADMIN, "service"); s.c2(b, ep, "web", (1, 3))
    s.wait(2, 5); s.persist(b, "service")
    s.wait(2, 6); c = s.move(b, "DC01", ADMIN, "service"); s.c2(c, ep, "web", (2, 4))
    s.wait(2, 5); s.dump(c, "ntds", [("CORP\\svc_backup", "local_admin")])
    s.wait(3, 7); s.ransom(c, "gpo", rest(s))
    s.close(a, b, c)


def drive_by_wmi(s):
    s.t = s.r.uniform(20, 45) * MIN
    ep = s.endpoint()
    a = s.phish("WKS22", "drive-by", ep)
    s.c2(a, ep, "web", (1.5, 4), chat=2)
    s.wait(1, 5); s.look(a, 4, shell=False)
    s.wait(2, 5); s.persist(a, "task")
    s.wait(2, 8); s.dump(a, "tool", [(a.user, "user"), ("CORP\\svc_helpdesk", "local_admin")])
    s.wait(1, 5); s.failed_move(a, "SRV-SQL")
    s.wait(2, 6); b = s.move(a, "WKS04", "CORP\\svc_helpdesk", "wmi"); s.c2(b, ep, "web", (2, 4))
    s.wait(2, 6); s.persist(b, "task")
    s.wait(1, 5); s.dump(b, "memory", [(s.user_of("WKS04"), "user")])
    s.wait(2, 6); c = s.move(b, "WKS13", "CORP\\svc_helpdesk", "wmi"); s.c2(c, ep, "web", (2, 5))
    s.wait(1, 4); s.look(c, 4)
    s.wait(2, 6); s.dump(c, "comsvcs", [(ADMIN, "domain_admin")])
    s.wait(2, 6); d = s.move(c, "SRV-MGMT", ADMIN, "wmi"); s.c2(d, ep, "web", (2, 4))
    s.wait(3, 9); s.cover(d)
    s.wait(2, 6); s.ransom(d, "psexec", rest(s, "SRV-MGMT"))
    s.close(a, b, c, d)


def stolen_account(s):
    """No malware at the start: a stolen server account signs in from a workstation."""
    s.t = s.r.uniform(30, 60) * MIN
    ep, src = s.endpoint(), "WKS16"
    from engine import Foothold
    acct = "CORP\\svc_mgmtadmin"
    lid = s.lid()
    s.set("initial access", "T1078", "Stolen account %s signs in on %s" % (acct, s.hn(src)))
    s.logon(src, acct, 10, s.ip("WKS02"), lid)
    s.few(30, 100)
    pid = s.proc(src, "C:\\Windows\\explorer.exe", PS, '"%s"' % PS, acct, lid)
    a = s.foothold(src, acct, lid, PS, pid, '"%s"' % PS); a.payload = PS
    s.wait(1, 4); s.look(a, 5, shell=False)
    s.wait(2, 8); b = s.move(a, "SRV-MGMT", acct, "rdp")
    s.wait(1, 4)
    s.set("command and control", "T1105", "Tool pulled to %s" % s.hn("SRV-MGMT"))
    s.fetch("SRV-MGMT", PS, b.user, b.pid, ep, 640000)
    img = "C:\\ProgramData\\Intel\\DSA\\DSATray.exe"
    s.file("SRV-MGMT", PS, img, b.user, b.pid); s.few(3, 20)
    pid = s.proc("SRV-MGMT", PS, img, img, b.user, b.lid, b.pid, own=True)
    c = s.foothold("SRV-MGMT", b.user, b.lid, img, pid, img); c.payload = img
    s.c2(c, ep, "ip", (3, 8))
    s.wait(2, 6); s.persist(c, "service")
    s.wait(4, 10); s.dump(c, "memory", [(acct, "local_admin"), (ADMIN, "domain_admin")])
    s.wait(5, 12); d = s.move(c, "SRV-FILE", ADMIN, "winrm"); s.c2(d, ep, "ip", (3, 8))
    s.wait(3, 8); s.steal(d, ep)
    s.close(a, c, d)


def excel_quiet_backdoor(s):
    s.t = s.r.uniform(10, 35) * MIN
    ep, ep2 = s.endpoint(False), s.endpoint(False)
    a = s.phish("WKS14", "excel", ep)
    s.c2(a, ep, "quiet", (1, 3), chat=3)
    s.wait(3, 7); s.look(a, 3, shell=False)
    s.wait(2, 6); s.persist(a, "task")
    s.wait(3, 8); s.roast(a, weak=True); s.stolen("CORP\\svc_sqladmin", "local_admin", "WKS14")
    s.wait(5, 12); b = s.move(a, "SRV-SQL", "CORP\\svc_sqladmin", "task"); s.c2(b, ep2, "quiet", (1, 4), chat=2)
    s.wait(3, 8); s.dump(b, "comsvcs", [(ADMIN, "domain_admin")])
    s.wait(3, 9); c = s.move(b, "DC01", ADMIN, "task"); s.c2(c, ep2, "quiet", (2, 5))
    s.wait(2, 6); s.backdoor(c, s.pick("svc_backup2", "helpdesk_adm", "svc_sccm"))
    s.wait(6, 14); s.ransom(c, "gpo", rest(s))
    s.close(a, b, c)


def html_app_two_channels(s):
    """Early phase only: three footholds with a fallback channel, no ransomware yet."""
    s.t = s.r.uniform(50, 80) * MIN
    e1, e2 = s.endpoint(), s.endpoint()
    a = s.phish("WKS11", "hta", e1)
    s.c2(a, [e1, e2], "web", (1.5, 4))
    keep = s.t; s.t += 9 * MIN; s.helpdesk("WKS13"); s.t = max(keep, s.t - 5 * MIN)
    s.wait(1, 4); s.look(a, 5)
    s.wait(3, 7); s.persist(a, "run")
    s.wait(3, 8); s.dump(a, "memory", [(a.user, "user"), ("CORP\\svc_helpdesk", "local_admin")])
    s.wait(3, 8); b = s.move(a, "WKS20", "CORP\\svc_helpdesk", "service"); s.c2(b, [e2, e1], "web", (2, 5))
    s.wait(2, 6); s.persist(b, "service")
    s.wait(5, 10); c = s.move(b, "SRV-PRINT", "CORP\\svc_helpdesk", "winrm"); s.c2(c, [e1, e2], "web", (2, 6))
    s.wait(2, 6); s.look(c, 4)
    s.close(a, b, c)


def dns_channel(s):
    s.t = s.r.uniform(15, 40) * MIN
    ep, drop = s.endpoint(), s.endpoint()
    a = s.phish("WKS17", "word", drop)
    for v, kind in zip(drop, ("domain", "ip")):
        s.facts["c2"].append(dict(value=v, kind=kind, from_host="WKS17", style="download", since=stamp(s.t)))
    s.c2(a, ep, "dns", (.7, 2.5), chat=4)
    s.wait(3, 8); s.look(a, 4)
    s.wait(2, 6); s.dump(a, "sam", [("CORP\\svc_helpdesk", "local_admin")])
    s.wait(2, 6); s.persist(a, "task")
    s.wait(2, 5); s.failed_move(a, "WKS09")
    s.wait(3, 8); b = s.move(a, "WKS23", "CORP\\svc_helpdesk", "service"); s.c2(b, ep, "dns", (1, 3), chat=3)
    s.wait(3, 8); s.dump(b, "tool", [(s.user_of("WKS23"), "user"), (ADMIN, "domain_admin")])
    s.wait(3, 8); c = s.move(b, "SRV-FILE", ADMIN, "service"); s.c2(c, ep, "dns", (1, 4), chat=3)
    s.wait(3, 8); s.persist(c, "service")
    s.wait(6, 12); s.ransom(c, "psexec", rest(s, "SRV-FILE")[:14])
    s.close(a, b, c)


def smash(s):
    """Whole chain in well under an hour."""
    s.t = s.r.uniform(95, 120) * MIN
    ep = s.endpoint(False)
    a = s.phish("WKS01", "word", ep)
    s.c2(a, ep, "ip", (.5, 1.2))
    s.few(20, 90); s.look(a, 3)
    s.wait(1, 2); s.dump(a, "comsvcs", [(a.user, "user"), (ADMIN, "domain_admin")])
    s.wait(1, 2); s.persist(a, "run")
    s.wait(1, 2); b = s.move(a, "DC01", ADMIN, "service"); s.c2(b, ep, "ip", (.5, 1.5))
    s.wait(1, 2); s.cover(b)
    s.wait(1, 2); s.ransom(b, "gpo", rest(s), per_tick=(2, 4))
    s.close(a, b)


def hides_as_admin(s):
    """Slow, built-in tools only, copies the Administrator's daily PsExec habit, beacons through a shared address."""
    s.t = s.r.uniform(12, 30) * MIN
    name = s.pick("assets7-relay.jsdelivr-cdn.net", "docs-sync.githubassets.cloud")
    ep = (name, "104.16.85.20")
    a = s.phish("WKS18", "excel", ep)
    s.c2(a, ep, "shared-ip", (4, 11))
    s.wait(6, 14); s.look(a, 2, shell=False)
    s.wait(6, 14); s.persist(a, "task")
    s.wait(5, 12); s.dump(a, "memory", [(a.user, "user"), (ADMIN, "domain_admin")])
    keep = s.t; s.t += 4 * MIN; s.helpdesk("WKS16"); s.t = keep
    s.wait(8, 16); s.look(a, 1, shell=False)
    s.wait(5, 12)
    dst = "SRV-WEB"
    s.set("lateral movement", "T1021.002/T1569.002", "PsExec to %s as Administrator, same shape as the daily admin work" % s.hn(dst))
    lid = s.lid()
    s.conn(s.ip("WKS18"), s.ip(dst), 445, 4200, 980, 2.1)
    s.logon(dst, ADMIN, 3, s.ip("WKS18"), lid); s.priv(dst, ADMIN, lid)
    s.service(dst, "PSEXESVC", "C:\\Windows\\PSEXESVC.exe", ADMIN)
    s.few(1, 5)
    dll = "C:\\ProgramData\\Microsoft\\Crypto\\%s.dll" % s.word(6)
    s.file(dst, S32 + "svchost.exe", dll, SYS, Pid()); s.few(2, 10)
    img, cmd = S32 + "rundll32.exe", "rundll32.exe %s,Start" % dll
    pid = s.proc(dst, "C:\\Windows\\PSEXESVC.exe", img, cmd, SYS, lid)
    b = s.foothold(dst, SYS, lid, img, pid, cmd); b.payload = dll
    s.c2(b, ep, "shared-ip", (5, 12))
    s.wait(6, 12); s.persist(b, "task")
    s.close(a, b)


def two_doors(s):
    """Two people open two different lures; two separate channels."""
    s.t = s.r.uniform(18, 35) * MIN
    e1, e2 = s.endpoint(), s.endpoint(False)
    a = s.phish("WKS05", "hta", e1); s.c2(a, e1, "web", (2, 5))
    s.wait(6, 12); b = s.phish("WKS19", "excel", e2); s.c2(b, e2, "ip", (2, 6))
    s.wait(2, 6); s.look(a, 4)
    s.wait(1, 4); s.persist(b, "run")
    s.wait(2, 6); s.persist(a, "task")
    s.wait(3, 8); s.dump(b, "comsvcs", [(b.user, "user"), ("CORP\\svc_appadmin", "local_admin")])
    s.wait(3, 7); c = s.move(b, "SRV-WEB", "CORP\\svc_appadmin", "service"); s.c2(c, e2, "ip", (2, 5))
    s.wait(2, 6); s.dump(c, "memory", [(ADMIN, "domain_admin")])
    s.wait(3, 8); d = s.move(c, "DC01", ADMIN, "wmi"); s.c2(d, e2, "ip", (3, 6))
    s.wait(2, 6); s.backdoor(d, s.pick("svc_veeam", "adm_support"))
    s.wait(4, 10); s.steal(c, e1)
    s.wait(3, 8); s.ransom(d, "gpo", rest(s))
    s.close(a, b, c, d)


def stuck_early(s):
    """The attacker gets in, looks around and never gets further. Little evidence, all on one computer."""
    s.t = s.r.uniform(70, 110) * MIN
    ep = s.endpoint()
    a = s.phish("WKS10", "drive-by", ep)
    s.c2(a, ep, "web", (2, 6))
    s.wait(3, 8); s.look(a, 2)
    s.wait(4, 10); s.persist(a, "run")
    s.wait(5, 12); s.failed_move(a, "SRV-FILE")
    s.wait(4, 10); s.failed_move(a, "SRV-SQL")
    s.close(a)


def quiet_day(s):
    pass


def software_rollout(s):
    s.t = 25 * MIN; s.rollout("WKS13", ["WKS02", "WKS05", "WKS08", "WKS12", "WKS15", "WKS19", "WKS21", "WKS24", "WKS03"])
    s.t = 150 * MIN; s.helpdesk("WKS13")


def busy_admin(s):
    s.t = 40 * MIN; s.admin_tour("WKS16")
    s.t = 75 * MIN; s.helpdesk("WKS16")
    s.t = 165 * MIN; s.helpdesk("WKS13")


SETS = [  # number, plot, seed, title, level, outcome
    (1, drive_by_wmi, 2207, "Fake browser update, spread between workstations with WMI", "easy", "ransomware"),
    (2, stuck_early, 4153, "Attacker gets in but stays stuck on one workstation", "hard", "stalled"),
    (3, software_rollout, 911, "No attacker: support agent installed on nine workstations", "clean", "none"),
    (4, excel_quiet_backdoor, 7331, "Excel attachment, traffic sized like the background noise, backdoor account", "medium", "ransomware"),
    (5, smash, 5081, "Fast attack: from phishing to ransomware in under an hour", "easy", "ransomware"),
    (6, quiet_day, 6, "No attacker: the live day exactly as exported", "clean", "none"),
    (7, hides_as_admin, 1889, "Slow attacker that copies the Administrator's daily habits", "hard", "in progress"),
    (8, phishing_to_gpo, 3019, "Classic chain: Word attachment, password theft, ransomware by group policy", "easy", "ransomware"),
    (9, dns_channel, 6427, "Command channel hidden in DNS lookups", "easy", "ransomware"),
    (10, busy_admin, 1412, "No attacker: Administrator maintenance tour and two IT troubleshooting sessions", "clean", "none"),
    (11, stolen_account, 8273, "Stolen server account, no malware at first, files sent out", "hard", "data theft"),
    (12, two_doors, 9464, "Two people fall for two different lures", "easy", "ransomware"),
    (13, html_app_two_channels, 7753, "Three footholds and a fallback channel, before any damage", "medium", "in progress"),
]


def main():
    want = sys.argv[1:]
    for n, plot, seed, title, level, outcome in SETS:
        name = "set_%02d" % n
        if want and name not in want:
            continue
        s = Range(name, seed)
        plot(s)
        s.write(os.path.join(HERE, "sets"), os.path.join(HERE, "answers"), title, level, outcome, (plot.__doc__ or title).strip())
        f = s.facts
        bad = [x for x in s.inj if x["stage"][0] != "harmless"]
        print(name, plot.__name__, "attack", len(bad), "harmless", len(s.inj) - len(bad), "footholds", [x["host"] for x in f["footholds"]],
              "enc", len(f["encrypted_hosts"]), "start", min((x["rec"]["timestamp"][11:] for x in bad), default="-"),
              "plot end %.0f min" % (s.t / 60))


if __name__ == "__main__":
    main()
