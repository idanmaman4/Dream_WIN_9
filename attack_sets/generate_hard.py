"""Builds the harder sets 14 to 16.   python generate_hard.py [set_15 ...]

The attacker only uses shapes that ordinary days already contain, and works among new but harmless activity:
real records borrowed from the baseline week, newly installed apps, a new web tool and IT work.
"""
import os, sys
from engine import BASE, CUT, DAY, HERE, S32, SYS, TICK, Foothold, Pid, leaf, load, secs, stamp
from moves import ADMIN, CMD, EXPL, PS, SERVC, SVCH, Range
from engine import CHROME, OFFICE
from generate import MIN, WK, rest

_rare = {}


def rare():
    """Harmless baseline records of kinds that the live day itself does not show."""
    if not _rare:
        week = lambda s: [r for r in load(os.path.join(BASE, "logs", s + ".json")) if r["timestamp"] < DAY]
        sysmon, events = week("sysmon"), week("eventlog")
        _rare["process"] = [r for r in sysmon if r["event_id"] == 1 and leaf(r["parent_image"]) in
                            ("cmd.exe", "taskeng.exe", "OUTLOOK.EXE", "EXCEL.EXE", "WINWORD.EXE")]
        _rare["lsass"] = [r for r in sysmon if r["event_id"] == 10 and leaf(r["source_image"]) in ("rundll32.exe", "WerFault.exe")]
        _rare["task"] = [r for r in events if r["event_id"] == 4698 and "svchost" not in r["command"]]
        _rare["signin"] = [r for r in events if r["event_id"] == 4624 and r["logon_type"] == 10]
    return _rare


class Crowd(Range):
    def lid(self):
        while True:                                   # never the cap itself, which would repeat
            v = super().lid()
            if v != "0xffffff":
                return v

    # ---- harmless ----------------------------------------------------------------------------------
    def ordinary(self, **counts):
        """Real baseline records, replayed at new times."""
        hid = {h["hostname"]: h["id"] for h in self.w["hosts"]}
        for kind, n in counts.items():
            for r in self.r.sample(rare()[kind], n):
                self.t = self.r.uniform(2 * MIN, CUT - 2 * MIN)
                self.set("harmless", "", "Ordinary %s record borrowed from the baseline week" % kind)
                shape = self.w["shapes"][(r["source"], r["event_id"])]
                rec = {k: r[k] if k in r else self.lid() for k in shape} if kind == "process" else dict(r)
                rec.update(_id=None, timestamp=None)
                for k in ("process_id", "parent_process_id", "source_process_id"):
                    if k in rec:
                        rec[k] = Pid()
                self.inj.append(dict(t=self.t, rec=rec, cluster=self.cluster, stage=self.stage))
                if kind == "task":
                    self.artifact(hid[r["host"]], "scheduled_tasks", r["task_name"], r["command"], r["command"], bad=False)

    def new_app(self, hid, at, name, domain):
        """Somebody installs an app; it starts by itself from now on and talks to its vendor."""
        self.t = at
        user, lid, u = self.user_of(hid), self.lid(), self.host[hid]["user"]
        ip = "104.18.%d.%d" % (self.r.randint(10, 40), self.r.randint(10, 240))
        setup = "C:\\Users\\%s\\Downloads\\%s Setup.exe" % (u, name)
        exe = "C:\\Users\\%s\\AppData\\Local\\Programs\\%s\\%s.exe" % (u, name, name)
        self.set("harmless", "", "%s installs %s" % (user, name))
        p = Pid()
        self.fetch(hid, CHROME, user, p, (domain.replace("api.", "dl."), ip), self.r.randint(3000000, 9000000))
        self.few(1, 5)
        self.file(hid, CHROME, setup, user, p)
        self.few(8, 60)
        q = self.proc(hid, EXPL, setup, '"%s"' % setup, user, lid)
        self.few(5, 25)
        self.file(hid, setup, exe, user, q)
        self.few(1, 4)
        self.proc(hid, setup, S32 + "reg.exe", "reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v %s /t REG_SZ /d \"%s\" /f" % (name, exe), user, lid, q)
        self.artifact(hid, "autoruns", name, exe, exe, bad=False)
        self.few(1, 6)
        a = self.proc(hid, setup, exe, '"%s"' % exe, user, lid, q)
        self.running(hid, exe, user, '"%s"' % exe, a, ip)
        t, gap = self.t + 20, self.r.uniform(2, 7)
        while t < CUT:
            self.cluster += 1
            self.stage = ("harmless", "", "%s on %s talks to its vendor" % (name, self.hn(hid)))
            self.dns(hid, exe, user, a, domain, ip, t=t)
            self.conn(self.ip(hid), ip, 443, 512, 148, self.r.uniform(.1, .7), t=t)
            self.fw(hid, ip, t=t)
            t += TICK * gap * self.r.uniform(.6, 1.5)

    def new_site(self, domain, hosts, at):
        """A team starts using a new web tool; the open tab keeps polling."""
        ip = "151.101.%d.%d" % (self.r.randint(10, 200), self.r.randint(10, 240))
        for h in hosts:
            t, p, gap = at + self.r.uniform(0, 40 * MIN), Pid(), self.r.uniform(2, 8)
            stop = t + self.r.uniform(40, 170) * MIN
            while t < min(stop, CUT):
                self.stage = ("harmless", "", "New web tool %s opened in Chrome on %s" % (domain, self.hn(h)))
                self.cluster += 1
                self.dns(h, CHROME, self.user_of(h), p, domain, ip, t=t)
                self.http(h, ip, domain, uri=self.pick("/", "/api/v1/sync"), t=t)
                self.fw(h, ip, t=t)
                t += TICK * gap * self.r.uniform(.5, 1.6)

    def crowd(self, apps, site, admin, it):
        """All the harmless work of one set. The attack is written first and keeps its own clock."""
        keep = self.t
        self.ordinary(process=75, lsass=30, task=7, signin=14)
        for hid, at, name, domain in apps:
            self.new_app(hid, at * MIN, name, domain)
        self.new_site(site[0], site[1], site[2] * MIN)
        self.t = admin[1] * MIN; self.admin_tour(admin[0])
        for hid, at in it:
            self.t = at * MIN; self.helpdesk(hid)
        self.t = keep

    # ---- attacker, in ordinary shapes ----------------------------------------------------------------
    def helper(self, hid, how):
        """The add-in helper that Office starts on ordinary days, replaced by the attacker's file."""
        user, lid, u = self.user_of(hid), self.lid(), self.host[hid]["user"]
        app, image, cmdl, path = {
            "excel": ("EXCEL.EXE", "rundll32.exe", "rundll32.exe %s,Register", "C:\\Users\\%s\\AppData\\Local\\Temp\\xlhelper.dll"),
            "word": ("WINWORD.EXE", "wscript.exe", "wscript.exe %s", "C:\\Users\\%s\\AppData\\Local\\Temp\\docconv.js"),
        }[how]
        path = path % u
        self.set("initial access", "T1566.001", "Attachment opened by %s replaces the usual Office helper file" % user)
        p = self.proc(hid, EXPL, OFFICE + app, '"%s"' % (OFFICE + app), user, lid)
        self.few(15, 70)
        self.file(hid, OFFICE + app, path, user, p)
        self.few(2, 9)
        self.set("execution", "T1574/T1218" if how == "excel" else "T1059.007", "Office starts the replaced helper")
        pid = self.proc(hid, OFFICE + app, S32 + image, cmdl % path, user, lid, p)
        f = self.foothold(hid, user, lid, S32 + image, pid, cmdl % path)
        f.payload = path
        return f

    def inside_chrome(self, f):
        """The implant lives in the user's browser, so its traffic carries Chrome's name."""
        g = Foothold(f.hid, f.user, f.lid, CHROME, Pid(), self.t)
        g.cmd, g.payload = '"%s"' % CHROME, CHROME
        return g

    def touch_lsass(self, f, accounts):
        self.set("credential access", "T1003.001", "Passwords read from memory on %s: %s" % (self.hn(f.hid), ", ".join(a for a, _ in accounts)))
        self.lsass(f.hid, S32 + "rundll32.exe", "0x1438", SYS, Pid())
        for a, tier in accounts:
            self.stolen(a, tier, f.hid)

    def vendor_task(self, f, name, path):
        self.set("persistence", "T1053.005", "Scheduled task %s on %s" % (name, self.hn(f.hid)))
        self.file(f.hid, f.image, path, f.user, f.pid)
        self.few(5, 40)
        self.task(f.hid, name, path, "LocalSystem")
        self.artifact(f.hid, "scheduled_tasks", name, path, path)

    def psexec(self, f, dst):
        """Same four records as the daily PsExec work, then a helper DLL that was swapped."""
        self.set("lateral movement", "T1021.002/T1569.002", "PsExec from %s to %s as Administrator" % (self.hn(f.hid), self.hn(dst)))
        lid, src = self.lid(), self.ip(f.hid)
        self.conn(src, self.ip(dst), 445, 4200, 980, 2.1)
        self.logon(dst, ADMIN, 3, src, lid); self.priv(dst, ADMIN, lid)
        self.service(dst, "PSEXESVC", "C:\\Windows\\PSEXESVC.exe", ADMIN)
        self.few(1, 5)
        self.file(dst, S32 + "svchost.exe", "C:\\Windows\\System32\\msxml6.dll", SYS, Pid())
        self.few(4, 25)
        cmdl = "regsvr32.exe /s C:\\Windows\\System32\\msxml6.dll"
        pid = self.proc(dst, CMD, S32 + "regsvr32.exe", cmdl, ADMIN, lid)
        g = self.foothold(dst, ADMIN, lid, S32 + "regsvr32.exe", pid, cmdl)
        g.payload = "C:\\Windows\\System32\\msxml6.dll"
        return g


def quiet_browser(s):
    """The implant hides in Chrome and never runs a command; its traffic looks like a newly adopted web tool."""
    s.t = s.r.uniform(18, 35) * MIN
    ep = s.endpoint()
    a = s.helper("WKS21", "excel"); b = s.inside_chrome(a)
    s.c2(b, ep, "web", (3, 9)); a.remote = ep[1]
    s.wait(8, 16); s.vendor_task(a, "\\Microsoft\\AlpineInventoryHygiene", "C:\\ProgramData\\Intel\\Driver and Support Assistant\\DSAService.exe")
    s.wait(7, 14); s.touch_lsass(a, [(a.user, "user"), (ADMIN, "domain_admin")])
    s.wait(9, 16); c = s.psexec(a, "SRV-SQL"); s.c2(c, s.endpoint(False), "quiet", (4, 10))
    s.wait(8, 15); s.vendor_task(c, "\\DataOps\\FourthCollectorUpdate", "C:\\ProgramData\\Dell\\UpdateService\\Service\\DellUpdate.exe")
    s.close(a, c)
    s.crowd([("WKS04", 33, "Tidewrite", "api.tidewrite.app"), ("WKS15", 71, "PlanPeak", "api.planpeak.io"), ("WKS08", 128, "Clipnest", "api.clipnest.com")],
            ("board.mapleflow.app", ["WKS02", "WKS09", "WKS21", "WKS12"], 15), ("WKS06", 60), [("WKS13", 85), ("WKS16", 140)])


def borrowed_identity(s):
    """No malware on any workstation: stolen accounts, remote desktop, and files leaving in small pieces."""
    s.t = s.r.uniform(20, 40) * MIN
    ep, src = s.endpoint(False), "WKS09"
    s.set("initial access", "T1078", "Stolen Administrator password used from %s" % s.hn(src))
    lid = s.lid()
    s.logon("SRV-MGMT", ADMIN, 10, s.ip(src), lid)
    s.emit("security", 4778, host=s.hn("SRV-MGMT"), account_name=ADMIN, client_address=s.ip(src), session_name="RDP-Tcp")
    s.priv("SRV-MGMT", ADMIN, lid)
    s.few(30, 90)
    s.set("execution", "T1059.001", "Interactive PowerShell on %s" % s.hn("SRV-MGMT"))
    pid = s.proc("SRV-MGMT", EXPL, PS, '"%s"' % PS, ADMIN, lid)
    a = s.foothold("SRV-MGMT", ADMIN, lid, PS, pid, '"%s"' % PS); a.payload = PS
    s.stolen(ADMIN, "domain_admin", src)
    s.wait(1, 3); s.set("discovery", "T1087/T1018/T1482", "Service list read, as the real administrator also does")
    s.proc("SRV-MGMT", PS, S32 + "sc.exe", "sc.exe query type= service", ADMIN, lid, pid)
    s.c2(a, ep, "quiet", (4, 10))
    s.wait(8, 15)
    exe = "C:\\ProgramData\\Google\\Update\\GoogleUpdate.exe"
    s.set("persistence", "T1543.003", "Fake Google update service on %s" % s.hn("SRV-MGMT"))
    s.file("SRV-MGMT", PS, exe, ADMIN, pid); s.few(5, 40)
    s.service("SRV-MGMT", "gupdate", exe, "LocalSystem", "auto start")
    s.artifact("SRV-MGMT", "services", "gupdate", exe, exe)
    s.wait(8, 16); b = s.psexec(a, "SRV-FILE"); s.c2(b, ep, "quiet", (5, 11))
    s.wait(6, 12)
    s.set("exfiltration", "T1041", "Files leave %s in pieces no bigger than normal connections" % s.hn("SRV-FILE"))
    while s.t < CUT - 20 * MIN:
        s.conn(s.ip("SRV-FILE"), ep[1], 443, s.r.randint(90000, 480000), s.r.randint(900, 9000), s.r.uniform(1, 9))
        s.wait(1, 5)
    s.close(a, b)
    s.crowd([("WKS11", 48, "Notecove", "api.notecove.io"), ("WKS23", 95, "Tidewrite", "api.tidewrite.app"), ("WKS00", 150, "PlanPeak", "api.planpeak.io")],
            ("status.brightpage.io", ["WKS05", "WKS17", "WKS09", "WKS20"], 25), ("WKS16", 45), [("WKS16", 110), ("WKS13", 170)])


def late_strike(s):
    """Two hours in ordinary shapes, then ransomware through group policy with little warning."""
    s.t = s.r.uniform(12, 25) * MIN
    e1, e2 = s.endpoint(False), s.endpoint(False)
    a = s.helper("WKS06", "word"); s.c2(a, e1, "quiet", (4, 9))
    s.wait(9, 16); s.touch_lsass(a, [(a.user, "user"), (ADMIN, "domain_admin")])
    s.wait(8, 15); b = s.psexec(a, "SRV-PRINT"); s.c2(b, e2, "quiet", (4, 10))
    s.wait(6, 12); s.vendor_task(b, "\\IT\\ProsewareLicensingSync", "C:\\ProgramData\\NVIDIA Corporation\\Update\\daemonu.exe")
    s.wait(8, 15); c = s.psexec(b, "DC01"); s.c2(c, e2, "quiet", (4, 9))
    s.wait(4, 8); s.ransom(c, "gpo", rest(s), per_tick=(1, 3))
    s.close(a, b, c)
    s.crowd([("WKS19", 29, "Clipnest", "api.clipnest.com"), ("WKS03", 66, "Notecove", "api.notecove.io"), ("WKS14", 101, "Tidewrite", "api.tidewrite.app")],
            ("forms.quillstack.co", ["WKS01", "WKS10", "WKS18", "WKS22"], 10), ("WKS13", 38), [("WKS16", 75), ("WKS13", 118)])


SETS = [
    (14, quiet_browser, 14207, "Implant inside Chrome, no commands, PsExec like the daily admin work", "very hard", "in progress"),
    (15, borrowed_identity, 15331, "Stolen Administrator password, no malware on workstations, slow file theft", "very hard", "data theft"),
    (16, late_strike, 16411, "Two quiet hours, then ransomware by group policy", "hard", "ransomware"),
]


def main():
    for n, plot, seed, title, level, outcome in SETS:
        name = "set_%02d" % n
        if sys.argv[1:] and name not in sys.argv[1:]:
            continue
        s = Crowd(name, seed)
        plot(s)
        s.write(os.path.join(HERE, "sets"), os.path.join(HERE, "answers"), title, level, outcome, plot.__doc__.strip())
        bad = sum(x["stage"][0] != "harmless" for x in s.inj)
        print(name, plot.__name__, "attack", bad, "harmless", len(s.inj) - bad, "footholds", [x["host"] for x in s.facts["footholds"]],
              "encrypted", len(s.facts["encrypted_hosts"]), "plot end %.0f min" % (s.t / 60))


if __name__ == "__main__":
    main()
