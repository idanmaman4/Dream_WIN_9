"""Offline tests of what merged_agent.py adds to the graph agent: python -m unittest test_merged   (local only, never uploaded)"""
import pathlib, subprocess, sys, unittest
import merged_agent as m

DAY, APP = "2026-11-12", "C:\\Users\\ann\\AppData\\Local\\Programs\\Notely\\Notely.exe"
SETUP, EVIL = "C:\\Users\\ann\\Downloads\\Notely Setup.exe", "C:\\ProgramData\\Sync\\syncsvc.exe"


class World(m.W):
    """A W filled by hand: no range. Nothing was seen on normal days unless its text is in `old`."""
    def __init__(self, rows=(), details=None, old=()):
        super().__init__(None, say=lambda *x: None)
        self.day, self.nd, self.old, self.details = DAY, 7, old, details or {}
        self.hosts = {n: {"hostname": n, "id": i, "ip": ip, "role": r, "user": "ann"} for n, i, ip, r in (
            ("PC-1", "WKS01", "10.0.0.1", "workstation"), ("PC-2", "WKS02", "10.0.0.2", "workstation"),
            ("WEB-1", "SRV-WEB", "10.0.0.3", "server"), ("APP-1", "SRV-APP", "10.0.0.4", "server"), ("DC-1", "DC01", "10.0.0.5", "dc"))}
        self.ip = {h["ip"]: n for n, h in self.hosts.items()}
        self._add("sysmon", [dict(r, _id=i, timestamp="%sT00:%02d:00Z" % (DAY, i)) for i, r in enumerate(rows, 1)])

    def base(self, source, contains, event_id=None, host=None): return 9 if any(o in str(contains).lower() for o in self.old) else 0
    def q(self, fn, *a, **k): return {"count": 0, "results": []}
    def box(self, h, fresh=False): return self.details.get(h) or {"autoruns": [ORDINARY]}


ORDINARY = {"artifact_id": "art-1", "type": "run_key", "name": "TeamSync", "command": "C:\\Program Files\\Team\\team.exe"}
PAGE = {"artifact_id": "art-2", "type": "iis_handler", "name": "r_1.asp", "command": "C:\\inetpub\\wwwroot\\up\\r_1.asp"}
MINE = {"artifact_id": "art-3", "type": "run_key", "name": "TeamSync", "command": EVIL}
start = lambda host, image, parent, cmd, pid=50: {"host": host, "event_id": 1, "image": image, "parent_image": parent, "command_line": cmd, "user": "CORP\\ann", "process_id": pid}
look = lambda name, image=APP: {"host": "PC-1", "event_id": 22, "image": image, "query_name": name, "query_results": "203.0.113.9", "user": "CORP\\ann", "process_id": 51}
SHELL = start("WEB-1", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "powershell -NoProfile -Command go")
RUNKEY = {"host": "WEB-1", "event_id": 13, "image": "C:\\Windows\\System32\\reg.exe", "target_object": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\TeamSync", "details": EVIL}
INSTALL = [start("PC-1", APP, SETUP, '"%s"' % APP, 51),
           start("PC-1", "C:\\Windows\\System32\\reg.exe", SETUP, 'reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Notely /d "%s" /f' % APP, 52), look("api.notely.io")]


def strong(rows): return [f for f in m.detect(World(rows)) if f["lvl"] > 1 and f["h"] == "PC-1"]


def removals(*arts):
    w = World([SHELL, RUNKEY], {"WEB-1": {"autoruns": list(arts)}})
    c = m.plan(w, m.detect(w), [])
    return w, c, {a["args"]["artifact_id"] for x in c for a in x["acts"] if a["act"] == "remove_persistence"}


class Merged(unittest.TestCase):
    def test_the_file_is_built_from_the_current_sources(self):
        before = pathlib.Path("merged_agent.py").read_bytes().replace(b"\r\n", b"\n")
        subprocess.run([sys.executable, "build_agent.py", "--merged"], check=True, capture_output=True)
        self.assertEqual(before, pathlib.Path("merged_agent.py").read_bytes().replace(b"\r\n", b"\n"), "run python build_agent.py --merged")
        self.assertLess(len(before), 256 * 1024)

    def test_a_rule_adds_what_the_graph_misses(self):
        w = World([dict(look("cdn7.example-relay.net", "C:\\Windows\\System32\\regsvr32.exe"))])
        self.assertTrue([f for f in m.detect(w) if f["k"].startswith("rule_") and "cdn7.example-relay.net" in f["ioc"]])

    def test_one_event_seen_by_both_halves_counts_once(self):
        f = [f for f in m.detect(World([SHELL])) if f["lvl"] > 1]
        self.assertEqual(["server_shell"], [x["k"] for x in f])
        self.assertIn("[rule: ", f[0]["why"])

    def test_an_ordinary_app_install_is_no_lead(self): self.assertEqual([], strong(INSTALL))

    def test_an_app_that_does_more_stays_a_lead(self):
        for extra in (look("other-place.com"), start("PC-1", "C:\\Windows\\System32\\cmd.exe", APP, "cmd /c whoami", 53),
                      {"host": "PC-1", "event_id": 3, "image": APP, "destination_ip": "198.51.100.7", "source_ip": "10.0.0.1"},
                      {"host": "PC-1", "event_id": 10, "source_image": APP, "target_image": "C:\\Windows\\System32\\lsass.exe"}):
            self.assertTrue(strong(INSTALL + [extra]), extra)

    def test_the_planted_page_goes_and_the_ordinary_namesake_stays(self):
        w, c, ids = removals(ORDINARY, PAGE, MINE)
        self.assertEqual({"art-2", "art-3"}, ids)
        self.assertFalse(m.guard(w, "remove_persistence", {"host": "SRV-WEB", "artifact_id": "art-1"}, c, [1, 2])[0])
        self.assertTrue(m.guard(w, "remove_persistence", {"host": "SRV-WEB", "artifact_id": "art-2"}, c, [1])[0])

    def test_a_broken_into_web_server_is_known_as_such(self):
        w, c, _ = removals(ORDINARY)
        fs = m.p_s(w)["fs"][c[0]["id"]]
        self.assertTrue(m.p_broke(w, fs, "WEB-1"))
        self.assertFalse(m.p_broke(w, [f for f in fs if f["k"] == "runkey"], "WEB-1"))


if __name__ == "__main__":
    unittest.main()
