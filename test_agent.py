"""Offline tests for agent.py's detection rules: python -m unittest test_agent"""
import base64
import pathlib
import unittest

import agent
import build_rules
import our_rules
from local_range import LocalRange

OLD, LIVE = "2026-01-01T02:00:00", "2026-01-08T10:00:00"


def proc(cmd, image=None, host="WKS01", time=LIVE, user="CORP\\bob"):
    image = image or "C:\\Windows\\System32\\" + cmd.split()[0]
    return ("sysmon", 1, {"host": host, "timestamp": time, "event_id": 1, "Image": image,
                          "CommandLine": cmd, "User": user, "ProcessId": 42})


def reg(key, details):
    return ("sysmon", 13, {"host": "WKS01", "timestamp": LIVE, "TargetObject": key, "Details": details})


def created(name):
    return ("sysmon", 11, {"host": "WKS01", "timestamp": LIVE, "TargetFilename": name})


def child(cmd, parent):
    e = proc(cmd, image=cmd.split()[0] if ":" in cmd.split()[0] else None)
    e[2]["ParentImage"] = parent if ":" in parent else "C:\\Windows\\System32\\" + parent
    return e


def conn(image, ip, port):
    return ("sysmon", 3, {"host": "WKS01", "timestamp": LIVE, "image": image, "destination_ip": ip,
                          "destination_port": port, "process_id": 42, "user": "CORP\\bob"})


def event(kind, eid, **data):
    # EventData nested, as Windows events often are
    return (kind, eid, {"host": "DC01", "timestamp": LIVE, "event_id": eid, "data": data})


class FakeRange(LocalRange):
    def __init__(self, *events):
        super().__init__(hosts=[{"id": "WKS07", "hostname": "HR-WS-962"}],
                         days={OLD[:10]: 5, LIVE[:10]: 5})
        self.add(*events)


TITLES = {r["id"][:8]: r["title"] for r in our_rules.RULES}
IDS = {title: rule_id for rule_id, title in TITLES.items()}
ALL = agent.all_rules()
SIGMA = [r for r in ALL if IDS.get(r.title, "a0")[:2] != "a0"]       # the 20 tuned ones


def new_engine(rules=SIGMA):
    return agent.LeadEngine(rules, say=lambda m: None)


def run(*events, rules=SIGMA):
    engine = new_engine(rules)
    engine.poll(FakeRange(*events))
    return sorted((host, IDS.get(title, title)) for title, host in engine.leads)


ENC = base64.b64encode("Set-MpPreference -DisableRealtimeMonitoring $true".encode("utf-16-le")).decode()
SR = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\SystemRestore"
GPO_TASK = dict(ShareName="\\\\*\\SYSVOL", AccessList="%%4417",
                RelativeTargetName="corp\\Policies\\{A1}\\Machine\\Preferences\\ScheduledTasks\\ScheduledTasks.xml")
MALICIOUS = {
    "c947b146": [proc("vssadmin.exe delete shadows /all /quiet")],
    "21ff4ca9": [proc("powershell.exe Get-CimInstance Win32_ShadowCopy | Remove-CimInstance")],
    "639c9081": [proc("wbadmin.exe delete systemstatebackup -keepVersions:0")],
    "1444443e": [proc("bcdedit.exe /set {default} recoveryenabled No")],
    "db1c21e4": [proc("reagentc.exe -disable")],
    "7c06ab9b": [proc('reg.exe add "%s" /v DisableSR /d 1' % SR)],
    "5de03871": [reg(SR + "\\DisableSR", "DWORD (0x00000001)")],
    "add64136": [proc("fsutil.exe usn deletejournal /D C:")],
    "d7662ff6": [proc("reg.exe add HKLM\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Network\\x")],
    "ce72ef99": [proc("net.exe stop MSSQLSERVER /y")],
    "1ec65a5f": [proc("powershell.exe -enc " + ENC)],
    "0eb46774": [reg("HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\DisableAntiSpyware", "1")],
    "b28e58e4": [event("defender", 5001)],
    "cc36992a": [proc("wevtutil.exe cl Security")],
    "d99b79d2": [event("eventlog", 1102)],
    "a8f29a7b": [event("eventlog", 5145, **GPO_TASK)],
    "123e4e6d": [event("eventlog", 5145, ShareName="\\\\*\\SYSVOL", AccessList="%%4417",
                       RelativeTargetName="corp\\Policies\\{A1}\\Machine\\Scripts\\scripts.ini")],
    "e3f673b3": [created("C:\\Users\\bob\\f%d.docx.lockd" % i) for i in range(5)],
    "78bc5783": [event("defender", 1116, ThreatName="Ransom:Win32/Generic")],
    "8b9606c9": [reg("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\LegalNoticeText",
                     "Your files are encrypted")],
    # The steps before the encryption (names differ from any capture on purpose)
    "a0000001": [child("C:\\ProgramData\\Acme\\upd.exe", "powershell.exe")],
    "a0000002": [child("C:\\ProgramData\\Acme\\upd.exe -svc", "wbem\\WmiPrvSE.exe")],
    "a0000003": [child("net.exe use", "C:\\Windows\\Temp\\abcd.exe")],
    "a0000004": [child("cmd.exe /Q", "regsvr32.exe")],
    "a0000005": [proc("nltest.exe /dclist:corp.local"), proc('net.exe group "Domain Admins" /domain')],
    "a0000006": [proc("powershell.exe foreach ($c in $t) { Get-LocalGroupMember -Group 'Administrators' -ComputerName $c }")],
    "a0000007": [conn("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "10.0.0.%d" % i, 445) for i in range(3)],
    "a0000008": [reg("HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Acme", "C:\\ProgramData\\Acme\\upd.exe")],
    "a0000009": [event("eventlog", 4698, task_name="\\Acme", command="C:\\Windows\\Temp\\abcd.exe")],
    "a0000010": [event("eventlog", 7045, service_name="Acme", image_path="C:\\Windows\\abcd.exe")],
    "a0000011": [("sysmon", 10, {"host": "WKS01", "timestamp": LIVE, "source_image": "C:\\ProgramData\\Acme\\upd.exe",
                                 "target_image": "C:\\Windows\\System32\\lsass.exe", "granted_access": "0x1010"})],
    "a0000012": [created("C:\\ProgramData\\Acme\\x.dmp")],
    "a0000013": [conn("C:\\Windows\\System32\\mshta.exe", "203.0.113.7", 443)],
    "a0000014": [("sysmon", 22, {"host": "WKS01", "timestamp": LIVE, "image": "C:\\ProgramData\\Acme\\upd.exe",
                                 "query_name": "cdn.example.net", "process_id": 42})],
    "a0000015": [("sysmon", 11, {"host": "WKS01", "timestamp": LIVE, "target_filename": "C:\\ProgramData\\Acme\\upd.exe",
                                 "image": "C:\\Windows\\System32\\wscript.exe"})],
    "a0000016": [("sysmon", 11, {"host": "WKS01", "timestamp": LIVE, "target_filename": "C:\\Windows\\abcd.exe",
                                 "image": "C:\\Windows\\System32\\svchost.exe"})],
    "a0000017": [proc('wscript.exe "C:\\Users\\bob\\Downloads\\Update.js"')],
    "a0000018": [proc('winword.exe /n "Invoice.docm"')],
    "a0000019": [proc('wmic.exe /node:PC1 process call create "C:\\Windows\\Temp\\abcd.exe"')],
    "a0000020": [event("eventlog", 4769, service_name=s, ticket_encryption="0x17") for s in ("a/b", "c/d", "e/f")],
    "a0000021": [proc("net.exe user acme Passw0rd /add /domain")],
    "a0000022": [proc("powershell.exe Compress-Archive -Path 'D:\\Shares\\HR\\*' -DestinationPath 'C:\\ProgramData\\x.zip'")],
    "a0000023": [proc("netsh.exe advfirewall set allprofiles state off")],
    "a0000024": [created("C:\\Windows\\SYSVOL\\domain\\scripts\\abcd.exe")],
}
BENIGN = [
    proc("vssadmin.exe list shadows"), proc("vssadmin.exe create shadow /for=C:"),
    proc("wbadmin.exe start backup -quiet"), proc("wbadmin.exe delete backup -keepVersions:14"),
    proc("bcdedit.exe /enum"), proc("reagentc.exe /info"), proc("fsutil.exe fsinfo drives"),
    proc("net.exe stop Spooler"), proc("sc.exe query WinDefend"), proc("net.exe start MSSQLSERVER"),
    proc("wevtutil.exe sl Microsoft-RMS-MSIPC/Debug /q:true /e:true"), proc("wevtutil.exe qe Security"),
    proc("powershell.exe Set-MpPreference -DisableRealtimeMonitoring $false"),
    proc("reg.exe query HKLM\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot"),
    proc("notepad.exe delete shadow copies.txt"),
    reg(SR + "\\DisableSR", "DWORD (0x00000000)"), event("defender", 1116, ThreatName="PUA:Win32/Toolbar"),
    event("defender", 5007), event("eventlog", 5145, **dict(GPO_TASK, AccessList="%%4416")),
] + [created("C:\\w\\f%d.docx.tmp" % i) for i in range(9)] \
  + [created("C:\\w\\f%d.docx.lockd" % i) for i in range(4)]


class Rules(unittest.TestCase):
    def test_every_rule_compiles(self):
        self.assertEqual(len(TITLES), len(our_rules.RULES))
        self.assertEqual(set(IDS) - {r.title for r in ALL}, set())

    def test_every_rule_has_a_sample_and_only_it_fires(self):
        self.assertEqual(set(TITLES), set(MALICIOUS))
        for rule_id, events in MALICIOUS.items():
            with self.subTest(TITLES[rule_id]):
                if rule_id.startswith("a0"):                # these overlap on purpose
                    self.assertIn(rule_id, [r for _, r in run(*events, rules=ALL)])
                else:
                    self.assertEqual([r for _, r in run(*events)], [rule_id])

    def test_packed_rules_are_up_to_date(self):
        for r in our_rules.RULES:
            packed = next(x for x in ALL if x.title == r["title"])
            fresh = build_rules.convert_ours(r)
            again = agent.Rule(fresh[0], r["level"], *fresh[2:])
            self.assertEqual((packed.streams, packed.needles, packed.count), (again.streams, again.needles, again.count),
                             "run build_rules.py")

    def test_benign_look_alikes_raise_nothing(self):
        for e in BENIGN:
            with self.subTest(e[2]):
                self.assertEqual(run(e), [])
        self.assertEqual(run(*BENIGN), [])

    def test_4688_and_bare_image_name(self):
        e = ("eventlog", 4688, {"Computer": "WKS02", "timestamp": LIVE, "EventData": {
            "NewProcessName": "vssadmin.exe", "CommandLine": "vssadmin delete shadows /all"}})
        self.assertEqual(run(e), [("WKS02", "c947b146")])

    def test_evidence_names_the_host_id_and_the_4688_user(self):
        e = ("eventlog", 4688, {"host": "HR-WS-962", "timestamp": LIVE, "subject_user": "CORP\\bob",
                                "new_process_name": "C:\\Windows\\System32\\vssadmin.exe",
                                "command_line": "vssadmin delete shadows /all"})
        found = new_engine().poll(FakeRange(e))[0]
        self.assertEqual((found["host"], found["leads"][0]["user"]), ("WKS07", "CORP\\bob"))

    def test_bad_conditions_are_refused(self):
        for text in ("b", "a and", "(a", "a a"):
            with self.subTest(text), self.assertRaises((KeyError, IndexError, AssertionError)):
                build_rules.condition(text, {"a": {"f": "1"}})
        with self.assertRaises(ValueError):
            agent._compile_field("F|nope", "1")

    def test_condition_precedence(self):
        tree = build_rules.condition("a or b and not c", {n: {n: "1"} for n in "abc"})
        test, _ = agent._compile_tree(tree, set())
        self.assertEqual([test(dict.fromkeys(x, "1")) for x in ("a", "ac", "b", "bc", "")],
                         [True, True, True, False, False])


class Noise(unittest.TestCase):
    CMD = "wbadmin.exe delete backup -keepVersions:0 -version:%s"

    def test_routine_baseline_activity_is_dropped(self):
        nightly = proc(self.CMD % "01/01", time=OLD)
        self.assertEqual(run(nightly, proc(self.CMD % "01/08")), [])
        self.assertEqual(run(nightly), [])
        for change in ({"host": "WKS09"}, {"user": "CORP\\eve"}):     # same command, different actor
            self.assertEqual(len(run(nightly, proc(self.CMD % "01/08", **change))), 1)

    def test_routine_encoded_powershell_is_dropped(self):
        cmd = "powershell.exe -enc " + ENC
        self.assertEqual(run(proc(cmd, time=OLD), proc(cmd)), [])

    def test_repeats_make_one_lead_and_leave_evidence_unchanged(self):
        world, engine = FakeRange(*[proc("vssadmin.exe delete shadows /all")] * 200), new_engine()
        first = engine.poll(world)
        self.assertEqual((len(first), len(first[0]["leads"])), (1, 1))
        pulls = world.calls["pull"]
        self.assertIs(engine.poll(world), first)
        self.assertEqual(world.calls["pull"], pulls)                # nothing new: counted, not pulled
        world.add(*[proc("vssadmin.exe delete shadows /all")] * 10)
        self.assertIs(engine.poll(world), first)
        world.add(proc("bcdedit.exe /set recoveryenabled no"))
        self.assertEqual([lead.get("new") for lead in engine.poll(world)[0]["leads"]], [True, None])

    def test_reads_every_page_when_the_server_caps_the_limit(self):
        world, engine = FakeRange(), new_engine()
        world.page_cap = 100
        engine.poll(world)
        world.add(*[proc("whoami.exe")] * 250 + [proc("vssadmin.exe delete shadows")])
        self.assertEqual(len(engine.poll(world)), 1)

    def test_one_failing_stream_does_not_hide_the_others(self):
        world = FakeRange(proc("vssadmin.exe delete shadows"))
        full = world.logs

        def flaky(kind, **kw):
            if kind == "defender":
                raise agent.RangeError("boom")
            return full(kind, **kw)
        world.logs = flaky
        self.assertEqual(len(new_engine().poll(world)), 1)


class ServerSearch(unittest.TestCase):
    def test_every_rule_can_be_searched_for_or_has_an_event_id_of_its_own(self):
        for rule in ALL:
            with self.subTest(rule.title):
                self.assertTrue(rule.needles or all(e is not None for _, e in rule.streams))

    def test_needles_never_lose_a_match(self):
        rules = {IDS.get(r.title): r for r in ALL}
        for rule_id, events in MALICIOUS.items():
            for kind, eid, record in events:
                with self.subTest(rule_id):
                    needles = rules[rule_id].needles
                    self.assertTrue(needles is None or any(
                        n in "\n".join(agent._normalise(record).values()).lower() for n in needles))

    def test_needles_follow_the_condition(self):
        def needles(condition, **sels):
            sels = {n: build_rules.selection(s, None, None) for n, s in sels.items()}
            return agent._compile_tree(build_rules.condition(condition, sels), set())[1]
        a, b = {"F|contains": ["alpha", "beta"]}, {"F|endswith": "\\gamma.exe"}
        self.assertEqual(needles("a and b", a=a, b=b), {"\\gamma.exe"})
        self.assertEqual(needles("a or b", a=a, b=b), {"alpha", "beta", "\\gamma.exe"})
        self.assertEqual(needles("b and not a", a=a, b=b), {"\\gamma.exe"})
        self.assertIsNone(needles("b or not a", a=a, b=b))
        self.assertIsNone(needles("a or b", a=a, b={"F|re": "x+"}))
        self.assertEqual(needles("a", a={"F": "ab*longer?z"}), {"longer"})

    def test_history_is_searched_not_downloaded(self):
        world = FakeRange(*[proc("whoami.exe /all", time=OLD)] * 9000 + [proc("vssadmin.exe delete shadows")])
        self.assertEqual(len(new_engine().poll(world)), 1)
        self.assertLess(world.cost, 10)

    def test_a_long_backlog_is_finished_in_later_rounds(self):
        world = FakeRange(*[proc("whoami.exe")] * 9000 + [proc("vssadmin.exe delete shadows")])
        engine = new_engine()
        self.assertEqual(engine.poll(world), [])
        self.assertEqual(len(engine.poll(world)), 1)

    def test_baseline_found_by_another_search_still_counts(self):
        # "catalog" is searched before "shadow"; days must be judged in time order all the same
        cmd = "wbadmin.exe delete catalog -quiet shadow"
        self.assertEqual(run(proc(cmd), proc(cmd, time=OLD)), [])


def web(path):
    return ("weblogs", None, {"host": "SRV-WEB01", "timestamp": LIVE, "remote_ip": "203.0.113.9", "method": "GET",
                              "path": path, "status": 200, "user_agent": "Mozilla/5.0"})


class Steps(unittest.TestCase):
    def test_apps_a_user_installed_are_left_alone(self):
        app = "C:\\Users\\bob\\AppData\\Local\\Programs\\Acme\\Acme.exe"
        key = 'reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Acme /d "%s" /f' % app
        self.assertEqual(run(child(key, app), rules=ALL), [])

    def test_a_lead_names_the_outside_address_even_if_seen_later(self):
        start = child("C:\\ProgramData\\Acme\\upd.exe", "powershell.exe")
        call = conn("C:\\ProgramData\\Acme\\upd.exe", "203.0.113.7", 443)
        inside = conn("C:\\ProgramData\\Acme\\upd.exe", "10.1.1.1", 443)
        rules = [r for r in ALL if IDS.get(r.title) == "a0000001" or 3 in [e for _, e in r.streams]]
        leads = new_engine(rules).poll(FakeRange(start, inside, call))[0]["leads"]
        self.assertIn(["203.0.113.7"], [lead.get("contacted") for lead in leads])


class Packed(unittest.TestCase):
    """The rules build_rules.py packs from all_rules.yml."""

    def test_all_load_and_the_file_is_small_enough(self):
        problems = []
        self.assertGreater(len(agent.all_rules(problems.append)), 800)
        self.assertEqual(problems, [])
        self.assertEqual(len({r.id for r in ALL}), len(ALL))
        self.assertLess(pathlib.Path(agent.__file__).stat().st_size, 120_000)

    def test_samples(self):
        child = proc("powershell.exe -w hidden")
        child[2]["ParentImage"] = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
        for name, e in {
                "Office child": child, "Mimikatz": proc("m.exe sekurlsa::logonpasswords"),
                "comsvcs": proc("rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\t.dmp full"),
                "Cobalt Strike": event("eventlog", 7045, ServiceName="a1b2", ImagePath="\\\\127.0.0.1\\ADMIN$\\a1b2.exe"),
                "SQL injection": web("/app/item?id=1' UNION SELECT name FROM users--")}.items():
            with self.subTest(name):
                self.assertTrue(run(e, rules=ALL))

    def test_ordinary_activity_raises_nothing(self):
        for e in (proc("notepad.exe notes.txt"), proc("ipconfig.exe /all"), web("/favicon.ico"),
                  created("C:\\Users\\bob\\Documents\\report.docx")):
            with self.subTest(e[2]):
                self.assertEqual(run(e, rules=ALL), [])

    def test_routine_on_any_host_is_dropped_but_not_by_another_program(self):
        cmd = "sekurlsa::logonpasswords"
        old = proc(cmd, "C:\\a\\tool.exe", time=OLD, host="WKS02")
        self.assertEqual(run(old, proc(cmd, "C:\\a\\tool.exe"), rules=ALL), [])
        self.assertTrue(run(old, proc(cmd, "C:\\b\\other.exe"), rules=ALL))

    def test_rules_on_one_event_share_one_short_lead(self):
        e = proc("powershell.exe -enc " + ENC + " " + "x" * 3000)
        copy = ("eventlog", 4688, {"host": "WKS01", "timestamp": LIVE, "new_process_name": e[2]["Image"],
                                   "command_line": e[2]["CommandLine"], "new_process_id": "42"})
        engine = new_engine(ALL)
        (host,) = engine.poll(FakeRange(e, copy))
        self.assertEqual(len(host["leads"]), 1)
        self.assertGreater(len(engine.leads), 1)
        self.assertLess(len(agent.compact(host)), 900)
        self.assertLessEqual(set(host["leads"][0]), {"why", "at", "user", "pid", "cmd", "parent", "image", "new"})

    def test_wildcards_escapes_and_networks(self):
        def hit(spec, want, value):
            return agent._compile_field(spec, want)[0]({"f": value})
        self.assertTrue(hit("F", "a\\*b?", "A*bc"))
        self.assertFalse(hit("F", "a\\*b?", "axbc"))
        self.assertTrue(hit("F|contains", "\\\\\\\\srv\\c$", "x \\\\srv\\C$ y"))
        self.assertTrue(hit("F|cidr", ["10.0.0.0/8", "::1/128"], "10.1.2.3"))
        self.assertFalse(hit("F|cidr", "10.0.0.0/8", "11.1.2.3"))
        self.assertFalse(hit("F|cidr", "10.0.0.0/8", "not an ip"))


if __name__ == "__main__":
    unittest.main()
