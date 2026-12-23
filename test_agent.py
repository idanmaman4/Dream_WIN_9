"""Offline tests for agent.py's detection rules: python -m unittest test_agent"""
import base64
import contextlib
import http.client
import io
import json
import os
import pathlib
import sys
import unittest
import urllib.error
from unittest import mock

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
    "a0000025": [conn("C:\\Program Files\\Acme\\acme_service.exe", "203.0.113.7", 443)],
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


def flow(src, dst, minute, day=LIVE[:10], log="conn"):
    return ("network", None, {"log": log, "timestamp": f"{day}T{10 + minute // 60}:{minute % 60:02}:00Z", "id.orig_h": src,
                              **({"id.resp_h": dst} if log == "conn" else {"query": dst})})


class Traffic(unittest.TestCase):
    SRV, PC, PC2 = "10.0.0.5", "10.0.0.11", "10.0.0.12"

    def look(self, *events, lead=True):
        world = FakeRange(*events, *([proc("vssadmin.exe delete shadows")] if lead else []))
        world._hosts = [{"id": "SRV-SQL", "hostname": "SRV-SQL01", "role": "sql", "ip": self.SRV}] + [
            {"id": n, "hostname": n, "role": "workstation", "ip": ip}
            for n, ip in (("WKS01", self.PC), ("WKS02", self.PC2), ("WKS03", "10.0.0.13"), ("WKS04", "10.0.0.14"))]
        engine = new_engine()
        return {h["host"]: h for h in engine.poll(world)}, engine, world

    def test_a_server_that_contacts_the_outside_is_a_lead(self):
        seen, _, _ = self.look(flow(self.SRV, "203.0.113.7", 0), flow(self.SRV, "10.0.0.11", 1), lead=False)
        self.assertEqual(list(seen), ["SRV-SQL"])
        self.assertIn("Server contacts", seen["SRV-SQL"]["leads"][0]["why"][0])
        self.assertEqual(seen["SRV-SQL"]["unusual_addresses"], ["NEW server: 203.0.113.7, 1 times by this host, 1 host(s) in all"])

    def test_what_servers_did_in_the_baseline_is_normal_but_what_workstations_did_is_not(self):
        live = flow(self.SRV, "203.0.113.7", 0)
        self.assertEqual(self.look(flow(self.SRV, "203.0.113.7", 0, OLD[:10]), live, lead=False)[0], {})
        seen = self.look(flow(self.PC, "203.0.113.7", 0, OLD[:10]), live, lead=False)[0]
        self.assertIn("also ordinary workstation traffic", seen["SRV-SQL"]["unusual_addresses"][0])

    def test_a_rare_address_is_shown_only_with_a_lead(self):
        beacon = [flow(self.PC, "203.0.113.7", 10 * i) for i in range(6)]
        self.assertIn("rare: 203.0.113.7", self.look(*beacon)[0]["WKS01"]["unusual_addresses"][0])
        self.assertEqual(self.look(*beacon, lead=False)[0], {})
        for other in ([flow(self.PC, "203.0.113.7", i) for i in range(6)],                      # one short burst
                      beacon + [flow(self.PC, "203.0.113.7", 0, OLD[:10])],                      # known
                      beacon + [flow("10.0.0.1%d" % i, "203.0.113.7", 5) for i in (2, 3, 4)]):   # everyone uses it
            self.assertNotIn("unusual_addresses", self.look(*other)[0]["WKS01"])

    def test_random_names_of_one_domain_count_as_one(self):
        seen = self.look(*[flow(self.SRV, f"x{i}.evil.example", i, log="dns") for i in range(5)], lead=False)[0]
        self.assertEqual(seen["SRV-SQL"]["unusual_addresses"], [
            "NEW server: x0.evil.example (and 4 more names under evil.example), 5 times by this host, 1 host(s) in all"])

    def test_look_alikes_in_the_baseline_are_no_excuse(self):
        def beacon(where, log):
            return [flow(self.PC, where, 10 * i, log=log) for i in range(6)]
        for where, then, log in (("203.0.113.7", "203.0.113.77", "conn"), ("evil.co.uk", "bbc.co.uk", "dns"),
                                 ("x1.cloudfront.net", "other.cloudfront.net", "dns")):
            with self.subTest(where):
                seen = self.look(*beacon(where, log), flow(self.PC, then, 0, OLD[:10], log))[0]
                self.assertEqual([u.split(",")[0] for u in seen["WKS01"]["unusual_addresses"]], ["NEW rare: " + where])
        seen = self.look(flow(self.SRV, "203.0.113.7", 0), flow(self.SRV, "203.0.113.77", 0, OLD[:10]), lead=False)[0]
        self.assertIn("SRV-SQL", seen)
        same = self.look(flow(self.SRV, "a.cdn.example", 0, log="dns"),     # servers used that domain before
                         flow(self.SRV, "b.cdn.example", 0, OLD[:10], "dns"), lead=False)[0]
        self.assertEqual(same, {})

    def test_a_broadcast_is_not_the_outside(self):
        self.assertEqual(self.look(flow(self.SRV, "255.255.255.255", 0), lead=False)[0], {})
        self.assertEqual(run(conn("C:\\Acme\\svc.exe", "255.255.255.255", 67), rules=ALL), [])

    def test_a_later_address_is_marked_and_comes_first(self):
        _, engine, world = self.look(*[flow(self.SRV, f"203.0.113.{i}", i) for i in range(1, 9)], lead=False)
        world.add(flow(self.SRV, "198.51.100.9", 30))
        engine.next_traffic = 0
        shown = engine.poll(world)[0]["unusual_addresses"]
        self.assertTrue(shown[0].startswith("NEW server: 198.51.100.9"))
        self.assertEqual(([u[:3] for u in shown].count("NEW"), shown[-1]), (1, "+1 more"))

    def test_more_of_the_same_traffic_changes_nothing(self):
        _, engine, world = self.look(flow(self.SRV, "203.0.113.7", 0))
        before = agent.compact(engine.evidence)
        world.add(flow(self.SRV, "203.0.113.7", 9))
        engine.next_traffic = 0
        self.assertEqual(agent.compact(engine.poll(world)), before)


class Packed(unittest.TestCase):
    """The rules build_rules.py packs from all_rules.yml."""

    def test_all_load_and_the_file_is_small_enough(self):
        problems = []
        self.assertGreater(len(agent.all_rules(problems.append)), 800)
        self.assertEqual(problems, [])
        self.assertEqual(len({r.id for r in ALL}), len(ALL))
        self.assertLess(pathlib.Path(agent.__file__).stat().st_size, build_rules.LIMIT)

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


def tool(name, **args):
    return {"content": [{"type": "tool_use", "id": "t1", "name": name, "input": args}]}


STOP = {"content": []}


class Loop(unittest.TestCase):
    """main() with a scripted model: each reply is returned, or raised if it is an exception."""
    BOTH = {"content": tool("block_ioc", ioc="203.0.113.7")["content"] + tool("isolate", host="NOPE")["content"]}

    def play(self, replies, rounds, later=(), host=None):
        world = FakeRange(proc("vssadmin.exe delete shadows"))
        world.acted, world.bodies, asked, replies = [], [], [], iter(replies)
        world.naps = []
        world.host = host or (lambda name: {
            "autoruns": [{"artifact_id": "art-1", "type": "run_key", "name": "Upd", "command": "C:\\x\\upd.exe"}],
            "scheduled_tasks": [{"artifact_id": "art-2", "type": "scheduled_task", "name": "\\T", "path": "C:\\y.exe"}],
            "services": [], "processes": [{"pid": 1}]})
        world.block_ioc = lambda ioc: world.acted.append(ioc) or {"ok": True}
        world.remove_persistence = lambda *a: world.acted.append(a) or {"ok": True}
        world.report_ai_usage = lambda *a: {}
        world.scorecard = mock.Mock(side_effect=agent.RangeError("409"))
        scores = []

        def score():
            scores.append(1)
            if len(scores) == 1:
                world.add(*later)
            return {"live_score": 1, "max_live_score": 50, "availability_now": 1}
        world.score = score

        def post(url, headers, body):
            asked.append(json.loads(json.dumps(body))["messages"])
            world.bodies.append(body)
            reply = next(replies)
            if isinstance(reply, Exception):
                raise reply
            return reply
        clock = iter(range(0, 100000, 60))
        with mock.patch.multiple(agent, RangeClient=lambda *a, **k: world, _post=post, _engine=None,
                                 load_dotenv=lambda: None), \
                mock.patch.object(agent.time, "sleep", world.naps.append), \
                mock.patch.object(agent.time, "monotonic", lambda: next(clock)), \
                mock.patch.dict(os.environ, ANTHROPIC_API_KEY="x"), \
                mock.patch.object(sys, "argv", ["agent.py", "--iterations", str(rounds)]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            agent.main()
        self.assertEqual(len(scores), rounds, out.getvalue())
        return world, asked, out.getvalue()

    def test_every_kind_of_model_failure_is_survived_and_retried(self):
        for failure in (urllib.error.HTTPError("u", 529, "busy", {}, None), urllib.error.URLError("down"),
                        TimeoutError("slow"), http.client.IncompleteRead(b""), ValueError("not json"),
                        {"content": [None]}):
            with self.subTest(repr(failure)):
                world, asked, _ = self.play([failure, tool("block_ioc", ioc="203.0.113.7"), STOP], rounds=3)
                self.assertEqual(world.acted, ["203.0.113.7"])
                self.assertEqual(len(asked), 2)             # failed, asked again, then not a third time

    def test_a_cut_off_reply_is_asked_again_with_an_action_required(self):
        for reason in ("max_tokens", "refusal"):
            for content in ([{"type": "thinking", "thinking": "", "signature": "x"}],
                            tool("block_ioc", ioc="203.0.113.99")["content"]):      # maybe incomplete: must not run
                with self.subTest(reason=reason, content=content[0]["type"]):
                    cut = {"stop_reason": reason, "content": content}
                    world, asked, out = self.play([cut, tool("block_ioc", ioc="203.0.113.7"), STOP], rounds=2)
                    self.assertEqual(world.acted, ["203.0.113.7"])
                    self.assertEqual([b.get("tool_choice") for b in world.bodies], [None, {"type": "any"}])
                    self.assertEqual(asked[0], asked[1])
                    self.assertIn(reason, out)
                    # Cut off twice: a failure, so the same evidence is asked about again in a later round.
                    world, asked, out = self.play([cut, cut, tool("block_ioc", ioc="203.0.113.7"), STOP], rounds=3)
                    self.assertEqual((world.acted, len(asked)), (["203.0.113.7"], 3))
                    self.assertIn("model call failed", out)

    def test_thinking_is_skipped_only_for_news_on_a_host_with_several_leads(self):
        def choices(*hosts):
            bodies = []
            with mock.patch.object(agent, "_post", lambda u, h, body: bodies.append(body) or STOP):
                agent.decide_anthropic("k", "m", [{"host": "W", "leads": leads} for leads in hosts], None,
                                       lambda m: None, agent.Memory())
            self.assertEqual((bodies[0]["max_tokens"], bodies[0]["output_config"]), (4000, {"effort": "low"}))
            return [b.get("tool_choice") for b in bodies]
        new, old = {"new": True}, {}
        self.assertEqual(choices([new]), [None])
        self.assertEqual(choices([new], [new]), [None])
        self.assertEqual(choices([old, old], [new]), [None])
        self.assertEqual(choices([new], [new, old]), [{"type": "any"}])

    def test_wait_ends_the_decision_and_is_no_action(self):
        later = [proc("bcdedit.exe /set {default} recoveryenabled No")]
        _, asked, _ = self.play([tool("wait"), STOP], rounds=3, later=later)
        self.assertEqual(len(asked), 2)
        self.assertNotIn("earlier actions", asked[1][0]["content"])

    def test_shared_artifacts_are_written_once_and_nothing_is_lost(self):
        same = ["run_key Upd: C:\\u.exe", "service S: C:\\s x.exe"]
        evidence = [{"host": f"W{i}", "leads": [], "artifacts": [f"art-{i}{j} {w}" for j, w in enumerate(same)]}
                    for i in range(3)]
        evidence[1]["artifacts"].append("art-9 run_key Evil: C:\\ProgramData\\e.exe")
        evidence.append({"host": "W9", "leads": []})
        before = json.dumps(evidence)
        out, shared = agent.share_artifacts(evidence)
        self.assertEqual(json.dumps(evidence), before)
        table = json.loads(shared.split("\n")[-1])
        back = [[i + " " + (table[w[1:]] if w[:1] == "=" else w) for i, _, w in (a.partition(" ") for a in e.get("artifacts", ()))]
                for e in out]
        self.assertEqual(back, [e.get("artifacts", []) for e in evidence])
        self.assertIn("art-9 run_key Evil: C:\\ProgramData\\e.exe", out[1]["artifacts"])
        self.assertEqual(agent.share_artifacts(evidence[:2])[1], "")

    def test_only_hosts_with_news_are_read_again(self):
        client, memory = mock.Mock(), agent.Memory()
        client.host.return_value = {"autoruns": [{"artifact_id": "art-1", "type": "run_key", "name": "U", "command": "c"}]}
        old, new = [{"host": "W1", "leads": [{}]}], [{"host": "W1", "leads": [{"new": True}]}]
        for evidence, reads in ((new, 1), (old, 1), (new, 2), (old, 2)):
            self.assertEqual(agent.with_artifacts(client, evidence, memory)[0]["artifacts"], ["art-1 run_key U: c"])
            self.assertEqual(client.host.call_count, reads)
        memory.note("remove_persistence", {"host": "W1", "artifact_id": "art-1"}, {"ok": True})
        agent.with_artifacts(client, old, memory)
        self.assertEqual(client.host.call_count, 3)

    def test_the_loop_only_pauses_when_nothing_was_decided(self):
        world, _, _ = self.play([STOP], rounds=3)
        self.assertEqual(world.naps, [0.5, 2, 2])

    def test_a_retry_is_told_what_was_already_done(self):
        _, asked, _ = self.play([self.BOTH, TimeoutError(), STOP], rounds=3)
        self.assertNotIn("earlier actions", asked[0][0]["content"])
        self.assertIn('oldest first:\n["block_ioc {\\"ioc\\":\\"203.0.113.7\\"} -> accepted: {\\"ok\\":true}",', asked[2][0]["content"])

    def test_leads_stay_new_until_the_model_was_asked(self):
        later = [proc("bcdedit.exe /set {default} recoveryenabled No")]
        for first, new in ((TimeoutError(), 2), (STOP, 1)):
            with self.subTest(first):
                _, asked, _ = self.play([first, STOP], rounds=2, later=later)
                self.assertEqual(asked[1][0]["content"].count('"new":true'), new)

    def test_the_model_gets_artifact_ids_and_can_remove_one(self):
        world, asked, _ = self.play([tool("remove_persistence", host="WKS01", artifact_id="art-1"), STOP], rounds=2)
        self.assertEqual(world.acted, [("WKS01", "art-1")])
        sent = json.loads(asked[0][0]["content"].split("\n", 1)[1])
        self.assertEqual(sent[0]["artifacts"], ["art-1 run_key Upd: C:\\x\\upd.exe", "art-2 scheduled_task \\T: C:\\y.exe"])

    def test_later_decisions_know_earlier_actions_and_refusals(self):
        later = [proc("bcdedit.exe /set {default} recoveryenabled No")]
        _, asked, _ = self.play([self.BOTH, STOP, STOP], rounds=2, later=later)
        self.assertEqual([len(m) for m in asked], [1, 3, 1])       # the refusal is answered, then a new decision
        self.assertIn("203.0.113.7", asked[2][0]["content"])
        self.assertIn("FAILED: refused: no such host", asked[2][0]["content"])

    def test_the_model_is_asked_again_when_something_comes_back(self):
        def details(ids):
            def host(name):
                i = next(ids)
                return {"autoruns": [{"artifact_id": i, "type": "run_key", "name": "Upd", "command": "C:\\x.exe"}] if i else []}
            return host
        remove = tool("remove_persistence", host="WKS01", artifact_id="art-1")
        _, asked, _ = self.play([remove, STOP], rounds=8,
                                host=details(iter(["art-1", None, "art-9", "art-9"])))
        self.assertEqual(len(asked), 2)
        self.assertIn("art-1 is there again as art-9 (run_key Upd: C:\\\\x.exe)", asked[1][0]["content"])
        self.assertNotIn('"new":true', asked[1][0]["content"])
        looks = mock.Mock(side_effect=details(iter(["art-1"] + [None] * 50)))
        _, asked, _ = self.play([remove], rounds=20, host=looks)
        self.assertEqual((len(asked), looks.call_count), (1, 1 + agent.Memory.CHECKS))     # gone: no news, looks end

    def test_memory_ignores_twins_and_gives_up_on_an_unreadable_host(self):
        def running(*pids):
            return {"processes": [{"pid": p, "name": "a.exe", "command_line": "a.exe"} for p in pids]}

        def killed(*before):
            memory, client = agent.Memory(), mock.Mock()
            client.host.return_value = running(*before)
            memory.look(client, "WKS01")
            memory.note("kill_process", {"host": "WKS01", "pid": 42}, {"ok": True})
            client.host.reset_mock()
            return memory, client
        clock = iter(range(0, 100000, 60))
        with mock.patch.object(agent.time, "monotonic", lambda: next(clock)), \
                contextlib.redirect_stdout(io.StringIO()):
            memory, client = killed(42, 43)
            client.host.return_value = running(43)
            self.assertFalse(memory.check(client))
            client.host.return_value = running(43, 77)
            self.assertTrue(memory.check(client))
            self.assertIn("42 is there again as 77", memory.back[0])
            memory, client = killed(42)                     # still running: the kill did nothing
            self.assertTrue(memory.check(client) or memory.check(client))
            memory, client = killed(42)
            client.host.side_effect = agent.RangeError("404")
            for _ in range(50):
                memory.check(client)
            self.assertEqual(client.host.call_count, agent.Memory.CHECKS)

    def test_an_address_found_late_is_passed_on_once(self):
        later = conn("C:\\Windows\\System32\\vssadmin.exe", "203.0.113.7", 443)
        later[2]["ProcessId"] = 42
        _, asked, _ = self.play([STOP, STOP], rounds=4, later=[later])
        self.assertEqual(len(asked), 2)
        self.assertNotIn("203.0.113.7", asked[0][0]["content"])
        lead = json.loads(asked[1][0]["content"].split("\n", 1)[1])[0]["leads"][0]
        self.assertEqual((lead["contacted"], lead["new"]), (["203.0.113.7"], True))

    def test_harmful_actions_are_refused(self):
        self.assertNotIn("shutdown_all", [t[0] for t in agent.TOOLS])
        client = mock.Mock()
        client.hosts.return_value = [{"id": "DC01", "hostname": "DC01-4", "role": "dc", "ip": "10.0.0.10"},
                                     {"id": "WKS01", "hostname": "HR-WS-1", "role": "workstation", "ip": "10.0.0.11"}]
        for name in ("DC01", "dc01-4", " DC01-4.corp.local", "10.0.0.10", "DC", "", None):
            self.assertIn("refused", agent.run_tool(client, "isolate", {"host": name}, print)["error"])
        self.assertIn("error", agent.run_tool(client, "shutdown_all", {}, print))
        client.isolate.assert_not_called()
        client.shutdown_all.assert_not_called()
        for name in ("WKS01", "HR-WS-1", "hr-ws-1.corp.local"):
            agent.run_tool(client, "isolate", {"host": name}, lambda m: None)
        self.assertEqual(client.isolate.call_count, 3)

    def test_without_host_details_the_model_is_still_asked(self):
        for bad in (mock.Mock(side_effect=agent.RangeError("500")), lambda name: None):
            _, asked, _ = self.play([STOP], rounds=2, host=bad)
            self.assertEqual(len(asked), 1)
            self.assertNotIn('"artifacts"', asked[0][0]["content"])


if __name__ == "__main__":
    unittest.main()
