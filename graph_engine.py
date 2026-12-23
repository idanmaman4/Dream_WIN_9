#!/usr/bin/env python3
"""Turns the raw security logs into one connected graph. Standard library only.

    python3 graph_engine.py brief                      # what is in the graph, in plain English
    python3 graph_engine.py brief SRV-SQL01            # one thing and everything it did
    python3 graph_engine.py path jdoe SRV-SQL01        # how two things are connected
    python3 graph_engine.py story                      # suspicious findings, oldest first
    python3 graph_engine.py search powershell
    ... --data attack_data/07_complex_artex_web_to_database   (default: the newest raw_data folder)

The model (names and meanings are in graph_knowledge.py, the web format in GRAPH_CONTRACT.md):
  * a process is one program on one machine; process -CREATED-> process
  * a path is a chain:  C: -> Windows -> x.exe      a URL is a chain:  site -> api -> api_v2 -> hello.php
  * each protocol is its own edge type and enters a machine by its own door:  PC1 -RDP-> "RDP on SRV1"
  * one edge per (from, to, type). The same event can be in several logs, so logs are counted
    separately and the edge's count is the largest one, never the sum.
"""
import argparse
import heapq
import ipaddress
import pathlib
import re
import sys
from collections import Counter, defaultdict

import graph_knowledge as K
import static_rules

HERE = pathlib.Path(__file__).resolve().parent
NOBODY = {"", "-", "system", "localsystem", "local service", "network service", "anonymous logon"}
SAMPLES = 3
EACH_USER = "<each user>"


class GraphError(Exception):
    """A problem to show to the user as it is."""


class Node:
    __slots__ = ("id", "type", "label", "host", "parent", "role", "flag", "base", "live", "first", "last", "facts", "members", "path", "runs")

    def __init__(self, id, type, label, host=None, parent=None):
        self.id, self.type, self.label, self.host, self.parent = id, type, label, host, parent
        self.role, self.flag, self.base, self.live, self.first, self.last = None, 0, 0, 0, "", ""
        self.facts, self.members, self.path, self.runs = {}, [], "", []

    @property
    def status(self):
        return "both" if self.base and self.live else "new" if self.live else "old"


class Edge:
    __slots__ = ("id", "a", "b", "type", "sources", "first", "last", "details", "samples", "part_of", "routine")

    def __init__(self, id, a, b, type):
        self.id, self.a, self.b, self.type = id, a, b, type
        self.sources, self.first, self.last, self.details, self.samples = {}, "", "", Counter(), []
        self.part_of = None         # the machine-level edge that already counts these events
        self.routine = ""           # why "new" means little here, or ""

    @property
    def base(self): return max((s[0] for s in self.sources.values()), default=0)
    @property
    def live(self): return max((s[1] for s in self.sources.values()), default=0)
    @property
    def count(self): return max((s[0] + s[1] for s in self.sources.values()), default=0)
    @property
    def status(self):
        return "both" if self.base and self.live else "new" if self.live else "old"


class Graph:
    def __init__(self):
        self.nodes, self.edges, self.by_id, self.at = {}, {}, {}, defaultdict(list)
        self.meta, self.story = {}, []

    def index(self):
        self.by_id, self.at = {}, defaultdict(list)
        for i, e in enumerate(self.edges.values()):
            e.id = f"e{i}"
            self.by_id[e.id] = e
            self.at[e.a].append(e)
            if e.a != e.b:
                self.at[e.b].append(e)

    def sentence(self, e):
        return K.EDGE_TYPES[e.type]["sentence"].format(a=self.name(e.a), b=self.name(e.b))

    def name(self, id):
        n = self.nodes[id]
        return f"{n.label} on {self.nodes[n.host].label}" if n.host and (n.type == "process" or "@" in n.id) else n.path or n.label

    def search(self, text, limit=20):
        t = text.strip().casefold()
        hits = [n for n in self.nodes.values() if t and (t in n.label.casefold() or t in n.id.casefold())]
        kind = ("machine", "account", "address", "domain", "site", "process")
        return sorted(hits, key=lambda n: (n.label.casefold() != t, not n.label.casefold().startswith(t),
                                           kind.index(n.type) if n.type in kind else 9, -(n.base + n.live), n.id))[:limit]

    def find(self, text):
        if text in self.nodes:
            return self.nodes[text]
        hits = self.search(text, 1)
        if not hits:
            raise GraphError(f"nothing in the graph is called {text!r}")
        return hits[0]

    def path(self, a, b):
        """Shortest chain of links, in either direction. Busy nodes cost more, so the chain says something."""
        a, b = self.find(a).id, self.find(b).id
        skip = {"drive", "folder", "product", "bundle", "program_file", "group"}
        best, back, heap = {a: 0}, {}, [(0, a)]
        while heap:
            cost, x = heapq.heappop(heap)
            if x == b:
                break
            if cost > best[x] or (x != a and self.nodes[x].type in skip):
                continue
            for e in self.at[x]:
                y = e.b if e.a == x else e.a
                c = cost + 1 + len(self.at[y]) / 400
                if c < best.get(y, 1e9):
                    best[y], back[y] = c, e
                    heapq.heappush(heap, (c, y))
        if a != b and b not in back:
            return []
        steps, x = [], b
        while x != a:
            e = back[x]
            steps.append({"node": x, "edge": e.id, "sentence": f"{self.sentence(e)}{times(e)}"})
            x = e.a if e.b == x else e.b
        return [{"node": a, "edge": None, "sentence": f"Start at {self.name(a)}"}] + steps[::-1]


def times(e):
    if K.EDGE_TYPES[e.type]["structural"]:
        return ""
    return f" ({e.count:,}x: {e.base:,} on normal days, {e.live:,} today{', NEW today' if e.status == 'new' else ''})"


# ---------------------------------------------------------------- building
def split_path(path):
    r"""C:\Windows\x.exe -> ["C:", "Windows", "x.exe"]; None when it is not a full path."""
    p = str(path or "").strip().strip('"').replace("/", "\\")
    return [x for x in p.split("\\") if x] if re.match(r"^[A-Za-z]:\\", p) else None


def mask(name):
    """Report_97.docx and Report_12.docx are the same kind of file. Programs keep their real name."""
    stem, dot, ext = name.rpartition(".")
    if ext.lower() in ("exe", "dll", "sys"):
        return name
    return re.sub(r"\d+", "#", re.sub(r"\b[0-9a-f]{8,}\b", "#", stem if dot else name)) + (dot + ext if dot else "")


class Builder:
    def __init__(self, data, watch):
        self.d, self.g, self.watch, self.hits = data, Graph(), watch, defaultdict(set)
        self.day, self.machines, self.ips = data.day, {}, {}
        self.visitors, self.web_top, self.called = [set(), set()], Counter(), set()
        self.zone_names, self.tails, self.coverage = defaultdict(set), defaultdict(set), {}
        for h in data.hosts:
            m = self.node("machine:" + h["hostname"], "machine", h["hostname"])
            m.role = h.get("role")
            if h["hostname"].startswith("SRV-"):          # the range calls every server a "fileserver"
                m.role = {"WEB": "web server", "SQL": "database server", "PRINT": "print server",
                          "MGMT": "management server", "FILE": "file server"}.get(h["hostname"][4:].rstrip("0123456789-"), "server")
            m.facts.update({"address": h["ip"], "system": h.get("os", ""), "usual account": h.get("user", "")})
            self.ips[h["ip"]] = m.id
            for alias in (h["hostname"], h.get("id")):
                if alias:
                    self.machines[alias.casefold()] = m.id

    # ---- nodes: each returns an id, or None when the record names nothing
    def node(self, id, type, label, host=None, parent=None):
        n = self.g.nodes.get(id)
        if n is None:
            n = self.g.nodes[id] = Node(id, type, label, host, parent)
        return n

    def machine(self, name):
        return self.machines.get(str(name or "").strip().casefold().split(".", 1)[0])

    def address(self, ip):
        ip = str(ip or "").strip().replace("::ffff:", "")
        if ip in self.ips:
            return self.ips[ip]
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        self.ips[ip] = None if a.is_loopback else self.node("address:" + ip, "address", ip).id
        return self.ips[ip]

    def account(self, name):
        text = str(name or "").strip()
        dom, _, short = text.rpartition("\\")
        if "@" in short:
            short = short.split("@", 1)[0]
        if short.casefold() in NOBODY or dom.casefold() == "nt authority":
            return None
        owner = self.machine(short[:-1]) if short.endswith("$") else None
        n = self.node("account:" + short.casefold(), "account", short, owner)
        if owner:
            self.link(n.id, owner, "ACCOUNT_OF")
        return n.id

    def file(self, path, program=False):
        """Adds the drive, every folder and the file. Folders that look the same for many users are shared."""
        parts = split_path(path)
        if not parts:
            return None
        if len(parts) > 3 and parts[1].casefold() == "users":
            if len(self.tails[self.tail(parts)]) >= 4:
                parts[2] = EACH_USER
        parts[-1] = mask(parts[-1])
        up, full = None, ""
        for i, part in enumerate(parts):
            full = f"{full}\\{part}" if full else part.upper()
            last = i == len(parts) - 1
            kind = "drive" if i == 0 else ("program_file" if program or part.lower().endswith(".exe") else "file") if last else "folder"
            n = self.node("path:" + full.casefold(), kind, part if i else part.upper(), None, up)
            n.path = full
            self.link(up, n.id, "CONTAINS")
            if i == 2 and not last and parts[1].casefold() == "users" and "account:" + part.casefold() in self.g.nodes:
                self.link(n.id, "account:" + part.casefold(), "PROFILE_OF")
            up = n.id
        return up

    @staticmethod
    def tail(parts):
        return "\\".join(parts[3:-1] + [mask(parts[-1])]).casefold()

    def process(self, host, path):
        p = str(path or "").strip().strip('"')
        if not host or not p:
            return None
        id = f"process:{self.g.nodes[host].label}|{p.casefold()}"
        if id not in self.g.nodes:
            n = self.node(id, "process", p.replace("/", "\\").rsplit("\\", 1)[-1], host)
            n.facts["program"] = p
            self.link(id, host, "RUNS_ON")
            self.link(id, self.file(p, True), "PROGRAM_FILE")
        return id

    def door(self, host, kind):
        label = K.EDGE_TYPES[kind]["label"]
        id = f"door:{self.g.nodes[host].label}|{kind}"
        if id not in self.g.nodes:
            self.node(id, "door", f"{label} on {self.g.nodes[host].label}", host)
            self.link(id, host, "OFFERED_BY")
        return id

    def domain(self, name):
        name = str(name or "").strip().rstrip(".").casefold()
        if name in ("", "-"):
            return None
        zone = ".".join(name.split(".")[-2:])
        if len(self.zone_names[zone]) > 15:
            n = self.node("bundle:names." + zone, "bundle", f"{len(self.zone_names[zone]):,} names under {zone}")
            if len(n.members) < 12 and name not in n.members:
                n.members.append(name)
            n.facts["what this is"] = "Many different names under one domain. Long random names can mean data hidden in DNS."
            return n.id
        return self.node("domain:" + name, "domain", name).id

    def url(self, site, uri):
        """site -> api -> api_v2 -> hello.php. Values after ? are dropped, parameter names are kept as details."""
        path, _, query = str(uri or "/").partition("?")
        up = site
        for part in [x for x in path.split("/") if x][:8]:
            n = self.node(f"{'url:' + site[5:] if up == site else up}/{part[:80].casefold()}", "url", part[:80], None, up)
            n.path = f"{self.g.nodes[up].path or self.g.nodes[up].label}/{part[:80]}"
            self.link(up, n.id, "CONTAINS")
            up = n.id
        return up, ", with " + "&".join(sorted({q.split("=")[0][:30] for q in query.split("&")})) if query else ""

    def our_site(self, host):
        n = self.node("site:" + self.g.nodes[host].label, "site", f"website on {self.g.nodes[host].label}")
        n.path = self.g.nodes[host].label
        self.link(n.id, host, "SERVED_BY")
        return n.id

    # ---- edges
    def link(self, a, b, type, detail="", log=None):
        if not a or not b:
            return None
        e = self.g.edges.get((a, b, type))
        if e is None:
            e = self.g.edges[a, b, type] = Edge("", a, b, type)
        structural = K.EDGE_TYPES[type]["structural"]
        s = e.sources.setdefault("structure" if structural else log or self.log, [0, 0])
        s[self.live] += 1
        if structural:
            return e
        e.first, e.last = min(e.first or self.when, self.when), max(e.last, self.when)
        if detail and (detail in e.details or len(e.details) < 60):
            e.details[detail] += 1
        if len(e.samples) < SAMPLES:
            e.samples.append(self.rec)
        elif self.live and e.samples[-1]["timestamp"][:10] < self.day:
            e.samples[-1] = self.rec
        if self.rec.get("_id") in self.watch:
            self.hits[self.rec["_id"]].add((a, b, type))
        return e

    def connect(self, src, dst, port, detail, log=None, process=None):
        """A connection: machine -PROTOCOL-> door (inside) or address (outside)."""
        if not src or not dst or src == dst:
            return
        kind = K.port_type(port)
        end = self.door(dst, kind) if dst.startswith("machine:") else dst
        whole = self.link(src, end, kind, detail, log)
        if process:
            self.link(process, end, kind, detail, log).part_of = whole

    # ---- logs
    def build(self):
        rows, seen = [], set()
        for source, rs in self.d.logs.items():
            for r in rs:
                if r.get("_id") not in seen:
                    seen.add(r.get("_id"))
                    rows.append((source, r))
        for source, r in rows:                                    # first look: what repeats enough to be grouped?
            for k in ("query_name", "query"):
                if r.get(k):
                    n = r[k].rstrip(".").casefold()
                    self.zone_names[".".join(n.split(".")[-2:])].add(n)
            for k in ("target_filename", "image", "new_process_name", "command", "command_line"):
                for p in re.findall(r'[A-Za-z]:\\Users\\[^"*?<>|,]+?\.\w{2,4}(?![\w\\])', r.get(k) or "", re.I):
                    parts = split_path(p)
                    if len(parts) > 3:
                        self.tails[self.tail(parts)].add(parts[2].casefold())
            if source == "weblogs":
                self.web_top[r["remote_ip"]] += 1
            self.called.update(filter(None, (r.get("id.resp_h"), r.get("dst_ip"), r.get("destination_ip"))))
        self.when, self.live, self.log, self.rec = "", 0, "", {}
        for source, r in rows:
            self.rec, self.when = r, r["timestamp"]
            self.live = int(self.when[:10] >= self.day)
            c = self.coverage.setdefault(source, [self.when, self.when])
            c[0], c[1] = min(c[0], self.when), max(c[1], self.when)
            self.log = f"{source} {r.get('event_id') or r.get('log') or ''}".strip()
            getattr(self, "on_" + source, lambda r: None)(r)
        return self.finish(len(rows))

    def started(self, host, parent, child, user, command):
        """One program start: parent -CREATED-> child, account -RAN-> child, account -RAN_PROGRAMS_ON-> machine."""
        if not child:
            return
        command, short = (command or "")[:200], str(user or "").rpartition("\\")[2]
        self.link(parent, child, "CREATED", command)
        who = self.account(user)
        if who:
            whole = self.link(who, host, "RAN_PROGRAMS_ON", self.g.nodes[child].label)
            self.link(who, child, "RAN", command).part_of = whole
        elif short.casefold() in NOBODY and short not in ("", "-"):      # Windows' own accounts exist once per machine
            name = "SYSTEM" if short.casefold() == "localsystem" else short
            who = self.node(f"account:{name.casefold()}@{self.g.nodes[host].label}", "account", name, host).id
            self.link(who, child, "RAN", command)
        self.g.nodes[child].runs.append({"time": self.when, "parent": self.g.nodes[parent].label if parent else "unknown",
                                         "account": str(user or "unknown"), "command": command})

    def on_sysmon(self, r):
        ev, host, get = r["event_id"], self.machine(r["host"]), r.get
        if ev == 1:
            child = self.process(host, get("image"))
            self.started(host, self.process(host, get("parent_image")), child, get("user"), get("command_line"))
            for p in re.findall(r'[A-Za-z]:\\[^"*?<>|,]+?\.\w{2,4}(?![\w\\])', get("command_line") or ""):
                if p.casefold() != (get("image") or "").casefold():
                    self.link(child, self.file(p), "USED_FILE", (get("command_line") or "")[:200])
        elif ev == 3:
            src, dst = self.address(get("source_ip")) or host, self.address(get("destination_ip"))
            self.connect(src, dst, get("destination_port"), f"port {get('destination_port')}",
                         process=self.process(host, get("image")) if src == host else None)
        elif ev == 10:
            a, b = self.process(host, get("source_image")), self.process(host, get("target_image"))
            self.link(a, b, "READ_MEMORY", K.memory_access(self.g.nodes[a].label if a else "", get("granted_access")))
        elif ev == 11:
            self.link(self.process(host, get("image")), self.file(get("target_filename")), "WROTE_FILE", get("target_filename") or "")
        elif ev == 22:
            name = self.domain(get("query_name"))
            whole = self.link(host, name, "DNS_LOOKUP")
            e = self.link(self.process(host, get("image")), name, "DNS_LOOKUP")
            if e:
                e.part_of = whole
            self.answers(name, get("query_results"))

    def answers(self, name, text):
        for a in re.split(r"[;,\s]+", str(text or "")):
            self.link(name, self.address(a), "RESOLVES_TO")

    def on_eventlog(self, r):
        ev, host, get = r["event_id"], self.machine(r["host"]), r.get
        who, subject = self.account(get("target_user") or get("account_name")), self.account(get("subject_user"))
        origin = self.address(get("ip_address") or get("client_address"))
        origin_name = self.g.nodes[origin].label if origin else "the machine itself"
        if ev in (4624, 4625):
            kind, text = K.logon_type(get("logon_type"))
            if ev == 4625:
                kind, text = "LOGON_FAILED", get("failure_reason") or ""
            self.link(who, host, kind, f"{text} From {origin_name}.")
            if origin and origin != host:
                self.link(who, origin, "SIGNED_IN_FROM", f"to {r['host']}")
                if kind == "LOGON_RDP":
                    self.connect(origin, host, 3389, f"as {get('target_user')}")
        elif ev == 4634:
            self.link(who, host, "LOGOFF")
        elif ev == 4672:
            self.link(who, host, "ADMIN_RIGHTS", get("privileges") or "")
        elif ev == 4688:
            child = self.process(host, get("new_process_name"))
            self.started(host, self.process(host, get("parent_process_name")), child, get("subject_user"), get("command_line"))
        elif ev == 4698:
            t = str(get("task_name") or "?")
            task = self.node(f"task:{r['host']}|{t.casefold()}", "task", t.rsplit("\\", 1)[-1], host)
            task.facts["full name"] = t
            self.link(host, task.id, "CREATED_TASK", f"by {get('subject_user')}")
            m = re.match(r'"?([A-Za-z]:\\.+?\.\w{3})\b', get("command") or "")
            self.link(task.id, self.file(m[1], True) if m else None, "TASK_RUNS", (get("command") or "")[:200])
        elif ev == 7045:
            s = str(get("service_name") or "?")
            svc = self.node(f"service:{r['host']}|{s.casefold()}", "service", s, host)
            self.link(host, svc.id, "INSTALLED_SERVICE", f"by {get('subject_user')}, runs {get('image_path')}")
            m = re.match(r'"?([A-Za-z]:\\.+?\.\w{3})\b', get("image_path") or "")
            self.link(svc.id, self.file(m[1], True) if m else None, "SERVICE_RUNS", (get("image_path") or "")[:200])
        elif ev in (4768, 4769):
            spn = str(get("service_name") or "krbtgt")
            t = self.node("ticket_service:" + spn.casefold(), "ticket_service", spn)
            target = self.machine(re.split(r"[/:]", spn + "/")[1]) or (host if spn == "krbtgt" else None)
            self.link(t.id, target, "TICKET_FOR")
            old = " Old, weak RC4 encryption." if str(get("ticket_encryption")).lower() == "0x17" else ""
            self.link(who, t.id, "TGT_REQUEST" if ev == 4768 else "TICKET_REQUEST", f"from {origin_name}.{old}")
            self.link(who, origin, "SIGNED_IN_FROM", f"asked for a ticket to {spn}")
        elif ev == 4776:
            self.link(who, self.machine(get("workstation")), "NTLM_CHECK", "accepted" if get("status") == "0x0" else f"refused, status {get('status')}")
        elif ev in (4778, 4779):
            if ev == 4778:                                      # 4779 is the end of the same session
                self.link(who, host, "LOGON_RDP", f"from {origin_name}")
                self.connect(origin, host, 3389, f"as {get('account_name')}")
        elif ev == 5140:
            s = str(get("share_name") or "?")
            share = self.node("share:" + s.casefold(), "share", s.rsplit("\\", 1)[-1], host)
            share.facts["full name"] = s
            self.link(share.id, host, "SHARE_ON")
            self.link(who, share.id, "OPENED_SHARE", f"{get('access')}, from {origin_name}")
            self.connect(origin, host, 445, f"opened {s}")
        elif ev in (4720, 4724, 4738, 4742):
            self.link(subject, who, {4720: "CREATED_ACCOUNT", 4724: "RESET_PASSWORD"}.get(ev, "CHANGED_ACCOUNT"),
                      f"set its machine name to {get('dns_host_name')}" if get("dns_host_name") else "")
            if get("dns_host_name"):
                self.link(who, self.machine(get("dns_host_name")), "CLAIMS_NAME", get("dns_host_name"))
        elif ev in (4728, 4732, 4756):
            g = self.node("group:" + str(get("group_name")).casefold(), "group", str(get("group_name")))
            self.link(who, g.id, "ADDED_TO_GROUP", f"by {get('subject_user')}")
        elif ev == 4662:
            self.link(subject, host, "COPIED_DIRECTORY", f"{get('object_name')}: {get('access')}, from {origin_name}")
            self.link(subject, origin, "SIGNED_IN_FROM", "copied the directory from here")
        elif ev == 5136:
            self.link(subject, self.account(get("object_name")), "CHANGED_OBJECT", f"{get('attribute')} = {get('value')}")
        elif ev in (4886, 4887):
            self.link(self.account(get("requester")), host, "GOT_CERTIFICATE",
                      f"{'asked for' if ev == 4886 else 'received'} one for {get('subject')} ({get('template')})")
        elif ev == 1102:
            self.link(subject, host, "CLEARED_LOG")

    def on_network(self, r):
        get, log = r.get, r.get("log")
        a = self.visitor(get("id.orig_h"))
        if log == "conn":
            self.connect(a, self.address(get("id.resp_h")), get("id.resp_p"), f"port {get('id.resp_p')}")
        elif log == "dns":
            name = self.domain(get("query"))
            self.link(a, name, "DNS_LOOKUP")
            self.answers(name, get("answers"))
        elif log == "http":
            server = self.address(get("id.resp_h"))
            if server and server.startswith("machine:"):
                site, a = self.our_site(server), a
                self.g.nodes[site].facts.setdefault("also called", get("host_header"))
            else:
                dom = str(get("host_header") or get("id.resp_h")).casefold()
                site = self.node("site:" + dom, "site", dom).id
                self.link(self.domain(dom), site, "CONTAINS")
            self.request(a, site, get("method"), get("uri"), get("status_code"))

    def request(self, a, site, method, uri, code):
        end, extra = self.url(site, uri)
        kind = "HTTP_" + method if method in ("GET", "POST") else "HTTP_OTHER"
        self.link(a, end, kind, f"answer {code}{extra}")

    def visitor(self, ip):
        """Tens of thousands of strangers visit the website once: they are one node. Busy ones get their own."""
        try:
            inside = ip in self.d.host or ip.rpartition(".")[0] in {x.rpartition(".")[0] for x in self.d.host}
            ipaddress.ip_address(ip)
        except (ValueError, AttributeError):
            return None
        if inside or ip in self.called or self.web_top[ip] >= 20:
            return self.address(ip)
        n = self.node("bundle:visitors", "bundle", "internet visitors")
        self.visitors[self.live].add(ip)
        if len(n.members) < 12 and ip not in n.members:
            n.members.append(ip)
        return n.id

    def on_weblogs(self, r):
        self.request(self.visitor(r["remote_ip"]), self.our_site(self.machine(r["host"])), r["method"], r["path"], r["status"])

    def on_dnsserver(self, r):
        name = self.domain(r["query_name"])
        a = self.address(r["client_ip"])
        self.link(a, name, "DNS_LOOKUP")
        self.answers(name, r.get("response"))
        self.connect(a, self.machine(r["host"]), 53, "asked the DNS server")

    def on_firewall(self, r):
        self.connect(self.visitor(r["src_ip"]), self.address(r["dst_ip"]), r["dst_port"], f"port {r['dst_port']}, firewall: {r['action']}")

    def on_defender(self, r):
        n = self.node("product:defender", "product", "Microsoft Defender")
        alert = r["event_id"] in (1006, 1015, 1116, 1117)
        text = f"{r.get('threat_name')}: {r.get('path')} ({r.get('action')})" if alert else \
            {1000: "scan started", 1001: "scan finished", 1150: "running normally", 2000: "definitions updated"}.get(r["event_id"], f"event {r['event_id']}")
        self.link(n.id, self.machine(r["host"]), "DEFENDER_ALERT" if alert else "DEFENDER_EVENT", text)

    # ---- after reading
    def finish(self, records):
        g = self.g
        g.index()
        self.group_answers()
        g.index()
        machines = max(1, sum(n.type == "machine" for n in g.nodes.values()))
        for n in g.nodes.values():
            es = [e for e in g.at[n.id] if not K.EDGE_TYPES[e.type]["structural"] and not (e.part_of and n.type != "process") and not (e.type == "RAN" and n.type == "process")]
            n.base, n.live = sum(e.base for e in es), sum(e.live for e in es)
            n.first, n.last = min((e.first for e in es), default=""), max((e.last for e in es), default="")
        for n in list(g.nodes.values()):                          # folders and doors take their children's activity
            for child, up in ((n, n.parent),):
                while up:
                    p = g.nodes[up]
                    p.base += child.base; p.live += child.live
                    p.first = min(filter(None, (p.first, child.first)), default=""); p.last = max(p.last, child.last)
                    up = p.parent
        for n in g.nodes.values():
            if not n.base and not n.live and n.type != "machine":   # only structural links
                for e in g.at[n.id]:
                    s = e.sources.get("structure", [0, 0]); n.base += s[0]; n.live += s[1]
        self.routine(machines)
        v = g.nodes.get("bundle:visitors")
        if v:
            v.label = f"{len(self.visitors[0] | self.visitors[1]):,} internet visitors"
            v.facts["different addresses"] = f"{len(self.visitors[0]):,} on normal days, {len(self.visitors[1]):,} today"
        g.meta.update(live_day=self.day, records=records, coverage=self.coverage)
        return g

    def group_answers(self):
        """Addresses that appear only as answers to one name are shown as one stack per name."""
        g, only = self.g, defaultdict(list)
        for n in list(g.nodes.values()):
            es = g.at[n.id]
            if n.type == "address" and len(es) == 1 and es[0].type == "RESOLVES_TO":
                only[es[0].a].append((n, es[0]))
        for dom, items in only.items():
            if len(items) < 4:
                continue
            b = self.node("bundle:answers." + dom, "bundle", f"{len(items)} addresses")
            b.members = [n.label for n, _ in items[:12]]
            b.facts["what this is"] = f"Addresses given as answers for {g.nodes[dom].label}. No machine was seen connecting to them."
            new = g.edges[dom, b.id, "RESOLVES_TO"] = Edge("", dom, b.id, "RESOLVES_TO")
            for n, e in items:
                for k, (x, y) in e.sources.items():
                    s = new.sources.setdefault(k, [0, 0]); s[0] += x; s[1] += y
                new.first, new.last = min(new.first or e.first, e.first), max(new.last, e.last)
                new.samples = (new.samples + e.samples)[:SAMPLES]
                for i in self.hits:
                    if (e.a, e.b, e.type) in self.hits[i]:
                        self.hits[i].remove((e.a, e.b, e.type)); self.hits[i].add((dom, b.id, "RESOLVES_TO"))
                del g.edges[e.a, e.b, e.type], g.nodes[n.id]

    def routine(self, machines):
        """'New today' is weak news when new pairs of this kind turn up every day, or when everybody does it."""
        g, kinds, reach = self.g, defaultdict(lambda: [0, 0, 0]), defaultdict(set)
        days = sorted({e.first[:10] for e in g.edges.values() if e.first})
        before = [d for d in days if d < self.day][-1:]
        for e in g.edges.values():
            if e.first and not e.part_of:
                kinds[e.type][0] += e.first[:10] == self.day
                kinds[e.type][1] += e.first[:10] in before
                kinds[e.type][2] += e.first[:10] < self.day
            if e.live:
                src = g.nodes[e.a]
                reach[e.b].add(src.host or src.id)
        for e in g.edges.values():
            if e.status != "new":
                continue
            today, yesterday, earlier = kinds[e.type]
            if e.part_of and e.part_of.status != "new":
                e.routine = "This was seen before for the machine as a whole; only this exact program is new."
            elif g.nodes[e.a].status == "new" and not e.part_of and g.nodes[e.a].type != "address":
                continue
            elif len(reach[e.b]) >= machines / 3 and g.nodes[e.b].type in ("address", "domain", "site", "url", "door"):
                e.routine = f"{len(reach[e.b])} machines did this today, so it is probably shared background traffic."
            elif today >= 20 and today > earlier:
                e.routine = "There are too few earlier records of this kind to call it unusual."
            elif yesterday >= 10 and today <= yesterday * 3:
                e.routine = "New pairs of this kind appear every day."


def newest():
    dirs = [d for d in sorted((HERE / "raw_data").glob("*Z"), reverse=True) if any(d.glob("*/*.json"))]
    if not dirs:
        raise GraphError("there is no raw_data yet: run python3 fetch_raw.py first")
    return dirs[0]


def load(folder=None):
    folder = pathlib.Path(folder) if folder else newest()
    if not any(folder.glob("*/*.json")):
        raise GraphError(f"no log files in {folder}")
    try:
        d = static_rules.Data(folder)
        findings = static_rules.run(d)
    except (OSError, ValueError, KeyError, IndexError) as e:
        raise GraphError(f"cannot read {folder}: {type(e).__name__}: {e}") from None
    b = Builder(d, {i for f in findings for i in f["ids"]})
    g = b.build()
    g.meta["title"] = folder.name
    g.meta["folder"] = str(folder)
    tell(g, findings, b.hits)
    return g


def tell(g, findings, hits):
    """The story: findings on flagged machines, one per rule and machine, oldest first."""
    bad, one, groups = static_rules.verdicts(findings), defaultdict(list), {}
    for f in findings:
        if f["host"] in bad:
            one[f["rule"], f["host"]].append(f)
    spread = Counter(rule for rule, _ in one)
    for (rule, host), fs in one.items():                     # the same thing on many machines is one line
        top = max(f["level"] for f in fs)
        if top > 1:
            groups.setdefault((rule, "" if spread[rule] >= 4 else host), []).extend(f for f in fs if f["level"] == top)
    for fs in groups.values():
        level, hosts = max(f["level"] for f in fs), list(dict.fromkeys(f["host"] for f in sorted(fs, key=lambda f: f["start"])))
        edges = {k for f in fs for i in f["ids"] for k in hits.get(i, ())}
        es = sorted((g.edges[k] for k in edges if k in g.edges), key=lambda e: (e.status != "new", bool(e.routine), e.first))[:150]
        flagged = ["machine:" + h for h in hosts if "machine:" + h in g.nodes]
        nodes = list(dict.fromkeys(flagged + [x for e in es for x in (e.a, e.b)]))
        for n in nodes:
            if n in flagged or any(e.status == "new" and n in (e.a, e.b) and g.nodes[n].status == "new" for e in es):
                g.nodes[n].flag = max(g.nodes[n].flag, level)
        for e in es:
            e.routine = ""
        notes = list(dict.fromkeys(re.sub(r", spread [\d.]+$", "", f["note"]) for f in fs if f["note"]))
        where = hosts[0] if len(hosts) == 1 else f"{len(hosts)} machines, first {hosts[0]}"
        g.story.append({"level": level, "title": fs[0]["name"], "technique": fs[0]["technique"], "machine": hosts[0], "machines": hosts,
                        "start": min(f["start"] for f in fs), "end": max(f.get("end") or f["start"] for f in fs),
                        "text": f"On {where}: {'; '.join(notes[:3])}{f' (and {len(notes) - 3} more)' if len(notes) > 3 else ''}",
                        "nodes": nodes, "edges": [e.id for e in es]})
    g.story.sort(key=lambda s: s["start"])


def summary(g):
    if not g.story:
        return f"The rules found nothing suspicious on {g.meta['live_day']}. That is not proof that nothing happened."
    where = list(dict.fromkeys(m for s in g.story for m in s["machines"]))
    return (f"{len(g.story)} suspicious thing{'s' if len(g.story) > 1 else ''} on {len(where)} machine{'s' if len(where) > 1 else ''} ({', '.join(where[:6])}{', ...' if len(where) > 6 else ''}), "
            f"from {g.story[0]['start'][11:16]} to {max(s['end'] for s in g.story)[11:16]} on {g.meta['live_day']}.")


def newest_runs(n):
    return sorted(n.runs, key=lambda r: r["time"], reverse=True)[:10]


def about(n):
    fn = {"process": lambda: K.about_program(n.label), "program_file": lambda: K.about_program(n.label) or K.about_file(n.path),
          "file": lambda: K.about_file(n.path), "folder": lambda: K.about_folder(n.path), "address": lambda: K.about_address(n.label),
          "account": lambda: K.about_account(n.label), "domain": lambda: K.about_domain(n.label), "site": lambda: K.about_domain(n.label)}.get(n.type)
    return (fn() if fn else "") or K.NODE_TYPES[n.type]["about"]


def brief(g, name=None):
    """Plain English for people and language models."""
    if not name:
        nt, et = Counter(n.type for n in g.nodes.values()), Counter(e.type for e in g.edges.values())
        out = [f"GRAPH OF {g.meta['title']}: {g.meta['records']:,} log records, {len(g.nodes):,} things, {len(g.edges):,} links.",
               f"'Today' is {g.meta['live_day']}. The days before it are the normal days.", "", "WHAT HAPPENED: " + summary(g)]
        out += [f"{i}. {s['start'][11:19]} [{'!' * s['level']}] {s['title']} ({s['technique']}). {s['text']}" for i, s in enumerate(g.story, 1)]
        out += ["", "KINDS OF THINGS"] + [f"- {K.NODE_TYPES[t]['plural']}: {c:,}. {K.NODE_TYPES[t]['about']}" for t, c in nt.most_common()]
        out += ["", "KINDS OF LINKS"] + [f"- {t}: {c:,}. {K.EDGE_TYPES[t]['about']}" for t, c in et.most_common()]
        new = sorted((e for e in g.edges.values() if e.status == "new" and not e.routine and not K.EDGE_TYPES[e.type]["structural"]
                      and not e.part_of), key=lambda e: -e.count)
        out += ["", f"NEW TODAY AND NOT ROUTINE ({len(new):,} links, most frequent first)"] + [f"- {g.sentence(e)}{times(e)}" for e in new[:40]]
        return "\n".join(out)
    n = g.find(name)
    out = [f"{g.name(n.id)} ({K.NODE_TYPES[n.type]['label']}). {about(n)}", f"Seen {n.base:,}x on normal days, {n.live:,}x today."]
    out += [f"{k}: {v}" for k, v in n.facts.items() if v]
    if n.runs:
        out += ["", f"WHO STARTED IT (newest {min(10, len(n.runs))} of {len(n.runs):,} records)"]
        out += [f"- {r['time']}  started by {r['parent']}, as {r['account']}: {r['command']}" for r in newest_runs(n)]
    groups = defaultdict(list)
    for e in g.at[n.id]:
        groups[e.type].append(e)
    for t, es in sorted(groups.items(), key=lambda x: (K.EDGE_TYPES[x[0]]["structural"], -sum(e.count for e in x[1]))):
        out += ["", f"{K.EDGE_TYPES[t]['label']} ({len(es)} links)"]
        out += [f"- {g.sentence(e)}{times(e)}" for e in sorted(es, key=lambda e: (e.status != "new", -e.count))[:12]]
        if len(es) > 12:
            out.append(f"- and {len(es) - 12} more")
    return "\n".join(out)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", choices=("brief", "path", "story", "search"))
    p.add_argument("names", nargs="*")
    p.add_argument("--data", help="a raw_data/<time> or attack_data/<scenario> folder (default: the newest raw_data)")
    a = p.parse_args()
    need = {"path": 2, "search": 1}.get(a.what, 0)
    if len(a.names) < need:
        p.error(f"{a.what} needs {need} name{'s' if need > 1 else ''}")
    try:
        g = load(a.data)
        if a.what == "brief":
            print(brief(g, " ".join(a.names) or None))
        elif a.what == "path":
            print("\n".join(s["sentence"] for s in g.path(*a.names[:2])) or "no connection found")
        elif a.what == "story":
            print(summary(g), *(f"{s['start'][11:19]} level {s['level']} {s['title']}. {s['text']}" for s in g.story), sep="\n")
        else:
            print("\n".join(f"{n.id}   ({K.NODE_TYPES[n.type]['label']}, {n.base + n.live:,}x)" for n in g.search(a.names[0])) or "nothing found")
    except GraphError as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
