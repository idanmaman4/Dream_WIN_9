#!/usr/bin/env python3
"""Shows the log graph as a web page on this computer. Standard library only.

    python3 graph_server.py                # then open http://127.0.0.1:8765
    python3 graph_server.py --port 9000

Pick the data set in the page: the newest raw_data snapshots and every attack_data scenario.
The page is graph_page.html, the graph comes from graph_engine.py, the format is in GRAPH_CONTRACT.md.
"""
import argparse
import errno
import gzip
import json
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import graph_engine as ge
import graph_knowledge as K
import static_rules

LOCK, CACHE = threading.Lock(), {}


class BadRequest(Exception):
    pass


def datasets():
    raw = sorted((d for d in (ge.HERE / "raw_data").glob("*Z") if any(d.glob("*/*.json"))), reverse=True)
    out = {d.name: (d, f"Range logs, fetched {d.name[:4]}-{d.name[4:6]}-{d.name[6:8]} {d.name[9:11]}:{d.name[11:13]} UTC") for d in raw}
    for d in sorted((ge.HERE / "attack_data").glob("*/labels.json")):
        out[d.parent.name] = (d.parent, "Practice: " + d.parent.name[3:].replace("_", " "))
    return out


def graph(q):
    known = datasets()
    if not known:
        raise ge.GraphError("there is no data yet: run python3 fetch_raw.py first")
    name = q.get("data") or next(iter(known))
    if name not in known:
        raise BadRequest(f"there is no data set called {name!r}")
    with LOCK:                                   # one build at a time; keep the last three
        if name not in CACHE:
            while len(CACHE) >= 3:
                CACHE.pop(next(iter(CACHE)))
            CACHE[name] = ge.load(known[name][0])
            CACHE[name].meta["title"] = known[name][1]
        return CACHE[name]


def node_json(n):
    out = {"id": n.id, "type": n.type, "label": n.label, "status": n.status, "base": n.base, "live": n.live, "host": n.host, "parent": n.parent}
    if n.role: out["role"] = n.role
    if n.flag: out["flag"] = n.flag
    return out


def edge_json(e):
    out = {"id": e.id, "a": e.a, "b": e.b, "type": e.type, "count": e.count, "base": e.base, "live": e.live, "status": e.status}
    if e.part_of: out["part_of"] = e.part_of.id
    if e.routine: out["routine"] = True
    return out


def item(table, q, key, what):
    if q.get(key) not in table:
        raise BadRequest(f"there is no {what} with that id in this data set")
    return table[q[key]]


def api_datasets(q):
    d = datasets()
    return {"datasets": [{"name": k, "title": t} for k, (_, t) in d.items()], "current": next(iter(d), None)}


def api_graph(q):
    g = graph(q)
    return {"meta": {k: g.meta[k] for k in ("title", "live_day", "records", "coverage")}, "families": K.FAMILIES, "node_types": K.NODE_TYPES,
            "edge_types": K.EDGE_TYPES, "nodes": [node_json(n) for n in g.nodes.values()], "edges": [edge_json(e) for e in g.edges.values()]}


def api_node(q):
    g = graph(q)
    n = item(g.nodes, q, "id", "node")
    facts = [[k, str(v)] for k, v in n.facts.items() if v]
    if n.path: facts.insert(0, ["full path", n.path])
    if n.host: facts.insert(0, ["on machine", g.nodes[n.host].label])
    if n.type == "process":
        path = n.facts["program"].lower()
        if n.label.lower() in static_rules.SYSTEM_TOOLS and not path.startswith("c:\\windows\\sys"):
            facts.append(["warning", "This is the name of a Windows tool, but it runs from a different folder than the real one."])
        folder = K.about_folder(n.facts["program"].rpartition("\\")[0])
        if folder: facts.append(["its folder", folder])
        for e in g.at[n.id]:
            if e.type == "CREATED" and e.b == n.id:
                verdict, why = K.parent_check(g.nodes[e.a].label, n.label)
                if verdict != "unknown": facts.append([f"started by {g.nodes[e.a].label}", f"{verdict}: {why}"])
    edges = [dict(edge_json(e), other_label=g.name(e.b if e.a == n.id else e.a), sentence=g.sentence(e))
             for e in sorted(g.at[n.id], key=lambda e: (e.status != "new", bool(e.routine), -e.count))]
    return dict(node_json(n), first=n.first, last=n.last, about=ge.about(n), facts=facts, members=n.members, runs=ge.newest_runs(n), run_count=len(n.runs), edges=edges)


def api_edge(q):
    g = graph(q)
    e = item(g.by_id, q, "id", "link")
    return dict(edge_json(e), first=e.first, last=e.last, sentence=g.sentence(e), about=K.EDGE_TYPES[e.type]["about"], note=e.routine,
                sources=e.sources, details=[[k, c] for k, c in e.details.most_common(15)], samples=e.samples)


def api_path(q):
    if not q.get("a") or not q.get("b"):
        raise BadRequest("give two things: a and b")
    g = graph(q)
    return {"steps": [dict(x, sentence=g.sentence(g.by_id[x["edge"]])) if x["edge"] else x for x in g.path(q["a"], q["b"])]}


def api_story(q):
    g = graph(q)
    return {"summary": ge.summary(g), "findings": g.story}


def api_brief(q):
    return ge.brief(graph(q), q.get("about") or None)


API = {"datasets": api_datasets, "graph": api_graph, "node": api_node, "edge": api_edge, "path": api_path, "story": api_story, "brief": api_brief}
PAGE_POLICY = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; "
               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "log-graph", "", 30

    def do_GET(self):
        try:
            url = urlsplit(self.path)
            name = urlsplit("//" + self.headers.get("host", "")).hostname
        except ValueError:
            return self.send(400, {"error": "that address is not valid"})
        if name not in ("127.0.0.1", "localhost"):          # a web site must not reach this server through a DNS trick
            return self.send(403, {"error": "open this page through 127.0.0.1 or localhost"})
        if url.path in ("/", "/simple"):
            page = ge.HERE / "graph_page.html"
            if url.path == "/simple" or not page.exists():
                page = ge.HERE / "graph_simple.html"
            return self.send(200, page.read_text(encoding="utf-8"), "text/html", PAGE_POLICY)
        fn = API.get(url.path[5:]) if url.path.startswith("/api/") else None
        if not fn:
            return self.send(404, {"error": "there is nothing here", "try": ["/"] + ["/api/" + n for n in API]})
        try:
            out = fn(dict(parse_qsl(url.query, keep_blank_values=True)))
            self.send(200, out, "text/plain" if isinstance(out, str) else "application/json")
        except BadRequest as e:
            self.send(400, {"error": str(e)})
        except ge.GraphError as e:
            self.send(404, {"error": str(e)})
        except Exception:                                   # a bug: the details go to the terminal, not to the page
            traceback.print_exc()
            self.send(500, {"error": "the server hit a bug; the terminal shows the details"})

    def send(self, code, body, kind="application/json", policy="default-src 'none'"):
        body = (body if isinstance(body, str) else json.dumps(body)).encode()
        small = "gzip" in self.headers.get("accept-encoding", "") and len(body) > 2000
        body = gzip.compress(body, 1) if small else body
        try:
            self.send_response(code)
            for k, v in (("Content-Type", kind + "; charset=utf-8"), ("Content-Length", len(body)), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy", policy)):
                self.send_header(k, str(v))
            if small:
                self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, fmt, *args):
        pass


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--port", type=int, default=8765)
    a = p.parse_args()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    except (OSError, OverflowError) as e:
        sys.exit(f"port {a.port} is already in use: try --port {a.port + 1}" if getattr(e, "errno", 0) == errno.EADDRINUSE else f"cannot start: {e}")
    server.daemon_threads = True
    print(f"open http://127.0.0.1:{a.port}   (Ctrl+C stops it)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
