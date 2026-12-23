#!/usr/bin/env python3
"""Download the logs from a Cyber Range into ./data for offline EDA. Standard library only.

    python3 fetch_logs.py                    # newest 50,000 per source, into data/<UTC time>/
    python3 fetch_logs.py --resume           # continue the newest unfinished snapshot
    python3 fetch_logs.py --sources sysmon --max-per-source 5000   # quick sample

Read-only: it only sends GETs to /hosts, /host/<id> and /logs/<source>. It never starts, stops or
resets the attack, and never takes a defender action.

NOTE: record pulls count against the "query efficiency" part (10 pts) of the run they happen in.
Use this on practice runs, not inside your agent.

The range falls over under parallel requests, so the default is ONE request at a time with retries.
Settings: --api / $RANGE_API, and optionally $TOKEN (or --env-file with those two names).
"""
import argparse
import datetime as dt
import gzip
import json
import os
import pathlib
import shutil
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

SOURCES = ("eventlog", "sysmon", "defender", "dnsserver", "network", "firewall", "weblogs", "linux")
DEFAULT_API = "https://d21itphe5ermvl.cloudfront.net"
HERE = pathlib.Path(__file__).resolve().parent
RETRY_CODES = {429, 500, 502, 503, 504}
_print_lock = threading.Lock()


def say(msg):
    with _print_lock:
        print(msg, flush=True)


class FetchError(Exception):
    pass


class Api:
    def __init__(self, base, token="", timeout=60, retries=6):
        base = base.strip().rstrip("/")
        if "://" not in base:
            base = "https://" + base
        if base.endswith("/soc"):          # the web UI page; the API lives at the root
            base = base[:-4]
        self.base, self.token, self.timeout, self.retries = base, token, timeout, retries

    def get(self, path, **params):
        return json.loads(self.get_bytes(path, **params))

    def get_bytes(self, path, **params):
        """The response body exactly as sent (checked to be complete JSON, but not changed)."""
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        headers = {"accept-encoding": "gzip"}
        if self.token:
            headers["X-Org-Token"] = self.token
        why = ""
        for attempt in range(self.retries + 1):
            if attempt:
                wait = min(30, 2 ** attempt)
                say(f"    {path}: {why}; retry {attempt}/{self.retries} in {wait}s")
                time.sleep(wait)
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers),
                                            timeout=self.timeout) as r:
                    raw = r.read()
                    if r.headers.get("content-encoding") == "gzip":
                        raw = gzip.decompress(raw)
                json.loads(raw)
                return raw
            except urllib.error.HTTPError as e:
                why = f"HTTP {e.code}"
                if e.code not in RETRY_CODES:
                    raise FetchError(f"GET {path} -> {why}: {e.read()[:200]!r}") from None
            except (OSError, EOFError, ValueError) as e:   # timeouts, resets, cut or non-JSON bodies
                why = str(e) or type(e).__name__
        raise FetchError(f"GET {path} failed after {self.retries} retries ({why})")


def write_json(path, obj):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=1))
    tmp.replace(path)


def write_rows(path, rows):
    """A valid JSON array, one record per line: opens in any viewer and still greps well."""
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("[")
        for i, r in enumerate(rows):
            fh.write((",\n" if i else "\n") + json.dumps(r, ensure_ascii=False))
        fh.write("\n]\n")
    tmp.replace(path)


def fetch_source(api, kind, folder, page, cap):
    """Fetch the newest `cap` records of one source (0 = all), in time order.

    The range never stops producing logs, so the window [start, stop) is fixed once, up front, and
    saved in plan.json. Pages stay in .parts/ until the window is complete (an interrupted download
    resumes at the first missing record), then are merged into logs/<source>.json: a normal JSON
    array with one record per line."""
    final = folder / "logs" / f"{kind}.json"
    if final.exists():
        n = len(json.loads(final.read_text(encoding="utf-8")))
        say(f"  {kind:<10} already complete ({n:,})")
        return {"rows": n, "complete": True}
    final.parent.mkdir(exist_ok=True)
    parts = folder / ".parts" / kind
    parts.mkdir(parents=True, exist_ok=True)
    plan_file = parts / "plan.json"
    if plan_file.exists():
        plan = json.loads(plan_file.read_text())
    else:
        total = api.get(f"/logs/{kind}", count_only="true")["count"]
        plan = {"start": max(0, total - cap) if cap else 0, "stop": total}
        write_json(plan_file, plan)
    start, stop = plan["start"], plan["stop"]

    offset, good = start, []
    for f in sorted(parts.glob("0*.json")):         # name = <first>-<end>.json
        first, end = map(int, f.stem.split("-"))
        if first != offset:
            break
        offset = end
        good.append(f)
    t0 = time.time()
    while offset < stop:
        rows = api.get(f"/logs/{kind}", limit=min(page, stop - offset), offset=offset)["results"]
        if not rows:
            raise FetchError(f"/logs/{kind} stopped at {offset:,} of {stop:,}")
        rows = rows[:stop - offset]
        out = parts / f"{offset:09d}-{offset + len(rows):09d}.json"
        write_rows(out, rows)
        good.append(out)
        offset += len(rows)
        say(f"  {kind:<10} {offset - start:>7,}/{stop - start:,}  ({time.time() - t0:.0f}s)")

    # A late event with an older timestamp shifts the pages by one: drop any record seen twice.
    by_id = {r["_id"]: r for f in good for r in json.loads(f.read_text(encoding="utf-8"))}
    rows = sorted(by_id.values(), key=lambda r: r["timestamp"])
    write_rows(final, rows)
    shutil.rmtree(parts)
    return {"rows": len(rows), "available": stop, "duplicates_dropped": stop - start - len(rows),
            "complete": True}


def fetch_details(api, hosts, folder):
    out = folder / "host_details"
    out.mkdir(exist_ok=True)
    for h in hosts:
        f = out / f"{h['id']}.json"
        if not f.exists():
            write_json(f, api.get("/host/" + urllib.parse.quote(h["id"])))
    say(f"  host details {len(hosts)}/{len(hosts)}")
    return {"rows": len(hosts), "complete": True}


def env_file(path):
    """RANGE_API and TOKEN only; other secrets in the file are not read into this process."""
    if not path:
        return
    for line in pathlib.Path(path).expanduser().read_text().splitlines():
        k, eq, v = line.strip().removeprefix("export ").partition("=")
        if eq and k.strip() in ("RANGE_API", "TOKEN"):
            os.environ.setdefault(k.strip(), v.strip().strip("'\""))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", help="range URL (default: $RANGE_API, then the team's range)")
    p.add_argument("--env-file", help="file holding RANGE_API= / TOKEN=, e.g. ../dream_win/starter_kit/.env")
    p.add_argument("--out", default=str(HERE / "data"))
    p.add_argument("--sources", nargs="+", choices=SOURCES, default=list(SOURCES))
    p.add_argument("--page", type=int, default=2000, help="records per request (the range allows at most 2000)")
    p.add_argument("--max-per-source", type=int, default=50_000,
                   help="newest N records of each source (default 50000; 0 = everything available)")
    p.add_argument("--workers", type=int, default=1, help="sources fetched at once; raise with care")
    p.add_argument("--timeout", type=int, default=60)
    p.add_argument("--no-host-details", action="store_true")
    p.add_argument("--resume", action="store_true",
                   help="continue the newest snapshot (do NOT use after a range reset: it is a new world)")
    a = p.parse_args()
    env_file(a.env_file)
    api = Api(a.api or os.environ.get("RANGE_API") or DEFAULT_API, os.environ.get("TOKEN", ""), a.timeout)

    root = pathlib.Path(a.out)
    old = sorted(d for d in root.glob("*Z") if (d / "hosts.json").exists()) if a.resume else []
    folder = old[-1] if old else root / dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    say(f"range {api.base}\ninto  {folder}")

    try:
        if old:
            hosts = json.loads((folder / "hosts.json").read_text())
            sig = lambda hs: sorted((h["id"], h["hostname"], h["ip"]) for h in hs)
            if sig(api.get("/hosts")["hosts"]) != sig(hosts):
                sys.exit("The range now has different hosts: it was reset since this snapshot. "
                         "Run again without --resume.")
        else:
            hosts = api.get("/hosts")["hosts"]   # before mkdir: a dead range leaves no empty folder
            folder.mkdir(parents=True)
            write_json(folder / "hosts.json", hosts)
    except FetchError as e:
        sys.exit(f"The range is not answering: {e}\nOpen {api.base}/soc to check it, then try again.")

    results, errors = {}, {}
    with ThreadPoolExecutor(max(1, a.workers)) as pool:
        jobs = {k: pool.submit(fetch_source, api, k, folder, a.page, a.max_per_source) for k in a.sources}
        if not a.no_host_details:
            jobs["host_details"] = pool.submit(fetch_details, api, hosts, folder)
        for k, j in jobs.items():
            try:
                results[k] = j.result()
            except FetchError as e:
                errors[k] = str(e)
                say(f"  {k}: FAILED - {e}")
    write_json(folder / "manifest.json", {
        "api": api.base, "finished_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "max_per_source": a.max_per_source, "results": results, "errors": errors})
    say("\n" + "\n".join(f"{k:<13}{r['rows']:>9,} saved" + (f"  of {r['available']:,}" if "available" in r else "") for k, r in results.items()))
    if errors:
        sys.exit(f"INCOMPLETE: {', '.join(errors)} failed. Continue with: python3 fetch_logs.py --resume")
    say(f"done: {folder}")


if __name__ == "__main__":
    main()
