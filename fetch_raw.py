#!/usr/bin/env python3
"""Save the range's log API responses exactly as returned: one file per response, nothing changed.

    python3 fetch_raw.py                 # newest 50,000 records per source

Files: raw_data/<UTC time>/<source>/<offset>.json, each one the untouched body of
GET /logs/<source>?limit=2000&offset=<offset>. Read-only, one request at a time.
Record pulls count against query efficiency, so use this on practice runs.
"""
import argparse
import datetime as dt
import json
import os
import sys

from fetch_logs import DEFAULT_API, HERE, SOURCES, Api, FetchError, say

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--api", default=os.environ.get("RANGE_API") or DEFAULT_API)
p.add_argument("--sources", nargs="+", choices=SOURCES, default=list(SOURCES))
p.add_argument("--max-per-source", type=int, default=50_000, help="0 = everything")
a = p.parse_args()

api = Api(a.api, os.environ.get("TOKEN", ""))
folder = HERE / "raw_data" / dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
say(f"into {folder}")
try:
    for kind in a.sources:
        # The logs never stop growing, so the end point is fixed once per source.
        stop = api.get(f"/logs/{kind}", count_only="true")["count"]
        offset = max(0, stop - a.max_per_source) if a.max_per_source else 0
        out = folder / kind
        out.mkdir(parents=True)
        saved = files = 0
        while files == 0 or offset < stop:          # an empty source still gets its one response
            body = api.get_bytes(f"/logs/{kind}", limit=max(1, min(2000, stop - offset)), offset=offset)
            (out / f"{offset:09d}.json").write_bytes(body)
            n = len(json.loads(body)["results"])
            files, saved, offset = files + 1, saved + n, offset + n
            if not n:
                break
        if offset < stop:
            raise FetchError(f"/logs/{kind} stopped at {offset:,} of {stop:,}")
        say(f"  {kind:<10} {saved:>7,} records in {files} files")
except FetchError as e:
    sys.exit(f"INCOMPLETE, do not use {folder}: {e}")
say("done")
