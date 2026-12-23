"""Joins one set with the clean baseline week into a full export folder.   python materialize.py set_08 <empty output folder>"""
import json, os, shutil, sys
import worlds
from engine import BASE, DAY, HERE, SOURCES, dump_rows, load


def main(name, out):
    src = os.path.join(HERE, "sets", name)
    other = worlds.info(name)
    os.makedirs(os.path.join(out, "logs"), exist_ok=True)
    for s in SOURCES:
        week = [r for r in load(os.path.join(BASE, "logs", s + ".json")) if r["timestamp"] < DAY]
        if other:                                     # same names as the set, without the hours that became its live day
            week = json.loads(worlds.rename(json.dumps([r for r in week if not worlds.inside(r, other)]), other["names"]))
        rows = week + load(os.path.join(src, "logs", s + ".json"))
        dump_rows(rows, os.path.join(out, "logs", s + ".json"))
        print("%-10s %7d records" % (s, len(rows)))
    shutil.copy(os.path.join(src, "hosts.json"), out)
    shutil.copytree(os.path.join(src, "host_details"), os.path.join(out, "host_details"), dirs_exist_ok=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
