"""Gives a set another network and another background day.

Seeds of the range differ in hostnames, the address block, who sits where, and the DC number, while the domain name,
the server names and the pool of user names stay. `mapping` copies exactly that. The mapping of each such set is in
worlds/set_XX.json; it is not for the agent.
"""
import json, os, random, re
from engine import BASE, CUT, DAY, HERE, SOURCES, _cache, load, secs, stamp, world

FOLDER = os.path.join(HERE, "worlds")
USERS = [a + b for a in "asmith bwilson dmurphy jdoe kpatel mkumar ngarcia rlopez svossen tchen".split() for b in ("", "2", "3")]


def mapping(seed):
    r = random.Random("world %s" % seed)
    hosts = load(os.path.join(BASE, "hosts.json"))
    old = [h["hostname"] for h in hosts if h["id"].startswith("WKS")]
    kinds = [n.rsplit("-", 1)[0] for n in old]
    r.shuffle(kinds)
    taken = {n.rsplit("-", 1)[1] for n in old}
    numbers = r.sample([n for n in range(40, 999) if str(n) not in taken], len(old))
    names = {o: "%s-%d" % (k, n) for o, k, n in zip(old, kinds, numbers)}
    names["DC01-4"] = "DC01-%d" % r.choice([1, 2, 3, 5, 6, 7, 8, 9])
    pool = USERS[:]
    r.shuffle(pool)
    names.update(zip(USERS, pool))
    names["10.112.81."] = "10.%d.%d." % (r.randint(20, 240), r.randint(20, 240))
    return names


def rename(text, names):
    """All names at once, so that swapped users do not collide."""
    keys = sorted(names, key=len, reverse=True)
    rx = re.compile(r"(?<![A-Za-z0-9.])(?:%s)(?![A-Za-z0-9])|(?<![0-9.])%s(?=\d)" % (
        "|".join(re.escape(k) for k in keys if k[0] not in "123456789"),
        "|".join(re.escape(k) for k in keys if k[0] in "123456789")))
    return rx.sub(lambda m: names[m.group(0)], text)


def info(name):
    path = os.path.join(FOLDER, name + ".json")
    return load(path) if os.path.exists(path) else None


def inside(rec, w):
    return w["from"] <= rec["timestamp"] < w["to"]


_week = {}


def week():
    if not _week:
        for s in SOURCES:
            _week[s] = [r for r in load(os.path.join(BASE, "logs", s + ".json")) if r["timestamp"] < DAY]
    return _week


def set_background(day, hour, seed):
    """Makes four hours of a baseline day the background, written the way the range writes its live day."""
    r = random.Random("background %s" % seed)
    w = {k: v for k, v in world().items()}
    w.setdefault("real_live", w["live"])
    _cache["real_live"] = w["real_live"]
    span = {"from": "%sT%02d:00:00Z" % (day, hour), "to": "%sT%02d:59:59Z~" % (day, hour + 3)}
    rows = []
    for s in SOURCES:
        for x in week()[s]:
            _cache["shapes"].setdefault((x["source"], x.get("event_id") or x.get("log")), x)
            if inside(x, span):
                rows.append(dict(x, timestamp=stamp(secs(x["timestamp"]) - hour * 3600)))
    # the live day also has short calls to addresses that the week never saw: same calls, other addresses and times
    seen = {x.get("id.resp_h") for x in week()["network"]}
    noise, fresh, shift = [x for x in w["real_live"] if x.get("log") == "conn" and x["id.resp_h"] not in seen], {}, r.randint(20, 200) * 60
    for x in noise:
        a = x["id.resp_h"]
        if a not in fresh:
            fresh[a] = "%s.%d" % (a.rsplit(".", 1)[0], r.randint(3, 250))
        uid = "C" + "".join(r.sample("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ0123456789", 12))
        rows.append(dict(x, **{"timestamp": stamp((secs(x["timestamp"]) + shift) % CUT), "id.resp_h": fresh[a], "uid": uid}))
    rows.sort(key=lambda x: (x["timestamp"], x["_id"]))
    pid, last = r.randint(9000, 14000), {}
    for i, x in enumerate(rows):
        x["_id"] = 482292 + i
        offset = None
        for k in ("process_id", "source_process_id", "new_process_id"):
            if k in x:
                old, now = x[k], secs(x["timestamp"])
                if old in last and now - last[old][1] < 60:
                    new = last[old][0]
                else:
                    pid += r.choice(w["steps"])
                    if pid > 30000:
                        pid = r.randint(1500, 2200)
                    new = pid
                last[old] = (new, now)
                x[k], offset = new, new - old
        for k in ("parent_process_id", "creator_process_id"):
            if k in x:
                x[k] = max(4, x[k] + (offset or 0))
    _cache["live"] = rows
    return span
