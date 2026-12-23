"""Pack our_rules.py and the fitting part of all_rules.yml into agent.py, between the PACKED RULES markers.

    python build_rules.py [rules.json]      # needs PyYAML (or the rules already as JSON); agent.py needs neither
    python build_rules.py --ours            # only our_rules.py changed: keep the packed SigmaHQ rules, no PyYAML

What it does to all_rules.yml:
  * drops rules for logs or fields the range doesn't have, for single CVEs and malware families, and the few
    that are very long lists; see LOGGED, MAX_CHARS and KEEP;
  * drops the ones our_rules.py has a tuned version of (same id), and those in DISABLED;
  * renames fields to the ones the range logs, removes tests on fields it never logs, and simplifies;
  * keeps title, level, ATT&CK technique, author and logic.
The format has no key names: seven columns, compressed. Rules are (c) their authors, Detection Rule License 1.1:
https://github.com/SigmaHQ/Detection-Rule-License
"""
import base64
import collections
import json
import lzma
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
BEGIN, END = "# >>> PACKED RULES (made by build_rules.py, do not edit)", "# <<< PACKED RULES"
LIMIT = 150_000             # bytes for the whole of agent.py
MAX_CHARS = 900             # longest logic, as JSON, that is worth its space...
KEEP = {"Suspicious Microsoft Office Child Process", "System File Execution Location Anomaly",      # ...except these
        "Suspicious Process By Web Server Process", "Suspicious Web Server Child Process Hacking Activity",
        "Malicious PowerShell Commandlets - ProcessCreation"}
DISABLED = {"PsExec Service Child Process Execution as LOCAL SYSTEM"}   # the admins here use PsExec every day
# Event ids the range logs, or would log during an attack. Everything else can't fire.
LOGGED = {"sysmon": {1, 3, 8, 10, 11, 13, 22},
          "eventlog": {104, 1102, 4624, 4625, 4672, 4688, 4697, 4698, 4699, 4702, 4719, 4720, 4728, 4732, 4738,
                       4768, 4769, 4776, 4799, 5136, 5140, 5145, 7045},
          "http": set()}    # mostly lists of odd user agents; attacks here use HTTPS, which shows none

# Sigma category or service -> log kind, event ids, and the fields that log has (None: we have never seen
# one of these events, so any field may exist).
P = "image parentimage commandline user"
SOURCES = {
    "process_creation": ("sysmon", [1], P), "network_connection": ("sysmon", [3],
        "image user protocol sourceip sourceport destinationip destinationport initiated"),
    "driver_load": ("sysmon", [6], None), "image_load": ("sysmon", [7], None),
    "create_remote_thread": ("sysmon", [8], None),
    "process_access": ("sysmon", [10], "sourceimage targetimage grantedaccess user"),
    "file_event": ("sysmon", [11], "image targetfilename user"),
    "registry_add": ("sysmon", [12], None), "registry_delete": ("sysmon", [12], None),
    "registry_set": ("sysmon", [13], "eventtype image targetobject details user"),
    "registry_event": ("sysmon", [12, 13, 14], None), "create_stream_hash": ("sysmon", [15], None),
    "pipe_created": ("sysmon", [17, 18], None), "wmi_event": ("sysmon", [19, 20, 21], None),
    "dns_query": ("sysmon", [22], "image queryname queryresults user"), "dns": ("sysmon", [22], "queryname"),
    "file_delete": ("sysmon", [23, 26], None),
    "ps_script": ("eventlog", [4104], None), "ps_module": ("eventlog", [4103], None),
    "security": ("eventlog", None, None), "system": ("eventlog", None, None),
    "windefend": ("defender", None, None), "antivirus": ("defender", [1116, 1117], None),
    "webserver": ("weblogs", [None], "path method status useragent referer remoteip"),
    "proxy": ("http", [None], "url uri hostheader method useragent statuscode"),
    "http": ("http", [None], "url uri hostheader method useragent statuscode"),
}
RENAME = {
    "webserver": {"csuriquery": "path", "csuristem": "path", "csuri": "path", "csmethod": "method",
                  "scstatus": "status", "csuseragent": "useragent", "csreferer": "referer"},
    "proxy": {"curi": "url", "csuri": "url", "csuristem": "uri", "cuseragent": "useragent",
              "csmethod": "method", "cshost": "hostheader", "scstatus": "statuscode"},
    "dns": {"query": "queryname"}, "antivirus": {"signature": "threatname", "filename": "path"},
    "system": {"servicefilename": "imagepath"}, "security": {"servicefilename": "imagepath"},
}
ALWAYS = {"providername", "channel", "source"}      # implied by the log kind and event id


def key(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def offsets(text):
    """The three forms `text` can take inside base64 (Sigma's base64offset)."""
    raw, out = text.encode(), []
    for i in range(3):
        b = base64.b64encode(b" " * i + raw).decode()
        out.append(b[(0, 2, 3)[i]:(None, -3, -2)[(len(raw) + i) % 3]])
    return out


# -- logic trees: True, False, {"field|mods": value(s), ...} (all of them), ["&", ...], ["|", ...],
#    ["!", x], ["k", words] ------------------------------------------------------------------------------
def both(parts):
    flat = []
    for p in parts:
        flat += p[1:] if isinstance(p, list) and p[0] == "&" else [p]
    if any(p is False for p in flat):
        return False
    merged, rest = {}, []
    for p in flat:
        if p is True or p in rest:
            continue
        if isinstance(p, dict) and not set(p) & set(merged):
            merged.update(p)
        else:
            rest.append(p)
    flat = ([merged] if merged else []) + rest
    return True if not flat else flat[0] if len(flat) == 1 else ["&"] + flat


def either(parts):
    flat = []
    for p in parts:
        flat += p[1:] if isinstance(p, list) and p[0] == "|" else [p]
    if any(p is True for p in flat):
        return True
    single, rest = {}, []
    for p in flat:
        if p is False or p in rest:
            continue
        if isinstance(p, dict) and len(p) == 1 and "|all" not in next(iter(p)):     # merge same-field lists
            (k, v), = p.items()
            have = single.setdefault(k, [])
            have += [x for x in (v if isinstance(v, list) else [v]) if x not in have]
        else:
            rest.append(p)
    flat = [{k: v[0] if len(v) == 1 else v} for k, v in single.items()] + rest
    return False if not flat else flat[0] if len(flat) == 1 else ["|"] + flat


def negate(p):
    return (not p) if isinstance(p, bool) else p[1] if isinstance(p, list) and p[0] == "!" else ["!", p]


def field(spec, value, category, known):
    name, *mods = spec.split("|")
    name = key(name)
    name = RENAME.get(category, {}).get(name, name)
    values = value if isinstance(value, list) else [value]
    if "expand" in mods:
        raise ValueError("needs a site list")
    if not name:                                    # keywords, anywhere in the record
        return both([["k", [str(v)]] for v in values]) if "all" in mods else ["k", [str(v) for v in values]]
    if name in ALWAYS:
        return True
    if name == "initiated":                         # every logged connection was opened by its image
        return str(values[0]).lower() == "true"
    if name == "hashes":                            # only SHA256 is logged
        name, values = "sha256", [v.split("=")[1] for v in map(str, values) if v.upper().startswith("SHA256=")]
        if not values:
            return False
        known, mods = None, []
    if known is not None and name not in known.split() + ["sha256"]:
        return all(v is None for v in values)
    if "base64offset" in mods or "base64" in mods:
        if "wide" in mods or "utf16le" in mods:
            values = ["\0".join(v) + "\0" for v in values]
        values = [o for v in values for o in (offsets(v) if "base64offset" in mods
                                              else [base64.b64encode(v.encode()).decode().rstrip("=")])]
        mods = ["contains"]
    out = []
    for v in values:
        out.append(v if v is None or isinstance(v, int) else str(v))
        m = re.fullmatch(r"DWORD \(0x([0-9a-fA-F]{8})\)", str(v))
        if m:
            out += [hex(int(m.group(1), 16)), str(int(m.group(1), 16))]
    if "re" in mods:
        out = [("(?i)" if "i" in mods else "") + v for v in out]
        for v in out:
            re.compile(v)
        mods = ["re"]
    if "all" in mods and len(out) == 1:
        mods.remove("all")
    return {"|".join([name] + mods): out[0] if len(out) == 1 else out}


def selection(sel, category, known):
    if isinstance(sel, dict):
        return both([field(k, v, category, known) for k, v in sel.items()])
    if all(isinstance(s, dict) for s in sel):
        return either([selection(s, category, known) for s in sel])
    return ["k", [str(s) for s in sel]]


def condition(text, sels):
    tokens = re.findall(r"[()]|[^\s()]+", text)

    def unary():
        t = tokens.pop(0)
        if t == "not":
            return negate(unary())
        if t == "(":
            x = chain()
            assert tokens.pop(0) == ")"
            return x
        if tokens and tokens[0] == "of":
            tokens.pop(0)
            g = tokens.pop(0)
            names = [n for n in sels if g == "them" or re.fullmatch(g.replace("*", ".*"), n)]
            assert names, text
            return (both if t == "all" else either)([sels[n] for n in names])
        return sels[t]

    def ands():
        parts = [unary()]
        while tokens and tokens[0] == "and":
            tokens.pop(0)
            parts.append(unary())
        return both(parts)

    def chain():
        parts = [ands()]
        while tokens and tokens[0] == "or":
            tokens.pop(0)
            parts.append(ands())
        return either(parts)
    out = chain()
    assert not tokens, text
    return out


def event_ids(node):
    """Event ids a match can have, or None if the logic doesn't say."""
    if isinstance(node, dict):
        v = node.get("eventid")
        return None if v is None else {int(x) for x in (v if isinstance(v, list) else [v])}
    if isinstance(node, list) and node[0] == "&":
        found = [e for e in map(event_ids, node[1:]) if e is not None]
        return set.intersection(*found) if found else None
    if isinstance(node, list) and node[0] == "|":
        found = [event_ids(n) for n in node[1:]]
        return None if None in found else set().union(*found)
    return None


def convert(rule):
    if "Emoji Usage In CommandLine" in rule["title"]:       # four rules listing 3,600 emoji one by one
        if not rule["title"].endswith("- 1"):
            raise ValueError("merged into one emoji pattern")
        rule = dict(rule, title=rule["title"][:-4], detection={"condition": "s", "s": {
            "CommandLine|re": "[\u2600-\u27bf\U0001f000-\U0001faff]"}})
    if len(json.dumps(rule["detection"])) > 10000 and "Hashes" in json.dumps(rule["detection"]):
        raise ValueError("a list of thousands of file hashes; too big")
    source = rule["logsource"]
    product, category = source.get("product", "windows"), source.get("category") or source.get("service")
    if product not in ("windows", "zeek") or category not in SOURCES:
        raise ValueError(f"no such log here: {product if product != 'windows' else category}")
    kind, ids, known = SOURCES[category]
    detection = dict(rule["detection"])
    text = detection.pop("condition")
    if detection.pop("timeframe", None) or not isinstance(text, str):
        raise ValueError("unsupported condition")
    tree = condition(text, {n: selection(s, category, known) for n, s in detection.items()})
    if isinstance(tree, bool):
        raise ValueError("needs fields the range doesn't log")
    if ids is None:
        ids = event_ids(tree)
        if not ids:
            raise ValueError("no event id")
    ids = [i for i in ids if i in LOGGED.get(kind, {i})]
    if not ids:
        raise ValueError("event not logged here")
    if len(json.dumps(tree)) > MAX_CHARS and rule["title"] not in KEEP:
        raise ValueError("very long list")
    techniques = [t[7:].upper() for t in rule.get("tags", []) if re.match(r"attack\.t\d", t)]
    return [rule["title"], rule["level"][0], techniques[:2], rule["author"],
            " ".join([kind] + [str(i or 0) for i in sorted(ids, key=str)]), tree, 0]


def convert_ours(rule):
    import our_rules
    source, detection = rule["logsource"], dict(rule["detection"])
    text = detection.pop("condition")
    tree = condition(text, {n: selection(s, None, None) for n, s in detection.items()})
    if isinstance(tree, bool):
        raise ValueError("always or never true")
    streams = collections.OrderedDict()
    for kind, eid in our_rules.LOGSOURCES[source] if isinstance(source, str) else source:
        streams.setdefault(kind, []).append(str(eid or 0))
    extra = {}
    if rule.get("routine") != "any host":
        extra["same_actor"] = 1
    if "threshold" in rule:
        extra["count"] = [key(rule["threshold"]["field"]), rule["threshold"]["count"]]
    return [rule["title"], rule["level"][0], [t for t in rule.get("tags", []) if t], rule.get("author", ""),
            "|".join(" ".join([k] + v) for k, v in streams.items()), tree, extra or 0]


def main():
    ours_only = sys.argv[1:] == ["--ours"]
    if ours_only:
        rules = []
    elif len(sys.argv) > 1:                   # the rules already converted to JSON, which loads much faster
        rules = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    else:
        import yaml
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        rules = [r for r in yaml.load_all((HERE / "all_rules.yml").read_text(encoding="utf-8"), Loader=loader) if r]
    agent = (HERE / "agent.py").read_text(encoding="utf-8")
    start, stop = agent.index(BEGIN), agent.index(END)
    import our_rules
    ours = {r["id"][:8] for r in our_rules.RULES}
    packed = [convert_ours(r) for r in our_rules.RULES if r.get("enabled", True)]
    dropped, sources = collections.Counter(), []
    if ours_only:                           # SigmaHQ rules name their author; those of our own don't
        old = "".join(re.findall(r'^    "(.*)"$', agent[start:stop], re.M))
        titles = {r["title"] for r in our_rules.RULES}
        packed += [r for r in map(list, zip(*json.loads(lzma.decompress(base64.b85decode(old)))))
                   if r[3] and r[0] not in titles]
    else:
        sources = re.findall(r"^# source: (\S+)", (HERE / "all_rules.yml").read_text(encoding="utf-8"), re.M)
    assert len(sources) == len(rules)
    for r, path in zip(rules, sources):
        try:
            if r["id"][:8] in ours:
                raise ValueError("tuned version in our_rules.py")
            if path.startswith("rules-emerging-threats"):
                raise ValueError("a single CVE, campaign or malware family")
            if r["title"] in DISABLED:
                raise ValueError("switched off")
            packed.append(convert(r))
        except (ValueError, re.error) as e:
            dropped[str(e) if isinstance(e, ValueError) else f"bad regex: {e}"] += 1
    if len({r[0] for r in packed}) != len(packed):
        sys.exit("two rules have the same title: " + str([t for t, n in collections.Counter(
            r[0] for r in packed).items() if n > 1]))
    packed.sort(key=lambda r: (r[4], r[3], r[0]))                           # similar rules compress better
    # Columns, not rows, for the same reason.
    data = json.dumps(list(zip(*packed)), separators=(",", ":"), ensure_ascii=False).encode()
    blob = base64.b85encode(lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "preset": 9 | lzma.PRESET_EXTREME, "lc": 4, "lp": 0, "pb": 0}])).decode()
    lines = "\n".join(f'    "{blob[i:i + 110]}"' for i in range(0, len(blob), 110))
    agent = agent[:start] + f"{BEGIN}\nPACKED = (\n{lines}\n)\n" + agent[stop:]
    size = len(agent.encode())
    print(f"{len(rules)} + {len(our_rules.RULES)} rules read, {len(packed)} packed into {len(blob):,} characters")
    for why, n in dropped.most_common():
        print(f"  dropped {n:>4}: {why}")
    print(f"agent.py: {size:,} bytes")
    if size > LIMIT:
        sys.exit(f"TOO BIG (limit {LIMIT:,}); agent.py was not changed")
    (HERE / "agent.py").write_bytes(agent.encode())


if __name__ == "__main__":
    main()
