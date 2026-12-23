# Investigating attacks on a graph: what to put in our agent

**Answer.** Our graph is small (about 4,000 edges), so any single-pass method takes milliseconds and we need no clever streaming algorithm. What decides quality is how edges are weighted and joined. In order:

1. Mark every edge that is **new to this network** (never on the earlier days, on few machines today).
2. Find **hops**: a remote logon followed within 60 seconds by something new on the target.
3. **Join** hosts into one case only through a hop or a shared new name.
4. **Expand best-first** from a lead, following new edges first. Give the model this ranked list, not the raw graph.
5. Choose the **cheapest set of actions that covers every foothold**.

Labels: **[T]** tested on our recordings, **[P]** reported by a paper, **[J]** my judgement.

## What the recordings show [T]

"Attack 1" is `…153744` (measured up to just before encryption) and "attack 2" is `…155551`. Attack 3 is `data/20261223T124101Z-attack`. Only attack 3 has the real earlier days of its own network. For attacks 1 and 2 I used the seven earlier days of that other network as a stand-in, so those results are weaker evidence.

- **Parent process ids never match.** In attack 1, 0 of 352 process starts had a parent id seen in another start on that host. Link by host, program name and time instead.
- **Simulated time runs fast.** Attack steps are roughly 40 minutes to several hours apart in log time, but seconds apart in real time. Any decay or window measured in log minutes would forget the attacker between steps.

## The methods

### 1. Novelty of an edge

Strip identities from the edge, for example `wmiprvse.exe CREATED updater.exe`, then count it. NoDoze and PrioTracker score rarity this way, from history or similar machines; NoDoze needs no training phase [P].

```python
def novelty(before, machines, n_today):      # 1.0 = new, one machine, once
    return 1 / (1 + math.log(1 + before + 5 * (machines - 1) + .2 * (n_today - 1)))
def is_new(before, machines): return before == 0 and machines <= 3
```

- **Result, real baseline [T]:** each of three normal days had 34 to 39 new edges on at most two machines. All were scheduled tasks created by LocalSystem with random names. **Without those, there were none.** Attack 3 had 4 on its first day and 54 on the next.
- **Result, stand-in baseline [T]:** 52 of 57 such edges in attack 1 were attack edges, and 52 of 70 in attack 2, whose recording holds few normal records.
- **Both signals are needed [T].** Average precision (1.0 is a perfect ranking) over attacks 1 and 2 was 0.74 combined, 0.64 with "few machines" alone and 0.20 with "earlier days" alone. Counting one text instead of the whole edge, which is all the server can do, gave 0.72.
- **Data and cost:** ask the server's earlier-record count for the *rarest text* in the edge (program, task, registry value, file, domain), with its event id. There were 50 distinct texts on at most three machines in attack 1 and 101 in attack 2: 5 to 10 points per run, cached.
- **Limit:** the server cannot count a *pair* of texts. An old program with a new parent (Outlook starting `odbcconf.exe`) looks routine, so keep our parent/child rules.
- **Risk:** low as evidence, medium as a sole reason to act. `anom()` does this for six kinds of item; extend it to registry values, tasks, file paths and program parents. Never use the machine limit to *drop* a lead: ransomware is new on every machine.

### 2. Hop rule (time-respecting lateral movement)

Hopper builds paths from logins that share a machine, in time order within 24 hours, and looks for a change of credentials plus access the user never had. It detected 94.5% of attacks with about 9 false alarms a day [P]. We can be stricter, because we also see what appears on the target.

```python
def hops(logons, new_on):        # logons: (t, src, dst, user), remote only
    out = []
    for t, a, b, u in logons:                 # new_on[b] = [(time, edge)]
        ev = [e for x, e in new_on.get(b, ()) if 0 <= x - t <= 60]
        if a != b and ev: out.append((t, a, b, u, ev))
    return out
def reach(first, t0, logons):    # hosts the attacker can have reached
    at = {first: t0}
    for t, a, b, u in sorted(logons):
        if a in at and t >= at[a]: at.setdefault(b, t)
    return at
```

`new_on` holds only: process created, program image, autostart, task, service.

- **Result [T]:** in attacks 1 and 2 it fired on 2 of 341 and 2 of 30 remote logons, and all four were the real hops. In attack 3 it fired once, on the hop to the file server. On three normal days it fired once in 15,439 remote logons, and that one was a LocalSystem task. **Exclude those tasks.**
- `reach` cut the possible hosts in attack 1 from 6 to the 3 real ones. Walking backwards the same way gives the entry host.
- **Time:** one pass over a few hundred logons (not timed separately). **Data:** event 4624 and method 1. **Risk:** low.
- **Why it helps the score:** one hop names the source, the target and the stolen account.

### 3. Join leads into cases (union-find)

```python
def joined(hop_list, shared):    # shared: {(type, name): set(hosts)}
    par = {}
    def top(x):
        par.setdefault(x, x)
        while par[x] != x: par[x] = par[par[x]]; x = par[x]
        return x
    for t, a, b, u, ev in hop_list: par[top(b)] = top(a)
    for (kind, name), hs in shared.items():
        if kind in ("registry", "task", "file", "service"):
            for h in hs: par[top(h)] = top(min(hs))
    return top                   # same top(h) = same case
```

- `shared` holds only names that are new and on at least two machines. Adding an edge is near constant time, but edges cannot be removed, so rebuild it each round.
- **Result [T]:** in both attacks the case was exactly the three footholds. The attacker reused one persistence name on all three hosts.
- **Do not join by outside address alone [T]:** that wrongly paired six normal workstations in attack 2 into three false cases. Such a link needs a second reason.
- **Risk:** a wrong merge spreads blame, so a merge alone must never justify an action on a host.

### 4. Best-first expansion from a lead

SLEUTH finds entry points with Dijkstra's shortest paths over suspicion-based costs [P]. PrioTracker expands the highest-priority edge first, combining rarity and low fan-out [P].

```python
def expand(seed, adj, nov, limit=40):        # adj[u] = [(v, edge)]
    heap, done, score = [(-1.0, seed)], set(), {}
    while heap:
        s, u = heapq.heappop(heap)
        if u in done: continue
        done.add(u)
        for v, e in adj[u]:
            p = -s * nov[e]; score[e] = max(score.get(e, 0), p)
            if v not in done: heapq.heappush(heap, (-p, v))
    return sorted(score, key=lambda e: -score[e] ** .25 * nov[e])[:limit]
```

Average over six starting leads, three per attack [T]:

| Ranking | Average precision | Attack edges found in top 50 |
|---|---|---|
| This method | 0.84 | 66% |
| Personalised PageRank from the lead, combined with novelty | 0.81 | 63% |
| Novelty only, no starting lead | 0.74 | 63% |
| Unweighted PageRank | 0.34 | 21% |
| Breadth-first search | 0.19 | 15% |

- The weights matter far more than the algorithm. PrioTracker's mix of rarity and fan-out scored only 0.52 here.
- At the moment of each hop, all of the top 20 edges were attack edges. At the first break-in, 8 of the 10 attack edges present were in the top 20.
- **Time:** 2 to 18 ms, against roughly 270 ms for PageRank, so recompute it every round. **Data:** method 1.
- **Risk:** low for reading, but never act on this score alone. The exponent and weights were chosen on these recordings; expect less on a new network.

### 5. Smallest set of actions

A minimum cut separates the attacker from a target. Our scoring instead needs **every** foothold dead, and each may have its own control channel. That is a set-cover problem, small enough to solve exactly [J].

```python
def cheapest(foot, acts):        # acts: (name, footholds it kills, cost)
    bit = {h: 1 << i for i, h in enumerate(sorted(foot))}
    best = {0: (0, ())}
    for name, kills, cost in acts:
        m = sum(bit[h] for h in kills if h in bit)
        for s, (c, t) in list(best.items()):
            if c + cost < best.get(s | m, (9e9,))[0]:
                best[s | m] = (c + cost, t + (name,))
    return best.get(sum(bit.values()))       # None = something uncovered
```

- Cost = precision loss + availability loss + (chance the action fails × ticks lost). Pair "kill process" with "remove persistence" as one action, and leave out isolating the domain controller.
- **Tested only for correctness and speed:** it matched brute force on one random case with 6 footholds and 40 actions, in 0.3 ms. Its effect on our score is untested.
- **Risk:** it is only as good as the foothold list. If a foothold has no covering action, investigate that host first.

## From one lead to the whole attack

1. **Update.** Pull new records, add edges, and count only the new texts seen on at most three machines.
2. **Anchor.** Take the strongest lead: its host, time, program and account.
3. **Go back.** Find the latest hop into this host before that time. Repeat until a host has no incoming hop; that is the entry point. Look there for the first new program and its outside address.
4. **Go forward.** From every known foothold, follow later hops and shared new names.
5. **Fill each host.** Expand best-first. Each foothold needs three answers: what runs, what survives a restart, what it talks to.
6. **Read only for a missing answer** that could change an action.
7. **Act** with the cheapest covering set, then reset accounts used in hops.
8. **Watch.** Any new edge or hop on a case host after the action reopens the case.

**When to read.** With 14 ticks the budget is about 2,000 points, and by the efficiency formula one point costs about 0.005 of a score point. One tick of delay costs about 1. So cheap reads are nearly free and **time is the scarce resource**: send reads in parallel, and rank them by (chance of changing the action × points at stake) ÷ seconds.

**When to stop.** Stop when every foothold has a covering action, when no pending read could change it, or after one tick. Act on the confirmed part and keep reading in the next tick [J].

## Letting Haiku explore

Not tested with Haiku. In ExCyTIn-Bench, small models scored low on security investigations (GPT-4o-mini 0.19, Claude Opus 4.5 0.61), and query success correlated with reward at 0.86. Alert-only data raised GPT-4o's score from 0.26 to 0.46, though its questions were built from alerts [P]. Therefore [J]:

- **Code walks the graph; Haiku judges.** Start it with a case card: hosts, hops, and 20 to 40 ranked edges in time order.
- **Group edges by node.** Listing each node with its neighbours was among the better text formats in "Talk like a Graph" [P]. One line per edge: `11:42 SRV wmiprvse.exe CREATED updater.exe | before 0 | machines 1 | #487911`.
- **Collapse fan-out:** "connected to 31 machines on port 445", not 31 rows.
- **Offer ready-made moves** instead of free queries: `expand(node)`, `came_from(host, time)`, `went_to(host, time)`, `shared(name)`. Keep the Cypher tool for exceptions, limited to 2 or 3 steps and 30 rows, with a required host, time or novelty filter.
- **Explore 3 branches, 3 steps deep**, the default in Think-on-Graph [P].
- **Against invention:** accept only listed edge ids and action ids, and have code re-check them, as `guard` does now. An empty result should say "not found in the records pulled so far".

## What to skip

- **KAIROS and UNICORN:** they learn from normal activity first, and we ship no model. A 2025 study of eight such systems found most add unnecessary complexity [P].
- **HOLMES's ancestor measure:** it needs true process ancestry, which our parent ids do not give [T].
- **MIDAS and SedanSpot:** a MIDAS-style burst score put 25 and 23 attack edges in the top 25, but the ones I inspected were the same loud port scan [T]. The quiet steps matter more.
- **Shortest path or Steiner tree as the story:** the cheapest path from the file server to the domain controller ran through the first host's port scan and missed the real hop [T]. Use hops for the story.
- **Betweenness:** 4.6 s on attack 1, and it favours busy servers [T].
- **Community detection, articulation points:** normal traffic ties nearly everything together: 535 of 581 nodes were in one component [T]. I did not test either directly.
- **Time decay:** the live day is short, so keep everything.

## Limits of these tests

Three recordings of similar shape: workstation, then file server, then (in attacks 1 and 2) domain controller. I labelled attack edges by hand and later noticed attack-looking files (such as `wer.dmp`) I had not labelled. A different style of attack, such as one using only old tools and valid accounts, would weaken methods 1 and 2.

## Sources

- Tracking: [NoDoze](https://www.ndss-symposium.org/wp-content/uploads/2019/02/ndss2019_03B-1-3_UlHassan_paper.pdf), [PrioTracker](https://www.ndss-symposium.org/wp-content/uploads/2018/02/ndss2018_07B-3_Liu_paper.pdf), [SLEUTH](https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-hossain.pdf), [HOLMES](https://arxiv.org/abs/1810.01594), [DepImpact](https://www.usenix.org/system/files/sec22-fang.pdf) (weights edges by time, data size and degree; cut about 1,000,000 edges to about 234)
- Learned detectors: [KAIROS](https://arxiv.org/abs/2308.05034) (page summary), [UNICORN](https://arxiv.org/abs/2001.01525) (search summary), [Sometimes Simpler is Better](https://www.usenix.org/conference/usenixsecurity25/presentation/bilot)
- Lateral movement and cuts: [Hopper](https://arxiv.org/abs/2105.13442), [Heat-ray](https://www.microsoft.com/en-us/research/wp-content/uploads/2009/01/sosp2009-heatray-10pt.pdf) (sparsest cut against identity spread; search summary only)
- Streams and time: [MIDAS](https://arxiv.org/abs/1911.04464), [SedanSpot](https://dhivyaeswaran.github.io/papers/icdm18-sedanspot.pdf) (search summary only), [Path Problems in Temporal Graphs](https://www.microsoft.com/en-us/research/publication/path-problems-in-temporal-graphs/) (abstract only)
- Local PageRank, and greedy choice under a budget: [Andersen, Chung, Lang](https://fanchung.ucsd.edu/wp/localpartfull.pdf), [Golovin and Krause](https://arxiv.org/abs/1003.3967) (search summaries only)
- Language models on graphs: [ExCyTIn-Bench](https://arxiv.org/abs/2507.14201), [Talk like a Graph](https://arxiv.org/abs/2310.04560), [Think-on-Graph](https://arxiv.org/abs/2307.07697)

Test scripts: `/Users/igalmaman/.claude/jobs/0470b673/tmp/graphres/` (`t1.py` ranking, `t2.py` hops and paths, `t3.py` normal days, `t4.py` whole-graph measures, `t5.py` joining, `t6.py` covering set).
