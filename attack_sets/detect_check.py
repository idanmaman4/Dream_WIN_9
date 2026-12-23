"""Runs the detection rules of our agent.py over every set (or the sets named), without model calls. KIT=<folder with agent.py> if it is not found."""
import sys,json,csv,os,pickle,importlib.util,collections
import worlds
from engine import BASE,HERE
KIT=os.environ.get('KIT') or next((p for p in('../../cyber-range-starter-kit','../../../cyber-range-starter-kit') if os.path.isdir(os.path.join(HERE,p))),'')
KIT=os.path.join(HERE,KIT); os.chdir(HERE); sys.path.insert(0,KIT); sys.dont_write_bytecode=True
sp=importlib.util.spec_from_file_location('ag',os.path.join(KIT,'agent.py')); ag=importlib.util.module_from_spec(sp); sp.loader.exec_module(ag)
B=BASE+'/'
hosts=json.load(open(B+'hosts.json',encoding='utf-8-sig'))
K=('eventlog','sysmon','network','firewall','dnsserver','weblogs','defender')
def names(hs): 
    n={}
    for h in hs:
        for a in(h['ip'],h['hostname'],h['id']): n[a.lower()]=h['id']
    return n
def learn(other):
    """The clean week as the agent would learn it, in the names of that network and without the hours used as its live day."""
    base=ag.Baseline(); fix=lambda o: json.loads(worlds.rename(json.dumps(o),other['names'])) if other else o
    N=names(fix(hosts))
    for k in K:
        R=[r for r in worlds.week()[k] if not(other and worlds.inside(r,other))]
        R=fix(R[::4] if len(R)>40000 else R)
        for i in range(0,len(R),1000): base.learn([ag.Event(k,r,N) for r in R[i:i+1000]],measure=i>0)
    return base,N
same=None
S=lambda t:int(t[11:13])*60+int(t[14:16])+int(t[17:19])/60
for n in sys.argv[1:] or sorted(os.listdir('sets')):
    other=worlds.info(n)
    if other: base,N=learn(other)
    else: base,N=same=same or learn(None)
    W=ag.Watcher(None,print); W.base=base
    inj={int(r['_id']):r for r in csv.DictReader(open(f'answers/{n}_records.csv',encoding='utf-8-sig'))}
    a=json.load(open(f'answers/{n}.json')); ev=[]
    for k in K: ev+=[ag.Event(k,r,N) for r in json.load(open(f'sets/{n}/logs/{k}.json'))]
    ev.sort(key=lambda e:e.record['_id']); out=W.judge(ev)
    hit=[(p,e,w) for p,e,w in out if e.record['_id'] in inj and inj[e.record['_id']]['attacker']=='1']
    fa=[(p,e,w) for p,e,w in out if not(e.record['_id'] in inj and inj[e.record['_id']]['attacker']=='1')]
    bad=[c['value'] for c in a['c2']]
    enc=min((S(x['time']) for x in a['encrypted_hosts']),default=None)
    pre=[h for h in hit if enc is None or S(h[1].record['timestamp'])<enc]
    t0=S(a['attack_start']) if a['attack_start'] else 0
    strong=[h for h in pre if h[0]>=10]
    f=lambda L:round(min((S(h[1].record['timestamp']) for h in L),default=9999)-t0,1)
    tr=[x for x in inj.values() if x['attacker']=='1']
    pretr=[x for x in tr if enc is None or S(x['timestamp'])<enc]
    noncc=[x for x in pretr if 'control' not in x['stage']]
    st=sorted({inj[h[1].record['_id']]['stage'] for h in pre})
    print(n,'pre-impact recs',len(pretr),'non-C2',len(noncc),'| flagged pre',len(pre),'strong',len(strong),'first',f(pre),'first strong',f(strong),'| impact at',enc and round(enc-t0),'| false',len(fa),[ (round(p),e.host,e.eid,e.image) for p,e,w in fa[:3]],'| hosts',len(a['footholds']),'| c2 recs', len([x for x in pretr if 'control' in x['stage']]))
    print('     ',st, '| missed stages',sorted({x['stage'] for x in pretr}-set(st)))
    # what an analyst sees: rank of true alerts, by alerts in time order and by strength
    allh=sorted(((p,e.record['_id'] in inj and inj[e.record['_id']]['attacker']=='1') for p,e,w in out),key=lambda x:-x[0])
    pr=set(e.record['_id'] for p,e,w in pre); L=sorted(((p,e.record['_id'] in pr) for p,e,w in out if enc is None or S(e.record['timestamp'])<enc),key=lambda x:-x[0])
    print('      top20 strongest before impact, true:',sum(b for _,b in L[:20]),'| >=10 false',sum(1 for p,b in L if p>=10 and not b),'| >=14 true/false',sum(1 for p,b in L if p>=14 and b),sum(1 for p,b in L if p>=14 and not b))
