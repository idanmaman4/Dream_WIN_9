"""Keeps the REAL range busy, one attack at a time. SPENDS THE TEAM BUDGET.
python3 tools/range_queue.py            works through runs/queue.txt (lines are taken from the top; add lines any time), stops when the file says "stop" or the money limit is reached
Lines:   watch NAME [USD] [SECONDS]     nobody defends: records every log record with the second it appeared (runs/NAME_seen.jsonl), the pulse and the scorecard
         defend NAME [USD] [SECONDS]    the current defender_agent.py defends, watching from before the start
         probe NAME [USD] block|clean|isolate|reset [SECONDS]   a script (no model) waits for the first web-shell/new Run key sign, tries ONE kind of answer, watches 25 s whether the attack ends, then tries the next: shows what evicts
Everything is also saved as raw_data/real_attack_<time>/. A run that is not ours is never touched: the queue waits."""
import sys,os,re,time,json,subprocess,urllib.request,shutil
R=os.path.dirname(os.path.dirname(os.path.abspath(__file__)));sys.path.insert(0,R);sys.dont_write_bytecode=True
from starter_kit.client import RangeClient
U='https://d21itphe5ermvl.cloudfront.net';J=R+'/runs/';Q=J+'queue.txt';KEEP=float(os.environ.get('KEEP','8'))      # never spend the last KEEP dollars
def web(p,raw=0):
    for i in range(4):
        try:
            d=urllib.request.urlopen(urllib.request.Request(U+p,headers={'User-Agent':'curl/8'}),timeout=15).read();return d.decode() if raw else json.loads(d)
        except Exception as e:x=e;time.sleep(1+i)
    raise x
def say(*a):print(time.strftime('%H:%M:%S'),*a,flush=True)
def client():return RangeClient(U,token=re.search(r'__RANGE_TOKEN__\s*=\s*["\']([^"\']+)',web('/map',1)).group(1),say=lambda *_:None)
def acts(p):return p['actions'] if isinstance(p['actions'],int) else len(p['actions'])
ORDER=dict(lateblock=('lateblock','isolate'),block=('block','clean','isolate'),clean=('clean','block','isolate'),isolate=('isolate','reset'),reset=('reset','block','clean','isolate'))
class Probe:
    """Learns from the attacker: one answer at a time, with the host pages before and after."""
    def __init__(s,c,N,how):s.c=c;s.f=open(J+N+'_probe.jsonl','w');s.o=list(ORDER[how]);s.foot=None;s.feet=set();s.t=0;s.N=N;s.h={x['hostname']:x['id'] for x in c.hosts()}
    def log(s,**k):s.f.write(json.dumps(dict(k,at=round(time.time()-s.t0,1)),default=str)+'\n');s.f.flush();say('   probe',str(k)[:260])
    def page(s,h):
        try:return s.c.host(s.h.get(h,h))
        except Exception as x:return dict(error=repr(x)[:200])
    def act(s,name,f,*a):
        try:r=f(*a)
        except Exception as x:r=repr(x)[:200]
        s.log(act=name,args=a,result=r)
    def step(s,seen,recs):
        if not s.foot:
            for r in recs:
                p=str(r.get('parent_image') or '').lower();i=str(r.get('image') or '').lower()
                if r.get('event_id')==13 and i.endswith('reg.exe') or r.get('event_id')==1 and (p.endswith('w3wp.exe') or p.endswith('wmiprvse.exe')):
                    s.foot=r['host'];s.first=r;s.log(foothold=s.foot,record=r,page=s.page(s.foot));s.t=0;break
            return
        for r in recs:   # every machine with the attacker's start-up kit
            if r.get('event_id')==13 and str(r.get('image') or '').lower().endswith('reg.exe') or r.get('event_id')==1 and str(r.get('parent_image') or '').lower().endswith('wmiprvse.exe'):s.feet.add(r['host'])
        if s.o and s.o[0]=='lateblock':
            if len(s.feet)<2:return
            s.o.pop(0);F=[r for r in s.all if r.get('host') in s.feet];s.log(before='lateblock',feet=sorted(s.feet));s.t=time.time()
            t2={};names=set()
            for r in F:   # the stage-2 look-up: powershell asks for one well-known name, on every foothold
                if r.get('event_id')==22 and str(r.get('image')).lower().endswith('powershell.exe'):names.add(r.get('query_name'));t2.setdefault(r['host'],r['timestamp'])
            ips={}
            for r in F:   # the connections after it, whatever program or account makes them; never the first svchost beacon
                d=str(r.get('destination_ip'))
                if r.get('event_id')==3 and r['host'] in t2 and r['timestamp']>=t2[r['host']] and not str(r.get('image')).lower().endswith('svchost.exe') and not d.startswith(('10.','192.168.','172.','None')):ips[d]=ips.get(d,0)+1
            s.log(channels=dict(names=sorted(x for x in names if x),ips=ips))
            for x in [x for x in names if x][:3]+[d for d,n in sorted(ips.items(),key=lambda z:-z[1]) if n>=2][:4]:s.act('block_ioc',s.c.block_ioc,x)
            return
        if time.time()-s.t<25 or not s.o:return
        a=s.o.pop(0);h=s.foot;P=s.page(h);s.log(before=a,page=P);s.t=time.time();mine=[r for r in s.all if r.get('host')==h]
        if a=='block':
            bad={r.get('query_name') for r in mine if r.get('event_id')==22 and str(r.get('image')).lower().endswith('powershell.exe')}|{r.get('destination_ip') for r in mine if r.get('event_id')==3 and 'SYSTEM' in str(r.get('user')) and not str(r.get('destination_ip')).startswith(('10.','192.168.','172.'))}
            for x in [x for x in bad if x][:6]:s.act('block_ioc',s.c.block_ioc,x)
        if a=='clean':
            names={str(r.get('target_object')).split('\\')[-1] for r in mine if r.get('event_id')==13}|{str(r.get('task_name')).split('\\')[-1] for r in mine if r.get('event_id')==4698 and r.get('subject_user')!='LocalSystem'}
            for r in mine:
                if r.get('event_id')==1 and (r is s.first or 'wmiprvse' in str(r.get('parent_image')).lower()) and r.get('process_id'):s.act('kill_process',s.c.kill_process,s.h[h],r['process_id'])
            for k in('autoruns','scheduled_tasks','services'):
                for x in P.get(k) or []:
                    if isinstance(x,dict) and (str(x.get('name')).split('\\')[-1] in names or 'handler' in str(x.get('type'))) :s.act('remove_persistence',s.c.remove_persistence,s.h[h],x.get('artifact_id') or x.get('id'))
        if a=='isolate':s.act('isolate',s.c.isolate,s.h[h])
        if a=='reset':
            for u in (P.get('logged_on_users') or [])[:3]:s.act('reset_credentials',s.c.reset_credentials,u if isinstance(u,str) else u.get('user') or u.get('name'))
def run(kind,N,usd,secs,how=None):
    c=client();p=web('/sim/pulse')
    while p['running']:                                     # a world without attack also says running: it is free when for 60 s nothing is spent, nobody acts and no attack shows
        k=lambda:(web('/sim/budget')['spend'],p['tick'],p['stage'],acts(p));o=k();t=time.time()
        while p['running'] and time.time()-t<60:
            time.sleep(6);p=web('/sim/pulse')
            if k()!=o:break
        else:
            if p['running'] and p['stage']==0 and p['tick']==0:say('the range is idle: using it');break
        if p['running']:say('waiting: a run that is not ours is going, tick',p['tick'],'stage',p['stage']);time.sleep(15);p=web('/sim/pulse')
    b0=web('/sim/budget')
    if b0['budget']-b0['spend']<KEEP+usd:say('money limit reached',b0['spend']);return False
    c.reset();time.sleep(4);a=None;c=client();seen={};cur={}
    ps=open(J+N+'_pulse.jsonl','w');sl=open(J+N+'_seen.jsonl','w')
    if kind=='defend':
        shutil.copy(R+'/defender_agent.py',J+N+'_agent.py');e=dict(os.environ,TOKEN=c.token if hasattr(c,'token') else '',RECORD=J+N+'_steps.jsonl')
        e['TOKEN']=re.search(r'__RANGE_TOKEN__\s*=\s*["\']([^"\']+)',web('/map',1)).group(1)
        a=subprocess.Popen([sys.executable,'-B','-u',R+'/tools/trace.py','skeleton_claude','--api',U],stdout=open(J+N+'_agent.log','w'),stderr=subprocess.STDOUT,env=e,cwd=R);time.sleep(12)
    pr=Probe(c,N,how) if kind=='probe' else None
    if pr:pr.all=[]
    r=c.start_attack();t0=time.time();say(kind,N,'started',str(r)[:120]);last=None;day=None;sp=0;why='time'
    while time.time()-t0<secs:
        time.sleep(3)
        try:
            p=web('/sim/pulse');ps.write(json.dumps(dict(at=round(time.time()-t0,2),pulse=p))+'\n');ps.flush();sp=web('/sim/budget')['spend']-b0['spend']
            if kind!='defend':
                day=day or max(c.stats()['by_day']);new=[]
                for k in('eventlog','sysmon','network','dnsserver','defender'):
                    d=c.logs(k,since=cur.get(k,day+'T00:00:00Z'),limit=2000)
                    for x in d['results']:
                        i=(k,x['_id'])
                        if i not in seen:seen[i]=1;new.append(x);sl.write(json.dumps(dict(x,_file=k,_at=round(time.time()-t0,1)))+'\n')
                    if d['results']:cur[k]=max(x['timestamp'] for x in d['results'])
                sl.flush()
                if pr:pr.t0=t0;pr.all+=new;pr.step(seen,new)
        except Exception as x:say('poll',repr(x)[:200]);continue
        k=(p['tick'],p['stage'],acts(p),len(p.get('encrypted_hosts',[])),p['running'])
        if k!=last:last=k;say('  %s %4ds tick %s stage %s %s live %s acts %d enc %d $%.3f run %s'%(N,time.time()-t0,p['tick'],p['stage'],p['stage_title'],p.get('live_score'),acts(p),k[3],sp,p['running']))
        if not p['running']:why='ended by itself';break
        if sp>usd:why='money';break
        if time.time()-t0>120 and p['stage']==0 and p['tick']==0 and not p.get('encrypted_hosts'):why='no attack came (range problem), run not valid';break
    if p['running']:say('stop',why,str(c.stop_attack())[:120])
    time.sleep(3)
    if a:
        try:a.wait(20)
        except subprocess.TimeoutExpired:a.terminate()
    try:s=c.scorecard();json.dump(s,open(J+N+'_scorecard.json','w'),indent=1);say('RESULT',N,s.get('outcome'),s.get('score_v2'),s.get('components_v2'),[(b['action'],b['target'],b['verdict'],b['tick']) for b in s.get('breakdown',[])])
    except Exception as x:say('RESULT',N,'no scorecard',repr(x)[:200])
    json.dump(web('/sim/pulse'),open(J+N+'_pulse.json','w'));say(N,why,'spent $%.3f, total $%.2f'%(web('/sim/budget')['spend']-b0['spend'],web('/sim/budget')['spend']))
    ps.close();sl.close();
    if kind=='defend':os.remove(J+N+'_seen.jsonl')
    say(subprocess.run([sys.executable,'-B',R+'/tools/record_range.py',N],capture_output=True,text=True,cwd=R).stdout.strip().split('\n')[-1][:200]);return True
while 1:
    L=[x for x in open(Q).read().split('\n') if x.strip()] if os.path.exists(Q) else []
    if not L:time.sleep(5);continue
    if L[0].strip()=='stop':say('stopped by the queue file');break
    f=L[0].split();how=f.pop(3) if f[0]=='probe' and len(f)>3 else 'block';open(Q,'w').write('\n'.join(L[1:])+'\n')
    try:
        if not run(f[0],f[1],float(f[2]) if len(f)>2 else(10 if f[0]=='watch' else 3),float(f[3]) if len(f)>3 else(1500 if f[0]=='watch' else 420),how):break
    except Exception as x:say('RUN FAILED',f,repr(x)[:300]);time.sleep(10)
