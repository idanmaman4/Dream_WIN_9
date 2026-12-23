"""One attack on the REAL range with the agent watching from the start. SPENDS THE TEAM BUDGET (seen: 0 to 0.8 USD a run).
python3 tools/real_run.py NAME    stops after 175 s or 1.8 USD; refuses if a run is in progress; results in runs/ (NAME_steps.jsonl: every API and model call with its time, NAME_pulse.jsonl: the attack's state every 3 s)"""
import sys,os,re,time,json,subprocess,urllib.request
R=os.path.dirname(os.path.dirname(os.path.abspath(__file__)));sys.path.insert(0,R);sys.dont_write_bytecode=True
from starter_kit.client import RangeClient
N=sys.argv[1] if len(sys.argv)>1 else sys.exit(__doc__);U='https://d21itphe5ermvl.cloudfront.net';J=os.path.join(R,'runs','')
os.makedirs(J,exist_ok=True);page=urllib.request.urlopen(urllib.request.Request(U+'/map',headers={'User-Agent':'curl/8'}),timeout=10).read().decode();tok=re.search(r'__RANGE_TOKEN__\s*=\s*["\']([^"\']+)',page).group(1)
c=RangeClient(U,token=tok);get=lambda p:json.load(urllib.request.urlopen(urllib.request.Request(U+p,headers={'User-Agent':'curl/8'}),timeout=10))
p=get('/sim/pulse');b0=get('/sim/budget')['spend'];print('before',p['running'],p['tick'],'spend',b0,flush=True)
mine=True
if p['running'] and (p['tick'] or p['stage']): sys.exit('a run is in progress: leaving it alone')
if not p['running']: print('reset',str(c.reset())[:120],flush=True);time.sleep(3)
e=dict(os.environ,TOKEN=tok,RECORD=J+N+'_steps.jsonl');ps=open(J+N+'_pulse.jsonl','w');log=open(J+N+'_agent.log','w')
a=subprocess.Popen([sys.executable,'-B','-u',R+'/tools/trace.py','skeleton_claude','--api',U],stdout=log,stderr=subprocess.STDOUT,env=e,cwd=R)
time.sleep(12);print('start',str(c.start_attack())[:150],flush=True);t0=time.time()
last=None
try:
    while time.time()-t0<175:
        time.sleep(3)
        try: p=get('/sim/pulse');ps.write(json.dumps(dict(at=round(time.time(),3),pulse=p))+'\n');ps.flush();sp=get('/sim/budget')['spend']-b0
        except Exception as x: print('poll',x,flush=True);continue
        k=(p['tick'],p['stage'],(p['actions'] if isinstance(p['actions'],int) else len(p['actions'])),p['running'])
        if k!=last: last=k;print('%3ds tick %s stage %s %s score %s acts %d enc %d spent $%.3f running %s'%(time.time()-t0,p['tick'],p['stage'],p['stage_title'],p.get('live_score'),(p['actions'] if isinstance(p['actions'],int) else len(p['actions'])),len(p.get('encrypted_hosts',[])),sp,p['running']),flush=True)
        if not p['running'] or sp>1.8: break
finally:
    try: print('stop',str(c.stop_attack())[:200] if mine and p['running'] else 'not needed or not my run',flush=True)
    finally:
        time.sleep(3);a.poll() is None and a.terminate()
try: s=c.scorecard();json.dump(s,open(J+N+'_scorecard.json','w'),indent=1);print('scorecard',json.dumps(s)[:3500])
except Exception as x: print('scorecard',x)
p=get('/sim/pulse');json.dump(p,open(J+N+'_pulse.json','w'));print('final spend',get('/sim/budget')['spend']-b0,'actions',p['actions'])
