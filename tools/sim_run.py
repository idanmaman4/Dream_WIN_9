"""python3 tools/sim_run.py SCENARIO AGENT_MODULE SECONDS OUT [clean] [restricted]     SECONDS 0 = the real pace of the range"""
ROOT=__import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import sys,subprocess,json,time,os
sys.path.insert(0,ROOT); sys.dont_write_bytecode=True
from range_sim import start
scen,mod,dur,out=sys.argv[1],sys.argv[2],float(sys.argv[3]),sys.argv[4]
s=start(scen,duration=dur or None,clean='clean' in sys.argv,restricted='restricted' in sys.argv)
e=dict(os.environ); [e.pop(k,None) for k in('ANTHROPIC_API_KEY','ANTHROPIC_BASE_URL')]
log=open(out+'.log','w'); p=subprocess.Popen([sys.executable,'-B','-u',ROOT+'/tools/trace.py',mod,'--api',s.url,'--token','x'],stdout=log,stderr=subprocess.STDOUT,env=e)
try: p.wait((dur or 240)+12); print('agent exit',p.returncode)
except subprocess.TimeoutExpired: p.kill(); print('agent stopped by time limit')
r=s.report(); open(out+'.json','w').write(json.dumps(r,indent=1,default=str)); print(out[-14:],json.dumps(r,default=str)[:2600]); s.stop()
