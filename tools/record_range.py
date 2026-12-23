"""Save everything the real range logged on the live day, before a reset destroys it: raw_data/real_attack_<time>/ (reads only; reads cost query points while a run is live)
python3 tools/record_range.py [NAME]     also copies runs/NAME_* (written by tools/real_run.py), so that the run can be studied or replayed"""
import sys,json,os,time,glob,shutil,urllib.request
R=os.path.dirname(os.path.dirname(os.path.abspath(__file__)));sys.path.insert(0,R);sys.dont_write_bytecode=True
from starter_kit.client import RangeClient
U='https://d21itphe5ermvl.cloudfront.net';c=RangeClient(U,say=lambda *_:None)
get=lambda p:json.load(urllib.request.urlopen(urllib.request.Request(U+p,headers={'User-Agent':'curl/8'}),timeout=15))
D=R+'/raw_data/real_attack_'+time.strftime('%Y%m%dT%H%M%S');os.makedirs(D);p=get('/sim/pulse');h=c.hosts();day=max(c.stats()['by_day']);out=[]
for k in('eventlog','sysmon','defender','dnsserver','network','firewall','weblogs','linux'):
    o=n=0
    while True:
        d=c.logs(k,since=day+'T00:00:00Z',limit=2000,offset=o);n=d['count'];out+=[dict(r,_file=k) for r in d['results']];o=d.get('next_offset')
        if not o:break
    got=sum(r['_file']==k for r in out);print(k,got,'of',n,'' if got==n else 'INCOMPLETE')
out.sort(key=lambda r:(r['timestamp'],r['_id']));open(D+'/live_records.json','w').write('[\n'+',\n'.join(map(json.dumps,out))+'\n]')
json.dump({'live_day':day,'hosts':h,'pulse':p},open(D+'/state.json','w'),indent=1);json.dump({x['hostname']:c.host(x['id']) for x in h},open(D+'/host_details.json','w'))
for f in glob.glob(R+'/runs/'+sys.argv[1]+'_*') if len(sys.argv)>1 else []:shutil.copy(f,D)
print(D,len(out),out and (out[0]['timestamp'],out[-1]['timestamp']),sorted(os.listdir(D)))
