ROOT=__import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import json,glob,sys,re
for f in sorted(glob.glob(sys.argv[1]+'/*.json')):
    r=json.load(open(f));c=r['components'];L=open(f[:-5]+'.log').read()
    print('%-8s %-11s %5.1f cont %4.1f enc %4.1f avail %4.1f prec %4.1f q %4.1f pen %s | ok %d wrong %d | prevented %d/%d first %s'%(f.split('/')[-1][:-5],r['outcome'],r['score_v2'],c['containment'],c['encryption_avoided'],c['availability'],c['precision'],c['query_efficiency'],[round(x,1) for x in r['penalties'].values()],r['effective_actions'],r['off_target_actions'],len(r['stages_prevented']),len(r['stages_prevented'])+len(r['stages_happened']),(r['to_first_effective'] or {}).get('ticks')))
    for a in r['actions']: print('     ',a['tick'],a['action'],a['target'],a['verdict'])
    for m in set(re.findall(r'(?:ERRS (?!\{\}None).*|Traceback.*|\[world\].*|.*(?:rror).*)',L)): print('   !',m[:220])
    print('    ',re.findall(r'\[agent\] end.*',L)[-1:] )
