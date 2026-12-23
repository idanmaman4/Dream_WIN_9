"""python build_agent.py            agent_src/ -> defender_agent.py (graph agent alone)
python build_agent.py --merged   agent_src/ + the Sigma rules of agent.py -> merged_agent.py"""
import ast,os,pathlib,re,sys
MERGED='--merged' in sys.argv
R=pathlib.Path(__file__).resolve().parent; P=R/'agent_src'
H='''"""AI defender agent. Built from starter_kit/skeleton_agent.py. Standard library only, one file.
python agent.py --api URL --token T   (or --api-key K)   model: claude-haiku-5-5
"""
import argparse,base64,bisect,collections,datetime,hashlib,ipaddress,itertools,json,lzma,math,os,pathlib,random,re,statistics,sys,threading,time,traceback
import urllib.error,urllib.parse,urllib.request
from collections import Counter,defaultdict,deque
import concurrent.futures
from concurrent.futures import ThreadPoolExecutor
'''
RULE_CODE='NOISE LEVELS FIELD_ALIASES _MODIFIERS _key _get _normalise _all_of _any_of _compile_text _in_network _compile_field _compile_selection _compile_tree Rule all_rules'.split()
def rules():  # the rule engine and the packed rules, copied out of agent.py without comments
    s=(R/'agent.py').read_text(encoding='utf-8'); t=ast.parse(s); d={}
    for n in t.body:
        for x in [n.name] if hasattr(n,'name') else [y.id for y in getattr(n,'targets',[]) if isinstance(y,ast.Name)]: d[x]=n
    for n in RULE_CODE:
        if isinstance(d[n],ast.FunctionDef) and ast.get_docstring(d[n]): d[n].body=d[n].body[1:]
    a,b=s.index('PACKED = ('),s.index('# <<< PACKED RULES')
    return '# Rules: SigmaHQ (https://github.com/SigmaHQ/sigma), (c) their authors, named in the pack, Detection Rule License 1.1; and our own.\n'+'\n'.join(ast.unparse(d[n]) for n in RULE_CODE)+'\n'+s[a:b]
body='\n'.join([rules()]*MERGED+[(P/f).read_text(encoding='utf-8') for f in ['p1_world.py','p2_detect.py']+['p2b_rules.py']*MERGED+['p3_plan.py','p4_brain.py']])
t=ast.parse(body); seen={}
for n in t.body:
    for x in ([n.name] if hasattr(n,'name') else [y.id for z in getattr(n,'targets',[]) for y in ast.walk(z) if isinstance(y,ast.Name)]):
        if x in seen: print('DUPLICATE NAME',x,seen[x],n.lineno)
        seen[x]=n.lineno
for f,imp in ((R/('merged_agent.py' if MERGED else 'defender_agent.py'),'starter_kit.client'),):
    s=H+f'from {imp} import RangeClient, RangeError\n\n'+body
    if '__main__' not in body: s+='\nif __name__ == "__main__":\n    main()\n'
    compile(s,str(f),'exec'); f.write_bytes(s.encode('utf-8')); print(f,len(s.encode('utf-8')))
