import ast,os,pathlib,re,sys
R=pathlib.Path(__file__).resolve().parent; P=R/'agent_src'
H='''"""AI defender agent. Built from starter_kit/skeleton_agent.py. Standard library only, one file.
python agent.py --api URL --token T   (or --api-key K)   model: claude-haiku-5-5
"""
import argparse,base64,bisect,collections,datetime,hashlib,ipaddress,itertools,json,math,os,pathlib,random,re,statistics,sys,threading,time,traceback
import urllib.error,urllib.parse,urllib.request
from collections import Counter,defaultdict,deque
import concurrent.futures
from concurrent.futures import ThreadPoolExecutor
'''
body='\n'.join((P/f).read_text() for f in ('p1_world.py','p2_detect.py','p5_weigh.py','p3_plan.py','p4_brain.py'))
t=ast.parse(body); seen={}
for n in t.body:
    for x in ([n.name] if hasattr(n,'name') else [y.id for z in getattr(n,'targets',[]) for y in ast.walk(z) if isinstance(y,ast.Name)]):
        if x in seen: print('DUPLICATE NAME',x,seen[x],n.lineno)
        seen[x]=n.lineno
for f,imp in ((R/'defender_agent.py','starter_kit.client'),):
    s=H+f'from {imp} import RangeClient, RangeError\n\n'+body
    if '__main__' not in body: s+='\nif __name__ == "__main__":\n    main()\n'
    compile(s,str(f),'exec'); f.write_text(s); print(f,len(s))
