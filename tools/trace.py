ROOT=__import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import sys;sys.path.insert(0,'.')
import importlib,os
a=importlib.import_module(os.environ.get('AGENT','defender_agent'))  # AGENT=merged_agent runs the merged agent
o=a.plan
def q(w,F,A):
    r=o(w,F,A);k=repr(getattr(w,"d_err",None))+repr(getattr(w,"p_err",None))
    if k!=getattr(w,"_k",""):w._k=k;print("ERRS",k[:900])
    f=sorted({(x["lvl"],x["k"],x["h"]) for x in F},key=str)
    if f!=getattr(w,"_f",None):w._f=f;print("FIND",w.now,f[-14:],"A",len(A))
    return r
a.plan=q
n=sys.argv.pop(1)
if n!='defender_agent':importlib.import_module('starter_kit.'+n)
a.main()
