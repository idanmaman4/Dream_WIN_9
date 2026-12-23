ROOT=__import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import sys;sys.path.insert(0,'.')
import importlib,defender_agent as a
o=a.plan
def q(w,F,A):
    r=o(w,F,A);k=repr(getattr(w,"d_err",None))+repr(getattr(w,"p_err",None))
    if k!=getattr(w,"_k",""):w._k=k;print("ERRS",k[:900])
    f=sorted({(x["lvl"],x["k"],x["h"]) for x in F},key=str)
    if f!=getattr(w,"_f",None):w._f=f;print("FIND",w.now,f[-14:],"A",len(A))
    return r
a.plan=q
# RECORD=file.jsonl: every API call and model call with its time, so that a run can be studied or replayed later
P=__import__('os').environ.pop('RECORD','')
if P:
    import json,time,threading
    from starter_kit.client import RangeClient as K
    L=threading.Lock();fh=open(P,'a')
    def rec(**d):
        with L: fh.write(json.dumps(dict(d,at=round(time.time(),3)),default=str)+'\n');fh.flush()
    k0=K._call
    def call(self,method,path,body=None,*x,**y):
        t=time.time()
        try: r=k0(self,method,path,body,*x,**y)
        except Exception as e: rec(type='api',method=method,path=path,body=body,ms=int((time.time()-t)*1000),error=str(e)[:400]);raise
        rec(type='api',method=method,path=path,body=body,ms=int((time.time()-t)*1000),reply=r);return r
    K._call=call
    r0=a.b_run
    def run(w,items,C,by):
        out=r0(w,items,C,by)
        for i,x in enumerate(items): rec(type='decision',by=by,act=x['act'],args=x['args'],ev=x.get('ev'),why=x.get('why'),result=out[0].get(i))
        return out
    a.b_run=run
n=sys.argv.pop(1)
if n!='defender_agent':importlib.import_module('starter_kit.'+n)
if P:
    t0=a.TRANSPORT
    def tr(body,to):
        t=time.time()
        try: r=t0(body,to)
        except Exception as e: rec(type='model',messages=body['messages'],ms=int((time.time()-t)*1000),error=str(e)[:400]);raise
        rec(type='model',messages=body['messages'],ms=int((time.time()-t)*1000),reply=r);return r
    a.TRANSPORT=tr
a.main()
