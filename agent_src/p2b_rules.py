# ---- p2b: the Sigma rules of agent.py as one more detector. Only in the merged agent (build_agent.py --merged):
# the rule engine (Rule, all_rules, _normalise, _get ...) and the packed rules are copied out of agent.py by the build.
# It reads only the records W already holds. A hit costs a count and at most one small pull: did the same happen on normal days?
R_IX={}
R_LV={"informational":1,"low":1,"medium":2,"high":2,"critical":2}
def r_index():
    if not R_IX:
        for r in all_rules(lambda *x:None):
            for s in r.streams:R_IX.setdefault(s,[]).append(r)
        R_IX.setdefault(("",0),[])
    return R_IX
def r_lvl(r):  # our own rules and the ones we tuned come first in the pack and carry their own weight
    return 3 if not r.author and r.level in("high","critical") else R_LV.get(r.level,1)
def r_same(w,st,kind,eid,rule,ev):  # did the same program do the same thing on a normal day (any machine)? None: not known, ask again
    fl=sorted(rule.fields-NOISE) or ["commandline"];act=["image","host","user"] if rule.same_actor else ["image"]
    t=max([_get(ev,f) or "" for f in fl],key=len).split("\n")[0];z=max(re.split(r"\d+",t),key=len);t=(z if len(z)>len(t)/2 else t)[:300].strip()
    if not t or not w.nd:return False
    fl+=[f for f in act if f not in fl];k=(kind,eid,t.lower())
    if k not in st["old"]:
        a=dict(contains=w._forms(t)[0],event_id=eid,until=w.day+"T00:00:00Z");n=w.q("logs",kind,count_only=True,**a)
        if not isinstance(n,dict):return None
        n=int(n.get("count") or 0);x=w.q("logs",kind,offset=max(0,n-300),limit=min(n,300),**a) if n else {"results":[]}
        if not isinstance(x,dict):return None
        st["old"][k]=[_normalise(r) for r in x.get("results") or []]
    sh=lambda e:[(_get(e,f) or "").lower() if f in("host","user") else re.sub(r"\d+","#",(_get(e,f) or "").lower()) for f in fl]
    return any(sh(ev)==sh(o) for o in st["old"][k])
def r_scan(w):
    st=getattr(w,"r_st",None)
    if st is None or st["idx"] is not w.idx:st=w.r_st={"idx":w.idx,"seen":set(),"old":{},"hits":{},"n":collections.Counter(),"part":{},"len":{}}
    ix=r_index()
    for (kind,eid),rows in list(w.rec.items()):
        rs=ix.get((kind,eid if isinstance(eid,int) else None),[])+(ix.get((kind,None),[]) if isinstance(eid,int) else [])
        if not rs or st["len"].get((kind,eid))==len(rows):continue
        ok=True
        for r in list(rows):
            i=str(r.get("_id"))
            if i in st["seen"]:continue
            ev=_normalise(r);tx="\n".join(ev.values()).lower();h=w_host(w,_get(ev,"host"));un=False
            for u in rs if h else ():
                k=(u.id,h)
                if st["n"][k]>2 or u.needles is not None and not any(n in tx for n in u.needles) or not u.matches(ev):continue
                o=r_same(w,st,kind,eid if isinstance(eid,int) else None,u,ev)
                if o is None:un=True
                if o or o is None:continue
                if u.count>1:
                    p=st["part"].setdefault(k,{});p[_get(ev,u.count_field) if u.count_field else ""]=r
                    if len(p)<u.count:continue
                    hit=list(p.values())
                else:hit=[r]
                st["n"][k]+=1;g=st["hits"].setdefault((h,_get(ev,"processid") or i,_get(ev,"commandline") or i),{"u":[],"r":[]})
                g["u"]+=[u] if u not in g["u"] else [];g["r"]+=[x for x in hit if x not in g["r"]]
            if un:ok=False
            else:st["seen"].add(i)
        if ok:st["len"][(kind,eid)]=len(rows)
    return st["hits"]
def r_ttp(u):
    t=next((t for t in u.tags if re.match(r"T\d",t)),"");return "T1070.001" if t=="T1685.005" else t.replace("T1685","T1562")
def d_rules(w,g,F):
    old=list(F.values())
    for (h,p,c),x in list(r_scan(w).items()):
        us=sorted(x["u"],key=lambda u:-r_lvl(u));u=us[0];lv=r_lvl(u);ids={str(r.get("_id")) for r in x["r"]};r=x["r"][0]
        nm="; ".join(y.title for y in us[:3]);pid={str(r.get(k)) for k in("process_id","new_process_id","source_process_id")}-{"None"}
        im=r.get("image") or r.get("new_process_name") or r.get("source_image") or r.get("process_name") or ""
        # the same event seen by both halves is one piece of evidence, not two
        cl=str(r.get("command_line") or r.get("command") or "")
        tw=[f for f in old if f["h"]==h and (ids&set(map(str,f["ids"])) or cl and pid&set(map(str,f["pid"])) and any((w.byid(i) or {}).get("command_line")==cl for i in f["ids"]))]
        b=max(tw,key=lambda f:f["lvl"],default=None)
        if b and b["lvl"]>=lv:
            b["why"]=(b["why"]+" [rule: "+nm+"]")[:300];continue
        m=str(r.get("target_object") or "")
        fn=[f for f in D_FA.findall(cl) if f.lower()!=d_bn(im) and d_new(w,"sysmon",f,1)][:3]
        d_f(F,"rule_"+re.sub(r"\W+","_",u.title.lower())[:40],lv,h,x["r"],"%s: %s"%(nm,(cl or m or str(r.get("query_name") or r.get("destination_ip") or r.get("target_filename") or r.get("path") or r.get("target_user") or im))[:150]),r_ttp(u),str(p)+c[:60],
            ioc=re.findall(r"https?://([^/\s\"':)]+)",cl)+[x for x in (r.get("query_name"),) if x and d_new(w,"dnsserver",x)]+[x for x in (r.get("destination_ip"),r.get("remote_ip")) if w_out(x)],acct=[r.get("user") or r.get("subject_user")],exe=[im] if D_WR.search(im) or d_bn(im) not in D_SYS else (),pid=[r.get("process_id"),r.get("new_process_id")],
            art=fn+[r.get("task_name"),r.get("service_name")]+([d_bn(m)] if m else []))
