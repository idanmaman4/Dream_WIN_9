# ---- p3: findings -> cases -> actions. Points below are score points of README section 4.
p_T={}  # technique -> (tactic, foothold: 0 none, 1 the host itself, 2 the source host if known else the host)
for _t,_f,_s in (("recon",0,"T1595 T1592 T1590"),("initial",1,"T1190 T1133 T1195 T1189"),("initial",0,"T1566"),
 ("exec",1,"T1204 T1059 T1055 T1036 T1218 T1027 T1505 T1106 T1620 T1127 T1140 T1202 T1129 T1203 T1068 T1134 T1574"),
 ("persist",1,"T1053 T1543 T1547 T1546 T1197 T1037 T1112"),("lateral",1,"T1021 T1569 T1047 T1570 T1210 T1563"),
 ("cred",1,"T1003 T1555 T1552 T1056 T1539"),("cred",2,"T1003.006 T1003.003 T1558 T1110 T1557 T1649 T1187 T1212 T1550 T1207"),
 ("acct",0,"T1078 T1098 T1136"),("disc",2,"T1087 T1046 T1018 T1069 T1482 T1135 T1016 T1033 T1049 T1057 T1082 T1083 T1615"),
 ("collect",2,"T1039 T1005 T1074 T1560 T1213 T1114 T1119"),("c2",1,"T1071 T1573 T1105 T1095 T1572 T1090 T1568 T1102 T1219 T1571 T1132 T1001 T1008 T1104"),
 ("exfil",1,"T1041 T1048 T1567 T1020 T1030"),("evade",1,"T1070 T1562 T1564 T1553"),("impact",0,"T1486 T1489 T1485 T1484 T1529 T1491"),("impact",1,"T1490")):
    for _x in _s.split():p_T[_x]=(_t,_f)
p_KW=(("beacon|c2|tunnel|callback|server_out|check.?in","c2",1),("exfil|upload","exfil",1),("ransom|encrypt|shadow|mass_rewrite|everywhere|gpo","impact",0),("lsass|dump|spray|ticket|dcsync|kerb|brute","cred",2),
 ("psexec|wmi|lateral|remote","lateral",1),("task|service|autorun|persist|run_?key","persist",1),("shell|office|script|exec|program|folder","exec",1),("scan|query|probe","disc",2),("admin|account|reset","acct",0))
p_ST=("other","recon","initial","exec","persist","c2","disc","evade","acct","cred","lateral","collect","exfil","impact")
p_LP={3:.78,2:.42,1:.12}
p_SEV={"block_ioc":.2,"sinkhole":.2,"remove_persistence":.25,"kill_process":.4,"reset_credentials":.5,"disable_account":.5,"isolate":.8}
p_IMP={"ws":1,"srv":2,"file":2,"dc":3}
p_CORE=set("system registry smss.exe csrss.exe wininit.exe winlogon.exe services.exe lsass.exe lsaiso.exe dns.exe msmpeng.exe ntds.exe sqlservr.exe w3wp.exe httpd.exe nginx.exe spoolsv.exe dwm.exe fontdrvhost.exe".split())
p_LOL=set("cmd.exe powershell.exe pwsh.exe wscript.exe cscript.exe mshta.exe rundll32.exe regsvr32.exe certutil.exe svchost.exe curl.exe schtasks.exe reg.exe net.exe net1.exe wmic.exe vssadmin.exe conhost.exe explorer.exe taskhostw.exe msbuild.exe bitsadmin.exe wmiprvse.exe psexesvc.exe dllhost.exe sc.exe whoami.exe nltest.exe werfault.exe python.exe java.exe winword.exe excel.exe outlook.exe chrome.exe msedge.exe firefox.exe".split())
p_NOB=set("system localsystem administrators everyone anonymous guest defaultaccount - unknown none".split())|{"local service","network service","anonymous logon","window manager",""}
p_WR=re.compile(r"(?i)\\(users|programdata|temp|tmp|perflogs|public|recycler|\$recycle\.bin)\\|\\windows\\(temp|tasks|debug|tracing)\\")
p_BIG=re.compile(r"(?i)(^|\.)(microsoft|windows|windowsupdate|office|office365|live|msftncsi|msftconnecttest|azure|google|googleapis|gstatic|akamai|akamaized|cloudflare|amazon|amazonaws|apple|icloud|github|slack|zoom|digicert|adobe|mozilla|facebook|linkedin|youtube)\.(com|net|org|us|gov)$")
p_OWN=re.compile(r"(?i)\.(local|corp|internal|lan|intranet|localdomain|home|arpa)$")
p_IP=re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
p_DOM=re.compile(r"(?i)^(?=.{4,253}$)([a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,30}$")

p_TASK={"task_odd","task_spread","svc_odd","gpo","gpo_change"}
def p_k3(w,fs,h,al=0):  # kinds of level 3 findings that put attacker code on h; al=0: without scheduled-task/policy kinds
    return {f.get("k") for f in fs if f.get("lvl",1)>=3 and h in p_foot(w,f) and p_tac(f)[0]!="impact" and (al or f.get("k") not in p_TASK)}
def p_pre(w,xs,to=1.5):  # baseline counts of indicators, in parallel and with a time limit: late answers are used next round
    s=p_s(w);fu=s.setdefault("fu",{})
    try:
        ex=s.get("ex") or s.setdefault("ex",concurrent.futures.ThreadPoolExecutor(3))
        for x in dict.fromkeys(xs):
            if x and x not in s["pop"] and x not in fu and len(fu)<24 and (p_IP.match(x) and p_pub(x) and x not in w.ip or p_DOM.match(x) and not p_BIG.search(x) and not p_OWN.search(x)):fu[x]=ex.submit(p_base,w,"network" if p_IP.match(x) else "dnsserver",x)
        if fu:concurrent.futures.wait(list(fu.values()),timeout=to)
        for x,f in list(fu.items()):
            if f.done():
                del fu[x];b=f.result()
                if b<999:s["pop"][x]=b
    except Exception:fu.clear()
def p_bn(x):return re.sub(r'"','',str(x or "")).strip().replace("/","\\").rsplit("\\",1)[-1].lower()
def p_sn(a):return str(a or "").replace("/","\\").rsplit("\\",1)[-1].split("@")[0].strip().lower()
def p_ts(t):
    try:return datetime.datetime.fromisoformat(str(t).replace("Z","+00:00")).replace(tzinfo=datetime.timezone.utc).timestamp()
    except Exception:return 0.
def p_or(ps):
    q=1.
    for p in ps:q*=1-max(0,min(p,.99))
    return 1-q
def p_lift(a,b,k):return a+max(0,b-a)*k
def p_prog(cmd):  # program part of a command line
    m=re.match(r'\s*"?([a-zA-Z]:\\.+?\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|scr|com|msi|py))\b',str(cmd or ""),re.I);return m[1] if m else str(cmd or "").strip('" ').split(" ")[0]
def p_files(*c):  # every file name mentioned in command lines
    return {x.lower() for s in c for x in re.findall(r"[^\\/\s\"'|<>:,;=]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|scr|aspx?|ashx|php|jsp|msi|py|dat|bin)\b",str(s or ""),re.I)}
def p_pub(ip):  # own test: ipaddress.is_private wrongly covers the documentation ranges that the range uses for attackers
    if not p_IP.match(str(ip)):return False
    a=[int(x) for x in ip.split(".")];return max(a)<256 and not(a[0] in(0,10,127) or a[0]>=224 or(a[0]==172 and 16<=a[1]<32) or(a[0]==192 and a[1]==168) or(a[0]==169 and a[1]==254) or(a[0]==100 and 64<=a[1]<128))
def p_zone(d):
    d=str(d).lower().strip(". ");l=d.split(".")
    while len(l)>2 and (len(l[0])>=25 or re.fullmatch(r"[0-9a-f]{12,}",l[0])):l=l[1:]
    return ".".join(l)
def p_ioc(x):
    x=re.sub(r"^\w+://","",str(x or "").strip().lower()).split("/")[0].strip("[]. ");x=re.sub(r":\d+$","",x);return x if p_IP.match(x) else p_zone(x)
def p_hn(w,x):  # any spelling of a machine -> hostname
    x=str(x or "").strip()
    if x in w.hosts:return x
    if x in w.ip:return w.ip[x]
    l=x.lower().split(".")[0]
    return next((h for h,d in w.hosts.items() if l and l in(h.lower(),str(d.get("id","")).lower())),None)
def p_id(w,h):return w.hosts.get(h,{}).get("id") or h
def p_cls(w,h):
    d=w.hosts.get(h,{});r=str(d.get("role","")).lower()
    return "dc" if r=="dc" else "ws" if r=="workstation" else "file" if "FILE" in (h+str(d.get("id"))).upper() else "srv"
def p_tac(f):
    t=str(f.get("ttp") or "");r=p_T.get(t) or p_T.get(t.split(".")[0])
    return r or next(((b,c) for a,b,c in p_KW if re.search(a,str(f.get("k",""))+" "+str(f.get("why",""))[:60],re.I)),("other",0))
def p_tier(w,a):
    a=p_sn(a);u=p_us(w)
    return 3 if a in("administrator","krbtgt") or re.search(r"(^|[._-])(da|domadm|domainadmin|adm)([._-]|$)|domain.?admin",a) else 2 if a.startswith("svc") or a.endswith("$") or a in u else 1
def p_us(w):return {p_sn(d.get("user")) for h,d in w.hosts.items() if p_cls(w,h)!="ws"}

# ---- state and an index of the live records
def p_s(w):
    s=getattr(w,"p_st",None)
    if s is None:s=w.p_st={"r":{},"k":set(),"ih":{},"dh":{},"id":{},"di":{},"ri":{},"acc":{},"made":{},"cut":{},"box":{},"case":{},"n":0,"fmt":0,"just":{},"named":{},"F":[],"iso":{},"pop":{}}
    return s
def p_ix(w):
    s=p_s(w)
    def add(d,k,v):d.setdefault(k,set()).add(v)
    def ref(k,i):
        l=s["ri"].setdefault(k,[])
        if len(l)<6:l.append(i)
        else:l[-1]=i
    for key,rows in list((getattr(w,"rec",None) or {}).items()):
        src=key[0] if isinstance(key,tuple) else key
        for r in rows:
            i=r.get("_id");k=(src,i)
            if i is None or k in s["k"]:continue
            s["k"].add(k);s["r"].setdefault(str(i),[]).append((src,r));g=r.get;h=w.ip.get(g("id.orig_h") or g("client_ip") or g("src_ip") or g("source_ip")) or (g("host") if g("host") in w.hosts else None)
            for ip in {g("id.resp_h"),g("dst_ip"),g("destination_ip"),g("remote_ip")}:
                if ip and p_pub(ip):
                    ref(ip,k)
                    if h and ip!=g("remote_ip"):add(s["ih"],ip,h)
            for d in {g("query_name"),g("query"),g("host_header"),g("server_name")}:
                d=p_ioc(d) if d else ""
                if p_DOM.match(d):
                    ref(d,k)
                    if h:add(s["dh"],d,h)
                    for ip in set(re.findall(r"\d+(?:\.\d+){3}",str(g("query_results") or g("answers") or g("response") or "")))|({g("id.resp_h")} if g("host_header") or g("server_name") else set()):
                        if ip and p_pub(ip):add(s["id"],ip,d);add(s["di"],d,ip)
            for a in (g("target_user"),g("subject_user"),g("user"),g("account_name")):
                n=p_sn(a)
                if n not in p_NOB:s["acc"].setdefault(n,str(a));ref("@"+n,k)
            if g("event_id")==4720 and g("target_user"):s["made"].setdefault(p_sn(g("target_user")),k)
    return s
def p_fmt(w,k):return "%s:%s"%k if p_s(w)["fmt"] else k[1]
def p_recs(w,i):  # evidence id ("5", 5 or "source:5") -> records
    s=p_s(w);t=str(i);src,_,n=t.rpartition(":")
    l=[r for a,r in s["r"].get(t,[]) or [x for x in s["r"].get(n,[]) if src in(x[0],x[1].get("source"))]]
    if not l:
        b=getattr(w,"byid",None) or {}
        for k in (i,t,n,int(n) if n.isdigit() else None):
            v=b.get(k) if isinstance(b,dict) and k is not None else None
            if v:
                l=[x for x in(v if isinstance(v,list) else [v]) if isinstance(x,dict) and (not src or src in(k if isinstance(k,str) else "",x.get("source"),"") or str(k)==t)];break
    return l
def p_txt(r):return " ".join(str(v) for k,v in r.items() if k not in("_id","timestamp","uid","source","log","channel")).lower()
def p_has(t,x,sub=False):return bool(x) and re.search((r"(?<![\w-])" if sub else r"(?<![\w.$-])")+re.escape(str(x).lower())+r"(?![\w$-]|\.\w)",t) is not None
def p_onh(w,r,h):t=p_txt(r);return r.get("host")==h or p_has(t,h) or p_has(t,w.hosts.get(h,{}).get("ip"))
def p_ev(w,fs,test,keys=(),n=4):  # ids of case records that pass test, else indexed ones
    out=[]
    for i in [i for f in sorted(fs,key=lambda f:-f.get("lvl",1)) for i in (f.get("ids") or [])[:60]]+[p_fmt(w,k) for q in keys for k in p_s(w)["ri"].get(q,[])]:
        if i not in out and any(test(r) for r in p_recs(w,i)):
            out.append(i)
            if len(out)>=n:break
    return out
def p_key(w,act,a):
    h=a.get("host") or a.get("hostname");h=p_hn(w,h) or str(h or "")
    if act in("block_ioc","sinkhole"):return("ioc",p_ioc(a.get("ioc") or a.get("domain") or a.get("ip")))
    if act in("reset_credentials","disable_account"):return(act,p_sn(a.get("user") or a.get("account")))
    return(act,h.lower())+((str(a.get("pid")),) if act=="kill_process" else (str(a.get("artifact_id")).lower(),) if act=="remove_persistence" else ())
def p_done(w):  # w.done (act,target) in any readable spelling -> normal keys; the first sight gives the time
    s=p_s(w)
    for d in list(getattr(w,"done",None) or ()):
        try:
            if isinstance(d,dict):
                if not d.get("ok"):continue
                act,t=d["act"],d["args"]
            else:act,t=d[0],d[1]
            q=t if isinstance(t,dict) else None
            if q is None:
                p=[x for x in(list(map(str,t)) if isinstance(t,(list,tuple)) else re.split(r"[|/,\s]+|:(?=art|\d+$)",str(t))) if x];q={"host":p[0],"pid":p[-1],"artifact_id":p[-1],"ioc":str(t) if isinstance(t,str) else p[0],"user":str(t) if isinstance(t,str) else p[0]}
            s["cut"].setdefault(p_key(w,act,q),p_ts(getattr(w,"now","")))
        except Exception:pass
    return s["cut"]
def p_base(w,*a):
    try:return int(w.base(*a) or 0)
    except Exception:return 0
def p_cnt(w,s,d):
    b=s["pop"].get(d)
    if b is None:
        b=p_base(w,"dnsserver",d)
        if b<999:s["pop"][d]=b
    return b
def p_pop(w,x,mine=()):  # -> (factor 0..1, reason): is the indicator shared with normal business?
    s=p_s(w);x=p_ioc(x);ip=bool(p_IP.match(x))
    if ip and (x in w.ip or not p_pub(x)):return 0,"internal address"
    if not ip and not p_DOM.match(x):return 0,"not an IP or domain"
    if not ip and (p_BIG.search(x) or p_OWN.search(x)):return 0,"well-known or own domain"
    b=s["pop"].get(x)
    if b is None:
        if x in s.get("fu",()):return 0,"baseline not known yet, ask again"
        b=p_base(w,"network" if ip else "dnsserver",x)
        if b>=999:return 0,"baseline not known yet, ask again"
        s["pop"][x]=b
    if b>=5:return 0,"used on normal days (%d records)"%b
    o=(s["ih"] if ip else s["dh"]).get(x,set())-set(mine)
    if len(o)>=5:return 0,"shared by %d other machines"%len(o)
    if ip:
        for d in sorted(s["id"].get(x,()))[:4]:
            if p_BIG.search(d) or s["dh"].get(d,set())-set(mine) or p_cnt(w,s,d)>=5:return 0,"address shared with "+d
    return (.5 if b else 1)*.88**len(o),"on %d normal-day records"%b if b else "new today"

# ---- artifacts and processes of a host
def p_box(w,h,fresh=False):
    try:b=w.box(h,fresh=True) if fresh else w.box(h)
    except Exception:b=None
    return b if isinstance(b,dict) else {}
def p_arts(b):return [a for k in("autoruns","services","scheduled_tasks") for a in (b.get(k) or []) if a.get("artifact_id")]
def p_ak(a):return(p_bn(a.get("name")),str(a.get("command") or a.get("path") or "").lower().strip('" '))
def p_pk(p):return(p_bn(p.get("name")),str(p.get("path") or "").lower())
def p_ref(w,h,skip=()):  # what similar machines hold: Counter, number of machines
    c=collections.Counter();n=0;k=p_cls(w,h)=="ws"
    for x in sorted((x for x in w.hosts if x!=h and (p_cls(w,x)=="ws")==k),key=lambda x:(x in skip,str(p_id(w,x))))[:3]:
        b=p_box(w,x)
        if b:n+=1;c.update({("a",)+p_ak(a) for a in p_arts(b)}|{("p",)+p_pk(p) for p in b.get("processes") or []})
    return c,n
def p_res(w,h,fs,skip=(),fresh=False):  # -> [(score,artifact,ev)],[(score,process,ev)]
    b=p_box(w,h,fresh);ref,n=p_ref(w,h,skip);A=[];P=[]
    if not b:return A,P
    here=[f for f in fs if h in(f.get("h"),f.get("src")) and f.get("lvl",1)>1];mine=[f for f in here if f.get("h")==h]
    ex={str(x).lower().strip('" ') for f in mine for x in f.get("exe") or []};files={p_bn(x) for x in ex}|{p_bn(x) for f in mine for x in f.get("art") or []};arts={p_bn(x) for f in mine for x in f.get("art") or []}
    pids={int(x) for f in mine for x in f.get("pid") or [] if str(x).isdigit()};strong=p_or([p_LP.get(f.get("lvl",1),.1) for f in here]);bad={p_ioc(x) for f in here for x in f.get("ioc") or []}
    push={p_bn(x) for f in mine if f.get("lvl",1)>2 and p_tac(f)[0] in("impact","persist") for x in f.get("art") or []}
    gen=lambda x:x in p_LOL or not x;k3=p_k3(w,fs,h)
    onh=lambda names:p_ev(w,here,lambda r:p_onh(w,r,h) and any(p_has(p_txt(r),x,True) for x in names))
    for a in p_arts(b):
        nm,cm=p_ak(a);c=ref[("a",nm,cm)];fl=p_files(cm)|{p_bn(p_prog(cm))};own={x for x in fl if not gen(x)};hit=nm in arts or bool(own&files) or any(x and p_has(cm,x) for x in bad)
        odd=1 if n and not c else .7 if n and c==1 else 0;wr=bool(p_WR.search(cm)) or bool(re.search(r"(?i)-e(nc|ncodedcommand)?\s|https?://|frombase64|\bhidden\b",cm))
        q=.92 if a.get("type")=="iis_handler" and odd==1 and k3 and re.search(r"(?i)\.(aspx?|ashx|asmx|php|jsp)$",cm) else .95 if hit and odd else .8 if hit and (not n or nm in push) else .78*odd if wr and odd else .5*odd if not n or odd else 0
        if q<.45:continue
        ev=onh({nm}|own|({str(x).lower() for x in p_files(cm)} if hit else set())) or (p_ev(w,here,lambda r:p_onh(w,r,h)) if odd and (wr or q==.92) else [])
        if ev:A.append((q*p_lift(strong,1,.5),a,ev))
    for p in b.get("processes") or []:
        nm,pa=p_pk(p);cl=str(p.get("command_line") or "").lower()
        if nm in p_CORE or (nm=="svchost.exe" and "\\windows\\system32\\" in pa):continue
        c=ref[("p",nm,pa)];full=pa in ex and not(gen(nm) and re.search(r"\\windows\\|\\program files",pa));pid=p.get("pid") in pids and (nm in files or not files or pa in ex)
        arg=any(x and p_has(cl,x) for x in bad) or bool({x for x in p_files(cl) if not gen(x) and x!=nm}&files);odd=1 if n and not c else .6 if n and c==1 else 0
        q=.95 if pid and (odd or arg or full) else .93 if (full or arg) and odd else .8 if pid or arg or (full and not c) else .8*odd if p_WR.search(pa) else 0
        if q<.45:continue
        ev=p_ev(w,here,lambda r:p_onh(w,r,h) and (str(p.get("pid")) in map(str,(r.get("process_id"),r.get("new_process_id"),r.get("source_process_id"))) or any(p_has(p_txt(r),x,True) for x in {nm}|(p_files(cl)&files))))
        if ev:P.append((q*p_lift(strong,1,.5),p,ev))
    return sorted(A,key=lambda x:-x[0])[:4],sorted(P,key=lambda x:-x[0])[:3]

# ---- cases
def p_join(w,F):
    s=p_s(w);par=list(range(len(F)));own={}
    def top(i):
        while par[i]!=i:par[i]=par[par[i]];i=par[i]
        return i
    use=collections.defaultdict(set)
    def raw(f):
        o=[("h",f.get("h"))]+([("h",f["src"])] if f.get("src") else [])
        o+=[("i",p_ioc(x)) for x in (f.get("ioc") or [])[:6]]
        o+=[("a",p_sn(x)) for x in f.get("acct") or [] if p_sn(x) not in p_NOB and not p_sn(x).endswith("$")] if len(f.get("acct") or [])<=3 else []
        o+=[("x",p_bn(x)) for x in f.get("exe") or [] if p_bn(x) not in p_LOL|p_CORE and not re.search(r"(?i)\\program files|\\windows\\(system32|syswow64)\\",str(x))]
        return o+[("x",p_bn(x)) for x in f.get("art") or [] if p_bn(x) not in p_LOL|p_CORE and len(p_bn(x))>3]
    K=[raw(f) for f in F]
    for f,k in zip(F,K):
        for q in k:use[q].add(f.get("h"))
    for i in sorted(range(len(F)),key=lambda i:(-F[i].get("lvl",1),str(F[i].get("t")),str(F[i].get("k")))):
        f=F[i];lv=f.get("lvl",1);tc=collections.defaultdict(set);ks=[]
        for q in dict.fromkeys(K[i]):
            if not q[1]:continue
            if q[0]=="h" and lv<3 and p_cls(w,q[1])=="dc" and f.get("src") and q[1]!=f.get("src"):continue
            if q[0]=="a" and lv<3 and (p_tier(w,q[1])>2 or len(use[q])>4):continue
            if q[0]=="x" and lv<3 and len(use[q])>4:continue
            if q[0]=="i" and p_pop(w,q[1],{h for h in use[q] if h})[0]<=0:continue
            ks.append(q)
            if q in own:tc[top(own[q])].add(q)
        if tc:
            best=max(tc,key=lambda c:(len(tc[c]),-c));par[i]=best
            for c in tc:  # only a strong finding, a named hop, or two shared things may merge two cases
                if c!=best and (lv>2 or (lv==2 and (len(tc[c])>1 or (f.get("src") and ("h",f["src"]) in tc[c]|tc[best] and ("h",f.get("h")) in tc[c]|tc[best])))):par[top(c)]=top(i)
        if lv>1 or not tc:
            for q in ks:own.setdefault(q,i)
    g=collections.defaultdict(list)
    for i in range(len(F)):g[top(i)].append(F[i])
    return list(g.values())
def p_conf(w,fs,bg):  # noisy-or: best rule of each tactic counts fully, further rules of the same tactic at a third
    k={}
    for f in fs:
        p=p_LP.get(f.get("lvl",1),.1)*(.4 if f.get("lvl",1)<3 and f.get("k") in bg else 1);k[f.get("k")]=max(k.get(f.get("k"),(0,))  ,(p,p_tac(f)[0]))
    t=collections.defaultdict(list)
    for p,x in k.values():t[x].append(p)
    return p_or([p*(1 if i==0 else .35) for l in t.values() for i,p in enumerate(sorted(l,reverse=True))])
def p_foot(w,f):  # hosts where this finding says attacker code runs
    t,m=p_tac(f);h,src=f.get("h"),f.get("src")
    if not m:return (src,) if src and f.get("lvl",1)>2 and str(f.get("ttp","")).startswith(("T1078","T1550")) and p_cls(w,src)!="dc" else ()
    if m==2:return (src,) if src else (h,) if p_cls(w,h)!="dc" else ()
    return (h,src) if t=="lateral" and src else (h,)
def p_rans(w,fs):
    im=[f for f in fs if p_tac(f)[0]=="impact" and f.get("lvl",1)>1];t=lambda x:[f for f in im if str(f.get("ttp","")).startswith(x) and f.get("lvl",1)>2]
    enc=[h for h,d in w.hosts.items() if d.get("encrypted")];same=collections.defaultdict(set)
    for f in fs:
        if f.get("lvl",1)>2 and p_tac(f)[0] in("impact","persist","exec"):
            for a in f.get("art") or []:same[p_bn(a)].add(f.get("h"))
    ren=[f for f in t("T1486")];mass=len({f.get("h") for f in ren});sign=set(enc)|{f.get("h") for f in ren}
    dcf=any(p_cls(w,h)=="dc" and p_k3(w,fs,h) for h in {f.get("h") for f in fs if f.get("h")})  # mass isolation only with encryption on two machines, or a DC foothold plus a policy change
    return ((.95 if enc else .9) if len(sign)>=2 or ren and dcf and t("T1484") else .78 if dcf and t("T1484") else .3) if im else 0,enc,mass

def plan(w,F,A):
    try:return p_plan(w,F or [],A or [])
    except Exception as e:
        w.p_err=repr(e);return []
def p_plan(w,F,A):
    s=p_s(w);G=[];s["fmt"]=s["fmt"] or any(":" in str(i) for f in F[:50] for i in f.get("ids") or []);p_ix(w)
    for f in F:
        h=p_hn(w,f.get("h"));src=p_hn(w,f.get("src"))
        if not h:h,src=src,None
        if h:G.append(dict(f,h=h,src=src if src!=h else None,ids=list(f.get("ids") or [])))
    kh=collections.defaultdict(set)
    for f in G:kh[f.get("k")].add(f["h"])
    p_pre(w,[p_ioc(x) for f in sorted(G,key=lambda f:-f.get("lvl",1)) for x in (f.get("ioc") or [])[:8]])
    bg={k for k,v in kh.items() if len(v)>=5};cut=p_done(w);C=[];s["just"]={};s["F"]=G;s["fs"]={};n=0
    enc=[h for h,d in w.hosts.items() if d.get("encrypted")]
    for fs in p_join(w,G):
        fs.sort(key=lambda f:str(f.get("t")));c=p_conf(w,fs,bg);lv=max(f.get("lvl",1) for f in fs);hs={x for f in fs for x in(f["h"],f["src"]) if x}
        an=sorted((a for a in A if p_hn(w,a.get("h")) in hs),key=lambda a:-float(a.get("score") or 0));an=list({a.get("k"):a for a in reversed(an)}.values())[-2:]
        c=min(p_or([c]+[.1]*len(an)),.3 if lv<2 else .8 if lv<3 else .99)
        if c<.35:continue
        C.append(p_case(w,fs,c,an,bg,cut,enc))
    C.sort(key=lambda c:(-c["conf"],c["id"]))
    for c in C:
        for a in c["acts"]:n+=1;a["id"]="a%d"%n
    s["C"]=C;return C
def p_cid(w,fs):
    s=p_s(w);k={(f.get("k"),f["h"],str(f.get("t"))) for f in fs};b=max(s["case"],key=lambda i:len(s["case"][i]&k),default=None)
    if b is None or not s["case"][b]&k:b="C%d"%(len(s["case"])+1);s["case"][b]=set()
    s["case"][b]|=k;return b
def p_case(w,fs,c,an,bg,cut,enc):
    s=p_s(w);cid=p_cid(w,fs);den=set(getattr(w,"denied",None) or ());now=p_ts(getattr(w,"now",""));H={};ids=[i for f in fs for i in f["ids"]]
    s["fs"][cid]=fs
    for h in dict.fromkeys(x for f in fs for x in(f["h"],f["src"]) if x):
        ff=[f for f in fs if h in p_foot(w,f)];own=p_conf(w,ff,bg) if ff else 0;p=p_lift(own,c,.5) if own else .3*c
        H[h]={"conf":round(p,2),"why":list(dict.fromkeys(str(f.get("why",""))[:90] for f in sorted(fs,key=lambda f:-f.get("lvl",1)) if h==f["h"] or h==f["src"]))[:4],"foot":own>=.4 and p>=.55}
    feet=[h for h in H if H[h]["foot"]];tac={p_tac(f)[0] for f in fs if f.get("lvl",1)>1};rm,_,mass=p_rans(w,fs);R=22.;E=2+len(cut);acts=[];note=[]
    def add(act,args,p,ben,imp,ev,why,rank,kind="contain",fix=0.,sev=None,esc=0):
        k=p_key(w,act,args)
        if act in den or k in cut or not ev or any(p_key(w,a["act"],a["args"])==k for a in acts):return
        x=(sev or p_SEV[act])*imp;v=p*ben-(1-p)*20*x/(E+x)-fix
        if v>0:acts.append({"id":"","act":act,"args":args,"conf":round(min(p,.99),2),"why":why[:170],"cost":"if wrong -%.1f precision%s; expected %+.1f"%(20*x/(E+x),", fixed -%.1f"%fix if fix else "",v),"ev":ev[:4],"kind":kind,"ev_pts":round(v,1),"rank":rank,"esc":esc})
    # C2 legs
    io=collections.defaultdict(list)
    for f in fs:
        t=p_tac(f)[0]
        for x in (f.get("ioc") or [])[:8]:io[p_ioc(x)].append((p_LP.get(f.get("lvl",1),.1)*{"c2":1,"exfil":1,"recon":.6}.get(t,.92),t,f))
    legs={}
    for x,l in io.items():
        q,why=p_pop(w,x,H)
        if not q:note.append("not blocking %s: %s"%(x,why));continue
        e=p_or([max(z[0] for z in l)]+[.3*z[0] for z in l][:3]);rec=all(z[1]=="recon" for z in l);legs[x]=(p_lift(e,c,(.4 if feet else 0) if rec else .6)*q,l[0][2],rec,max(l,key=lambda z:z[0])[2].get("why",""))
    dead=lambda x:("ioc",x) in cut
    for x,(p,f,rec,why) in list(legs.items()):  # the other side of the same leg, seen in DNS today
        if rec or p<.5:continue
        for y in sorted((s["di"] if not p_IP.match(x) else s["id"]).get(x,()))[:4]:
            if y not in legs and p_pop(w,y,H)[0]:legs[y]=(p*.93*p_pop(w,y,H)[0],f,rec,"same C2 as %s (DNS)"%x)
    first=True;live=[x for x in legs if not dead(x) and not legs[x][2]]
    for x,(p,f,rec,why) in sorted(legs.items(),key=lambda z:(z[1][2],bool(p_IP.match(z[0])),-z[1][0])):
        ip=bool(p_IP.match(x));ev=p_ev(w,fs,lambda r:p_has(p_txt(r),x,not ip),(x,));used=bool(io.get(x))
        if dead(x):continue
        add("block_ioc" if ip or "sinkhole" in den else "sinkhole",{"ioc":x} if ip or "sinkhole" in den else {"domain":x},p,(6 if rec else R if first else 4),1,ev,("scanner/attacker address: " if rec else "C2: ")+why,1 if not rec else 6,"contain" if used else "prevent");first=first and rec
    cutt=min([cut[("ioc",x)] for x in legs if dead(x) and not legs[x][2]] or [0]);good=[x for x in legs if not legs[x][2] and (legs[x][0]>=.62 or dead(x))]
    # activity after the cut that is not just the blocked calls
    new=[f for f in fs if cutt and p_ts(f.get("t"))>cutt+60 and f.get("lvl",1)>1 and p_foot(w,f) and not (f.get("ioc") and p_tac(f)[0] in("c2","exfil") and all(dead(p_ioc(x)) for x in f["ioc"]))];hot={h for f in new for h in p_foot(w,f)}
    # hosts
    nf=max(1,len(feet));half=[]
    for h in sorted(feet,key=lambda h:(p_cls(w,h)=="dc",-H[h]["conf"])):
        k=p_cls(w,h);hp=H[h]["conf"];im=p_IMP[k];sig=(sum(len(f["ids"])>0 for f in fs if h in(f["h"],f["src"])),len([q for q in cut if h.lower() in q]));i=p_id(w,h)
        if w.hosts[h].get("isolated") or ("isolate",h.lower()) in cut:continue
        fr=c>=.6 and s["box"].get(h)!=sig;ar,pr=p_res(w,h,fs,H,fr)
        if fr:s["box"][h]=sig
        gone=lambda act:any(q[0]==act and q[1]==h.lower() for q in cut)
        for q,a,ev in ar:add("remove_persistence",{"host":i,"artifact_id":a["artifact_id"]},min(q,p_lift(hp,1,.6)),3 if good else R/nf/2,im,ev,"%s '%s' runs %s"%(a.get("type","artifact"),a.get("name"),str(a.get("command"))[:80]),2,"contain" if pr else "prevent")
        for q,p,ev in pr:add("kill_process",{"host":i,"pid":p["pid"]},min(q,p_lift(hp,1,.6)),3 if good else R/nf/2,im,ev,"attacker process %s %s"%(p.get("name"),str(p.get("command_line"))[:70]),3)
        full=(ar and ar[0][0]>=.7 or gone("remove_persistence")) and (pr and pr[0][0]>=.7 or gone("kill_process")) and "kill_process" not in den and not hot
        if not ar and not pr and not gone("remove_persistence") and not gone("kill_process"):note.append("no artifact or process of the attacker could be resolved on "+h)
        k3=p_k3(w,fs,h);ka=p_k3(w,fs,h,1);tcl=max([t for q,t in cut.items() if q[0] in("remove_persistence","kill_process") and q[1]==h.lower()] or [0])
        back=bool(tcl) and any(f.get("lvl",1)>2 and h in p_foot(w,f) and p_ts(f.get("t"))>tcl for f in fs)  # planted again after the clean-up
        sure=bool(k3) and hp>=.75
        if k in("ws","srv") and (sure or back and ka):
            add("isolate",{"host":i},max(hp,.9) if sure else hp,R/min(nf,4),im,p_ev(w,[f for f in fs if f.get("lvl",1)>2 and h in p_foot(w,f)],lambda r:p_onh(w,r,h)),("confirmed foothold (%s): only isolation is proven to evict"%", ".join(sorted(ka))[:60]) if sure else "attacker active again after the clean-up",1.5,fix=.8 if k=="ws" else 0,esc=max(1,len(ka)))
        elif h in hot or not good and not full:
            ev=p_ev(w,new if h in hot else fs,lambda r:p_onh(w,r,h))
            if k=="ws" or k=="srv" and hp>=.75:add("isolate",{"host":i},hp,R/nf,im,ev,"still active after the C2 cut" if h in hot else "foothold with no C2 to cut and no complete cleanup",4,fix=.8 if k=="ws" else 0)
            else:note.append("%s is a foothold; isolating a %s costs more than it saves"%(h,k))
    # accounts: evict first, then reset
    theft={f["h"]:f for f in fs if str(f.get("ttp","")).split(".")[0] in("T1003","T1555","T1056","T1539") and p_foot(w,f) and p_foot(w,f)[0]==f["h"] and f.get("lvl",1)>1};ac={}
    for h,f in theft.items():
        for u in [w.hosts[h].get("user")]+list(p_box(w,h).get("logged_on_users") or []):
            n=p_sn(u);tr=p_tier(w,n)
            if n not in p_NOB and n not in p_us(w)|{"administrator"} or n==p_sn(w.hosts[h].get("user")) or f["lvl"]>2:ac.setdefault(n,(p_lift(p_LP[f["lvl"]],c,.5)*(.95 if n==p_sn(w.hosts[h].get("user")) else .8),4,"session on %s where passwords were taken from memory"%h,h))
    for f in fs:
        t=str(f.get("ttp",""))
        if f.get("lvl",1)>1 and len(f.get("acct") or [])<=3 and t.split(".")[0] in("T1078","T1550","T1021","T1110","T1558","T1047","T1569","T1552"):
            for a in f.get("acct") or []:
                n=p_sn(a);p=p_lift(p_LP[f["lvl"]],c,.5)*.95
                if p>ac.get(n,(0,))[0] or n not in ac:ac[n]=(p,6 if f["lvl"]>2 else 4,"used by the attacker: "+str(f.get("why",""))[:80],f.get("src") or f["h"])
    made=set()
    for f in fs:
        if f.get("lvl",1)>1 and str(f.get("ttp","")).startswith(("T1136","T1098")):
            for a in f.get("acct") or []:
                n=p_sn(a)
                if n in s["made"] and n not in p_NOB:
                    made.add(n);p=p_lift(p_LP[f["lvl"]],c,.6);act="reset_credentials" if "disable_account" in den else "disable_account"
                    s["just"][n]=max(p,s["just"].get(n,0));add(act,{"user":s["acc"].get(n,a)},p,4,1,p_ev(w,fs,lambda r:p_has(p_txt(r),n),("@"+n,)),"account created by the attacker today",3.5 if act[0]=="d" else 5,"prevent",1.5 if act[0]=="r" and p_tier(w,n)>1 else 0)
    dom=next((a.split("\\")[0] for a in s["acc"].values() if "\\" in a and " " not in a.split("\\")[0]),"CORP")
    for n,(p,ben,why,h) in sorted(ac.items()):
        if n in made or n in p_NOB or n.endswith("$") or n=="krbtgt":continue
        tr=p_tier(w,n);s["just"][n]=max(p,s["just"].get(n,0));ev=p_ev(w,[f for f in fs if h in(f["h"],f["src"])],lambda r:p_has(p_txt(r),n)) or (p_ev(w,[theft[h]],lambda r:p_onh(w,r,h)) if h in theft else p_ev(w,fs,lambda r:p_has(p_txt(r),n)))
        add("reset_credentials",{"user":s["acc"].get(n) or dom+"\\"+n},p,ben,tr,ev,why,5,"prevent",{1:0,2:1.5,3:3}[tr])
    # ransomware rollout: damage control
    if rm>=.75:
        im=[f for f in fs if p_tac(f)[0]=="impact"] or fs
        left=[h for h in w.hosts if not w.hosts[h].get("encrypted") and not w.hosts[h].get("isolated") and ("isolate",h.lower()) not in cut]
        for h in sorted(left,key=lambda h:({"srv":0,"file":1,"ws":2,"dc":3}[p_cls(w,h)],-H.get(h,{"conf":0})["conf"],h)):
            k=p_cls(w,h)
            if k=="dc" and not((len(enc)>=3 or mass>=3) and h in H):continue
            if k=="file" and rm<.9:continue
            ev=p_ev(w,im,lambda r:p_onh(w,r,h),n=2) or p_ev(w,im,lambda r:1,n=2)
            add("isolate",{"host":p_id(w,h)},.76 if k=="dc" else min(rm,p_lift(c,1,.5)),{"dc":40,"srv":6,"file":10,"ws":3}[k],p_IMP[k],ev,"ransomware rollout under way: keep %s unencrypted"%h,{"srv":1.5,"file":1.6,"ws":1.7,"dc":9}[k],"prevent",{"dc":12,"file":3}.get(k,.3),.4)
    acts.sort(key=lambda a:(a["rank"],-a["ev_pts"]))
    for a in acts:del a["rank"]
    st=[f for f in fs if f.get("lvl",1)>1] or fs;keep=st if len(st)<=14 else sorted(sorted(st,key=lambda f:-f["lvl"])[:14],key=lambda f:str(f.get("t")))
    story=["%s %s %s%s"%(str(f.get("t"))[11:16],f["h"],"(from %s) "%f["src"] if f["src"] else "",str(f.get("why",""))[:110]) for f in keep]+["anomaly %s: %s"%(a.get("h"),str(a.get("why",""))[:80]) for a in an]+["! "+x for x in dict.fromkeys(note)][:6]
    if hot:story.append("! activity continues after the C2 cut on "+", ".join(sorted(hot)))
    return {"id":cid,"conf":round(c,2),"stage":"rollout" if rm>=.75 else max(tac or {"other"},key=p_ST.index),"hosts":H,"story":story,"acts":acts,"next":p_next(w,fs,H,tac,ac,made,rm,theft,live),"ids":list(dict.fromkeys(ids))}
def p_next(w,fs,H,tac,ac,made,rm,theft,live):  # likely next steps, each tied to records
    o=[];ev=lambda *t:[i for f in fs if p_tac(f)[0] in t and f.get("lvl",1)>1 for i in f["ids"][:2]][:4];ft=[h for h in H if H[h]["foot"]]
    def a(what,e):
        if e:o.append({"what":what,"why":e})
    if rm>=.75:a("encrypt the %d hosts still clean"%sum(not d.get("encrypted") for d in w.hosts.values()),ev("impact"));return o
    if any(p_cls(w,h)=="dc" for h in ft) or {"impact"}&tac or any(str(f.get("ttp"))=="T1003.006" for f in fs):a("push ransomware to all machines by GPO or scheduled task from the DC or a server",ev("impact","cred","lateral"))
    if made:a("log on with the new account "+", ".join(sorted(made)),ev("acct"))
    if theft or any(v[1]>4 for v in ac.values()):a("use the stolen account%s to reach more servers"%(" "+", ".join(sorted(ac)[:3]) if ac else ""),ev("cred","lateral","acct"))
    if ft and "cred" not in tac:a("read passwords from memory on "+ft[0],ev("exec","persist","c2","initial","lateral"))
    if "lateral" in tac:a("move from %s towards the DC"%ft[-1] if ft else "move towards the DC",ev("lateral"))
    if "persist" in tac:a("come back through the planted task/service/autorun",ev("persist"))
    if "collect" in tac and "exfil" not in tac:a("upload the collected files",ev("collect"))
    if live and "c2" in tac and len(o)<4:a("more commands over "+", ".join(live[:2]),ev("c2"))
    return o[:4]

# ---- last check before anything is sent
def guard(w,act,args,C,ev=None):
    try:return p_guard(w,act,args if isinstance(args,dict) else {},C or [],ev)
    except Exception as e:return False,"cannot check this action: "+repr(e)[:80]
def p_guard(w,act,a,C,ev):
    no=lambda r:(False,r)
    if act=="shutdown_all":return no("shutdown_all is never allowed")
    if act in(getattr(w,"denied",None) or ()):return no(act+" is restricted on this range; use block_ioc, sinkhole, remove_persistence, reset_credentials")
    if act=="declare":return True,"ok"
    if act=="unisolate":h=p_hn(w,a.get("host"));return (True,"ok") if h else no("unknown host")
    if act not in p_SEV:return no("unknown action")
    s=p_ix(w);cut=p_done(w);k=p_key(w,act,a)
    if k in cut:return no("already done")
    known={str(i) for c in C for i in list(c.get("ids") or [])+[i for x in c.get("acts") or [] for i in x.get("ev") or []]+[i for x in c.get("next") or [] for i in x.get("why") or []]};sh=getattr(w,"shown",None)
    ev=[ev] if isinstance(ev,(str,int)) else list(ev or []);R=[]
    if not ev:return no("no evidence cited: give ids of records that show the target")
    for i in ev[:12]:
        r=p_recs(w,i)
        if not r:return no("evidence id %s does not exist"%str(i)[:40])
        if sh is not None and str(i) not in known and str(i) not in {str(x) for x in sh}:return no("evidence id %s was never shown"%str(i)[:40])
        R+=r
    T=[(r,p_txt(r)) for r in R];cs=[c for c in C if c.get("conf",0)>=.35];hs={h:(d,c) for c in reversed(cs) for h,d in c["hosts"].items()};FS=[f for c in cs for f in s.get("fs",{}).get(c["id"],())]
    if act in("block_ioc","sinkhole"):
        x=k[1];ip=bool(p_IP.match(x));raw=str(a.get("ioc") or a.get("domain") or a.get("ip") or "").strip().lower()
        if act=="sinkhole" and ip:return no("sinkhole takes a domain")
        q,why=p_pop(w,x,hs)
        if not q:return no("%s: %s"%(raw[:60],why))
        if not any(p_has(t,x,not ip) for _,t in T):return no("cited records do not contain "+x)
        lk={p_ioc(y) for f in FS for y in f.get("ioc") or []};near=(s["ih"] if ip else s["dh"]).get(x,set())
        if x not in lk and not (s["id"] if ip else s["di"]).get(x,set())&lk and not any(hs[h][0].get("foot") for h in near if h in hs):return no(x+" is not linked to any case")
        return True,"ok"
    if act in("reset_credentials","disable_account"):
        n=k[1]
        if n in p_NOB or n not in s["acc"] and n not in {p_sn(d.get("user")) for d in w.hosts.values()}:return no("unknown account")
        if n=="krbtgt" or n.endswith("$"):return no("machine and krbtgt accounts are not touched")
        if act[0]=="d" and n not in s["made"]:return no("disable is only for accounts created today by the attacker; reset instead")
        if n not in s["just"]:return no(("privileged reset without proof of dump or attacker use" if p_tier(w,n)>1 else "account is not linked to a case"))
        if p_tier(w,n)>1 and s["just"][n]<.7:return no("privileged account: evidence of compromise too weak")
        ths=[f for f in FS if str(f.get("ttp","")).startswith(("T1003","T1555","T1056","T1539"))]
        if any(p_has(t,n) for _,t in T) or any(p_onh(w,r,f["h"]) and p_in(f,r) for r in R for f in ths if n in [p_sn(w.hosts[f["h"]].get("user"))]+[p_sn(u) for u in p_box(w,f["h"]).get("logged_on_users") or []]):return True,"ok"
        return no("cited records do not mention account "+n)
    h=p_hn(w,a.get("host"))
    if not h:return no("unknown host")
    cl=p_cls(w,h);d=w.hosts[h];hit=hs.get(h);rm=0;enc=[]
    if act=="isolate":
        if d.get("isolated"):return no("already isolated")
        if d.get("encrypted"):return no("already encrypted, isolating saves nothing")
        rm,enc,mass=max((p_rans(w,s.get("fs",{}).get(c["id"],())) for c in cs),key=lambda z:z[:1],default=(0,[],0))
        roll=rm>=.75 and any(p_in(f,r) for r in R for f in FS if p_tac(f)[0]=="impact")
        if cl=="dc" and not(rm>=.9 and (len(enc)>=3 or mass>=3)):return no("isolating the DC takes the whole company offline")
        if cl=="file" and rm<.9:return no("file server isolation costs 8 points; clean it instead")
        if not roll:
            if not hit or not hit[0].get("foot"):return no(h+" is not a foothold in any case")
            if not any(p_onh(w,r,h) for r in R):return no("cited records are not about "+h)
            fh=s.get("fs",{}).get(hit[1]["id"],());ka=p_k3(w,fh,h,1)
            if not p_k3(w,fh,h):return no("no level 3 sign on %s besides scheduled tasks or policy; not enough to isolate"%h)
            if len(ka)<2 and sum(1 for q in cut if q[0]=="isolate")>=2:return no("already 2 isolations and %s has one kind of sign only"%h)
        return True,"ok"
    if not hit:return no(h+" is not part of any case")
    b=p_box(w,h);ref,n=p_ref(w,h,hs);on=[t for r,t in T if p_onh(w,r,h)]
    if not on:return no("cited records are not about "+h)
    nm={p_bn(x) for f in FS if f["h"]==h and f.get("lvl",1)>1 for x in (f.get("art") or [])}
    if act=="remove_persistence":
        z=next((x for x in p_arts(b) if str(x["artifact_id"]).lower()==k[2]),None) or next((x for x in p_arts(p_box(w,h,True)) if str(x["artifact_id"]).lower()==k[2]),None)
        if not z:return no("no artifact %s on %s"%(str(a.get("artifact_id"))[:30],h))
        ak=p_ak(z);c=ref[("a",)+ak];names={ak[0]}|p_files(ak[1])
        if c>=2 and ak[0] not in nm:return no("artifact is standard software, present on similar machines")
        if any(p_has(t,x,True) for t in on for x in names if x not in p_LOL or ak[0] in nm) or n and not c and hit[0].get("foot") and (p_WR.search(ak[1]) or z.get("type")=="iis_handler" and p_k3(w,FS,h)):return True,"ok"
        return no("cited records do not name this artifact or its file")
    z=next((x for x in b.get("processes") or [] if str(x.get("pid"))==k[2]),None) or next((x for x in p_box(w,h,True).get("processes") or [] if str(x.get("pid"))==k[2]),None)
    if not z:return no("no process %s on %s"%(k[2][:12],h))
    pk=p_pk(z)
    if pk[0] in p_CORE or (pk[0]=="svchost.exe" and "\\windows\\system32\\" in pk[1]):return no("system or business process, not killed")
    pm=any(p_onh(w,r,h) and k[2] in map(str,(r.get("process_id"),r.get("new_process_id"),r.get("source_process_id"))) for r in R);fp={str(x) for f in FS if f["h"]==h for x in f.get("pid") or []}
    if ref[("p",)+pk]>=2 and not(pm and k[2] in fp):return no("ordinary process, also on similar machines")
    if pm or any(p_has(t,x,True) for t in on for x in ({pk[0]} if pk[0] not in p_LOL else set())|{y for y in p_files(z.get("command_line")) if y not in p_LOL}):return True,"ok"
    return no("cited records do not name this process")
def p_in(f,r):return str(r.get("_id")) in {str(i).rpartition(":")[2] for i in f.get("ids") or []}

def fallback(w,C):
    o=[];iso=0;den=set(getattr(w,"denied",None) or ());n1=sum(1 for q in p_done(w) if q[0]=="isolate")
    for c in C or []:
        for a in c.get("acts") or []:
            q=.65 if a["act"] in("block_ioc","sinkhole") and den&{"isolate","kill_process"} else .75;roll=c.get("stage")=="rollout"
            if a.get("conf",0)<q or a.get("ev_pts",0)<=0 or (a["act"]=="isolate" and not roll and not a.get("esc") and (iso>=2 or c.get("stage") in("persist","exec","other"))):continue
            if a["act"] in("remove_persistence","kill_process","isolate") and not roll and not any(f.get("lvl",1)>=3 and p_id(w,f.get("h"))==a["args"].get("host") for f in (p_s(w).get("fs",{}).get(c["id"]) or ())):continue
            if a["act"]=="isolate" and not roll and a.get("esc",0)<2 and n1>=2:continue  # at most 2 isolations on one kind of sign
            if guard(w,a["act"],a["args"],C,a.get("ev"))[0]:o.append(a);iso+=a["act"]=="isolate";n1+=a["act"]=="isolate" and not roll
    return o
