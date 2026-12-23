# ---- p5: how much is one record worth? regexes name the attack step, the network's own past gives rarity, other steps on the same machine add up
# text per record is "parent>image|path|command", "image>target" and so on, lower case, cut at 600 characters: every pattern is linear on it
h_SH=r"(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|wmic|certutil|bitsadmin|odbcconf|regasm|regsvcs|msiexec|forfiles)\.exe"
h_WR=r"\\(?:users|programdata|perflogs|temp|public)\\"
h_P=[(n,s,p,set(e),re.compile(x)) for n,s,p,e,x in (
("office_or_browser_shell","entry",3,(1,4688),r"^(?:winword|excel|powerpnt|outlook|onenote|acrord32|chrome|msedge|firefox)\.exe>"+h_SH),
("web_or_sql_shell","entry",5,(1,4688),r"^(?:w3wp|sqlservr|httpd|nginx|php-cgi|tomcat\d*|java)\.exe>"+h_SH),
("attachment","entry",2,(1,4688),r"^(?:explorer|outlook)\.exe>[^|]*\|.{0,400}\\(?:downloads|inetcache|content\.outlook|temp)\\[^\\|]{1,120}\.(?:docm|xlsm|pptm|iso|img|lnk|hta|js|jse|vbs|wsf|one|chm)\b"),
("hidden_script","run",4,(1,4688),r"\|.{0,400}\s-e(?:c|nc|ncodedcommand)?\s+[a-z0-9+/=]{40}"),
("download_and_run","run",5,(1,4688),r"\|.{0,400}(?:downloadstring|downloadfile|frombase64string|invoke-webrequest|\biwr\b|start-bitstransfer|urlcache|/i:http|mshta(?:\.exe)?\"?\s+(?:https?|javascript|vbscript):)"),
("system_tool_loads_user_file","run",3,(1,4688),r">(?:rundll32|regsvr32|mshta|msbuild|installutil|odbcconf|regasm|regsvcs|wscript|cscript)\.exe\|.{0,300}"+h_WR),
("program_in_user_folder","run",1,(1,4688),r"^[^|]*\|\"?[a-z]:"+h_WR+r"[^|\"]{1,200}\.exe"),
("lsass_read","passwords",2,(10,),r">lsass\.exe\b"),
("password_store","passwords",5,(1,4688,11),r"^(?!werfault\.exe>).{0,400}(?:minidump|comsvcs|procdump|sekurlsa|mimikatz|ntdsutil|ntds\.dit|lsass[^|]{0,40}\.dmp|\breg(?:\.exe)?\"?\s+save\b.{0,80}\\(?:sam|security|system)\b|vssadmin.{0,40}create\s+shadow|cmdkey\s+/list|vaultcmd)"),
("weak_ticket","passwords",3,(4769,),r"\|0x1[78]$"),
("directory_copy","passwords",5,(4662,),r"replication-get-changes"),
("recon_command","look_around",2,(1,4688),r"\|.{0,120}\b(?:whoami|nltest|quser|qwinsta|systeminfo|tasklist|netstat|arp(?:\.exe)?\"?\s+-a|ipconfig\s*/all|dsquery|adfind|net1?(?:\.exe)?\"?\s+(?:view|group|user|localgroup|accounts|share|session)|get-(?:ad\w+|netuser|domain\w*)|route\s+print|klist)\b"),
("recon_from_odd_parent","look_around",3,(1,4688),r"^(?!(?:explorer|cmd|powershell|pwsh|services|svchost|taskeng|taskhostw)\.exe>)[^>|]*>(?:whoami|nltest|quser|qwinsta|systeminfo|tasklist|netstat|arp|ipconfig|dsquery|adfind|net1?|route|klist|sc|reg|nslookup|ping)\.exe\|"),
("group_lookup","look_around",.5,(4799,),r""),
("ldap_ticket","look_around",.5,(4769,),r">ldap/"),
("failed_logon","move",1,(4625,),r""),
("remote_run","move",5,(1,4688),r"^(?:wmiprvse|wsmprovhost|psexesvc)\.exe>(?:"+h_SH.replace("|msiexec","")+r"|[^|]*\|[a-z]:"+h_WR+r")|^services\.exe>(?:cmd|powershell|rundll32|mshta)\.exe|\|.{0,200}(?:/node:|psexec|\\\\[\w.-]+\\(?:admin|c)\$|invoke-(?:command|wmimethod|cimmethod).{0,80}-comp|schtasks.{0,80}\s/s\s|\bsc(?:\.exe)?\"?\s+\\\\|mstsc.{0,20}/v|winrs\s)"),
("admin_logon_from_machine","move",1.5,(4624,),r"(?:adm|svc_|root)[^|>]*>[^|]*\|(?:3|10)\|\d"),
("ntlm_logon","move",3,(4776,),r""),
("psexec_service","move",1.5,(7045,),r"psexe"),
("inside_smb_from_program","move",3,(3,),r"^(?!system>|svchost\.exe>|lsass\.exe>)[^>|]*>own:(?:445|135|3389|5985|5986)$"),
("autostart_command","stay",4,(1,4688),r"\|.{0,300}(?:currentversion\\+run|schtasks.{0,60}/create|\bsc(?:\.exe)?\"?\s.{0,60}\bcreate\b|new-service|register-scheduledtask|\\startup\\|__eventfilter)"),
("autostart_registry","stay",3,(12,13,14),r"\\(?:run|runonce|runservices|winlogon|image file execution options|appinit_dlls|services)\\"),
("job_runs_user_file","stay",3,(4698,7045),r"\|.{0,200}(?:"+h_WR+r"|"+h_SH+r"|%comspec%)"),
("new_job","stay",1,(4698,7045),r""),
("system_tool_calls_out","call_home",4,(3,22),r"^(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|certutil|odbcconf|regasm|regsvcs|w3wp|sqlservr|notepad|calc|explorer|winword|excel)\.exe>(?:out|[^:]+\.)"),
("user_program_calls_out","call_home",2,(3,22),r"\|[a-z]:"+h_WR),
("server_calls_out","call_home",2,("conn",3,None),r"^server .*>out:"),
("long_dns_name","call_home",4,(22,256,"dns"),r">[a-z0-9_-]{28,63}\."),
("new_account_or_admin","take_over",3,(4720,4728,4732,4756,4724,5136,5137),r""),
("account_command","take_over",4,(1,4688),r"\|.{0,120}\bnet1?(?:\.exe)?\"?\s+(?:user|localgroup|group)\b.{0,120}/add"),
("blind_the_defence","destroy",5,(1,4688),r"\|.{0,300}(?:mppreference.{0,80}(?:disable|exclusion)|\bstop\b.{0,20}(?:windefend|sense)|advfirewall.{0,40}off|wevtutil.{0,20}\bcl\b|clear-eventlog)"),
("before_encryption","destroy",6,(1,4688),r"\|.{0,300}(?:vssadmin.{0,40}(?:delete|resize)|shadowcopy.{0,20}delete|wbadmin.{0,20}delete|bcdedit.{0,80}(?:recoveryenabled|bootstatus))"),
("log_cleared","destroy",5,(1102,),r""),("virus_alert","run",5,(1116,1117),r""))]
h_COMMON=set("office_or_browser_shell system_tool_loads_user_file lsass_read group_lookup ldap_ticket failed_logon admin_logon_from_machine psexec_service ntlm_logon inside_smb_from_program new_job".split())  # these also fire on normal days: rarity decides
h_STEPS=list(dict.fromkeys(p[1] for p in h_P))
def h_txt(w,r):
    g=r.get;e=g("event_id",g("log"));b=w_bn
    dst=lambda ip,p:"%s:%s"%("own" if ip in w.ip else "out" if w_out(ip,w) else "?",p)
    if e==1:t="%s>%s|%s|%s"%(b(g("parent_image")),b(g("image")),g("image"),g("command_line"))
    elif e==4688:t="%s>%s|%s|%s"%(b(g("parent_process_name")),b(g("new_process_name")),g("new_process_name"),g("command_line"))
    elif e==3:
        d=dst(g("destination_ip"),g("destination_port"));t="%s>%s"%(b(g("image")),d)+("|%s"%g("image") if d[:3]=="out" else "")
    elif e==22:t="%s>%s|%s"%(b(g("image")),g("query_name"),g("image"))
    elif e==10:t="%s>%s|%s"%(b(g("source_image")),b(g("target_image")),g("granted_access"))
    elif e==11:t="%s>%s"%(b(g("image")),g("target_filename"))
    elif e in(12,13,14):t="%s>%s|%s"%(b(g("image")),g("target_object"),g("details"))
    elif e in(4624,4625):t="%s>%s|%s|%s"%(g("target_user"),g("host"),g("logon_type"),g("ip_address"))
    elif e==4769:t="%s>%s|%s"%(g("target_user"),g("service_name"),g("ticket_encryption"))
    elif e in(4698,7045):t="%s|%s"%(g("task_name") or g("service_name"),g("command") or g("image_path"))
    elif e in(256,"dns"):t="%s>%s"%(g("client_ip") or g("id.orig_h"),g("query_name") or g("query"))
    elif e in("conn",None) and (g("id.resp_h") or g("dst_ip")):
        m=w.ip.get(g("id.orig_h") or g("src_ip"));t="%s %s>%s"%("server" if m and w.hosts[m].get("role")!="workstation" else "pc",m,dst(g("id.resp_h") or g("dst_ip"),g("id.resp_p") or g("dst_port")))
    elif e==4662:t=str(g("access"))
    else:t=""
    return t[:600].lower()
def h_new(w,r):  # what to look up in this network's past: (source, text, event, host), bonus when never seen
    g=r.get;e=g("event_id",g("log"));b=lambda x:re.split(r"[\\/]",str(x or "").strip('" '))[-1]
    if e==1:
        o=[(("sysmon",b(g("image")),1,None),1 if re.match(r"(?i)\"?c:\\windows\\(system32|syswow64)\\",str(g("image"))) else 3)];c=str(g("command_line") or "")
        for f in re.findall(r"(?i)[^\\/\s\"'=,;()]+\.(?:exe|dll|ps1|vbs|js|hta|bat|cmd|msi|sct|xsl|docm|xlsm|csproj)\b",c)[:4]:
            if f.lower()!=b(g("image")).lower():o.append((("sysmon",f,1,None),2))
        if D_LOL_(b(g("image"))):o+=[(("sysmon",x,1,None),1.5) for x in re.findall(r"(?<!\S)[-/][A-Za-z]{3,}|\b[A-Z][a-z]+-[A-Z]\w+",c)[:4]]
        return o
    if e in(3,"conn",None) or (e is None):
        d=g("destination_ip") or g("id.resp_h") or g("dst_ip")
        return [(("firewall",d,None,None),2.5)] if w_out(d,w) else []
    if e in(22,256,"dns","http"):
        q=g("query_name") or g("query") or g("host_header");return [(("dnsserver",w_zone(q),256,None),2.5)] if q and re.search(r"[a-z]",str(q),re.I) else []
    if e==11:return [(("sysmon",b(g("target_filename")),11,None),2)] if re.search(r"(?i)\.(exe|dll|ps1|vbs|js|hta|bat|aspx?|ashx|php|jsp|dmp|sys)$",str(g("target_filename"))) else []
    if e==10:return [(("sysmon",b(g("source_image")),10,None),4),(("sysmon",g("granted_access"),10,None),2)]
    if e in(12,13,14):return [(("sysmon",b(g("details")) or b(g("target_object")),None,None),3)]
    if e==4624 and re.search(r"(?i)adm|svc_",str(g("target_user"))) and str(g("logon_type")) in("3","10"):return [(("eventlog",b(g("target_user")),4624,g("host")),3)]+([(("eventlog",g("ip_address"),4624,g("host")),2.5)] if g("ip_address") in w.ip else [])
    if e==4698:return [(("eventlog",b(g("command")),4698,None),3)]
    if e==7045:return [(("eventlog",g("service_name"),7045,None),2),(("eventlog",b(g("image_path")),7045,None),3)]
    if e in(4720,4728,4732,4756,4724,5136,5137,1102,4662,4625,4776):return [(("eventlog","",e,None),3)]
    return []
def h_apps(w):
    """{machine: names and addresses} of programs that look like one ordinary per-user install: own folder in Programs, own domain with the same name,
    started by the user or its own setup, and doing nothing else. An attacker can copy the look, so the discount ends when the program does anything more: starts programs, talks to inside machines, opens other processes, or was started by a script"""
    o=collections.defaultdict(set);nm=collections.defaultdict(set);g=w.rec.get
    for r in g(("sysmon",22),()):
        m=re.search(r"(?i)\\appdata\\local\\programs\\([^\\]{4,40})\\([^\\]+)\.exe$",str(r.get("image")))
        if m and m[1].lower()==m[2].lower() and w_zone(r.get("query_name")).split(".")[0]==re.sub(r"\W","",m[1].lower()):
            nm[r.get("host")].add(m[1].lower());o[r.get("host")]|={m[1].lower(),re.sub(r"\W","",m[1].lower())}|set(re.findall(r"\d+(?:\.\d+){3}",str(r.get("query_results"))))
    if not o:return o
    out=set();born=set()
    for r in g(("sysmon",1),()):
        h=r.get("host")
        if h not in o:continue
        i,p=w_bn(r.get("image")),w_bn(r.get("parent_image"));own={n+".exe" for n in nm[h]};setup=[n for n in nm[h] if p.startswith(n) and re.search(r"setup|install|update",p)]
        if i in own:
            if p=="explorer.exe" or setup or p==i:born.add(h)
            else:out.add(h)                                   # a script, Office or a remote tool started it
        elif p in own:out.add(h)                              # it starts other programs
    for e,f in ((10,"source_image"),(3,"image"),(8,"source_image")):
        for r in g(("sysmon",e),()):
            h=r.get("host")
            if h in o and w_bn(r.get(f)) in {n+".exe" for n in nm[h]} and (e!=3 or r.get("destination_ip") in w.ip):out.add(h)
    return {h:v for h,v in o.items() if h in born and h not in out}
def h_own(r,names):t=" ".join(str(v) for v in r.values()).lower();return any(n in t for n in names)
H_SOFT={"run_key","runkey","beacon","new_image","file_drop","proc_net","renamed","hash_new","cmd_file","task_odd","svc_odd"}
def h_calm(w,F):
    """a finding whose every record belongs to such an install is a weak lead; any other finding on the machine keeps its level"""
    try:
        ap=h_apps(w);soft=H_SOFT
        for f in F:
            if f["lvl"]>1 and f["h"] in ap and f["k"] in soft and all(h_own(w.byid(i) or {},ap[f["h"]]) for i in f["ids"]):f["lvl"]=1;f["why"]+=" (ordinary app install)"
    except Exception as e:w.say("[calm] %r"%(e,))
    return F
def D_LOL_(x):return x.lower() in D_LOL
def h_hits(w,r):
    e=r.get("event_id",r.get("log"));t=h_txt(w,r);return [(n,s,p) for n,s,p,ev,x in h_P if e in ev and x.search(t)]
def weigh(w,cap=40):
    """{record id: (weight, [reasons], step, machine)}; only new records are read, at most cap new look-ups in the past per call"""
    s=getattr(w,"h_st",None)
    if s is None or s["day"]!=w.day or s["at"]>len(w.idx):s=w.h_st={"day":w.day,"at":0,"r":{},"sp":collections.defaultdict(set),"wait":[],"steps":{},"bad":collections.Counter()}
    L=list(w.idx.items());new=L[s["at"]:];s["at"]=len(L)
    for i,r in new:
        q=h_hits(w,r);nq=[(k,b) for k,b in h_new(w,r) if k[1] or k[2]];h=w_who(w,r)
        if not q and not nq:continue
        for k,_ in nq:s["sp"][k].add(h)
        s["r"][i]=[q,nq,h];s["wait"].append(i)
    want=collections.OrderedDict();lim=max(4,len(w.hosts)/3.)
    for i in s["wait"]:
        q,nq,h=s["r"][i]
        for k,_ in nq:
            kk=(k[0],str(k[1]).lower(),k[2],k[3])
            if kk not in w._b and len(s["sp"][k])<lim:want[k]=max(want.get(k,0),sum(p for _,_,p in q))
    ks=sorted(want,key=lambda k:-want[k])[:cap]
    if ks and w.nd:
        for k,v in zip(ks,w.basem(ks)):
            if v==W_UNKNOWN:
                s["bad"][k]+=1
                if s["bad"][k]>2:w._b[(k[0],str(k[1]).lower(),k[2],k[3])]=W_UNKNOWN
    out={}
    for i,(q,nq,h) in s["r"].items():
        p=max([x[2] for x in q] or [0]);p+=.25*(sum(x[2] for x in q)-p);sure=any(x[0] not in h_COMMON for x in q);nv=0;y=[x[0] for x in q]
        for k,b in nq:
            v=w._b.get((k[0],str(k[1]).lower(),k[2],k[3]))
            if v==0 and len(s["sp"][k])<lim:nv=max(nv,b);y.append("never before: %s"%(str(k[1])[:50] or k[2]))
            elif v and v!=W_UNKNOWN and q and not sure and k is nq[0][0]:p*=1/(1+math.log10(1+v))
        if p or nv:out[i]=[p*(1.6 if nv else 1 if sure else .5)+nv,y,q and max(q,key=lambda x:x[2])[1] or "call_home" if nq and nq[0][0][0] in("firewall","dnsserver") else q and max(q,key=lambda x:x[2])[1] or "other",h]
    s["wait"]=[i for i in s["wait"] if any((k[0],str(k[1]).lower(),k[2],k[3]) not in w._b and len(s["sp"][k])<lim for k,_ in s["r"][i][1])]
    st=collections.defaultdict(dict)
    ap=h_apps(w)
    for i,x in out.items():
        if x[3] in ap and x[2] in("stay","call_home","run","other","look_around") and h_own(w.idx[i],ap[x[3]]):x[0]*=.3;x[1].append("ordinary app install")
    for i,(v,y,t,h) in out.items():
        if v>=3 and t!="other":st[h][t]=max(st[h].get(t,0),v)
    s["steps"]=st
    for i,x in out.items():
        o=sum(1 for t in st.get(x[3],{}) if t!=x[2]);x[0]=round(x[0]*(1+.25*min(o,4)),2)
    return out
def h_top(w,k=14,host=None,step=None,spare=0,cap=40):
    """heaviest records, one per kind of event; every further row of the same machine and step counts less, so one loud step cannot fill the list"""
    X=weigh(w,cap);seen=set();n=collections.Counter();o=[];B=collections.defaultdict(list);U=[]
    for i,(v,y,s,m) in sorted(X.items(),key=lambda x:-x[1][0]):
        if host and m!=host or step and s!=step and not any(z[1]==step for z in w.h_st["r"][i][0]):continue
        r=w.idx[i];q=(m,r.get("event_id",r.get("log")),re.sub(r"\d+","#",h_txt(w,r))[:90] or str(r.get("id.resp_h") or r.get("dst_ip")))
        if q not in seen:
            seen.add(q);B[m,s].append((v,i))
            if not w.h_st["r"][i][0] and v>=1 and "ordinary app install" not in y:U.append((min(len(w.h_st["sp"][z]) for z,_ in w.h_st["r"][i][1]),-v,i,m))
    while B and len(o)<k-spare:
        g=max(B,key=lambda g:B[g][0][0]*.6**n[g]*.85**n[g[1]]);o.append(B[g].pop(0)[1]);n[g]+=1;n[g[1]]+=1
        if not B[g]:del B[g]
    ms=set()                                                  # kept places: new here but known to no pattern, fewest machines first, one per machine
    for _,_,i,m in sorted(U):
        if len(o)<k and i not in o and m not in ms:ms.add(m);o.append(i)
    return o,X
def w_t_hunt(w,a):
    t=a.get("step") or None;n=min(25,int(a.get("limit") or 14));k=0 if t else 2;o,X=h_top(w,n+k,w_host(w,a.get("host")),t,k)
    L=[(not w.h_st["r"][i][0] and j>=n,"%.1f %s [%s] %s"%(X[i][0],X[i][2],"; ".join(X[i][1][:3]),w_row(w,w.idx[i],190))) for j,i in enumerate(o)]
    return {"note":"heaviest first, leads not proof","rows":[x for u,x in L if not u],"new_here_but_no_known_pattern":[x for u,x in L if u],
            "machines":{m:{k:round(v,1) for k,v in d.items()} for m,d in sorted(w.h_st["steps"].items(),key=lambda x:-sum(x[1].values()))[:6]}}
def h_first(w,R,n):  # the n heaviest records of a search result, in time order; the newest fill up
    X=weigh(w);k=sorted(range(len(R)),key=lambda j:(-(X.get(str(R[j]["_id"]),(0,))[0]),-j))[:n]
    return [R[j] for j in sorted(k)]
def h_lines(w,hosts,n=6):
    o,X=h_top(w,n,cap=6 if hasattr(w,"h_st") else 0)            # runs before every model call: few look-ups, none before the first one, so a slow range does not delay it
    return [(i,"HEAVY %.0f %s [%s]"%(X[i][0],X[i][2],"; ".join(X[i][1][:2]))) for i in o if X[i][0]>=5]
W_TOOLS.append((w_t_hunt,"hunt","Best first tool: today's most suspicious records, sorted by weight (attack pattern x never seen on normal days x other attack steps on the same machine). Give step to look for one attack step.",dict(W_H,step={"type":"string","enum":h_STEPS},limit=w_p("1-25","integer")),[]))
READ_TOOLS.append(W_TOOLS[-1][1:])
