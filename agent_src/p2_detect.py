D_OFF=set("winword.exe excel.exe outlook.exe powerpnt.exe onenote.exe msaccess.exe".split())
D_LOL=set("cmd.exe powershell.exe pwsh.exe wscript.exe cscript.exe mshta.exe rundll32.exe regsvr32.exe certutil.exe bitsadmin.exe msbuild.exe installutil.exe odbcconf.exe regasm.exe wmic.exe forfiles.exe curl.exe msiexec.exe".split())
D_SRV=set("w3wp.exe sqlservr.exe httpd.exe nginx.exe tomcat9.exe php-cgi.exe java.exe".split())
D_SYS=D_LOL-{"regasm.exe","msbuild.exe","installutil.exe","pwsh.exe"}|set("svchost.exe lsass.exe services.exe msdtc.exe taskhostw.exe vssadmin.exe spoolsv.exe dllhost.exe".split())
D_NET=set("chrome.exe msedge.exe firefox.exe teams.exe slack.exe zoom.exe spotify.exe onedrive.exe outlook.exe code.exe msmpeng.exe microsoftedgeupdate.exe googleupdate.exe svchost.exe".split())
D_AV=set("msmpeng.exe werfaultsecure.exe mrt.exe svchost.exe wmiprvse.exe csrss.exe wininit.exe".split())
D_WR=re.compile(r"(?i)\\(users|programdata|temp|perflogs)\\")
D_FA=re.compile(r"(?i)[^\\/\s\"'=,;()]+\.(?:exe|dll|ps1|vbs|js|hta|bat|cmd|msi|sct|xsl|csproj)\b")
D_ADM=re.compile(r"(?i)admin|svc_")
D_CMD=[(re.compile(a,re.I),l,k,t) for a,l,k,t in [
(r"(vssadmin|wmic|wbadmin).*(delete|resize)|bcdedit.*(recoveryenabled|bootstatus)",3,"backup_del","T1490"),
(r"minidump|comsvcs|procdump|mimikatz|sekurlsa|ntdsutil|ntds\.dit|vssadmin.*create|reg(\.exe)?\s+save.*(sam|security|system)",3,"cred_dump","T1003"),
(r"wevtutil.*\bcl\b|clear-eventlog",3,"log_clear","T1070.001"),
(r"mppreference.*(disable|exclusion)|(sc|net)(\.exe)?\s+stop\s+windefend|advfirewall.*off",3,"av_off","T1562.001"),
(r"certutil.*(urlcache|decode)|bitsadmin.*(transfer|addfile)|mshta.*(https?:|javascript:)|regsvr32.*(scrobj|/i:http)|msiexec.*https?:",3,"dl_tool","T1105"),
(r"(iex|invoke-expression|downloadstring).*(http|frombase64)|(http|frombase64).*(iex\b|invoke-expression)",3,"ps_cradle","T1059.001"),
(r"wmic.*/node:|invoke-(wmi|cim)method.*computername",3,"wmi_remote","T1047"),
(r"currentversion\\+run",3,"run_key","T1547.001"),
(r"\bnet1?(\.exe)?\s+(user|localgroup|group)\b.*/add",3,"new_acct","T1136"),
(r"schtasks.*/create|\bsc(\.exe)?\s.*create",2,"task_new","T1053.005"),
(r"curl.*(--data|-F |-T )|invoke-webrequest.*post",2,"exfil_cmd","T1567"),
(r"\s-e(nc\w*)?\s+[a-z0-9+/=]{40,}",2,"ps_enc","T1027")]]
def d_bn(p): return str(p or "").replace("/","\\").strip('" ').rsplit("\\",1)[-1].lower()
def d_rb(p): return str(p or "").strip('" ').rsplit("\\",1)[-1]
def d_ts(r):
    s=r.get("timestamp") or ""
    try: return (int(s[5:7])*31+int(s[8:10]))*86400+int(s[11:13])*3600+int(s[14:16])*60+int(s[17:19])
    except Exception: return 0
def d_real(u):
    n=str(u or "").rsplit("\\",1)[-1].lower()
    return bool(n) and not n.endswith("$") and n not in ("system","localsystem","-","local service","network service") and "apppool" not in str(u).lower()
def d_n(v):
    try: return float(v)
    except Exception: return 0.0
def d_win(rows,sec,what,least):
    rows=sorted(rows,key=d_ts); j=0; m={}
    for i,r in enumerate(rows):
        m[what(r)]=m.get(what(r),0)+1
        while d_ts(rows[j])<d_ts(r)-sec:
            k=what(rows[j]); m[k]-=1; j+=1
            if not m[k]: del m[k]
        if len(m)>=least: return rows[j:i+1]
    return []
def d_new(w,s,t,e=None,h=None):
    try: return bool(t or e) and bool(getattr(w,"nd",1)) and int(w.base(s,t,e,h))==0
    except Exception: return False
def d_f(F,k,lvl,h,rs,why,ttp,sub="",ioc=(),acct=(),exe=(),pid=(),art=(),src=None):
    rs=[r for r in rs if r]
    if not h or not rs: return
    f=F.setdefault((k,h,str(sub)),{"k":k,"lvl":0,"h":h,"t":rs[0].get("timestamp",""),"ttp":ttp,"why":"","ioc":[],"acct":[],"exe":[],"pid":[],"art":[],"src":src,"ids":[]})
    if lvl>f["lvl"]: f["lvl"]=lvl; f["why"]=str(why)[:300]
    f["t"]=min(f["t"],min(r.get("timestamp","") for r in rs))
    n=len(f["ids"])
    for r in rs[:max(0,30-n)]:
        if r.get("_id") not in f["ids"]: f["ids"].append(r.get("_id"))
    tx=json.dumps(rs[:max(0,30-n)],ensure_ascii=False).lower()
    for a,v in (("ioc",ioc),("acct",[u for u in acct if d_real(u)]),("exe",exe),("pid",pid),("art",art)):
        for i in v:
            if i not in (None,"") and i not in f[a] and len(f[a])<12 and str(i).lower().replace("\\","\\\\") in tx: f[a].append(i)
def d_procs(w,g,F):
    seen=set()
    for r in g("sysmon",1)+[dict(z,image=z.get("new_process_name"),parent_image=z.get("parent_process_name"),user=z.get("subject_user"),process_id=z.get("new_process_id")) for z in g("eventlog",4688)]:
        im=r.get("image") or ""; b=d_bn(im); pb=d_bn(r.get("parent_image")); c=r.get("command_line") or ""; h=r.get("host"); key=(h,pb,im,c)
        if key in seen: continue
        seen.add(key); e=dict(acct=[r.get("user")],exe=[im],pid=[r.get("process_id")]); why="%s > %s: %s"%(pb,b,c[:160])
        def go(k,l,t,**x): d_f(F,k,l,h,[r],why,t,im.lower()+c[:80],**dict(e,**x))
        nim=d_new(w,"sysmon",d_rb(im),1)
        if b=="werfault.exe" and re.search(r"(?i)\s-p\s+\d+",c) and (pb in D_LOL|D_SRV|D_OFF or d_new(w,"sysmon","werfault.exe",1)): d_f(F,"cred_dump",3,h,[r],"%s makes WerFault dump a process, never on normal days: %s"%(pb,c[:120]),"T1003.001","werfault",acct=[r.get("user")],exe=[r.get("parent_image")],pid=[r.get("parent_process_id")])
        pi=r.get("parent_image") or ""
        if b in D_LOL and D_WR.search(pi) and pb not in D_SYS|D_NET and d_new(w,"sysmon",d_rb(pi)): go("odd_parent",3,"T1059",exe=[pi],pid=[r.get("parent_process_id")])
        if b in D_SYS and "\\" in im and not re.match(r"(?i)c:\\windows\\(system32|syswow64)\\",im): go("wrong_folder",3,"T1036.005")
        if nim and D_WR.search(im) and b not in D_SYS: go("new_image",3 if pb in D_LOL|D_OFF|D_SRV|{"services.exe","wmiprvse.exe"} else 2,"T1204")
        hs=r.get("hashes"); hs=hs.get("SHA256") if isinstance(hs,dict) else None
        if hs and nim and not d_new(w,"sysmon",hs,1): go("renamed",3,"T1036.003")
        elif hs and not nim and (D_WR.search(im) or b in D_SYS) and d_new(w,"sysmon",hs,1): go("hash_new",2,"T1036")
        if b in D_LOL or nim:
            for rx,l,k,t in D_CMD:
                if rx.search(c): go(k,l,t,ioc=re.findall(r"https?://([^/\s\"':)]+)",c),art=D_FA.findall(c)[:3])
        nf=[f for f in D_FA.findall(c) if f.lower()!=b and d_new(w,"sysmon",f,1)][:3] if b in D_LOL else []
        if pb in D_SRV and (b in D_LOL or nim): go("server_shell",3,"T1190",art=nf)
        elif pb=="psexesvc.exe": go("psexec_child",2 if d_bn(r.get("image") or r.get("new_process_name"))=="msiexec.exe" and re.search(r"(?i)/i\s+\"?\\\\[\w.-]+\\\S+\.msi",str(r.get("command_line"))) else 3,"T1569.002",art=nf)
        elif pb in ("wmiprvse.exe","wsmprovhost.exe") and (b in D_LOL or nim): go("wmi_child",3,"T1047",art=nf)
        elif b=="wsmprovhost.exe" and nim: go("winrm",2,"T1021.006")
        elif pb=="services.exe" and b in D_LOL-{"msiexec.exe"}: go("svc_child",3,"T1569.002",art=nf)
        elif pb in D_OFF and b in D_LOL:
            nt=nf or [o for o in re.findall(r"(?<!\S)-[A-Za-z]{4,}|\b[A-Z][a-z]+-[A-Z]\w+",c)[:6] if d_new(w,"sysmon",o,1)]
            if nt: go("office_child",3 if nf else 2,"T1204.002",art=nf)
        elif b in D_LOL and nf and D_WR.search(c): go("cmd_file",2,"T1218",art=nf)
def d_files(w,g,F,role):
    ex={}
    for r in g("sysmon",11):
        fn=r.get("target_filename") or ""; n=d_bn(fn); b=d_bn(r.get("image")); h=r.get("host"); x=n.rsplit(".",1)[-1]; e=dict(exe=[r.get("image")],pid=[r.get("process_id")],acct=[r.get("user")],art=[fn])
        if x in ("tmp","docx","xlsx"): continue
        if re.search(r"\.(aspx?|ashx|php|jspx?)$",n) and role.get(h)!="workstation": d_f(F,"web_file",3,h,[r],b+" writes web script "+fn,"T1505.003",fn,**e)
        elif x=="dmp" and b=="werfault.exe":
            if d_new(w,"sysmon",d_rb(fn),11) or d_new(w,"sysmon",fn,11): d_f(F,"cred_dump",3,h,[r],"WerFault writes a memory dump where it never did: "+fn,"T1003.001","werfault",exe=[r.get("image")],pid=[r.get("process_id")],art=[fn])
        elif x=="dmp": d_f(F,"cred_dump",3 if "lsass" in n else 2,h,[r],b+" writes memory dump "+fn,"T1003.001",fn,**e)
        elif D_FA.fullmatch(n) and d_new(w,"sysmon",d_rb(fn),11): d_f(F,"file_drop",2 if b in D_LOL|D_OFF|D_SRV else 1,h,[r],b+" writes program "+fn,"T1105",fn,**e)
        ex.setdefault((h,x),[]).append(r)
    for (h,x),l in ex.items():
        l=d_win(l,300,lambda r:r.get("target_filename"),8)
        if l and d_new(w,"sysmon","."+x,11): d_f(F,"mass_files",3,h,l,"many files with new ending ."+x,"T1486",x,exe=[l[0].get("image")],pid=[l[0].get("process_id")])
def d_pers(w,g,F):
    sp={}
    for e,nk,ck,tt in ((4698,"task_name","command","T1053.005"),(7045,"service_name","image_path","T1543.003")):
        for r in g("eventlog",e):
            c=r.get(ck) or ""; n=r.get(nk) or ""; m=re.match(r'"?(.+?\.exe)',c,re.I); p=m.group(1) if m else c; b=d_bn(p); h=r.get("host"); u=r.get("subject_user")
            ar=c[len(m.group(0)):] if m else ""; ln=n.rstrip("\\").rsplit("\\",1)[-1]; sus=bool(D_WR.search(p) or b in D_LOL or "%comspec%" in c.lower() or any(D_WR.search(x) for x in re.findall(r"(?i)[^\s\"']+\.(?:ps1|vbs|js|hta|bat|cmd|dll|exe|sct)\b",ar)))
            np=d_new(w,"eventlog",d_rb(p),e); nn=bool(ln) and d_new(w,"eventlog",ln,e); nu=d_real(u) and d_new(w,"eventlog",str(u).rsplit("\\",1)[-1],e)
            if not (np or nn or nu) or not (sus or np or nu or (nn and e==7045)): continue
            bad=sus and (np or nn); hot=nu and bool(D_ADM.search(str(u))) and (np or nn or d_new(w,"eventlog",p,e))
            lv=3 if bad or hot else 2 if nu or d_real(u) or not re.match(r'(?i)"?c:\\program files',c) else 1
            d_f(F,"task_odd" if e==4698 else "svc_odd",lv,h,[r],"%s runs %s, made by %s%s"%(n,c[:150],u,", who never made one on normal days" if nu else ""),tt,n,acct=[u],exe=[p],art=[n])
            if bad or hot: sp.setdefault((e,c,nk),[]).append(r)
    for (e,c,nk),l in sp.items():
        if len({r.get("host") for r in l})>2:
            for r in l: d_f(F,"task_spread",3,r.get("host"),[r]+l[:5],"same new job on many machines: "+c[:120],"T1484.001",c,art=[r.get(nk)])
def d_lsass(w,g,F):
    for r in g("sysmon",10):
        im=r.get("source_image"); b=d_bn(im)
        if d_bn(r.get("target_image"))!="lsass.exe" or b in D_AV or b=="werfault.exe": continue
        d_f(F,"lsass",3 if d_new(w,"sysmon",d_rb(im),10) else 2 if r.get("granted_access") and d_new(w,"sysmon",r["granted_access"],10) else 1,r.get("host"),[r],"%s reads password memory, rights %s"%(b,r.get("granted_access")),"T1003.001",b,exe=[im],pid=[r.get("source_process_id")])
def d_reg(w,g,F):
    for r in g("sysmon",12)+g("sysmon",13)+g("sysmon",14):
        o=str(r.get("target_object") or ""); v=str(r.get("details") or ""); m=re.search(r"(?i)\\(run|runonce|runservices|policies\\explorer\\run|winlogon|image file execution options|appinit_dlls|services)\\+(.+)$",o)
        n=d_bn(m.group(2)) if m else ""; x=d_bn(v)
        if not m or not n: continue
        nov=d_new(w,"sysmon",n,13) and (not x or d_new(w,"sysmon",x,13)); q=d_ex(v)
        d_f(F,"runkey",(3 if q or d_new(w,"sysmon",x) else 2) if nov else 1,r.get("host"),[r],"%s sets autostart %s = %s"%(d_bn(r.get("image")),m.group(2),v),"T1547.001",n+x,exe=[v] if x.endswith((".exe",".dll")) else (),acct=[r.get("user")] if r.get("user") else (),art=[m.group(2).strip("\\")])
def d_ex(v): return bool(re.search(r"(?i)\\(users|programdata|temp|perflogs|public)\\",str(v)))
def d_gpo(w,g,F):
    for e in (5136,5137):
        for r in g("eventlog",e):
            t=str(r.get("object_class"))+str(r.get("attribute"))+str(r.get("object_dn"))
            if re.search(r"(?i)grouppolicy|gplink|gpcfile|gpcmachine|cn=policies",t): d_f(F,"gpo_change",3 if d_new(w,"eventlog","",e) or d_new(w,"eventlog",d_bn(r.get("subject_user")),e) else 2,r.get("host"),[r],"%s changes group policy that reaches every machine: %s"%(r.get("subject_user"),str(r.get("value") or r.get("object_dn"))[:80]),"T1484.001",e,acct=[r.get("subject_user")])
def d_auth(w,g,F,role):
    nm=lambda i:w.ip.get(i); G={}
    for r in g("eventlog",4625):
        if r.get("ip_address") not in (None,"-"): G.setdefault(r["ip_address"],[]).append(r)
    for ip,l in G.items():
        q=d_win(l,3600,lambda r:r.get("target_user"),6) or d_win(l,3600,lambda r:r.get("target_user"),3); n=len({r.get("target_user") for r in q}); ext=[ip] if w_out(ip) else []
        if n<3: continue
        d_f(F,"spray",3 if n>=6 else 2,nm(ip) or l[0].get("host"),q,"%s fails to log on as %d accounts"%(nm(ip) or ip,n),"T1110.003",ip,ioc=ext); us={r.get("target_user"):r for r in l}
        for r in g("eventlog",4624):
            u=r.get("target_user")
            if r.get("ip_address")==ip and u in us and d_ts(r)>=d_ts(us[u]): d_f(F,"spray_ok",3,nm(ip) or r.get("host"),[r,us[u]],"%s works from %s after failures"%(u,nm(ip) or ip),"T1078",u,acct=[u],ioc=ext)
    sw={}; hn={x.lower():x for x in w.hosts}
    for r in g("eventlog",4799): sw.setdefault((r.get("caller_machine_ip"),r.get("subject_user")),[]).append(r)
    for (ip,u),l in sw.items():
        s=nm(ip) or hn.get(str(ip).lower()); q=len({r.get("host") for r in l})
        if s and (q>2 or len(l)>5) and d_new(w,"eventlog","",4799): d_f(F,"admin_sweep",2,s,l,"%s on %s lists the local admins of %d machines, never on normal days"%(u,s,q),"T1069.001",u,acct=[u],src=s)
    for r in g("eventlog",4776):
        u=r.get("target_user") or ""; n=u.split("\\")[-1]; ws=str(r.get("workstation") or ""); s=hn.get(ws.lower().split(".")[0]) or nm(ws)
        if s and str(r.get("status")).lower() in ("0x0","0","none","") and D_ADM.search(n) and d_new(w,"eventlog",n,4776): d_f(F,"admin_ntlm",3,s,[r],"%s proves itself by password hash from %s, never on normal days"%(u,s),"T1550.002",n,acct=[u],src=s)
    tk={}; ld={}
    for r in g("eventlog",4769):
        k=(r.get("target_user"),r.get("ip_address"))
        if r.get("ticket_encryption") in ("0x17","0x18"): tk.setdefault(k,[]).append(r)
        if str(r.get("service_name")).startswith("LDAP/"): ld.setdefault(k,[]).append(r)
    for (u,ip),l in tk.items():
        q=len({r.get("service_name") for r in l}); d_f(F,"weak_tix",3 if q>2 else 2,nm(ip),l,"%s asks %d weakly encrypted tickets"%(u,q),"T1558.003",u,acct=[u])
    for (u,ip),l in ld.items(): d_f(F,"ldap_burst",2,nm(ip),d_win(l,30,lambda r:r.get("_id"),10),"%s maps the directory at machine speed"%u,"T1087.002",u,acct=[u])
    for e in (4768,4769,4624):
        for r in g("eventlog",e):
            u=r.get("target_user") or ""; ip=r.get("ip_address") or "-"; s=nm(ip); n=u.split("\\")[-1]
            if n.endswith("$") and s and s!=n[:-1]: d_f(F,"machine_id",3,s,[r],"%s acts as %s"%(s,n),"T1550",n)
            elif ip[:1].isdigit() and not s and w_out(ip): d_f(F,"ext_logon",3,r.get("host"),[r],"%s logs on from outside %s"%(u,ip),"T1078",ip+u,ioc=[ip],acct=[u])
            elif e==4624 and s and s!=r.get("host") and D_ADM.search(n) and n!="Administrator" and str(r.get("logon_type")) in ("3","10") and d_new(w,"eventlog",n,4624,r.get("host")): d_f(F,"new_user_pair",2,r.get("host"),[r],"%s logs on here from %s for the first time"%(u,s),"T1021",u,acct=[u],src=s)
    for r in g("eventlog",4662):
        ip=r.get("ip_address"); s=nm(ip)
        if "Replication-Get-Changes" in str(r.get("access")) and role.get(s)!="dc": d_f(F,"dcsync",3,s or r.get("host"),[r],"%s copies the directory from %s"%(r.get("subject_user"),s or ip),"T1003.006",r.get("subject_user"),acct=[r.get("subject_user")])
    made={}
    for r in g("eventlog",4720): made[r.get("target_user")]=r; d_f(F,"new_acct",2,r.get("host"),[r],"new account %s made by %s"%(r.get("target_user"),r.get("subject_user")),"T1136",r.get("target_user"),acct=[r.get("target_user")])
    for e in (4728,4732,4756):
        for r in g("eventlog",e): u=r.get("target_user") or r.get("member"); gn=r.get("group_name") or r.get("group"); d_f(F,"new_admin" if u in made else "grp_add",3 if u in made or "admin" in str(gn).lower() else 2,r.get("host"),[r,made.get(u)],"%s added to %s by %s"%(u,gn,r.get("subject_user")),"T1098",u,acct=[u])
    for r in g("eventlog",4724):
        if not D_ADM.search(str(r.get("subject_user"))): d_f(F,"pw_reset",2,r.get("host"),[r],"%s resets password of %s"%(r.get("subject_user"),r.get("target_user")),"T1098",r.get("target_user"),acct=[r.get("subject_user"),r.get("target_user")])
    for r in g("eventlog",1102): d_f(F,"log_clear",3,r.get("host"),[r],"%s cleared the event log"%r.get("subject_user"),"T1070.001",acct=[r.get("subject_user")])
    dcs={h.lower() for h,v in role.items() if v=="dc"}
    for r in g("eventlog",5136):
        a=str(r.get("attribute")); v=str(r.get("value")); s=r.get("subject_user")
        if a=="dNSHostName" and v.split(".")[0].lower() in dcs: d_f(F,"dc_name",3,r.get("host"),[r],"%s gives %s the name %s"%(s,r.get("object_name"),v),"T1649",acct=[s])
        elif "policies" in str(r.get("object_name")).lower() or a.startswith("gPC"): d_f(F,"gpo",3,r.get("host"),[r],"%s changes a domain-wide policy"%s,"T1484.001",acct=[s])
    for e in (1116,1117):
        for r in g("defender",e): d_f(F,"av_alert",3,r.get("host"),[r],"Defender: %s %s"%(r.get("threat_name"),r.get("path")),"T1204",r.get("path"),exe=[r.get("path")])
def d_net(w,g,F,role):
    N={}; us={}; res={}; pr={}; dn={}
    for s,e,a,b in (("network","conn","id.orig_h","id.resp_h"),("firewall",None,"src_ip","dst_ip"),("sysmon",3,"source_ip","destination_ip")):
        for r in g(s,e):
            d=r.get(b) or ""; h=w.ip.get(r.get(a))
            if h and d and d not in w.ip and w_out(d):
                N.setdefault((h,d),{}).setdefault(s,[]).append(r); us.setdefault(d,set()).add(h)
                if e==3: pr.setdefault((h,d,r.get("image") or ""),[]).append(r)
    for r in g("sysmon",22):
        q=str(r.get("query_name") or "").lower(); h=r.get("host")
        for ip in re.findall(r"\d+\.\d+\.\d+\.\d+",str(r.get("query_results") or "")): res.setdefault((h,ip),{}).setdefault(q,r)
    for r in g("dnsserver",256):
        q=str(r.get("query_name") or "").lower(); h=w.ip.get(r.get("client_ip"))
        for ip in re.findall(r"\d+\.\d+\.\d+\.\d+",str(r.get("response") or "")): res.setdefault((h,ip),{}).setdefault(q,r)
        if len(q.split(".")[0])>=30: dn.setdefault((h,q.split(".",1)[-1]),[]).append(r)
    def io(h,d):
        m=res.get((h,d),{}); q=[k for k in list(m)[:8] if d_new(w,"dnsserver",k,256)][:3]; n=len(us.get(d,()))
        return q+[d],[m[k] for k in q],(" SHARED address, %d machines: use the domain"%n if n>5 else "")
    for (h,d,im),l in pr.items():
        b=d_bn(im); srv=role.get(h)!="workstation"; nb=d_new(w,"sysmon",d_rb(im),3); sv=b=="svchost.exe" and (D_WR.search(im) or d_new(w,"sysmon",d,3,h))
        if b in D_NET and not nb and not sv: continue
        nd=d_new(w,"firewall",d); su="system" in str(l[0].get("user")).lower()
        lv=3 if (nd and (b in D_LOL|D_SRV or D_WR.search(im))) or (nb and (srv or su or b in D_LOL)) or (sv and D_WR.search(im)) else 2 if nd or nb or sv or b in D_LOL else 1; i,k,x=io(h,d)
        d_f(F,"proc_net",lv,h,k+l[:10],"%s connects outside to %s%s%s"%(im,"/".join(i),x,", this program never connected anywhere on normal days" if nb else ", never from this machine on normal days" if sv else ""),"T1071.001",im+d,ioc=i if nd else i[:-1],exe=[im],pid=[r.get("process_id") for r in l[:3]],acct=[l[0].get("user")])
    for r in g("sysmon",22):
        im=r.get("image") or ""; b=d_bn(im); q=str(r.get("query_name") or "")
        if b and b not in D_NET and d_new(w,"sysmon",d_rb(im),22): d_f(F,"proc_dns",3 if b in D_LOL|D_SRV|D_OFF or D_WR.search(im) else 2,r.get("host"),[r],"%s looks up %s, this program never looked up a name on normal days"%(b,q),"T1071.004",b,ioc=[q] if d_new(w,"sysmon",q,22) and d_new(w,"dnsserver",q) else [],exe=[im],pid=[r.get("process_id")],acct=[r.get("user")])
    ua={}
    for r in g("network","http"):
        h=w.ip.get(r.get("id.orig_h")); a=str(r.get("user_agent") or "")
        if h and a and w_out(r.get("id.resp_h")): ua.setdefault((h,a),[]).append(r)
    for (h,a),l in ua.items():
        if d_new(w,"network",a): d_f(F,"new_agent",3,h,l[:10],"web requests with a browser name never seen here: %s to %s"%(a[:60],l[0].get("host_header") or l[0].get("id.resp_h")),"T1071.001",a,ioc=[x for x in {r.get("id.resp_h") for r in l[:10]} if d_new(w,"firewall",x)])
    for (h,d),m in N.items():
        l=max(m.values(),key=len); srv=role.get(h)!="workstation"; mb=sum(d_n(r.get("orig_bytes")) for r in m.get("network",()))/1e6
        if not srv and mb<50 and (len(l)<6 or len(us[d])>3) or not d_new(w,"firewall",d): continue
        i,k,x=io(h,d); t=sorted(d_ts(r) for r in l); q=sorted(b-a for a,b in zip(t,t[1:]))
        if srv: d_f(F,"srv_out",3,h,k+l[:10],"server calls new outside address "+"/".join(i)+x,"T1071.001",d,ioc=i)
        if mb>50: d_f(F,"upload",3,h,k+m["network"][:10],"%.0f MB sent to %s"%(mb,d),"T1041",d,ioc=i)
        if len(l)>=6 and len(us[d])<=3:
            c=q[len(q)//2]; s=(q[len(q)*3//4]-q[len(q)//4])/max(c,1); d_f(F,"beacon",2 if s<.8 else 1,h,k+l[:10],"%d connections to %s about every %ds, spread %.2f"%(len(l),"/".join(i),c,s),"T1071.001",d,ioc=i)
    for (h,z),l in dn.items():
        n=len({r.get("query_name") for r in l})
        if n>1: d_f(F,"dns_tunnel",3 if n>=5 else 2,h,l[:12],"%d long one-time names under %s"%(n,z),"T1071.004",z,ioc=[z])
    sc={}
    for r in g("network","conn"):
        a,b=w.ip.get(r.get("id.orig_h")),w.ip.get(r.get("id.resp_h"))
        if a and b and a!=b:
            sc.setdefault(a,[]).append(r); sv=str(r.get("service") or "")
            if sv and d_new(w,"network",sv): d_f(F,"new_proto",3,a,[r],"%s opens %s (port %s) to %s, never used inside on normal days"%(a,sv or "a remote-control port",r.get("id.resp_p"),b),"T1021",sv+b)
    for h,l in sc.items():
        q=d_win(l,600,lambda r:(r.get("id.resp_h"),r.get("id.resp_p")),9)
        if len({r.get("id.resp_p") for r in q})>2: d_f(F,"scan",3,h,q,"tries many inside machines and ports","T1046")
def d_web(w,g,F):
    G={}
    for r in g("weblogs"):
        a=r.get("remote_ip") or ""; p=str(r.get("path") or "").split("?")[0]
        if a not in w.ip: G.setdefault((r.get("host"),a),[]).append(r)
        if re.search(r"(?i)\.(aspx?|ashx|php|jspx?)$",p) and str(r.get("status"))=="200" and d_new(w,"weblogs",d_rb(p.replace("/","\\"))): d_f(F,"web_shell",3 if r.get("method")=="POST" else 2,r.get("host"),[r],"%s uses new web script %s"%(a,p),"T1505.003",p,ioc=[a] if a not in w.ip else [],art=[p])
    np={}
    for (h,a),l in G.items():
        for r in l:
            p=str(r.get("path") or "").split("?")[0]
            if w_out(a) and str(r.get("status"))[:1]=="2" and p.strip("/") and d_new(w,"weblogs",p): np.setdefault(h,{}).setdefault(p,[]).append(r)
    for h,m in np.items():
        l=[r for v in m.values() for r in v]; ips=list({r.get("remote_ip") for r in l})[:4]
        d_f(F,"web_new",2,h,l,"outside %s uses a page never requested on normal days: %s"%(ips[0],", ".join(list(m)[:3])),"T1190","new",ioc=ips,art=list(m)[:3])
    st=w.__dict__.setdefault("_wh",{})
    for h in {r.get("host") for r in g("weblogs")}|{f["h"] for f in F.values() if f["k"] in ("server_shell","web_file","web_shell")}:
        if h not in w.hosts: continue
        k=len(np.get(h,())); x=w.box(h,fresh=h in st and st[h]!=k); st[h]=k
        for a in (x or {}).get("autoruns") or []:
            nm=str(a.get("name") or d_rb(a.get("path"))) if isinstance(a,dict) else ""
            if not nm or "handler" not in str(a.get("type")).lower() or not (d_new(w,"weblogs",nm) and d_new(w,"sysmon",nm)): continue
            r={"_id":"box:%s:%s"%(h,nm),"timestamp":w.now or "","host":h,"source":"hostpage","type":a.get("type"),"path":a.get("path") or nm,"artifact_id":a.get("artifact_id")}; w.idx.setdefault(r["_id"],r)
            d_f(F,"web_handler",2,h,[r],"web server has a script handler never seen on normal days: %s"%r["path"],"T1505.003",nm,art=[r["path"]])
    for (h,a),l in G.items():
        n=sum(str(r.get("status"))=="404" for r in l)
        if len(l)>=12 or n>=5: d_f(F,"web_scan",2,h,l,"%s: %d requests, %d not found"%(a,len(l),n),"T1595",a,ioc=[a])
def d_link(w,g,F):
    by={}
    for f in F.values():
        if f["lvl"]>1: by.setdefault(f["h"],[]).append(f)
    for f in list(F.values()):
        o=[z for z in by.get(f["h"],()) if z["k"]!=f["k"]]
        o=[x for x in o if x["lvl"]>2 and x["k"] not in ("lsass","new_user_pair","exposed_acct")]
        if f["k"] in ("web_handler","web_new") and f["lvl"]==2 and [z for z in by.get(f["h"],()) if z["k"]!=f["k"]]: f["lvl"]=3; f["why"]+="; same server also has "+[z for z in by.get(f["h"],()) if z["k"]!=f["k"]][0]["k"]
        if f["k"] in ("task_odd","admin_sweep") and f["lvl"]==2 and o and (f["k"]!="task_odd" or f["acct"]): f["lvl"]=3; f["why"]+="; same machine also has "+o[0]["k"]
        if (f["k"]=="beacon" or f["k"]=="proc_net" and "svchost.exe connects" in f["why"].lower()) and f["lvl"]==2 and o: f["lvl"]=3; f["why"]+="; same machine also has "+o[0]["k"]
        if f["k"]=="lsass" and f["lvl"]<2 and o: f["lvl"]=2; f["ln"]=1; f["why"]+="; same machine also has "+o[0]["k"]
    cr={f["h"]:f for f in F.values() if f["lvl"]>2 and not f.get("ln") and f["k"] in ("lsass","cred_dump")}
    for r in g("sysmon",1):
        h=r.get("host"); u=r.get("user")
        if h in cr and (w.hosts.get(h) or {}).get("user")==str(u).split("\\")[-1] and ("exposed_acct",h,u) not in F:
            d_f(F,"exposed_acct",2,h,[r],"%s, main user of %s, where password memory was read"%(u,h),"T1003.001",u,acct=[u]); F[("exposed_acct",h,u)]["ids"]+=cr[h]["ids"][:2]
def detect(w):
    F={}; rec=w.rec or {}; g=lambda s,e=None: list(rec.get((s,e)) or []); role={h:v.get("role") for h,v in w.hosts.items()}; w.d_err={}
    def go(z):
        try: z[0](w,g,F,*z[1])
        except Exception as e: w.d_err[z[0].__name__]=repr(e)[:200]
    with ThreadPoolExecutor(3) as p: list(p.map(go,((d_procs,()),(d_reg,()),(d_net,(role,)),(d_files,(role,)),(d_gpo,()),(d_pers,()),(d_auth,(role,)),(d_lsass,()),(d_web,()))))
    go((d_link,()))
    return h_calm(w,sorted((f for f in F.values() if f["ids"]),key=lambda f:(f["t"],-f["lvl"])))
