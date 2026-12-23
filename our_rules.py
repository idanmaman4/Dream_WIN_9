"""Our own detection rules, in readable form. Not uploaded: build_rules.py packs them into agent.py.

To add a rule, append a dict to RULES, run  python build_rules.py  and then the tests:

  {"title": ..., "id": ..., "author": ..., "level": "low|medium|high|critical", "tags": [...],
   "logsource": "process_creation",          # a LOGSOURCES name, or [(log kind, event id), ...]
   "detection": {"sel": {"Image|endswith": "\\\\x.exe", "CommandLine|contains|all": ["a", "b"]},
                 "condition": "sel and not 1 of filter_*"},
   "threshold": {"field": "TargetFilename", "count": 5},   # optional: distinct values needed per host
   "routine": "any host",       # optional: seen on ANY host in the baseline is routine; default: same host and user
   "enabled": False}            # optional: leave a rule out

A dict selection ANDs its fields; a list of dicts ORs them; a list of strings is a keyword search over the
whole record. Modifiers: contains, startswith, endswith, re, windash, cidr, all; plain values may use * ?.
Matching ignores case (except re). Field names are matched loosely (see FIELD_ALIASES in agent.py).
Conditions take and / or / not / ( ) / "1 of x*" / "all of x*" / "... of them".
Titles must be unique, and every rule needs a sample in test_agent.py.

Rules carrying an "author" come from https://github.com/SigmaHQ/sigma (rule = its "id"), under the Detection
Rule License 1.1: https://github.com/SigmaHQ/Detection-Rule-License . Changes from upstream are marked
ADAPTED; they are mostly there to keep a rule quiet on ordinary admin activity.
"""
LOGSOURCES = {
    "process_creation": [("sysmon", 1), ("eventlog", 4688)],
    "file_event": [("sysmon", 11)],
    "registry_set": [("sysmon", 13)],
}

_POWERSHELL = ["\\powershell.exe", "\\pwsh.exe", "\\powershell_ise.exe"]
_DWORD_1 = ["DWORD (0x00000001)", "0x00000001", "0x1", "1"]

RULES = [
    # -- destroying recovery options: the classic step just before encryption ------------
    {"title": "Shadow Copies Deletion Using Operating Systems Utilities",
     "id": "c947b146-0abc-4c87-9c64-b17e9d7274a2", "level": "high", "tags": ["T1490"],
     "author": "Florian Roth (Nextron Systems), Michael Haag, Teymur Kheirkhabarov, Daniil Yugoslavskiy, "
               "oscd.community, Andreas Hunkeler (@Karneades)",
     "logsource": "process_creation",
     "detection": {
         "selection1_img": [
             {"Image|endswith": ["\\powershell.exe", "\\pwsh.exe", "\\wmic.exe", "\\vssadmin.exe",
                                 "\\diskshadow.exe"]},
             {"OriginalFileName": ["PowerShell.EXE", "pwsh.dll", "wmic.exe", "VSSADMIN.EXE",
                                   "diskshadow.exe"]}],
         "selection1_cli": {"CommandLine|contains|all": ["shadow", "delete"]},
         "selection2_img": [{"Image|endswith": "\\wbadmin.exe"}, {"OriginalFileName": "WBADMIN.EXE"}],
         "selection2_cli": {"CommandLine|contains|all": ["delete", "catalog", "quiet"]},
         "selection3_img": [{"Image|endswith": "\\vssadmin.exe"}, {"OriginalFileName": "VSSADMIN.EXE"}],
         "selection3_cli": {"CommandLine|contains|all": ["resize", "shadowstorage"],
                            "CommandLine|contains": ["unbounded", "/MaxSize="]},
         "condition": "(all of selection1*) or (all of selection2*) or (all of selection3*)"}},

    # ADAPTED: ".Delete()" is dropped, because the rule above already fires on it.
    {"title": "Deletion of Volume Shadow Copies via WMI with PowerShell",
     "id": "21ff4ca9-f13a-41ad-b828-0077b2af2e40", "level": "high", "tags": ["T1490"],
     "author": "Tim Rauch, Elastic (idea)",
     "logsource": "process_creation",
     "detection": {
         "selection_get": {"CommandLine|contains": ["Get-WmiObject", "gwmi", "Get-CimInstance", "gcim"]},
         "selection_shadowcopy": {"CommandLine|contains": "Win32_ShadowCopy"},
         "selection_delete": {"CommandLine|contains": ["Remove-WmiObject", "rwmi", "Remove-CimInstance",
                                                       "rcim"]},
         "condition": "all of selection*"}},

    # The broader "Windows Backup Deleted" rule (89f75308) is left out: backup rotation trips it.
    {"title": "All Backups Deleted Via Wbadmin.EXE",
     "id": "639c9081-f482-47d3-a0bd-ddee3d4ecd76", "level": "high", "tags": ["T1490"],
     "author": "frack113, Nasreddine Bencherchali (Nextron Systems)",
     "logsource": "process_creation",
     "detection": {
         "selection_img": [{"Image|endswith": "\\wbadmin.exe"}, {"OriginalFileName": "WBADMIN.EXE"}],
         "selection_cli": {"CommandLine|contains|all": ["delete", "backup"],
                           "CommandLine|contains": "keepVersions:0"},
         "condition": "all of selection_*"}},

    {"title": "Boot Configuration Tampering Via Bcdedit.EXE",
     "id": "1444443e-6757-43e4-9ea4-c8fc705f79a2", "level": "high", "tags": ["T1490"],
     "author": "E.M. Anhaus (originally from Atomic Blue Detections, Endgame), oscd.community",
     "logsource": "process_creation",
     "detection": {
         "selection_img": [{"Image|endswith": "\\bcdedit.exe"}, {"OriginalFileName": "bcdedit.exe"}],
         "selection_set": {"CommandLine|contains": "set"},
         "selection_cli": [{"CommandLine|contains|all": ["bootstatuspolicy", "ignoreallfailures"]},
                           {"CommandLine|contains|all": ["recoveryenabled", "no"]}],
         "condition": "all of selection_*"}},

    {"title": "Windows Recovery Environment Disabled Via Reagentc",
     "id": "db1c21e4-cd66-4b4e-85ca-590f0780529c", "level": "medium", "tags": ["T1490"],
     "author": "Daniel Koifman (KoifSec), Michael Vilshin",
     "logsource": "process_creation",
     "detection": {
         "selection_img": [{"Image|endswith": "\\reagentc.exe"}, {"OriginalFileName": "reagentc.exe"}],
         "selection_cli": {"CommandLine|contains|windash": "/disable"},
         "condition": "all of selection_*"}},

    {"title": "System Restore Registry Modification via CommandLine",
     "id": "7c06ab9b-b1d2-4ba9-b06e-09491ded20d9", "level": "high", "tags": ["T1490"],
     "author": "Swachchhanda Shrawan Poudel (Nextron Systems)",
     "logsource": "process_creation",
     "detection": {
         "selection_img": [{"Image|endswith": ["\\powershell.exe", "\\pwsh.exe", "\\reg.exe"]},
                           {"OriginalFileName": ["powershell.exe", "pwsh.dll", "reg.exe"]}],
         "selection_cli_action": {"CommandLine|contains": [" add ", "Set-ItemProperty", "New-ItemProperty"]},
         "selection_cli_reg_root": {"CommandLine|contains": [
             "\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\SystemRestore",
             "\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore"]},
         "selection_cli_reg_key": {"CommandLine|contains": ["DisableConfig", "DisableSR"]},
         "condition": "all of selection_*"}},

    {"title": "Registry Disable System Restore",      # ADAPTED: accepts other spellings of DWORD 1
     "id": "5de03871-5d46-4539-a82d-3aa992a69a83", "level": "high", "tags": ["T1490"],
     "author": "frack113",
     "logsource": "registry_set",
     "detection": {
         "selection": {"TargetObject|contains": ["\\Policies\\Microsoft\\Windows NT\\SystemRestore",
                                                 "\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore"],
                       "TargetObject|endswith": ["DisableConfig", "DisableSR"], "Details": _DWORD_1},
         "condition": "selection"}},

    {"title": "Fsutil Suspicious Invocation",
     "id": "add64136-62e5-48ea-807e-88638d02df1e", "level": "high", "tags": ["T1070", "T1485"],
     "author": "Ecco, E.M. Anhaus, oscd.community",
     "logsource": "process_creation",
     "detection": {
         "selection_img": [{"Image|endswith": "\\fsutil.exe"}, {"OriginalFileName": "fsutil.exe"}],
         "selection_cli": {"CommandLine|contains": ["deletejournal", "createjournal", "setZeroData"]},
         "condition": "all of selection_*"}},

    # -- clearing the way: security tools, databases, backups, logs ----------------------
    {"title": "Add SafeBoot Keys Via Reg Utility",
     "id": "d7662ff6-9e97-4596-a61d-9839e32dee8d", "level": "high", "tags": ["T1685"],
     "author": "Nasreddine Bencherchali (Nextron Systems)",
     "logsource": "process_creation",
     "detection": {
         "selection_img": [{"Image|endswith": "\\reg.exe"}, {"OriginalFileName": "reg.exe"}],
         "selection_safeboot": {"CommandLine|contains": "\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot"},
         "selection_flag": {"CommandLine|contains": [" copy ", " add "]},
         "condition": "all of selection*"}},

    # ADAPTED: upstream lists ~230 services, including ones admins restart often (BITS, IIS, Tomcat,
    # TeamViewer). Kept: endpoint protection, backup / shadow copy, and database engines.
    {"title": "Suspicious Windows Service Tampering",
     "id": "ce72ef99-22f1-43d4-8695-419dcb5d9330", "level": "high", "tags": ["T1489", "T1685"],
     "author": "Nasreddine Bencherchali (Nextron Systems), frack113 , X__Junior (Nextron Systems)",
     "logsource": "process_creation",
     "detection": {
         "selection_tools_img": [
             {"OriginalFileName": ["net.exe", "net1.exe", "PowerShell_ISE.EXE", "PowerShell.EXE",
                                   "psservice.exe", "pwsh.dll", "sc.exe", "wmic.exe"]},
             {"Image|endswith": ["\\net.exe", "\\net1.exe", "\\PsService.exe", "\\PsService64.exe",
                                 "\\sc.exe", "\\wmic.exe"] + _POWERSHELL}],
         "selection_tools_cli": [
             {"CommandLine|contains": [" delete ", ".delete()", " pause ", " stop ", "Stop-Service ",
                                       "Remove-Service "]},
             {"CommandLine|contains|all": ["config", "start=disabled"]},
             {"CommandLine|contains|all": ["config", "start= disabled"]}],
         "selection_services": {"CommandLine|contains": [
             "WinDefend", "WdNisSvc", "SentinelAgent", "SepMasterService", "Sophos", "McShield", "ekrn",
             "MBAMService", "sysmon", "Acronis", "BackupExec", "Veeam", "wbengine", "SDRSVC", "VSS",
             "SQLWriter", "MSSQL", "SQLSERVERAGENT", "MySQL", "OracleService", "MSExchange"]},
         "condition": "all of selection_*"}},

    # ADAPTED: upstream's base64 lists are replaced by decoding -EncodedCommand (see _normalise), and
    # the options no longer need a trailing space, so "-DisableX:$true" matches too.
    {"title": "Powershell Defender Disable Scan Feature",
     "id": "1ec65a5f-9473-4f12-97da-622044d6df21", "level": "high", "tags": ["T1685"],
     "author": "Florian Roth (Nextron Systems)",
     "logsource": "process_creation",
     "detection": {
         "selection_cli_cmdlet": {"CommandLine|contains": ["Add-MpPreference ", "Set-MpPreference "]},
         "selection_cli_option": {"CommandLine|contains": [
             "DisableArchiveScanning", "DisableRealtimeMonitoring", "DisableIOAVProtection",
             "DisableBehaviorMonitoring", "DisableBlockAtFirstSeen"]},
         "selection_cli_value": {"CommandLine|contains": ["$true", " 1"]},
         "condition": "all of selection_cli_*"}},

    # ADAPTED: only the switches that turn protection off; the tuning values upstream lists are left out.
    {"title": "Disable Windows Defender Functionalities Via Registry Keys",
     "id": "0eb46774-f1ab-4a74-8238-1155855f2263", "level": "high", "tags": ["T1685"],
     "author": "AlertIQ, Ján Trenčanský, frack113, Nasreddine Bencherchali, Swachchhanda Shrawan Poudel",
     "logsource": "registry_set",
     "detection": {
         "selection": {"TargetObject|contains": ["\\SOFTWARE\\Microsoft\\Windows Defender\\",
                                                 "\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\"],
                       "TargetObject|endswith": [
                           "\\DisableAntiSpyware", "\\DisableAntiVirus", "\\DisableBehaviorMonitoring",
                           "\\DisableIOAVProtection", "\\DisableOnAccessProtection",
                           "\\DisableRealtimeMonitoring", "\\DisableScanOnRealtimeEnable"],
                       "Details": _DWORD_1},
         "condition": "selection"}},

    {"title": "Windows Defender Real-time Protection Disabled",
     "id": "b28e58e4-2a72-4fae-bdee-0fbe904db642", "level": "high", "tags": ["T1685"],
     "author": "Ján Trenčanský, frack113",
     "logsource": [("defender", 5001)],
     "detection": {"selection": {"EventID": 5001}, "condition": "selection"}},

    # ADAPTED: clearing only. Upstream also flags set-log, which installers use routinely.
    {"title": "Suspicious Eventlog Clearing",
     "id": "cc36992a-4671-4f21-a91d-6c2b72a2edf5", "level": "high", "tags": ["T1685.005"],
     "author": "Ecco, Daniil Yugoslavskiy, oscd.community, D3F7A5105, Swachchhanda Shrawan Poudel "
               "(Nextron Systems)",
     "logsource": "process_creation",
     "detection": {
         "selection_wevtutil_img": [{"Image|endswith": "\\wevtutil.exe"},
                                    {"OriginalFileName": "wevtutil.exe"}],
         "selection_wevtutil_cmd": {"CommandLine|contains": ["clear-log ", " cl "]},
         "selection_ps_img": {"Image|endswith": _POWERSHELL},
         "selection_ps_cmd": [
             {"CommandLine|contains": ["Clear-EventLog ", "Remove-EventLog ", "Clear-WinEvent "]},
             {"CommandLine|contains|all": ["Eventing.Reader.EventLogSession", "ClearLog"]},
             {"CommandLine|contains|all": ["Diagnostics.EventLog", "Clear"]}],
         "selection_wmi": {"Image|endswith": _POWERSHELL + ["\\wmic.exe"],
                           "CommandLine|contains": "ClearEventLog"},
         "condition": "(all of selection_wevtutil_*) or (all of selection_ps_*) or selection_wmi"}},

    {"title": "Security Eventlog Cleared",             # ADAPTED: no provider check; 1102 is specific enough
     "id": "d99b79d2-0a6f-4f46-ad8b-260b6e17f982", "level": "high", "tags": ["T1685.005"],
     "author": "Florian Roth (Nextron Systems)",
     "logsource": [("eventlog", 1102)],
     "detection": {"selection": {"EventID": 1102}, "condition": "selection"}},

    # -- pushing the payload to the whole domain through Group Policy --------------------
    {"title": "Persistence and Execution at Scale via GPO Scheduled Task",
     "id": "a8f29a7b-b137-4446-80a0-b804272f3da2", "level": "high", "tags": ["T1484.001", "T1053.005"],
     "author": "Samir Bousseaden",
     "logsource": [("eventlog", 5136), ("eventlog", 5145)],
     "detection": {
         "selection_5136": {"EventID": 5136,
                            "AttributeLDAPDisplayName": ["gPCMachineExtensionNames", "gPCUserExtensionNames"],
                            "AttributeValue|contains": ["CAB54552-DEEA-4691-817E-ED4A4D1AFC72",
                                                        "AADCED64-746C-4633-A97C-D61349046527"]},
         "selection_5145": {"EventID": 5145, "ShareName|endswith": "\\SYSVOL",
                            "RelativeTargetName|endswith": "ScheduledTasks.xml",
                            "AccessList|contains": ["WriteData", "%%4417"]},
         "condition": "1 of selection_*"}},

    {"title": "Startup/Logon Script Added to Group Policy Object",
     "id": "123e4e6d-b123-48f8-b261-7214938acaf0", "level": "medium", "tags": ["T1484.001", "T1547"],
     "author": "Elastic, Josh Nickels, Marius Rothenbücher",
     "logsource": [("eventlog", 5136), ("eventlog", 5145)],
     "detection": {
         "selection_eventid": {"EventID": [5136, 5145]},
         "selection_attributes_main": {
             "AttributeLDAPDisplayName": ["gPCMachineExtensionNames", "gPCUserExtensionNames"],
             "AttributeValue|contains": "42B5FAAE-6536-11D2-AE5A-0000F87571E3"},
         "selection_attributes_optional": {
             "AttributeValue|contains": ["40B6664F-4972-11D1-A7CA-0000F87571E3",
                                         "40B66650-4972-11D1-A7CA-0000F87571E3"]},
         "selection_share": {"ShareName|endswith": "\\SYSVOL",
                             "RelativeTargetName|endswith": ["\\scripts.ini", "\\psscripts.ini"],
                             "AccessList|contains": "%%4417"},
         "condition": "selection_eventid and (all of selection_attributes_* or selection_share)"}},

    # -- encryption itself ---------------------------------------------------------------
    # ADAPTED: upstream needs rename telemetry; this reads file-create events, and wants 5 different
    # files on one host, since a single "report.docx.v2" means nothing.
    {"title": "Suspicious Appended Extension",
     "id": "e3f673b3-65d1-4d80-9146-466f8b63fa99", "level": "high", "tags": ["T1486"],
     "author": "frack113",
     "logsource": "file_event",
     "detection": {
         "selection": {"TargetFilename|re":
                       r"(?i)\.(docx?|xlsx?|pptx?|pdf|jpe?g|png|pst|rtf|csv|txt|mdf|zip)\.[a-z0-9_-]{2,20}$"},
         "filter_main_generic": {"TargetFilename|endswith": [
             ".backup", ".bak", ".old", ".orig", ".temp", ".tmp", ".lnk", ".crdownload", ".partial",
             ".gz", ".zip", ".7z", ".log"]},
         "condition": "selection and not 1 of filter_main_*"},
     "threshold": {"field": "TargetFilename", "count": 5}},

    # ADAPTED from the application-log antivirus keyword rule: ransomware family words only, Defender only.
    {"title": "Relevant Anti-Virus Signature Keywords (ransomware)",
     "id": "78bc5783-81d9-4d73-ac97-59f6db4f72a8", "level": "high", "tags": ["T1486"],
     "author": "Florian Roth (Nextron Systems), Arnim Rupp",
     "logsource": [("defender", 1006), ("defender", 1015), ("defender", 1116), ("defender", 1117)],
     "detection": {
         "selection_event": {"EventID": [1006, 1015, 1116, 1117]},
         "keywords": ["Ransom:", "Ransom.", "Filecoder", "Tescrypt", "TeslaCrypt"],
         "filter_optional_generic": ["Anti-Ransomware"],
         "condition": "selection_event and keywords and not filter_optional_generic"}},

    {"title": "Potential Ransomware Activity Using LegalNotice Message",
     "id": "8b9606c9-28be-4a38-b146-0e313cc232c1", "level": "high", "tags": ["T1491.001"],
     "author": "frack113",
     "logsource": "registry_set",
     "detection": {
         "selection": {"TargetObject|contains": [
             "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\LegalNoticeCaption",
             "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\LegalNoticeText"],
             "Details|contains": ["encrypted", "Unlock-Password", "paying"]},
         "condition": "selection"}},
]

# -- Steps of an intrusion before the encryption. Ours, not SigmaHQ's: written from the attack seen on the
#    practice range and checked on attack_sets/. They rest on one observation: attackers run their own programs
#    from folders a user can write to, and on the baseline days almost nothing does that.
_DROP = ["\\ProgramData\\", "\\Users\\", "\\Windows\\Temp\\", "C:\\Temp\\", "\\PerfLogs\\", "\\$Recycle.Bin\\"]
# A program right in C:\Windows that Windows doesn't have there (where remote copies over ADMIN$ land).
_IN_WINDOWS = (r"(?i)^(c:|%systemroot%|%windir%|\\\\[^\\]+\\admin\$)(\\windows)?\\(?!explorer|psexesvc|regedit|notepad|hh\.|"
               r"bfsvc|splwow64|helppane|winhlp32|write|sysmon)[^\\]+\.exe\b")
_OFFICE = ["\\winword.exe", "\\excel.exe", "\\powerpnt.exe", "\\outlook.exe", "\\onenote.exe"]
_SCRIPT = _POWERSHELL + ["\\wscript.exe", "\\cscript.exe", "\\mshta.exe", "\\cmd.exe"]
_LOADER = ["\\rundll32.exe", "\\regsvr32.exe"]
_TOOLS = _SCRIPT + _LOADER + ["\\net.exe", "\\net1.exe", "\\nltest.exe", "\\quser.exe", "\\whoami.exe", "\\arp.exe",
                              "\\systeminfo.exe", "\\tasklist.exe", "\\ipconfig.exe", "\\wmic.exe", "\\schtasks.exe",
                              "\\sc.exe", "\\reg.exe", "\\netsh.exe", "\\ntdsutil.exe", "\\wevtutil.exe"]
_REMOTE = ["\\wmiprvse.exe", "\\wsmprovhost.exe", "\\psexesvc.exe", "\\services.exe"]
_CODE = [".exe", ".dll", ".js", ".jse", ".vbs", ".hta", ".ps1", ".bat", ".scr", ".cpl", ".iso", ".lnk"]
_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
             "255.255.255.255/32", "0.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7"]
_KNOWN_SITES = [".microsoft.com", ".microsoftonline.com", ".windows.com", ".windowsupdate.com", ".office.com",
                ".office365.com", ".live.com", ".google.com", ".googleapis.com", ".gstatic.com", ".digicert.com"]
_USER_APPS = "\\AppData\\Local\\Programs\\"         # where apps go that a user installs without admin rights
_DEFENDER = {"Image|endswith": "\\Windows Defender\\MsMpEng.exe"}


def _own(number, title, level, tags, logsource, detection, **more):
    return dict({"title": title, "id": f"a00000{number:02}-own", "level": level, "tags": tags.split(),
                 "logsource": logsource, "detection": detection, "routine": "any host"}, **more)


RULES += [
    _own(1, "Program from a user-writable folder started by a script, Office or loader", "high", "T1204.002",
         "process_creation", {
             "img": [{"Image|contains": _DROP}, {"Image|re": _IN_WINDOWS}],
             "by": {"ParentImage|endswith": _OFFICE + _SCRIPT + _LOADER}, "filter": _DEFENDER,
             "condition": "img and by and not filter"}),
    _own(2, "Program from a user-writable folder started remotely (WMI, WinRM, service)", "critical",
         "T1021 T1047 T1569.002", "process_creation", {
             "img": [{"Image|contains": _DROP}, {"Image|re": _IN_WINDOWS},
                     {"Image|endswith": _LOADER, "CommandLine|contains": _DROP}],
             "by": {"ParentImage|endswith": _REMOTE}, "filter": _DEFENDER,
             "condition": "img and by and not filter"}),
    _own(3, "Program in a user-writable folder runs a system tool", "high", "T1059", "process_creation", {
        "by": [{"ParentImage|contains": _DROP}, {"ParentImage|re": _IN_WINDOWS}], "img": {"Image|endswith": _TOOLS},
        "app": {"ParentImage|contains": _USER_APPS}, "condition": "by and img and not app"}),
    _own(4, "Script host or DLL loader runs a system tool", "high", "T1218", "process_creation", {
        "by": {"ParentImage|endswith": _LOADER + ["\\mshta.exe", "\\wscript.exe", "\\cscript.exe"]},
        "img": {"Image|endswith": _TOOLS}, "condition": "by and img"}),
    _own(5, "Several discovery commands on one host", "high", "T1087 T1018 T1482", "process_creation", {
        "cmd": {"CommandLine|re": r"(?i)\b(nltest(\.exe)?\W.*/(dclist|domain_trusts|all_trusts|domain_controllers)|net1?(\.exe)?\W+(view|group|localgroup|user|accounts)\b|"
                                  r"quser|qwinsta|tasklist\W.*/svc|arp(\.exe)?\W+-a|dsquery|adfind|"
                                  r"setspn\W.*-q)"},          # not whoami, ipconfig...: IT staff use those
        "condition": "cmd"}, threshold={"field": "CommandLine", "count": 2}),
    _own(6, "Local administrators listed on other computers", "high", "T1069.001 T1018", "process_creation", {
        "cmd": {"CommandLine|contains": ["Get-LocalGroupMember", "Win32_GroupUser", "Invoke-Command", "[ADSI]"]},
        "far": {"CommandLine|contains": ["-ComputerName", "-CN ", "WinNT://"]}, "who": {"CommandLine|contains": "admin"},
        "condition": "cmd and far and who"}),
    _own(7, "One program contacts many computers on an admin port", "high", "T1018 T1135 T1021.002", [("sysmon", 3)], {
        "port": {"DestinationPort": [445, 135, 5985, 5986, 3389]},
        "img": [{"Image|contains": _DROP}, {"Image|re": _IN_WINDOWS}, {"Image|endswith": _SCRIPT + _LOADER}],
        "filter": _DEFENDER, "condition": "port and img and not filter"},
         threshold={"field": "DestinationIp", "count": 3}),
    _own(8, "Start-up registry entry points to a user-writable folder", "high", "T1547.001",
         [("sysmon", 13), ("sysmon", 1), ("eventlog", 4688)], {
             "key": {"TargetObject|contains": "\\CurrentVersion\\Run", "Details|contains": _DROP},
             "cmd": {"CommandLine|contains|all": ["\\CurrentVersion\\Run", " add "]},
             "to": {"CommandLine|contains": _DROP},
             "app": [{"Details|contains": _USER_APPS}, {"CommandLine|contains": _USER_APPS}],
             "condition": "(key or cmd and to) and not app"}),
    _own(9, "Scheduled task runs from a user-writable folder or on another computer", "high", "T1053.005",
         [("eventlog", 4698), ("sysmon", 1), ("eventlog", 4688)], {
             "task": [{"EventID": 4698, "TaskContent|contains": _DROP}, {"EventID": 4698, "TaskContent|re": _IN_WINDOWS}],
             "make": {"CommandLine|contains|all": ["schtasks", "/create"]},
             "to": {"CommandLine|contains": _DROP + [" /s "]}, "condition": "task or make and to"}),
    _own(10, "Service runs from a user-writable folder", "high", "T1543.003 T1569.002",
         [("eventlog", 7045), ("sysmon", 1), ("eventlog", 4688)], {
             "svc": [{"ImagePath|contains": _DROP}, {"ImagePath|re": _IN_WINDOWS}],
             "filter": {"ImagePath|endswith": "\\Windows Defender\\MsMpEng.exe"},
             "make": {"CommandLine|contains|all": ["sc", " create ", "binpath"]}, "to": {"CommandLine|contains": _DROP},
             "condition": "svc and not filter or make and to"}),
    _own(11, "LSASS memory opened by a script, loader or program in a user-writable folder", "high", "T1003.001",
         [("sysmon", 10)], {
             "lsass": {"TargetImage|endswith": "\\lsass.exe"},
             "by": [{"SourceImage|contains": _DROP}, {"SourceImage|re": _IN_WINDOWS},
                    {"SourceImage|endswith": _SCRIPT + ["\\regsvr32.exe"]}],
             "filter": {"SourceImage|endswith": "\\Windows Defender\\MsMpEng.exe"},
             "condition": "lsass and by and not filter"}),
    _own(12, "Memory dump written to an unusual place", "medium", "T1003.001", "file_event", {
        "sel": {"TargetFilename|endswith": [".dmp", ".mdmp"]}, "condition": "sel"}),
    _own(13, "Script tool or program in a user-writable folder connects to the internet", "high", "T1071.001 T1105",
         [("sysmon", 3)], {
             "img": [{"Image|contains": _DROP}, {"Image|re": _IN_WINDOWS}, {"Image|endswith": _SCRIPT + _LOADER}],
             "inside": {"DestinationIp|cidr": _INTERNAL}, "filter": _DEFENDER,
             "condition": "img and not inside and not filter"}),
    _own(14, "Script tool or program in a user-writable folder looks up an outside name", "high", "T1071 T1105",
         [("sysmon", 22)], {
             "img": [{"Image|contains": _DROP}, {"Image|re": _IN_WINDOWS}, {"Image|endswith": _SCRIPT + _LOADER}],
             "dot": {"QueryName|contains": "."}, "known": {"QueryName|endswith": _KNOWN_SITES + [".local"]},
             "filter": [_DEFENDER, {"Image|contains": _USER_APPS}],
             "condition": "img and dot and not known and not filter"}),
    _own(15, "Office or a script tool writes a program or script", "high", "T1105 T1566.001", "file_event", {
        "by": {"Image|endswith": _OFFICE + _SCRIPT + _LOADER}, "what": {"TargetFilename|endswith": _CODE},
        "filter": {"TargetFilename|contains": "__PSScriptPolicyTest"}, "condition": "by and what and not filter"}),
    _own(16, "Program copied in from another computer", "high", "T1570 T1021.002", "file_event", {
        "by": [{"Image|endswith": "\\svchost.exe"}, {"Image": ["System", "\\System"]}],
        "what": {"TargetFilename|endswith": [".exe", ".dll"]},
        "to": [{"TargetFilename|contains": _DROP}, {"TargetFilename|re": _IN_WINDOWS}],
        "condition": "by and what and to"}),
    _own(17, "Script downloaded in the browser and started", "high", "T1189 T1204.002", "process_creation", {
        "img": {"Image|endswith": ["\\wscript.exe", "\\cscript.exe", "\\mshta.exe"]},
        "cmd": {"CommandLine|contains": ["\\Downloads\\", "\\INetCache\\", "\\Content.Outlook\\"]},
        "condition": "img and cmd"}),
    _own(18, "Document with macros opened from mail or downloads", "medium", "T1566.001",
         [("sysmon", 1), ("sysmon", 11)], {
             "open": {"Image|endswith": _OFFICE, "CommandLine|contains": [".docm", ".xlsm", ".pptm", ".xlam"]},
             "save": {"Image|endswith": "\\outlook.exe", "TargetFilename|endswith": [".docm", ".xlsm", ".pptm", ".xlam"]},
             "condition": "open or save"}),
    _own(19, "Command starts a program on another computer", "high", "T1047 T1021", "process_creation", {
        "wmic": {"CommandLine|contains|all": ["/node:", "process", "create"]},
        "ps": {"CommandLine|contains": ["Invoke-WmiMethod", "Invoke-CimMethod"]}, "far": {"CommandLine|contains": "-ComputerName"},
        "condition": "wmic or ps and far"}),
    _own(20, "Kerberos tickets with weak encryption for several services", "high", "T1558.003", [("eventlog", 4769)], {
        "sel": {"ticket_encryption": ["0x17", "0x18"]}, "filter": {"ServiceName|endswith": "$"},
        "condition": "sel and not filter"}, threshold={"field": "ServiceName", "count": 3}),
    _own(21, "Account created or made administrator from the command line", "high", "T1136 T1098", "process_creation", {
        "img": {"Image|endswith": ["\\net.exe", "\\net1.exe"]}, "add": {"CommandLine|contains": " /add"},
        "condition": "img and add"}),
    _own(22, "Company files packed into a user-writable folder", "medium", "T1560.001", "process_creation", {
        "zip": {"CommandLine|contains": ["Compress-Archive", "7z", "rar.exe a"]},
        "from": {"CommandLine|contains": ["\\Shares\\", "\\\\"]},
        "to": {"CommandLine|re": r"(?i)-dest\w*\W+c:\\(programdata|users|windows\\temp|temp|perflogs)"},
        "condition": "zip and from and to"}),
    _own(23, "Firewall switched off or Defender told to skip a folder", "high", "T1562", "process_creation", {
        "fw": {"CommandLine|contains|all": ["advfirewall", "state", "off"]},
        "fw2": {"CommandLine|contains|all": ["Set-NetFirewallProfile", "-Enabled", "False"]},
        "av": {"CommandLine|contains": ["Add-MpPreference -Exclusion", "Set-MpPreference -Exclusion"]},
        "condition": "fw or fw2 or av"}),
    _own(24, "Group policy changed to run something on every computer", "critical", "T1484.001",
         [("sysmon", 11), ("sysmon", 1)], {
             "file": {"TargetFilename|contains": "\\SYSVOL\\", "TargetFilename|endswith": [
                 ".exe", ".dll", ".bat", ".ps1", ".vbs", "\\ScheduledTasks.xml", "\\scripts.ini", "\\Services.xml"]},
             "cmd": {"CommandLine|contains": ["New-GPO ", "New-GPLink", "Set-GPRegistryValue", "Import-GPO"]},
             "condition": "file or cmd"}),
    _own(25, "Program that is no browser contacts an outside address", "medium", "T1071.001", [("sysmon", 3)], {
        "out": {"DestinationIp|contains": "."}, "inside": {"DestinationIp|cidr": _INTERNAL}, "filter": _DEFENDER,
        "usual": {"Image|endswith": ["\\chrome.exe", "\\msedge.exe", "\\firefox.exe", "\\svchost.exe", "\\teams.exe",
                                     "\\ms-teams.exe", "\\onedrive.exe", "\\outlook.exe", "\\msedgewebview2.exe"]},
        "condition": "out and not inside and not filter and not usual"}),
]
