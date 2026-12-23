#!/usr/bin/env python3
"""What the things in the graph mean, in plain words. Standard library only, no I/O.

Tables: FAMILIES, EDGE_TYPES, NODE_TYPES. Functions explain one port, program, path, address or account.
Unknown input gives "" / "unknown" / OTHER_PORT and never raises. A text says what a thing is and
what would make it worth a look; it never says that something is an attack.
"""
import ipaddress
import re


def _family(label, light, dark, about):
    return {"label": label, "color_light": light, "color_dark": dark, "about": about}


FAMILIES = {
    "structure": _family("Belongs to", "#8a8f98", "#7d838d", "How things fit together, such as a file in a folder. Not an event."),
    "programs": _family("Programs", "#00b894", "#00a888", "Programs starting or reading other programs."),
    "files": _family("Files", "#f2a600", "#d28e05", "Files written or used, and shared folders opened."),
    "network": _family("Network", "#257de0", "#338ced", "Connections between machines, named by protocol, and name lookups."),
    "web": _family("Web requests", "#6a4ce2", "#9887ef", "Requests for pages on web servers."),
    "signin": _family("Sign-ins", "#f47230", "#e76624", "Accounts signing in, failing to sign in, or asking for tickets."),
    "lasting": _family("Lasting changes", "#ee7fac", "#e24d8b", "Services and scheduled tasks, which can start programs again later."),
    "directory": _family("Accounts and rights", "#008a17", "#0aac23", "Changes to accounts, groups, certificates and logs."),
    "protection": _family("Protection", "#5b6b7f", "#8a9bb0", "Messages from Microsoft Defender, the built-in antivirus."),
}

# key: (label, sentence, about)
_EDGES = {
    "structure": {
        "CONTAINS": ("contains", "{a} contains {b}", "The second thing sits inside the first, like a file in a folder."),
        "RUNS_ON": ("runs on", "{a} runs on {b}", "The machine this program was seen running on."),
        "PROGRAM_FILE": ("program file", "{a} was started from the file {b}", "The file on disk behind a running program. An unexpected folder is worth a look."),
        "OFFERED_BY": ("offered by", "{a} is offered by {b}", "The machine that answers on this protocol."),
        "SHARE_ON": ("share on", "{a} is a shared folder on {b}", "The machine that holds this shared folder."),
        "ACCOUNT_OF": ("account of", "{a} is the computer account of {b}", "Every machine in a Windows domain has its own account, with a name ending in $."),
        "PROFILE_OF": ("profile of", "{a} is the personal folder of {b}", "The folder under Users that holds one person's files and settings."),
        "SERVED_BY": ("served by", "{a} is a website served by {b}", "The web server that hosts this site."),
        "TICKET_FOR": ("ticket for", "{a} is a service on {b}", "Kerberos tickets with this name are used to reach a service on this machine."),
    },
    "programs": {
        "CREATED": ("started", "{a} started {b}", "One program started another. Normal all day long; a parent that does not usually start this child is worth a look."),
        "RAN": ("ran", "{a} ran {b}", "The program ran with this account's rights. SYSTEM is Windows itself. An account running a program it never used before is worth a look."),
        "RAN_PROGRAMS_ON": ("ran programs on", "{a} ran programs on {b}", "The account's programs ran on this machine. An account on a machine it never used before is worth a look."),
        "READ_MEMORY": ("opened memory of", "{a} opened the memory of {b}", "One program opened another with some access rights. Antivirus and Windows do this often. An unusual program opening lsass, which holds sign-in secrets, is worth a look."),
    },
    "files": {
        "WROTE_FILE": ("wrote", "{a} wrote the file {b}", "A program created or changed a file. A new program or script in a temporary or website folder is worth a look."),
        "USED_FILE": ("used", "{a} used the file {b}", "A program opened, loaded or was given this file. A script or library from a user's folder is worth a look."),
        "OPENED_SHARE": ("opened share", "{a} opened the shared folder {b}", "An account opened a folder over the network. ADMIN$ and C$ are for administrators; new use of them is worth a look."),
    },
    "network": {
        "HTTP": ("HTTP", "{a} made a web (HTTP) connection to {b}", "Web traffic without encryption. A server or odd program reaching a new outside address is worth a look."),
        "HTTPS": ("HTTPS", "{a} made an encrypted web (HTTPS) connection to {b}", "Normal encrypted web traffic. A program that is not a browser or updater calling one new address regularly is worth a look."),
        "DNS": ("DNS", "{a} sent DNS traffic to {b}", "DNS turns names into addresses. Inside machines normally ask the company DNS server, not an outside one."),
        "SMB": ("SMB", "{a} connected to {b} over file sharing (SMB)", "Windows file sharing, also used for remote administration. A workstation connecting to many other machines is worth a look."),
        "RDP": ("RDP", "{a} opened a remote desktop connection to {b}", "Remote desktop: using another machine's screen. A pair of machines that never did this before is worth a look."),
        "WINRM": ("WinRM", "{a} connected to {b} over remote management (WinRM)", "Runs PowerShell commands on another machine. Normal for administrators; unusual from an ordinary workstation."),
        "KERBEROS": ("Kerberos", "{a} contacted {b} for sign-in tickets (Kerberos)", "The normal Windows sign-in protocol. It should go to a domain controller, the server that checks sign-ins."),
        "LDAP": ("LDAP", "{a} contacted the directory on {b} (LDAP)", "Looks up users, groups and computers. Very common; many lookups by a new program are worth a look."),
        "RPC": ("RPC", "{a} called a Windows service on {b} (RPC)", "Lets one Windows machine ask another to do something. Common; a new pair of machines is worth a look."),
        "MSSQL": ("MSSQL", "{a} connected to the Microsoft SQL database on {b}", "Database traffic. Normal from application servers; a new client machine is worth a look."),
        "MYSQL": ("MySQL", "{a} connected to the MySQL database on {b}", "Database traffic. Normal from application servers; a new client machine is worth a look."),
        "FTP": ("FTP", "{a} connected to {b} for file transfer (FTP)", "An old way to move files, without encryption. New use towards an outside address is worth a look."),
        "SSH": ("SSH", "{a} opened a secure shell connection to {b} (SSH)", "Encrypted remote command line, which can also carry other traffic. Uncommon on Windows workstations."),
        "OTHER_PORT": ("other port", "{a} connected to {b} on a port without a known name", "The port number does not match a protocol known here. Often harmless; check the port, the program and the address."),
        "DNS_LOOKUP": ("looked up", "{a} looked up the name {b}", "A question for the address behind a name. Many long, random-looking names under one domain are worth a look."),
        "RESOLVES_TO": ("resolves to", "{a} resolves to the address {b}", "The address DNS gave for this name. Big sites have many addresses, so changes are normal."),
    },
    "web": {
        "HTTP_GET": ("GET", "{a} asked for the page {b}", "A request to read a page. Many different or missing pages in a short time can mean someone is exploring the site."),
        "HTTP_POST": ("POST", "{a} sent data to the page {b}", "A request that sends data, such as a form or upload. Posts to a page that is new today are worth a look."),
        "HTTP_OTHER": ("other request", "{a} sent another kind of web request to {b}", "Methods such as HEAD, PUT or OPTIONS. PUT can upload files, so new use is worth a look."),
    },
    "signin": {
        "LOGON_INTERACTIVE": ("signed in at", "{a} signed in at the screen of {b}", "Someone signed in or unlocked the machine directly. Normal for a person's own workstation."),
        "LOGON_NETWORK": ("network sign-in", "{a} signed in to {b} over the network", "Used by file sharing and many other protocols. Very common; an account reaching many new machines is worth a look."),
        "LOGON_RDP": ("remote desktop sign-in", "{a} signed in to {b} by remote desktop", "A remote screen session. A new account and machine pair is worth a look."),
        "LOGON_SERVICE": ("service sign-in", "{a} signed in on {b} to run a service", "Windows signs in an account to run a background service. A person's account here is unusual."),
        "LOGON_OTHER": ("other sign-in", "{a} signed in to {b} in another way", "Scheduled jobs, 'run as' and rarer types. The sign-in type in the record says which."),
        "LOGON_FAILED": ("failed sign-in", "{a} failed to sign in to {b}", "Often a mistyped or old password. Many accounts failing from one place, or many failures then a success, is worth a look."),
        "LOGOFF": ("signed out", "{a} signed out of {b}", "The end of a session. Normal; useful to see how long a session lasted."),
        "ADMIN_RIGHTS": ("got admin rights", "{a} received administrator rights on {b}", "The session had powerful rights. Normal for administrators, SYSTEM and some services; new for an ordinary user is worth a look."),
        "SIGNED_IN_FROM": ("signed in from", "{a} signed in from {b}", "The machine the sign-in came from. One account coming from many new machines is worth a look."),
        "TGT_REQUEST": ("asked for first ticket", "{a} asked for a sign-in ticket from {b}", "The first Kerberos step of a sign-in (a TGT). Normal every day; many failures for different accounts are worth a look."),
        "TICKET_REQUEST": ("asked for ticket", "{a} asked for a ticket for {b}", "Kerberos gives one ticket per service. Normal; one account asking for many services in a short time is worth a look."),
        "NTLM_CHECK": ("password check", "{a} had a password check (NTLM) for {b}", "NTLM is the older Windows sign-in method, still common. New use by an important account is worth a look."),
    },
    "lasting": {
        "INSTALLED_SERVICE": ("installed service", "{a} got the new service {b}", "A service is a background program that can start with Windows. Installers add them; a random name or a command inside is worth a look."),
        "SERVICE_RUNS": ("service runs", "{a} runs the file {b}", "The program behind a service. A file in a temporary or user folder is worth a look."),
        "CREATED_TASK": ("created task", "{a} got the new scheduled task {b}", "A task runs a program at set times. Updaters add them; one that runs a script from a user folder is worth a look."),
        "TASK_RUNS": ("task runs", "{a} runs the file {b}", "The program behind a scheduled task. A file in a temporary or user folder is worth a look."),
    },
    "directory": {
        "CREATED_ACCOUNT": ("created account", "{a} created the account {b}", "Normal work for administrators. An account made at an odd time or by an ordinary user is worth a look."),
        "RESET_PASSWORD": ("reset password", "{a} reset the password of {b}", "Normal help desk work. A reset of an administrator or service account is worth a look."),
        "CHANGED_ACCOUNT": ("changed account", "{a} changed the account {b}", "Account settings were edited. Check which setting changed and who did it."),
        "ADDED_TO_GROUP": ("group change", "{a} was added to the group {b}", "Groups give rights to their members. Someone added to a powerful group such as Domain Admins is worth a look."),
        "COPIED_DIRECTORY": ("copied directory", "{a} asked to copy directory data from {b}", "Domain controllers copy the account database between themselves. A person's account doing this is worth a close look, because the data includes password hashes."),
        "GOT_CERTIFICATE": ("got certificate", "{a} got a certificate from {b}", "A certificate can be used to sign in. Normal for machines and users; a name in it that is not the requester's is worth a look."),
        "CLAIMS_NAME": ("names", "{a} carries the name {b}", "The identity named in a certificate request. If it is a different, more powerful account than the one that asked, it is worth a close look."),
        "CLEARED_LOG": ("cleared log", "{a} cleared an event log on {b}", "Old records were deleted. Rare in daily work, so check who did it and why."),
        "CHANGED_OBJECT": ("changed object", "{a} changed the directory entry {b}", "An entry in the company directory was edited. Changes to rights, policies or powerful accounts are worth a look."),
    },
    "protection": {
        "DEFENDER_EVENT": ("Defender event", "Defender recorded an event linking {a} and {b}", "Routine antivirus messages such as scans and updates. Protection being turned off is worth a look."),
        "DEFENDER_ALERT": ("Defender alert", "Defender raised an alert linking {a} and {b}", "The antivirus found something it did not like. Check the file and whether it was blocked; false alarms happen."),
    },
}
EDGE_TYPES = {k: {"label": lab, "family": fam, "structural": fam == "structure", "sentence": s, "about": about}
              for fam, rows in _EDGES.items() for k, (lab, s, about) in rows.items()}

NODE_TYPES = {k: dict(zip(("label", "plural", "shape", "about"), v)) for k, v in {
    "machine": ("Machine", "Machines", "square", "A computer in the company: a workstation or a server."),
    "account": ("Account", "Accounts", "person", "A name that can sign in: a person, a service or a computer."),
    "group": ("Group", "Groups", "ring", "A set of accounts that share the same rights."),
    "process": ("Program", "Programs", "gear", "One program seen running on one machine."),
    "program_file": ("Program file", "Program files", "hexagon", "A file that can run, such as an .exe. Its folder says a lot about it."),
    "file": ("File", "Files", "page", "A document, script, library or other file."),
    "folder": ("Folder", "Folders", "folder", "A folder on a disk."),
    "drive": ("Drive", "Drives", "rounded", "A disk of a machine, such as C:."),
    "door": ("Door", "Doors", "door", "A protocol that a machine offers to others, such as remote desktop on a server."),
    "service": ("Service", "Services", "diamond", "A background program managed by Windows. It can start with the machine."),
    "task": ("Scheduled task", "Scheduled tasks", "clock", "A job that Windows runs at set times or events."),
    "share": ("Shared folder", "Shared folders", "folder", "A folder that other machines can open over the network."),
    "site": ("Website", "Websites", "globe", "A website or a part of one."),
    "url": ("Web page", "Web pages", "triangle", "One page or script on a website."),
    "domain": ("Domain name", "Domain names", "globe", "A name on the internet or inside the company, such as github.com."),
    "address": ("Address", "Addresses", "circle", "A network (IP) address that is not matched to a known machine."),
    "ticket_service": ("Ticket service", "Ticket services", "diamond", "A service name that accounts ask Kerberos tickets for."),
    "product": ("Product", "Products", "rounded", "A security or system product that wrote records, such as Defender."),
    "bundle": ("Bundle", "Bundles", "stack", "Many look-alike things drawn as one to keep the picture readable."),
}.items()}

_PORTS = {p: key for key, ports in {
    "FTP": (20, 21), "SSH": (22,), "DNS": (53,), "HTTP": (80, 8080), "HTTPS": (443, 8443), "KERBEROS": (88, 464), "RPC": (135,),
    "SMB": (139, 445), "LDAP": (389, 636, 3268, 3269), "MSSQL": (1433,), "MYSQL": (3306,), "RDP": (3389,), "WINRM": (5985, 5986),
}.items() for p in ports}
_TICKETS = {"cifs": "SMB", "ldap": "LDAP", "http": "HTTP", "mssqlsvc": "MSSQL", "termsrv": "RDP", "host": "RPC", "wsman": "WINRM",
            "dns": "DNS", "krbtgt": "KERBEROS"}

_PROGRAMS = {
    "chrome": "Google Chrome, a web browser. Many web connections are normal.",
    "msedge": "Microsoft Edge, a web browser. Many web connections are normal.",
    "teams": "Microsoft Teams, chat and meetings. It is online all day.",
    "outlook": "Microsoft Outlook, the mail program. Opening documents and links is normal; starting script tools is worth a look.",
    "winword": "Microsoft Word. Starting script tools or loading odd files is worth a look.",
    "excel": "Microsoft Excel. Starting script tools or loading odd files is worth a look.",
    "powerpnt": "Microsoft PowerPoint. Starting script tools is worth a look.",
    "code": "Visual Studio Code, an editor for programmers. Starting shells is normal for it.",
    "onedrive": "Microsoft OneDrive, which syncs files to the cloud. It normally runs from the user's AppData folder.",
    "explorer": "The Windows desktop and file browser. It is the usual parent of programs a person opens.",
    "svchost": "Hosts Windows' own services. Many copies are normal; it belongs in System32 and is started by services.",
    "services": "The Windows service manager. It starts background services.",
    "lsass": "Checks sign-ins and keeps sign-in secrets in memory. An unusual program reading its memory is worth a look.",
    "taskhostw": "Runs scheduled jobs that are part of Windows.",
    "taskeng": "The scheduled task runner of older Windows versions.",
    "microsoftedgeupdate": "Keeps Microsoft Edge up to date. Regular web connections are normal.",
    "googleupdate": "Keeps Google programs up to date. Regular web connections are normal.",
    "wmiprvse": "Answers management requests (WMI), also from other machines. Starting a shell is worth a look.",
    "gpupdate": "Refreshes company settings (group policy) on a machine.",
    "mmc": "The window behind Windows administration tools. Normal for administrators.",
    "dns": "The Windows DNS server. Normal on a domain controller or DNS server.",
    "msmpeng": "Microsoft Defender, the built-in antivirus. It opens many files and programs.",
    "werfault": "Windows error reporting. It opens a program's memory after a crash.",
    "werfaultsecure": "Windows error reporting for protected programs.",
    "msiexec": "The Windows installer. Installing a package from the web or a temporary folder is worth a look.",
    "cmd": "The Windows command line. Used by people and scripts; look at who started it and the command.",
    "powershell": "A powerful command line for administrators and scripts. Hidden or encoded commands are worth a look.",
    "pwsh": "The newer version of PowerShell. Hidden or encoded commands are worth a look.",
    "wscript": "Runs Windows script files in the background. A script from Downloads or Temp is worth a look.",
    "cscript": "Runs Windows script files in a command window. A script from Downloads or Temp is worth a look.",
    "mshta": "Runs HTML applications, a kind of script. Rarely needed today, so a web address in its command is worth a look.",
    "rundll32": "Runs code from a library (DLL). Windows uses it often; a library in a user folder is worth a look.",
    "regsvr32": "Registers libraries (DLLs) with Windows. A web address or a user folder in its command is worth a look.",
    "regasm": "Registers .NET libraries. Mostly used by installers and developers; a file in a user folder is worth a look.",
    "odbcconf": "Sets up database drivers. Rarely seen; it can also load a library, so check its command.",
    "certutil": "Manages certificates. It can also download and decode files, so check its command.",
    "psexesvc": "The remote side of PsExec, a tool that runs commands on another machine. Some administrators use it; check who and from where.",
    "curl": "Downloads or sends data from the command line. Check the address and where the file went.",
    "vssadmin": "Manages disk snapshots (shadow copies). Creating one to copy locked files, or deleting them, is worth a look.",
    "wsmprovhost": "Runs PowerShell commands sent from another machine (WinRM). Normal for administrators; check who connected.",
    "w3wp": "The Microsoft web server (IIS) process. Starting a shell is worth a look.",
    "sqlservr": "Microsoft SQL Server, a database. Starting a shell is worth a look.",
    "msdtc": "Coordinates transactions between databases. A normal Windows service that belongs in System32.",
    "ntdsutil": "Maintains the domain account database. It can also make a full copy of it, so any use is worth a look.",
    "wevtutil": "Manages event logs. Clearing a log with it is worth a look.",
    "net": "Shows or changes users, groups and shares. Used by administrators; check the command.",
    "net1": "A helper started by net. Shows or changes users, groups and shares.",
    "nltest": "Shows domain controllers and domain trusts. Mostly used by administrators.",
    "whoami": "Shows the current account and its rights. Harmless alone; started by a server program it is worth a look.",
    "ssh": "Secure shell, an encrypted remote command line. It can also carry other traffic through itself.",
    "python": "Runs Python programs. Normal for developers; unusual on office machines and servers.",
}
_SYS32 = set("svchost services lsass taskhostw taskeng gpupdate mmc dns werfault werfaultsecure msiexec cmd powershell wscript cscript mshta "
             "rundll32 regsvr32 odbcconf certutil vssadmin wsmprovhost w3wp msdtc ntdsutil wevtutil net net1 nltest whoami wmiprvse".split())
_OFFICE = {"winword", "excel", "outlook", "powerpnt"}
_SHELLS = {"cmd", "powershell", "pwsh"}
_SCRIPTS = {"wscript", "cscript", "mshta"}
_LOADERS = {"rundll32", "regsvr32", "regasm", "odbcconf", "certutil"}
_TOOLS = _SHELLS | _SCRIPTS | _LOADERS
_UPDATERS = {"microsoftedgeupdate", "googleupdate"}
_APPS = {"chrome", "msedge", "teams", "outlook", "winword", "excel", "powerpnt", "code", "onedrive"}
_LINEAGE = {
    "wininit": ({"services", "lsass"}, "Windows starts this program at boot."),
    "services": ({"svchost", "dns", "msmpeng", "msiexec", "psexesvc", "msdtc", "sqlservr"} | _UPDATERS, "The service manager starts background services like this one."),
    "svchost": ({"taskhostw", "taskeng", "wmiprvse", "gpupdate", "wsmprovhost", "werfault", "w3wp", "onedrive"} | _UPDATERS, "Windows services start this program as part of normal work."),
    "explorer": (_APPS | _SHELLS | {"mmc"}, "A person opened this program from the desktop or Start menu."),
    "taskeng": (_UPDATERS | {"gpupdate", "taskhostw"}, "The task scheduler starts jobs like this one."),
    "outlook": ({"winword", "excel", "powerpnt", "chrome", "msedge"}, "A person opened an attachment or a link from a mail."),
    "teams": ({"chrome", "msedge", "winword", "excel", "powerpnt"}, "A person opened a link or a file from a chat."),
    "code": (_SHELLS | {"python", "ssh"}, "The editor opens command lines and tools for programmers."),
    "net": ({"net1"}, "The net command always uses this helper."),
}
_TEMP = r"\\(windows\\temp|appdata\\local\\temp|temp|tmp)(\\|$)"


def _path(p):
    return re.sub(r"\\+", r"\\", str(p or "").strip().strip('"').replace("/", "\\"))


def _name(p):
    n = _path(p).rsplit("\\", 1)[-1].lower()
    return n[:-4] if n.endswith(".exe") else n


def _int(n, base=10):
    try:
        return int(n, base) if isinstance(n, str) else int(n)
    except (TypeError, ValueError, OverflowError):
        return -1


def port_type(port):
    n = _int(port)
    return _PORTS.get(n) or ("RPC" if 49152 <= n <= 65535 else "OTHER_PORT")


def ticket_type(spn):
    return _TICKETS.get(re.split(r"[/@]", str(spn or "").strip().lower())[0])


def about_program(basename):
    return _PROGRAMS.get(_name(basename), "")


def about_folder(path):
    raw = _path(path).rstrip("\\"); p = "\\" + raw.lower()
    if re.search(r"\\windows\\temp(\\|$)", p):
        return "Temporary files of Windows and its services. Installers use it; a program that runs from here is worth a look."
    if re.search(r"\\appdata\\local\\temp(\\|$)", p):
        return "A user's temporary files. Installers and browsers use it; a program or script that runs from here is worth a look."
    if re.search(r"\\(system32|syswow64)(\\|$)", p):
        return "Windows' own programs live here. Only installers and administrators should add files."
    if re.search(r"\\appdata\\roaming(\\|$)", p):
        return "Settings of a user's programs. Any program can write here without special rights, so a new program file is worth a look."
    if re.search(r"\\appdata(\\|$)", p):
        return "Data of a user's programs. Some, like OneDrive and Teams, also run from here."
    if re.search(r"\\downloads(\\|$)", p):
        return "Files a person downloaded. A script or program that runs from here is worth a look."
    if re.search(r"\\inetpub(\\|$)", p):
        return "The files of a website. A new script page here can run on the web server, so check who wrote it."
    if re.search(r"\\programdata(\\|$)", p):
        return "Data shared by all users of a machine. Many programs write here; a program that runs directly from here is worth a look."
    if re.search(r"\\program files( \(x86\))?(\\|$)", p):
        return "The normal home of installed programs. Adding files here needs administrator rights."
    m = re.search(r"\\users\\([^\\]+)", p)
    if m:
        if m[1] == "public":
            return "A folder every user of the machine can write to. Programs rarely run from here, so that is worth a look."
        return "The personal files and settings of " + raw[m.start(1) - 1:m.end(1) - 1] + "."
    if p.endswith("\\users"):
        return "Holds one personal folder for each user of the machine."
    if re.search(_TEMP, p):
        return "Temporary files. A program that runs from here is worth a look."
    if re.search(r"\\windows(\\|$)", p):
        return "The Windows system folder. Most of it changes only with updates and installs."
    return ""


_KINDS = {
    "exe": "A program.", "dll": "A library: code that other programs load.", "sys": "A driver: code that runs deep inside Windows.",
    "msi": "An installer package.", "bat": "A command script.", "cmd": "A command script.", "ps1": "A PowerShell script.",
    "vbs": "A Windows script.", "js": "A script, for a web page or for Windows.", "hta": "An HTML application, a kind of script.",
    "aspx": "A web page that runs code on the server.", "asp": "A web page that runs code on the server.", "php": "A web page that runs code on the server.",
    "jsp": "A web page that runs code on the server.", "docm": "A Word document that can contain macros (small programs).",
    "xlsm": "An Excel workbook that can contain macros (small programs).", "docx": "A Word document.", "xlsx": "An Excel workbook.",
    "pdf": "A PDF document.", "txt": "A text file.", "log": "A log file.", "zip": "An archive: many files packed into one.",
    "7z": "An archive: many files packed into one.", "rar": "An archive: many files packed into one.", "lnk": "A shortcut to another file.",
    "dmp": "A memory dump: a copy of a program's memory. A dump of lsass can hold sign-in secrets.", "tmp": "A temporary file.",
    "pfx": "A certificate with its private key. It can be used to sign in.", "evtx": "A Windows event log.",
}
_RUNS = {"exe", "dll", "msi", "bat", "cmd", "ps1", "vbs", "js", "hta"}


def about_file(path):
    p = _path(path); low = p.lower(); name = low.rsplit("\\", 1)[-1]; n = _name(p)
    ext = name.rsplit(".", 1)[-1] if "." in name else ""
    if name == "ntds.dit":
        return "The domain's account database, with every password hash. Any copy outside its normal folder is worth a close look."
    text = (_PROGRAMS.get(n, "") if ext == "exe" else "") or _KINDS.get(ext, "")
    if not text:
        return ""
    folder = "\\" + low.rsplit("\\", 1)[0] if "\\" in low else ""
    if ext == "exe" and folder:
        home = (r"\\(system32|syswow64|winsxs|servicing)(\\|$)" if n in _SYS32 else r"\\windows(\\(syswow64|winsxs\\.*))?$" if n == "explorer"
                else r"\\(microsoft\.net|winsxs)(\\|$)" if n == "regasm" else "")
        if home and not re.search(home, folder):
            return text + " This copy is outside its normal Windows folder, which is worth a look."
    if ext in _RUNS and re.search(_TEMP + r"|\\downloads(\\|$)|\\users\\public(\\|$)", folder):
        return text + " It sits in a temporary, download or public folder, so check where it came from."
    if ext in {"aspx", "asp", "php", "jsp"}:
        return text + " If it is new, check who wrote it."
    return text


_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def about_address(ip):
    try:
        a = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return ""
    a = getattr(a, "ipv4_mapped", None) or a
    if a.is_unspecified:
        return "Means 'any address' or 'none given'. It is not a real machine."
    if a.is_loopback:
        return "The machine talking to itself."
    if a.is_link_local:
        return "An address a machine gives itself for the local network only."
    if a.is_multicast or str(a) == "255.255.255.255":
        return "A message to many machines at once, not to one machine."
    if any(a in n for n in _PRIVATE if n.version == a.version):
        return "An inside (private) address, used only within company networks."
    if any(a in n for n in _DOC_NETS if n.version == a.version):
        return "An address range reserved for examples. In this simulation it stands for an unknown address on the internet."
    if a.is_global:
        return "An address on the internet. Big sites use many; check which name and program lead to it."
    return "A reserved address, not a normal internet address."


def about_account(name):
    full = str(name or "").strip().lower(); n = full.rsplit("\\", 1)[-1].split("@")[0].strip()
    if not n:
        return ""
    if n == "krbtgt":
        return "The account that signs all Kerberos tickets. Nobody signs in with it; any change to it is worth a look."
    if n.endswith("$"):
        return "A computer account: the machine itself signs in with it. Frequent network sign-ins are normal."
    if n.startswith("svc_") or n.startswith("svc-"):
        return "A service account, used by a program and not a person. Signing in at a screen or from a new machine is worth a look."
    if n == "administrator":
        return "The built-in administrator, with full rights. Use on a new machine is worth a look."
    if n == "system":
        return "Windows itself. It has full rights on its machine and is always active."
    if n in {"local service", "network service"}:
        return "A built-in account for Windows services, with few rights."
    if n in {"anonymous logon", "anonymous"}:
        return "A connection without a name or password. Windows sometimes does this; many from one place are worth a look."
    if n == "guest":
        return "The built-in guest account. It is normally turned off, so use of it is worth a look."
    if re.match(r"(dwm|umfd)-\d+$", n):
        return "A built-in Windows account for drawing the screen."
    return ""


_DOMAINS = {
    "login.microsoftonline.com": "The Microsoft 365 sign-in page.", "outlook.office365.com": "Microsoft 365 mail.",
    "teams.microsoft.com": "Microsoft Teams, chat and meetings.", "windowsupdate.microsoft.com": "Windows updates.",
    "aka.ms": "Microsoft's short links.", "update.googleapis.com": "Updates for Google programs.",
    "fonts.googleapis.com": "Fonts that many websites load from Google.", "cdn.jsdelivr.net": "A public library host that many websites load code from.",
    "github.com": "GitHub, where programmers share code. Downloads by a script are worth a look.", "slack.com": "Slack, a work chat.",
    "google.com": "Google.", "microsoft.com": "Microsoft.", "googleapis.com": "Google services.", "office365.com": "Microsoft 365.",
    "microsoftonline.com": "Microsoft 365 sign-in.", "windowsupdate.com": "Windows updates.", "office.com": "Microsoft 365.",
}


def about_domain(name):
    n = str(name or "").strip().lower().rstrip("."); parts = n.split(".")
    for i in range(len(parts) - 1):
        hit = _DOMAINS.get(".".join(parts[i:]))
        if hit:
            return hit
    if n.endswith((".in-addr.arpa", ".ip6.arpa")):
        return "A reverse lookup: asking for the name behind an address."
    if n.endswith((".local", ".lan", ".internal", ".corp")):
        return "A name inside the company network."
    if len(parts) > 2 and any(len(x) >= 25 for x in parts[:-2]):
        return "Has a very long first part. Some cloud services do this; many different ones under one domain can carry hidden data, which is worth a look."
    return ""


def parent_check(parent_base, child_base):
    p, c = _name(parent_base), _name(child_base)
    if not p or not c:
        return "unknown", "One of the two programs is not known."
    if p in _OFFICE and c in _TOOLS:
        return "unusual", "Office programs rarely need script tools. In this data set it also happens on normal days, so check the command and what came next."
    if p in {"w3wp", "sqlservr"} and c in _TOOLS | {"whoami", "net", "nltest", "curl"}:
        return "unusual", "A web or database server rarely starts command tools. Check the command and the requests just before it."
    if p == "psexesvc":
        return "unusual", "PsExec ran this for someone on another machine. Some administrators work this way; check who connected."
    if p in {"wmiprvse", "wsmprovhost"} and c in _TOOLS:
        return "unusual", "This can be a command sent from another machine. Some administrators work this way; check who connected."
    if p == "services" and c in _TOOLS:
        return "unusual", "A service that runs a command instead of a normal program. Some installers do this; check the service."
    if p == "lsass":
        return "unusual", "The sign-in program hardly ever starts other programs."
    if c in {"svchost", "lsass", "services"} and p not in {"services", "wininit", "svchost", "msmpeng"}:
        return "unusual", "Windows normally starts this program itself, from its service manager or at boot."
    kids, why = _LINEAGE.get(p, ((), ""))
    if c in kids:
        return "expected", why
    if p == c and p in _APPS:
        return "expected", "This program normally runs as several copies of itself."
    if p in _SCRIPTS | _SHELLS and c not in _PROGRAMS:
        return "unusual", "A script or command line started a program not known here. It can be a normal tool; check its folder."
    if p == "explorer" and c in _TOOLS:
        return "unknown", "A person may have opened a script or shortcut. Check which file it was and where it came from."
    if p in {"svchost", "taskeng"} and c in _TOOLS:
        return "unknown", "Often a scheduled task that runs a script. Check the command and which task it belongs to."
    if p in _SHELLS | _SCRIPTS:
        return "unknown", "Command lines and scripts can start anything. The command itself tells more."
    return "unknown", "No rule for this pair. Check whether it also happened on earlier days."


def memory_access(source_base, mask):
    s = _name(source_base); m = _int(str(mask).strip(), 0)
    if m < 0:
        return "The access rights are not known."
    if m & 0x10:
        text = "These rights allow reading" + (" and changing" if m & 0x20 else "") + " the other program's memory."
        if s in {"msmpeng", "werfault", "werfaultsecure"}:
            return text + " That is usually routine for " + ("the antivirus." if s == "msmpeng" else "error reporting.")
        return text + " It also happens on normal days, because some system and security tools ask for it; it matters most when the other program is lsass, which holds sign-in secrets."
    if m & ~0x101400 == 0 and m:
        return "A routine question about the other program, such as its name or state. These rights do not allow reading its memory."
    return "These rights do not include reading the other program's memory."


_LOGONS = {
    2: ("LOGON_INTERACTIVE", "Signed in at the machine itself, with keyboard and screen."),
    3: ("LOGON_NETWORK", "Signed in over the network. Many protocols use this type, not only file sharing."),
    4: ("LOGON_OTHER", "Signed in by a scheduled job (batch)."),
    5: ("LOGON_SERVICE", "Signed in by Windows to run a service."),
    7: ("LOGON_INTERACTIVE", "Unlocked a machine that was already signed in."),
    8: ("LOGON_NETWORK", "Signed in over the network, with the password handed to the server in readable form. Some web servers do this; new use is worth a look."),
    9: ("LOGON_OTHER", "Kept the current session but used another account for network connections ('run as'). Rare for ordinary users."),
    10: ("LOGON_RDP", "Signed in by remote desktop."),
    11: ("LOGON_INTERACTIVE", "Signed in at the machine with a remembered password, without asking the domain controller. Normal for laptops away from the office."),
}


def logon_type(n):
    return _LOGONS.get(_int(n), ("LOGON_OTHER", "Signed in in a way not known here."))
