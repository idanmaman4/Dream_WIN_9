# Graph contract (engine <-> knowledge <-> page)

## Node types
machine, account, group, process, program_file, file, folder, drive, door, service, task, share, site, url, domain, address, ticket_service, product, bundle
- process = one program on one machine. A path is split: drive C: -> folder Windows -> file x.exe. A URL is split: site -> api -> api_v2 -> hello.php.
- door = a protocol offered by a machine, e.g. "RDP on SRV-SQL01". Inside connections go machine -RDP-> door -OFFERED_BY-> machine.
- bundle = many look-alike nodes shown as one (e.g. "72 addresses"); `members` lists examples.

## Edge types (key -> meaning). Structural ones describe how things belong together and have no meaningful count.
structure: CONTAINS (parent->child) RUNS_ON (process->machine) PROGRAM_FILE (process->file) OFFERED_BY (door->machine) SHARE_ON (share->machine) ACCOUNT_OF (computer account->machine) PROFILE_OF (folder->account) SERVED_BY (site->machine) TICKET_FOR (ticket_service->machine)
programs: CREATED (process->process) RAN (account->process) RAN_PROGRAMS_ON (account->machine) READ_MEMORY (process->process)
files: WROTE_FILE (process->file) USED_FILE (process->file) OPENED_SHARE (account->share)
network: HTTP HTTPS DNS SMB RDP WINRM KERBEROS LDAP RPC MSSQL MYSQL FTP SSH OTHER_PORT (machine or process -> door or address) DNS_LOOKUP (machine or process->domain) RESOLVES_TO (domain->address)
web: HTTP_GET HTTP_POST HTTP_OTHER (machine or address -> url)
signin: LOGON_INTERACTIVE LOGON_NETWORK LOGON_RDP LOGON_SERVICE LOGON_OTHER LOGON_FAILED LOGOFF ADMIN_RIGHTS (account->machine) SIGNED_IN_FROM (account->source machine) TGT_REQUEST TICKET_REQUEST (account->ticket_service) NTLM_CHECK (account->machine)
lasting: INSTALLED_SERVICE (machine->service) SERVICE_RUNS (service->file) CREATED_TASK (machine->task) TASK_RUNS (task->file)
directory: CREATED_ACCOUNT RESET_PASSWORD CHANGED_ACCOUNT ADDED_TO_GROUP COPIED_DIRECTORY GOT_CERTIFICATE CLAIMS_NAME CLEARED_LOG CHANGED_OBJECT
protection: DEFENDER_EVENT DEFENDER_ALERT

## graph_knowledge.py (standard library only, no I/O)
FAMILIES = {family: {"label","color_light","color_dark","about"}}
EDGE_TYPES = {KEY: {"label": "RDP", "family": "network", "structural": False, "sentence": "{a} opened a remote desktop to {b}", "about": "plain meaning, and what to watch for"}}   (every key above)
NODE_TYPES = {type: {"label": "Machine", "plural": "Machines", "shape": "...", "about": "..."}}   (every type above)
port_type(port: int) -> edge key ("OTHER_PORT" if unknown)
ticket_type(spn: str) -> edge key of the protocol a ticket is for, or None
about_program(basename: str) -> plain sentence or ""       about_folder(path: str) -> plain sentence or ""
about_file(path: str) -> plain sentence or ""               about_address(ip: str) -> plain sentence or ""
about_account(name: str) -> plain sentence or ""            about_domain(name: str) -> plain sentence or ""
parent_check(parent_base: str, child_base: str) -> ("expected"|"unusual"|"unknown", plain reason)
memory_access(source_base: str, mask: str) -> plain sentence
logon_type(n: int) -> (edge key, plain sentence)

## HTTP API (graph_server.py). JSON unless noted; errors are {"error": "..."} with 4xx.
GET /                         the page (graph_page.html)
GET /api/datasets             {"datasets":[{"name","title"}],"current"}
GET /api/graph?data=NAME      {"meta":{"title","live_day","records","coverage":{source:[first,last]}},"families","node_types","edge_types",
                               "nodes":[NODE],"edges":[EDGE]}
  NODE = {"id","type","label","status","base","live","host"(machine node id if it belongs inside a machine, else null),"parent"(containing folder/site id or null),"role"?,"flag"?(0-3, highest warning level)}
  EDGE = {"id","a","b","type","count","base","live","status"}
  EDGE may also have "part_of" (edge id: a program-level edge already counted in that machine-level edge; do not add both)
  and "routine": true (new today, but such new pairs are common; /api/edge gives the reason in "note")
  count = the largest count in any single log, never the sum of several logs
  status = "new" (only on the live day) | "both" | "old" (only before the live day)
GET /api/node?data=&id=       {"id","type","label","status","base","live","first","last","about","facts":[[name,value]],"members":[...],"runs":[{"time","parent","account","command"}] (processes: newest first, at most 10),"edges":[EDGE + "other_label","sentence"]}
GET /api/edge?data=&id=       {EDGE..., "first","last","sentence","about","sources":{log:[base,live]},"details":[[text,count]],"samples":[{record}]}
GET /api/path?data=&a=&b=     {"steps":[{"node":id,"edge":id or null,"sentence"}]} (empty steps if none)
GET /api/story?data=          {"summary":"text","findings":[{"level":1-3,"title","technique","machine","start","end","text","nodes":[id],"edges":[id]}]} oldest first
GET /api/brief?data=&about=   text/plain: a short description of the graph (or one node) in simple English, for people and LLMs
