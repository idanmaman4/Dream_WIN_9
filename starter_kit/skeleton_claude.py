"""Local variant: the same agent, model calls go through the logged-in Claude Code CLI (no API key).
python -m starter_kit.skeleton_claude --api $RANGE_API --token $TOKEN"""
import json
import os
import shutil
import subprocess
import tempfile

import defender_agent as agent

MODEL = "claude-haiku-5-5"
RULES = """

OUTPUT FORMAT. You have no native tools here. Call tools by replying with exactly ONE JSON object and nothing else:
{"calls":[{"name":"<tool>","input":{...}}]}
Input must fit the tool's input_schema. Several calls are allowed. Escape backslashes (CORP\\\\user). TOOLS:
"""
CWD = tempfile.mkdtemp(prefix="cli_")
SEQ = [0]


def render(msgs):
    out = []
    for m in msgs:
        for b in m["content"] if isinstance(m["content"], list) else [{"type": "text", "text": m["content"]}]:
            if b["type"] == "text":
                out.append("[%s]\n%s" % (m["role"].upper(), b["text"]))
            elif b["type"] == "tool_use":
                out.append("[YOUR CALL %s] %s" % (b["name"], json.dumps(b["input"])))
            elif b["type"] == "tool_result":
                out.append("[TOOL RESULT]\n%s" % b["content"])
    return "\n\n".join(out) + "\n\nReply now with the JSON object only."


def parse(s):
    i, dec = s.find("{"), json.JSONDecoder()
    while i >= 0:
        try:
            o = dec.raw_decode(s[i:])[0]
            c = o.get("calls") if "calls" in o else [o]
            c = [c] if isinstance(c, dict) else c
            c = [x for x in c if isinstance(x, dict) and isinstance(x.get("name"), str)]
            if c:
                return c
        except (ValueError, TypeError):
            pass
        i = s.find("{", i + 1)
    raise ValueError("no JSON tool call in reply: %s" % s[:80])


def cli(body, timeout):
    exe = shutil.which("claude")
    if not exe:
        raise RuntimeError("claude CLI not found")
    tools = "\n".join(json.dumps({k: t[k] for k in ("name", "description", "input_schema")}, separators=(",", ":")) for t in body["tools"])
    system = "".join(b["text"] for b in body["system"]) + RULES + tools
    env = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "CLAUDECODE")}
    p = subprocess.run([exe, "-p", "--model", MODEL, "--effort", "low", "--tools", "", "--strict-mcp-config", "--setting-sources", "", "--no-session-persistence",
                        "--output-format", "json", "--system-prompt", system], input=render(body["messages"]), capture_output=True, text=True, timeout=timeout + 10, cwd=CWD, env=env)
    try:
        d = json.loads(p.stdout)
    except ValueError:
        raise RuntimeError("CLI failed (%s): %s" % (p.returncode, (p.stderr or p.stdout)[:160])) from None
    if d.get("is_error"):
        raise RuntimeError("CLI error: %s" % str(d.get("result"))[:160])
    out = []
    for c in parse(d.get("result") or ""):
        SEQ[0] += 1
        i = c.get("input")
        out.append({"type": "tool_use", "id": "cli_%d" % SEQ[0], "name": c["name"], "input": i if isinstance(i, dict) else {}})
    return {"role": "assistant", "content": out, "stop_reason": "tool_use", "usage": d.get("usage") or {}}


agent.TRANSPORT = cli

if __name__ == "__main__":
    agent.main()
