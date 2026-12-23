"""A small client for your team's range API. Standard library only.

    client = RangeClient("http://localhost:8101", api_key="...")   # the key you were given
    client.hosts()                              # every host: id, hostname, role, isolated, encrypted
    client.logs("sysmon", event_id=1, limit=50)   # filter with host=/event_id=/contains=/since=
    client.isolate("WKS03")
    client.score()

With dry_run=True the actions are printed instead of sent; reading still works, so you can
test your agent's decisions without changing the world.
"""
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional

LOG_KINDS = ("eventlog", "sysmon", "defender", "dnsserver", "network", "firewall", "weblogs", "linux")


class RangeError(Exception):
    pass


class RangeClient:
    def __init__(self, base_url: str, dry_run: bool = False, say: Callable[[str], None] = print,
                 api_key: str = "", token: str = "") -> None:
        # Tolerate a bare host (e.g. "d1xp4qmsn86get.cloudfront.net" or "localhost:8101") with no
        # scheme -- urllib needs one, so default to https:// (http:// for localhost/127.0.0.1).
        base = (base_url or "").strip().rstrip("/")
        if base and "://" not in base:
            local = base.startswith(("localhost", "127.0.0.1", "0.0.0.0", "[::1]"))
            base = ("http://" if local else "https://") + base
        self.base = base
        self.dry_run = dry_run
        self.say = say
        self.api_key = api_key              # your team's key; the range refuses requests without it
        self.token = token                  # driver token — only needed to start/stop the attacker

    def _call(self, method: str, path: str, body: Optional[dict] = None) -> Any:
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["x-team-key"] = self.api_key
        if self.token:
            headers["X-Org-Token"] = self.token
        req = urllib.request.Request(self.base + path, method=method, headers=headers,
                                     data=None if body is None else json.dumps(body).encode())
        # Connection-level failures (range briefly unreachable, transient local ephemeral-port
        # exhaustion under heavy parallel load, read timeout) raise urllib.error.URLError -- NOT an
        # HTTPError. Retry a few times with a short backoff so one blip doesn't kill the agent; if it
        # still fails, raise RangeError so the agent's loop skips this round instead of CRASHING
        # (an uncaught URLError exits the process and the run is scored as a crash).
        last = None
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as e:
                # a real HTTP response (4xx/5xx) -- not a connection problem; don't retry.
                raise RangeError(f"{method} {path} -> HTTP {e.code}: {e.read()[:300]!r}") from None
            except urllib.error.URLError as e:
                last = e
                time.sleep(0.5 * (attempt + 1))   # 0.5s, 1s, 1.5s between tries
        raise RangeError(f"{method} {path} -> connection error after retries: "
                         f"{getattr(last, 'reason', last)}") from None

    def _act(self, path: str, body: dict) -> dict:
        if self.dry_run:
            self.say(f"[dry-run] POST {path} {json.dumps(body)}")
            return {"dry_run": True}
        return self._call("POST", path, body)

    # -- looking ---------------------------------------------------------------------------
    def hosts(self) -> list[dict]:
        return self._call("GET", "/hosts")["hosts"]

    def host(self, host: str) -> dict:
        """Processes, autoruns, services, scheduled tasks, local users, connections of one host."""
        return self._call("GET", f"/host/{urllib.parse.quote(host)}")

    def stats(self, **filters) -> dict:
        """Log counts by source, host and day: start here to size a question before asking it."""
        return self._call("GET", "/logs/stats" + _query(filters))

    def logs(self, kind: str, **filters) -> dict:
        """kind is one of LOG_KINDS. Filters: host, event_id, since, until, contains, limit, offset,
        count_only, group_by (source, host, event_id, channel, day, hour)."""
        if kind not in LOG_KINDS:
            raise ValueError(f"kind must be one of {LOG_KINDS}")
        return self._call("GET", f"/logs/{kind}" + _query(filters))

    def logs_latest(self, kind: str, n: int = 200, **filters) -> dict:
        """The newest n matches. Plain `logs` returns the OLDEST matches first, so in a busy world a
        new event can sit beyond the first page; use this (or `since`) to see what just happened."""
        total = self.logs(kind, count_only=True, **filters)["count"]
        return self.logs(kind, offset=max(0, total - n), limit=n, **filters)

    def host_logs(self, host: str, **filters) -> dict:
        """Everything about one machine from every source, newest first."""
        return self._call("GET", f"/logs/host/{urllib.parse.quote(host)}" + _query(filters))

    def score(self) -> dict:
        """Your LIVE partial score: `live_score` out of `max_live_score`, plus its parts
        (availability / encryption-avoided / query-efficiency) and `availability_now`. This
        is the ground-truth-free slice of the grade; the full 0–100 score (which also weighs
        containment, precision and credential exposure) is the organizer's and shows on the
        leaderboard, not here."""
        return self._call("GET", "/score")

    def scorecard(self) -> dict:
        """The full per-run grade, including score_v2 (0-100: containment +
        encryption-avoided + availability + precision + query-efficiency) and the outcome.

        Revealed to your team token ONLY AFTER the run ends (the attacker is evicted,
        breached, contained, or gives up). While the run is still live this returns 409 --
        use `score()` for the live partial score (availability + encryption-avoided +
        query-efficiency) during the run. So you investigate on the half you can see, then
        learn your full grade once the round is over. Needs the driver token
        (RangeClient(..., token=...)). Never exposes ground truth (patient zero, IOCs)."""
        return self._call("GET", "/sim/scorecard")

    def report_ai_usage(self, model: str, input_tokens: int, output_tokens: int,
                        calls: int = 0) -> dict:
        """Report your agent's CUMULATIVE token usage so the range can show your AI cost on
        the score modal + report (priced consistently; reporting-only, not scored yet). The
        skeleton calls this for you each round. Needs the driver token."""
        return self._call("POST", "/sim/ai_spend", {
            "model": model, "input_tokens": int(input_tokens),
            "output_tokens": int(output_tokens), "calls": int(calls)})

    # -- controlling the attacker (needs the driver token passed to RangeClient) -----------
    def start_attack(self) -> dict:
        """Start the attacker. It then runs on its own and streams logs into your SIEM —
        you never see the attacker, only what it does. Call once, then defend. Needs the
        driver token (RangeClient(..., token=...))."""
        return self._call("POST", "/sim/start", {})

    def stop_attack(self) -> dict:
        """Stop the running attacker (your world and its logs stay)."""
        return self._call("POST", "/sim/stop", {})

    def reset(self, seed: Optional[int] = None) -> dict:
        """Rebuild your range for a fresh run (new world + attack). Then start_attack()
        again to replay. Needs the driver token. NOTE: `seed` (and the attacker's head start)
        are ORGANIZER-only — a team reset always gets a fresh, secret, random world at the
        configured difficulty, so you can't pin a seed to memorize it or weaken the attack."""
        q = f"?seed={seed}" if seed is not None else ""
        return self._call("POST", f"/sim/reset{q}", {})

    # -- acting ----------------------------------------------------------------------------
    def isolate(self, host: str) -> dict:
        return self._act("/actions/isolate", {"host": host})

    def unisolate(self, host: str) -> dict:
        return self._act("/actions/unisolate", {"host": host})

    def sinkhole(self, domain: str) -> dict:
        """DNS-sinkhole a malicious domain without touching any IP — surgical when a bad
        domain rides a shared/CDN-fronted address you don't want to block wholesale."""
        return self._act("/actions/sinkhole", {"ioc": domain})

    def shutdown_all(self) -> dict:
        """EMERGENCY last resort: isolate every host at once (pull the plug). Halts an
        in-progress ransomware rollout but takes the whole business offline (~0 availability)."""
        return self._act("/actions/shutdown_all", {})

    def kill_process(self, host: str, pid: int) -> dict:
        return self._act("/actions/kill_process", {"host": host, "pid": pid})

    def remove_persistence(self, host: str, artifact_id: str) -> dict:
        return self._act("/actions/remove_persistence", {"host": host, "artifact_id": artifact_id})

    def disable_account(self, user: str) -> dict:
        return self._act("/actions/disable_account", {"user": user})

    def reset_credentials(self, user: str) -> dict:
        return self._act("/actions/reset_credentials", {"user": user})

    def block_ioc(self, ioc: str) -> dict:
        """Block an indicator: an IP address or a domain."""
        return self._act("/actions/block_ioc", {"ioc": ioc})

    def declare(self, compromised_hosts=(), iocs=(), techniques=(), malicious_accounts=()) -> dict:
        return self._act("/declare", {"compromised_hosts": list(compromised_hosts), "iocs": list(iocs),
                                      "techniques": list(techniques), "malicious_accounts": list(malicious_accounts)})


def _query(filters: dict) -> str:
    clean = {k: v for k, v in filters.items() if v is not None}
    return "?" + urllib.parse.urlencode(clean) if clean else ""
