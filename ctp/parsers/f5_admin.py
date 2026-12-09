"""F5 BIG-IP management-plane records: who signed in to the BIG-IP, from where, and what they changed.

These are not network connections. Each line becomes one event of stream ``f5_admin`` whose fields
are flat and named the same way for every kind of record (see ``COLUMNS``); ctp/f5admin.py turns
them into ``normalized/f5_admin.parquet`` and flags the ones that sit near suspicious traffic.

Record shapes, and where each was read (all checked 2026-12-09):

* Configuration changes, /var/log/audit, mcpd message 01070417 at level 5 ("Auditing User
  Access", BIG-IP 21.1.0 user account administration guide: MCP audit levels Enable / Verbose /
  Debug; F5 bug 591305 and 1281661 for the shape and the 8,192-byte cut-off)::

      notice mcpd[6760]: 01070417:5: AUDIT - client tmui, user admin - transaction #29194914-3 -
      object 0 - modify { virtual_server { virtual_server_name "/Common/vs" ... } } [Status=Command OK]

  ``client`` is the interface: tmui (Configuration utility), "tmsh, tmsh-pid-N", icrd_child or
  restjavad (iControl REST), Unknown.
* tmsh commands, /var/log/audit, 01420002 at level 5 (same guide: tmsh audit, on by default;
  F5 bug 463468)::

      notice tmsh[29617]: 01420002:5: AUDIT - pid=29617 user=admin folder=/Common module=(tmos)#
      status=[Command OK] cmd_data=modify ltm virtual vs_web profiles replace-all-with { tcp }

  iControl REST calls that run tmsh show up the same way from ``icrd_child``.
* Sign-ins, /var/log/secure and /var/log/audit, ``<daemon>(pam_audit)`` (same guide, "Auditing
  login activity"; F5 bug 744188 for the first iControl REST sign-in, fixed in 15.0.0)::

      info httpd(pam_audit)[13810]: 01070417:6: AUDIT - user admin - RAW: httpd(pam_audit):
      user=admin(admin) partition=[All] level=Administrator tty=(unknown) host=172.18.5.167
      attempts=1 start="Mon Jul  6 22:37:49 2020" end="Mon Jul  6 22:37:49 2020"
      notice sshd(pam_audit)[27425]: User=jsmith tty=ssh host=10.0.0.5 failed to login after 3
      attempts (start="..." end="...").

  The daemon is the interface: sshd (SSH), httpd (Configuration utility), rest (iControl REST).
  An sshd record with an ``end`` is a session that ended (a logout).
* pam_bigip_authz "authenticated user U with role N (Role) in partition [P]" and RADIUS / TACACS+
  results, plus the standard OpenSSH lines a BIG-IP writes to /var/log/secure ("Accepted password
  for U from A port P", "Failed password ...", "Invalid user ...") and pam_unix
  "authentication failure; ... rhost=A user=U".

The shape examples also follow F5's own Telemetry Streaming tests (f5-telemetry-streaming 1.41,
messageStreamTestsData.js) and Splunk Connect for Syslog's F5 fixtures. Local test files here are
made up; no real BIG-IP log is kept in this repository.
"""
from __future__ import annotations

import re

from ._util import clean_ip, clean_port
from .juniper import syslog_time

STREAM = "f5_admin"
# every event carries all of these (empty string or None when a record has no such value)
COLUMNS = ("host", "event_type", "user", "client_ip", "client_port", "interface", "daemon", "role",
           "partition", "action", "object_type", "object_name", "command", "status", "succeeded",
           "changes_config", "transaction", "pid", "session_start", "session_end", "raw")
MAX_COMMAND = 2000
MAX_RAW = 4000

# A line has to carry one of these to be read here.
MARKS = re.compile(r"\b0107041[7]:\d+: AUDIT\b|\b01420002:\d+: AUDIT\b|\(pam_audit\)|\bpam_bigip_authz:|"
                   r"\bpam_radius_auth\b|\btac_plus\b|\bpam_tacplus\b")
# marks only a BIG-IP writes: one of these anywhere in a file's first lines makes it an F5 file
STRONG = re.compile(r"\b0107041[7]:\d+: AUDIT\b|\b01420002:\d+: AUDIT\b|\(pam_audit\)|\bpam_bigip_authz:")
# standard OpenSSH / PAM lines: read only inside a file that is already an F5 file
SSHD = re.compile(r"\bsshd\[\d+\]:\s+(?:Accepted|Failed|Invalid user|Connection closed by authenticating user|"
                  r"pam_unix\(sshd:(?:auth|session)\))")

_HEADER = re.compile(r"(?:\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?:slot\d+/)?(?P<host>[\w.\-]+)\s+"
                     r"(?:(?:emerg|alert|crit|err|error|warning|warn|notice|info|debug)\s+)?"
                     r"(?P<proc>[\w\-./]+)(?:\((?P<sub>[\w\-]+)\))?\[(?P<pid>\d+)\]:")
_MCPD = re.compile(r"01070417:\d+: AUDIT - client (?P<client>.*?), user (?P<user>\S+?) - transaction #(?P<tx>[\d\-]+)"
                   r" - object \d+ - (?P<verb>\w+) (?P<body>.*?)(?:\s*\[Status=(?P<status>[^\]]*)\])?\s*$")
_TMSH = re.compile(r"01420002:\d+: AUDIT - pid=(?P<pid>\d+) user=(?P<user>\S+) folder=(?P<folder>\S*) "
                   r"module=\((?P<module>[^)]*)\)#?\s*status=\[(?P<status>[^\]]*)\]\s*cmd_data=(?P<cmd>.*)$")
_PAM_DAEMON = re.compile(r"(?P<daemon>[\w\-]+)\((?:pam_audit|mod_auth_pam)\)(?:\[\d+\])?:")
_KV = re.compile(r'\b(user|User|partition|level|tty|host|attempts|start|end)=("[^"]*"|\[[^\]]*\]|\S+)')
_FAILED = re.compile(r"failed to log ?in after (\d+) attempts?", re.I)
_AUTHZ = re.compile(r"pam_bigip_authz: authenticated user (?P<user>\S+) with role \d+ \((?P<role>[^)]*)\)"
                    r"(?: in partition \[?(?P<part>[^\]\s]*)\]?)?")
_ACCEPTED = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_FAILED = re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
_CLOSED_AUTH = re.compile(r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)")
_PAM_UNIX_FAIL = re.compile(r"pam_unix\((?P<svc>[\w\-]+):auth\): authentication failure;.*?rhost=(?P<ip>\S*)"
                            r"(?:\s+user=(?P<user>\S+))?")
_PAM_UNIX_SESSION = re.compile(r"pam_unix\((?P<svc>[\w\-]+):session\): session (?P<what>opened|closed) for user "
                               r"(?P<user>[^\s(]+)")
_RADIUS = re.compile(r"pam_radius_auth: (?:pam_radius_auth: )?user (?P<user>\S+) (?P<what>successfully authenticated|"
                     r"authentication failed|failed)")
_TACACS = re.compile(r"(?:tac_plus|pam_tacplus)\S*:?.*?\buser(?:name)?[ =:]+'?(?P<user>[\w.@\-]+)'?.*?"
                     r"(?P<what>authentication (?:succeeded|failed|OK|FAIL))", re.I)

# tmsh / mcpd verbs that only read; everything else is treated as a change
READ_ONLY = {"list", "show", "cd", "help", "exit", "quit", "pwd", "query", "query_all", "query_stats", "test"}
INTERFACES = {"tmui": "Configuration utility (web)", "tmsh": "tmsh", "icrd_child": "iControl REST",
              "icrd": "iControl REST", "restjavad": "iControl REST", "rest": "iControl REST",
              "httpd": "Configuration utility (web)", "sshd": "SSH", "login": "console", "su": "su",
              "sudo": "sudo", "unknown": "unknown"}
# tmsh modules: "ltm virtual", "net self", "sys db", "auth user", ...
TMSH_MODULES = {"ltm", "net", "sys", "auth", "security", "gtm", "apm", "asm", "cm", "cli", "util", "analytics",
                "pem", "vcmp", "wom", "ilx", "ifc", "lsn"}


def wants(line: str) -> bool:
    """True when the line is a BIG-IP sign-in, configuration change or audited command."""
    return bool(MARKS.search(line))


def _interface(name: str) -> str:
    key = (name or "").strip().lower()
    if key.startswith("tmsh"):
        key = "tmsh"
    return INTERFACES.get(key, name or "unknown")


def _base(line: str) -> dict:
    rec = dict.fromkeys(COLUMNS, "")
    rec.update(client_port=None, succeeded=None, changes_config=False, pid=None)
    m = _HEADER.search(line[:300])
    if m:
        rec["host"] = m["host"]
        rec["daemon"] = m["proc"]
        rec["pid"] = int(m["pid"])
    text = line.strip()
    rec["raw"] = text if len(text) <= MAX_RAW else text[:MAX_RAW] + "…"
    return rec


def _clip(text: str) -> str:
    text = (text or "").strip()
    return text if len(text) <= MAX_COMMAND else text[:MAX_COMMAND] + "…"


def _ok(status: str) -> bool:
    s = (status or "").strip().lower()
    return s in ("command ok", "ok", "") or s.startswith("command ok")


def _mcpd(m: re.Match, rec: dict) -> dict:
    client = m["client"].strip()
    rec["event_type"] = "config_change"
    rec["user"] = m["user"]
    first = client.split(",")[0].strip()
    rec["interface"] = _interface(first)
    if pid := re.search(r"tmsh-pid-(\d+)", client):
        rec["pid"] = int(pid.group(1))
    rec["transaction"] = m["tx"]
    rec["action"] = m["verb"]
    body = m["body"].strip()
    # "{ virtual_server { virtual_server_name "/Common/vs" ... } }" -> virtual_server, /Common/vs
    if cls := re.match(r"\{\s*(\w+)\s*\{", body):
        rec["object_type"] = cls.group(1)
        name = re.search(r'\b' + re.escape(cls.group(1)) + r'_name\s+"([^"]*)"', body) or \
            re.search(r'\b\w*name\s+"([^"]*)"', body)
        if name:
            rec["object_name"] = name.group(1)
    rec["command"] = _clip(body)
    rec["status"] = (m["status"] or "").strip()
    rec["succeeded"] = _ok(rec["status"]) if m["status"] is not None else None
    rec["changes_config"] = m["verb"].lower() not in READ_ONLY
    if m["status"] is None:
        rec["status"] = "(cut off: the record ended before its status)"
    return rec


def _tmsh(m: re.Match, rec: dict) -> dict:
    cmd = m["cmd"].strip().rstrip(";").strip()
    rec["event_type"] = "command"
    rec["user"] = m["user"]
    rec["pid"] = int(m["pid"])
    rec["partition"] = m["folder"]
    rec["interface"] = _interface(rec["daemon"] or "tmsh")
    rec["status"] = m["status"].strip()
    rec["succeeded"] = _ok(rec["status"])
    rec["command"] = _clip(cmd)
    words = cmd.split()
    if words:
        rec["action"] = words[0]
        rest = words[1:]
        if rest and rest[0] in TMSH_MODULES:
            n = 2 if len(rest) > 1 and not rest[1].startswith(("{", "/")) else 1
            rec["object_type"] = " ".join(rest[:n])
            if len(rest) > n and not rest[n].startswith("{"):
                rec["object_name"] = rest[n]
        elif rest and not rest[0].startswith("{"):
            rec["object_type"] = rest[0]
    rec["changes_config"] = bool(words) and words[0].lower() not in READ_ONLY
    return rec


def _when(value: str) -> str:
    return (value or "").strip().strip('"').strip()


def _pam(line: str, rec: dict) -> dict:
    d = _PAM_DAEMON.search(line)
    daemon = d["daemon"] if d else rec["daemon"]
    rec["daemon"] = daemon
    rec["interface"] = _interface(daemon)
    kv = {k.lower(): v for k, v in _KV.findall(line[line.find("RAW:") + 4 if "RAW:" in line else 0:])}
    user = kv.get("user", "")
    rec["user"] = user.split("(", 1)[0].strip('"')
    host = kv.get("host", "").strip('"')
    rec["client_ip"] = clean_ip(host) or ("" if host in ("", "(unknown)") else host)
    rec["role"] = kv.get("level", "").strip('"')
    rec["partition"] = kv.get("partition", "").strip("[]")
    rec["session_start"] = _when(kv.get("start", ""))
    rec["session_end"] = _when(kv.get("end", "").rstrip(".)"))
    tty = kv.get("tty", "").strip('"')
    if f := _FAILED.search(line):
        rec["event_type"] = "login_failed"
        rec["succeeded"] = False
        rec["status"] = f"failed after {f.group(1)} attempts"
    else:
        # an SSH (or console) record with an end time is written when the session closes
        ended = rec["session_end"] and tty not in ("(unknown)", "") and daemon not in ("httpd", "rest")
        rec["event_type"] = "logout" if ended else "login"
        rec["succeeded"] = True
        rec["status"] = f"{kv.get('attempts', '1')} attempt(s)" if "attempts" in kv else ""
    if tty and tty != "(unknown)":
        rec["command"] = f"tty={tty}"
    return rec


def _ssh_like(line: str, rec: dict) -> dict | None:
    rec["interface"] = _interface(rec["daemon"] or "sshd")
    if m := _ACCEPTED.search(line):
        rec.update(event_type="login", user=m["user"], client_ip=clean_ip(m["ip"]) or m["ip"],
                   client_port=clean_port(m["port"]), succeeded=True, status=f"accepted ({m['method']})")
    elif m := _SSH_FAILED.search(line):
        rec.update(event_type="login_failed", user=m["user"], client_ip=clean_ip(m["ip"]) or m["ip"],
                   client_port=clean_port(m["port"]), succeeded=False, status=f"failed ({m['method']})")
    elif m := _INVALID.search(line):
        rec.update(event_type="login_failed", user=m["user"], client_ip=clean_ip(m["ip"]) or m["ip"],
                   client_port=clean_port(m["port"]), succeeded=False, status="invalid user")
    elif m := _CLOSED_AUTH.search(line):
        rec.update(event_type="login_failed", user=m["user"], client_ip=clean_ip(m["ip"]) or m["ip"],
                   client_port=clean_port(m["port"]), succeeded=False, status="closed before sign-in finished")
    elif m := _PAM_UNIX_FAIL.search(line):
        rec.update(event_type="login_failed", user=m["user"] or "", client_ip=clean_ip(m["ip"]) or m["ip"],
                   succeeded=False, status="authentication failure (pam_unix)")
        rec["interface"] = _interface(m["svc"])
    elif m := _PAM_UNIX_SESSION.search(line):
        rec.update(event_type="login" if m["what"] == "opened" else "logout", user=m["user"], succeeded=True,
                   status=f"session {m['what']}")
        rec["interface"] = _interface(m["svc"])
    elif m := _AUTHZ.search(line):
        rec.update(event_type="login", user=m["user"], role=m["role"], partition=m["part"] or "",
                   succeeded=True, status="authorized (pam_bigip_authz)")
    elif m := _RADIUS.search(line):
        ok = m["what"].startswith("success")
        rec.update(event_type="login" if ok else "login_failed", user=m["user"], succeeded=ok,
                   status=f"RADIUS: {m['what']}")
    elif m := _TACACS.search(line):
        ok = any(w in m["what"].lower() for w in ("succeeded", "ok"))
        rec.update(event_type="login" if ok else "login_failed", user=m["user"], succeeded=ok,
                   status=f"TACACS+: {m['what']}")
    else:
        return None
    return rec


def read(line: str) -> tuple[dict | None, object]:
    """(fields, time) for one line, or (None, None) when it isn't a sign-in, change or command."""
    rec = _base(line)
    if m := _MCPD.search(line):
        out = _mcpd(m, rec)
    elif m := _TMSH.search(line):
        out = _tmsh(m, rec)
    elif _PAM_DAEMON.search(line) and ("user=" in line or "User=" in line):
        out = _pam(line, rec)
    else:
        out = _ssh_like(line, rec)
    if out is None:
        return None, None
    return out, syslog_time(line)
