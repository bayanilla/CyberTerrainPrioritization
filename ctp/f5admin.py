"""BIG-IP administrator activity: sign-ins, configuration changes and tmsh commands, as one clean table,
with the ones that sit near suspicious traffic flagged.

parsers/f5_admin.py reads the lines (stream ``f5_admin``). This module:

* ``analyze`` gathers them, marks each with the reasons it is worth a look (``RULES``) and returns
  the ``f5_admin`` section of results.json (counts, accounts, addresses, leads);
* ``write_table`` writes ``normalized/f5_admin.parquet`` and ``f5_admin.csv``, one row per record
  with the flags filled in, plus ``f5_admin.md``, a column guide written for a person or an LLM
  agent querying the folder with DuckDB;
* ``markdown_section`` is the report section.

"Suspicious traffic" here is what the run already found: IDS/IPS alerts (threats) and IOC matches.
Every flag is a lead to check, not proof: an administrator changing a virtual server is routine; the
same change minutes after a sign-in from an address that tripped an alert is not.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from .parsers.f5_admin import COLUMNS, STREAM

# rule id -> (title, severity, MITRE ATT&CK technique)
RULES = {
    "login_from_alerted_address": ("Sign-in to the BIG-IP from an address seen in an IDS/IPS alert or IOC match",
                                   "high", "T1078 Valid Accounts"),
    "outside_login": ("Successful sign-in from outside the internal networks", "high", "T1133 External Remote Services"),
    "password_guessing": ("Many failed sign-ins from one address", "medium", "T1110 Brute Force"),
    "guessed_then_in": ("Successful sign-in after many failures from the same address", "high", "T1110 Brute Force"),
    "change_after_flagged_login": ("Change or command in a session that began with a flagged sign-in", "high",
                                   "T1078 Valid Accounts"),
    "shell_command": ("Shell run through tmsh or iControl REST (util bash)", "high",
                      "T1059.004 Command and Scripting Interpreter: Unix Shell"),
    "account_change": ("Administrator account or authentication setting changed", "medium",
                       "T1098 Account Manipulation"),
    "logging_change": ("Logging or audit setting changed", "medium", "T1562 Impair Defenses"),
    "security_policy_change": ("Firewall, WAF or iRule changed", "medium", "T1562.004 Disable or Modify System Firewall"),
    "change_near_alert": ("Configuration change within an hour of an IDS/IPS alert", "low", ""),
}
SEV_RANK = {"high": 0, "medium": 1, "low": 2}
ALERT_WINDOW = timedelta(hours=1)        # a change this close to an alert is "near" it
LINK_WINDOW = timedelta(hours=24)        # an address with an alert this close to its sign-in is flagged
SESSION = timedelta(hours=8)             # how long after a sign-in its changes are tied to it, without a logout
BURST = 5                                # failed sign-ins from one address ...
BURST_WINDOW = timedelta(minutes=10)     # ... within this long
MAX_LEADS = 200

ACCOUNT_WORDS = ("auth", "user", "password", "role", "partition_access", "ldap", "radius", "tacacs", "remote_role",
                 "sshd", "httpd", "management", "mgmt")
LOGGING_WORDS = ("syslog", "log_", "_log", "logging", "audit", "snmp", "telemetry", "publisher")
SECURITY_WORDS = ("firewall", "rule", "irule", "asm", "policy", "security", "dos", "ip_intelligence", "packet_filter",
                  "port_lockdown")
FLAG_COLUMNS = ("flagged", "flag_reasons", "severity", "nearest_alert", "nearest_alert_minutes")
TABLE_COLUMNS = ("event_id", "ts") + COLUMNS[:-1] + FLAG_COLUMNS + ("source", "raw")
DUCK_TYPES = {"event_id": "BIGINT", "ts": "TIMESTAMP", "client_port": "INTEGER", "pid": "BIGINT",
              "succeeded": "BOOLEAN", "changes_config": "BOOLEAN", "flagged": "BOOLEAN",
              "nearest_alert_minutes": "INTEGER"}


def _utc(ts):
    if ts is None:
        return None
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


def _iso(ts):
    return ts.isoformat(timespec="seconds").replace("+00:00", "Z") if ts else None


def _events(zeek_events) -> list:
    if hasattr(zeek_events, "of_stream"):
        return list(zeek_events.of_stream(STREAM))
    return [e for e in zeek_events if e.stream == STREAM]


def present(zeek_events) -> bool:
    """True when the run read at least one BIG-IP admin record."""
    return next(iter(zeek_events.of_stream(STREAM) if hasattr(zeek_events, "of_stream")
                     else (e for e in zeek_events if e.stream == STREAM)), None) is not None


def _internal(nets):
    parsed = [ipaddress.ip_network(n, strict=False) for n in nets]

    def inside(ip: str) -> bool | None:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return any(a.version == n.version and a in n for n in parsed)
    return inside


def _words_hit(text: str, words) -> bool:
    low = text.lower()
    return any(w in low for w in words)


class _Alerts:
    """IDS/IPS alerts and IOC matches by address, and all alert times, to find what is near what."""

    def __init__(self, threats, ioc_matches):
        self.by_ip: dict[str, list] = defaultdict(list)      # ip -> [(ts or None, name)]
        self.times: list = []                                # [(ts, name)]
        for t in threats:
            ts = _utc(t.ts)
            for ip in {t.src_ip, t.dst_ip} - {"", None}:
                self.by_ip[ip].append((ts, t.name))
            if ts:
                self.times.append((ts, t.name))
        self.times.sort(key=lambda x: x[0])
        for m in ioc_matches or ():
            if m.get("type") in ("ip", "ipv4", "ipv6", "cidr"):
                self.by_ip[m.get("value", "")].append((None, f"IOC match {m.get('value')} ({m.get('id', '')})"))

    def for_ip(self, ip: str, ts) -> tuple | None:
        """The alert on ``ip`` closest in time (within LINK_WINDOW), or an untimed one: (name, minutes)."""
        best = None
        for when, name in self.by_ip.get(ip, ()):
            if when is None or ts is None:
                cand = (name, None, timedelta.max)
            else:
                gap = abs(when - ts)
                if gap > LINK_WINDOW:
                    continue
                cand = (name, int((when - ts).total_seconds() // 60), gap)
            if best is None or cand[2] < best[2]:
                best = cand
        return best[:2] if best else None

    def nearest(self, ts) -> tuple | None:
        """The alert closest to ``ts`` within ALERT_WINDOW: (name, minutes from ts)."""
        if ts is None or not self.times:
            return None
        import bisect
        i = bisect.bisect_left(self.times, (ts, ""))
        best = None
        for j in (i - 1, i):
            if 0 <= j < len(self.times):
                when, name = self.times[j]
                gap = abs(when - ts)
                if gap <= ALERT_WINDOW and (best is None or gap < best[2]):
                    best = (name, int((when - ts).total_seconds() // 60), gap)
        return best[:2] if best else None


def _flag(row: dict, rule: str):
    if rule not in row["_rules"]:
        row["_rules"].append(rule)


def analyze(zeek_events, threats, internal_nets, ioc_matches=()) -> dict | None:
    """The ``f5_admin`` section of results.json, or None when the run had no BIG-IP admin records.
    The rows, with their flags, are kept on the returned dict under ``_rows`` for write_table."""
    events = _events(zeek_events)
    if not events:
        return None
    inside = _internal(internal_nets)
    alerts = _Alerts(threats, ioc_matches)
    rows = []
    for e in events:
        row = {c: e.fields.get(c) for c in COLUMNS}
        row.update(ts=_utc(e.ts), source=e.source, _rules=[], nearest_alert="", nearest_alert_minutes=None)
        rows.append(row)
    rows.sort(key=lambda r: (r["ts"] is None, r["ts"] or datetime.min.replace(tzinfo=timezone.utc)))
    for i, r in enumerate(rows, 1):
        r["event_id"] = i

    # sign-ins: from an alerted address, from outside, after a run of failures
    fails: dict[str, list] = defaultdict(list)
    flagged_logins: dict[tuple, list] = defaultdict(list)     # (host, user) -> [sign-in time]
    for r in rows:
        ip, kind = r["client_ip"] or "", r["event_type"]
        if kind not in ("login", "login_failed"):
            continue
        if ip and (hit := alerts.for_ip(ip, r["ts"])):
            _flag(r, "login_from_alerted_address")
            r["nearest_alert"], r["nearest_alert_minutes"] = hit
        if kind == "login" and ip and inside(ip) is False:
            _flag(r, "outside_login")
        if kind == "login_failed" and ip:
            fails[ip].append(r)
            recent = [f for f in fails[ip] if r["ts"] and f["ts"] and r["ts"] - f["ts"] <= BURST_WINDOW]
            if len(recent) >= BURST:
                for f in recent:
                    _flag(f, "password_guessing")
        if kind == "login" and ip and r["ts"]:
            before = [f for f in fails.get(ip, ()) if f["ts"] and timedelta(0) <= r["ts"] - f["ts"] <= timedelta(hours=1)]
            if len(before) >= BURST:
                _flag(r, "guessed_then_in")
        if kind == "login" and r["_rules"] and r["ts"]:
            flagged_logins[(r["host"], r["user"])].append(r)

    # changes and commands
    logouts: dict[tuple, list] = defaultdict(list)
    for r in rows:
        if r["event_type"] == "logout" and r["ts"]:
            logouts[(r["host"], r["user"])].append(r["ts"])
    for r in rows:
        if r["event_type"] not in ("config_change", "command"):
            continue
        text = " ".join(str(r.get(c) or "") for c in ("object_type", "object_name", "command"))
        if "util bash" in text.lower() or "/util/bash" in text.lower() or (r["object_type"] or "").lower() == "util bash":
            _flag(r, "shell_command")
        if r["changes_config"]:
            what = f"{r['object_type'] or ''} {r['object_name'] or ''}"
            if _words_hit(what, ACCOUNT_WORDS):
                _flag(r, "account_change")
            elif _words_hit(what, LOGGING_WORDS):
                _flag(r, "logging_change")
            elif _words_hit(what, SECURITY_WORDS):
                _flag(r, "security_policy_change")
            if hit := alerts.nearest(r["ts"]):
                _flag(r, "change_near_alert")
                r["nearest_alert"], r["nearest_alert_minutes"] = hit
        key = (r["host"], r["user"])
        if r["ts"] and key in flagged_logins:
            for login in flagged_logins[key]:
                start = login["ts"]
                if not timedelta(0) <= r["ts"] - start <= SESSION:
                    continue
                if any(start < out < r["ts"] for out in logouts.get(key, ())):
                    continue                     # that session had ended
                _flag(r, "change_after_flagged_login")
                if not r["nearest_alert"]:
                    r["nearest_alert"] = f"sign-in #{login['event_id']} ({', '.join(login['_rules'])})"
                break

    for r in rows:
        rules = sorted(r.pop("_rules"), key=lambda k: SEV_RANK[RULES[k][1]])
        r["flagged"] = bool(rules)
        r["flag_reasons"] = "; ".join(rules)
        r["severity"] = RULES[rules[0]][1] if rules else ""

    kinds = Counter(r["event_type"] for r in rows)
    times = [r["ts"] for r in rows if r["ts"]]
    leads = [r for r in rows if r["flagged"]]
    leads.sort(key=lambda r: (SEV_RANK[r["severity"]], r["ts"] is None, r["ts"] or datetime.min.replace(tzinfo=timezone.utc)))
    per_rule = Counter(k for r in rows for k in r["flag_reasons"].split("; ") if k)
    addresses = Counter(r["client_ip"] for r in rows if r["client_ip"])
    users = Counter(r["user"] for r in rows if r["user"])
    return {
        "events": len(rows),
        "by_type": dict(sorted(kinds.items())),
        "window": [_iso(min(times)) if times else None, _iso(max(times)) if times else None],
        "devices": sorted({r["host"] for r in rows if r["host"]}),
        "users": [{"user": u, "events": n,
                   "failed_logins": sum(1 for r in rows if r["user"] == u and r["event_type"] == "login_failed"),
                   "changes": sum(1 for r in rows if r["user"] == u and r["changes_config"])}
                  for u, n in users.most_common(50)],
        "addresses": [{"ip": ip, "events": n, "inside": bool(inside(ip)),
                       "failed_logins": sum(1 for r in rows if r["client_ip"] == ip and r["event_type"] == "login_failed"),
                       "logins": sum(1 for r in rows if r["client_ip"] == ip and r["event_type"] == "login")}
                      for ip, n in addresses.most_common(50)],
        "changes": sum(1 for r in rows if r["changes_config"]),
        "flagged": len(leads),
        "rules": {k: {"title": RULES[k][0], "severity": RULES[k][1], "technique": RULES[k][2], "count": n}
                  for k, n in sorted(per_rule.items(), key=lambda x: (SEV_RANK[RULES[x[0]][1]], x[0]))},
        "leads": [{"event_id": r["event_id"], "ts": _iso(r["ts"]), "host": r["host"] or "", "event_type": r["event_type"],
                   "user": r["user"] or "", "client_ip": r["client_ip"] or "", "interface": r["interface"] or "",
                   "what": _what(r), "severity": r["severity"], "reasons": r["flag_reasons"].split("; "),
                   "nearest_alert": r["nearest_alert"] or ""} for r in leads[:MAX_LEADS]],
        "table": "normalized/f5_admin.parquet",
        "_rows": rows,
    }


def _what(r: dict) -> str:
    if r["event_type"] in ("config_change", "command"):
        obj = " ".join(x for x in (r["action"], r["object_type"], r["object_name"]) if x)
        return obj or (r["command"] or "")[:120]
    return r["status"] or r["event_type"]


def _cell(value):
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return "" if value is None else value


def write_table(section: dict | None, outdir: str) -> dict[str, str]:
    """normalized/f5_admin.parquet, .csv and .md; nothing when the run had no admin records."""
    if not section or not section.get("_rows"):
        return {}
    from . import db
    rows = section["_rows"]
    base = os.path.join(outdir, "normalized")
    os.makedirs(base, mode=0o700, exist_ok=True)
    paths = {}
    p = os.path.join(base, "f5_admin.csv")
    with open(p, "w", newline="", encoding="utf-8") as fh:
        cw = csv.writer(fh)
        cw.writerow(TABLE_COLUMNS)
        for r in rows:
            cw.writerow([_cell(r.get(c)) for c in TABLE_COLUMNS])
    paths["normalized/f5_admin.csv"] = p
    tmp = os.path.join(base, ".f5_admin.jsonl")
    with open(tmp, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps({c: _cell(r.get(c)) if c == "ts" else r.get(c) for c in TABLE_COLUMNS},
                                default=str, ensure_ascii=False) + "\n")
    out = os.path.join(base, "f5_admin.parquet")
    cols = ", ".join(f"'{c}': '{DUCK_TYPES.get(c, 'VARCHAR')}'" for c in TABLE_COLUMNS)
    con = db.connect()
    try:
        con.execute(f"COPY (SELECT * FROM read_json(?, format = 'newline_delimited', columns = {{{cols}}})) "
                    f"TO '{out.replace(chr(39), chr(39) * 2)}' (FORMAT parquet, COMPRESSION zstd)", [tmp])
    finally:
        con.close()
        os.remove(tmp)
    paths["normalized/f5_admin.parquet"] = out
    p = os.path.join(base, "f5_admin.md")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(GUIDE)
    paths["normalized/f5_admin.md"] = p
    return paths


GUIDE = """# f5_admin: BIG-IP administrator activity

One row per sign-in, sign-out, configuration change or audited tmsh command read from F5 BIG-IP
logs (/var/log/audit, /var/log/secure, or the same lines sent over remote syslog).
Same rows in `f5_admin.parquet` (typed) and `f5_admin.csv`. Query with DuckDB, for example:

    duckdb -c "SELECT * FROM 'normalized/f5_admin.parquet' WHERE flagged ORDER BY ts"

| column | meaning |
|---|---|
| event_id | row number, in time order |
| ts | when it happened, UTC (BSD syslog dates carry no year: the latest such date not in the future) |
| host | BIG-IP host name from the syslog header |
| event_type | `login`, `login_failed`, `logout`, `config_change` (mcpd recorded an object change), `command` (a tmsh command, also those iControl REST runs) |
| user | BIG-IP account name |
| client_ip | address the administrator came from (sign-ins only; mcpd and tmsh records don't log it) |
| client_port | source port, when the sshd line has it |
| interface | `SSH`, `Configuration utility (web)`, `tmsh`, `iControl REST`, `unknown` |
| daemon | process that wrote the line (sshd, httpd, rest, mcpd, tmsh, icrd_child) |
| role | BIG-IP role at sign-in (Administrator, Operator, Guest...) |
| partition | partition at sign-in, or the tmsh folder of a command |
| action | verb: create, modify, delete, create_if, load, save, run, list... |
| object_type | mcpd class (virtual_server, auth_user, syslog...) or tmsh module + component (`ltm virtual`, `auth user`) |
| object_name | object changed, such as `/Common/vs_web` |
| command | the full tmsh command, or the mcpd change body (cut at 2,000 characters); `tty=ssh` for sign-ins |
| status | `Command OK`, an error text, `failed after N attempts`, `accepted (publickey)`... |
| succeeded | true / false; empty when the record was cut off before its status (mcpd cuts at 8,192 bytes) |
| changes_config | true for anything but read-only verbs (list, show, cd...) |
| transaction | mcpd transaction id; the tmsh command and the mcpd change it caused share `pid` |
| pid | tmsh process id (`tmsh-pid-N` in the mcpd record), else the writing process |
| session_start, session_end | times pam_audit wrote, as text in the BIG-IP's local time |
| flagged | true when one of the rules below matched |
| flag_reasons | rule ids, `; `-separated, most severe first |
| severity | of the most severe rule: high, medium, low |
| nearest_alert | the IDS/IPS alert or IOC match tied to this row (or the flagged sign-in a change belongs to) |
| nearest_alert_minutes | minutes from this row to that alert (negative: the alert came first) |
| source | input file the line came from |
| raw | the original log line |

Rules (each is a lead to check, not proof):

| rule | severity | when |
|---|---|---|
| login_from_alerted_address | high | sign-in (or failed sign-in) from an address that has an IDS/IPS alert within 24 hours, or an IOC match |
| outside_login | high | successful sign-in from an address outside the run's internal networks |
| guessed_then_in | high | successful sign-in after 5+ failures from the same address in the hour before |
| change_after_flagged_login | high | change or command by the same user on the same BIG-IP within 8 hours after a flagged sign-in, before that user signed out |
| shell_command | high | `run util bash` or the iControl REST bash endpoint |
| password_guessing | medium | 5+ failed sign-ins from one address within 10 minutes |
| account_change | medium | change to accounts, roles, authentication, SSH or web access settings |
| logging_change | medium | change to syslog, logging, audit, SNMP or Telemetry Streaming settings |
| security_policy_change | medium | change to AFM rules, ASM/WAF policies, iRules, DoS or port lockdown |
| change_near_alert | low | configuration change within 1 hour of any IDS/IPS alert in this run |

Other tables in this folder: `threats.csv` (IDS/IPS alerts: ts, src_ip, dst_ip, dst_port, name),
`flows.parquet` (connections). Join on `client_ip = src_ip` and nearby `ts` to see what an
administrator's address did on the network.
"""


def markdown_section(sec: dict, technical: bool) -> str:
    if not sec:
        return ""
    by = sec.get("by_type", {})
    lines = ["## BIG-IP administrator activity", "",
             f"{sec['events']} record(s) from {', '.join(sec['devices']) or 'BIG-IP'}"
             f" ({sec['window'][0] or '?'} to {sec['window'][1] or '?'}): "
             f"{by.get('login', 0)} sign-in(s), {by.get('login_failed', 0)} failed, "
             f"{by.get('config_change', 0)} configuration change(s), {by.get('command', 0)} tmsh command(s). "
             f"{sec['flagged']} flagged. Every row is in `{sec['table']}` (column guide: `normalized/f5_admin.md`).", ""]
    if sec.get("rules"):
        lines += ["| Rule | Severity | Count |", "|---|---|---|"]
        lines += [f"| {r['title']} | {r['severity']} | {r['count']} |" for r in sec["rules"].values()]
        lines.append("")
    if sec.get("leads"):
        n = len(sec["leads"]) if technical else min(15, len(sec["leads"]))
        lines += ["| Time (UTC) | BIG-IP | User | From | What | Why | Nearest alert |", "|---|---|---|---|---|---|---|"]
        for ld in sec["leads"][:n]:
            what = (ld["what"] or "").replace("|", "\\|")[:90]
            alert = (ld["nearest_alert"] or "").replace("|", "\\|")[:80]
            lines.append(f"| {ld['ts'] or 'untimed'} | {ld['host']} | {ld['user']} | {ld['client_ip']} | "
                         f"{ld['event_type']}: {what} | {', '.join(ld['reasons'])} | {alert} |")
        if n < len(sec["leads"]):
            lines.append(f"\n{len(sec['leads']) - n} more in the technical report and the table.")
        lines.append("")
    return "\n".join(lines) + "\n"


def public(sec: dict | None) -> dict | None:
    """The section without the rows kept for write_table."""
    if not sec:
        return sec
    return {k: v for k, v in sec.items() if not k.startswith("_")}
