"""Linux host logs as plain tables: what parsers/linux.py read, written as Parquet files to the run's
``normalized/`` folder so an analyst, or an agent with the DuckDB CLI, can query them directly.

Tables (normalized/LINUX_LOGS.md describes every column):

* ``linux_syslog``         every syslog / journal line
* ``linux_auth``           logins, SSH failures, sudo, su, sessions and account changes, one row each
* ``linux_audit_records``  every Linux audit record, all its fields kept as JSON
* ``linux_audit_events``   one row per audit event (its records joined by node, time and serial)
* ``linux_hosts``          each host name seen in the logs, the address it has in CTP and how that was found

Links to the rest of CTP: a host name is tied to an address (the scanner's host name, the address
sshd says it accepted a connection on, or the destination of the flows that carried its SSH
logins); a login's client address and port are matched to the network flow that carried it.
All the work is DuckDB SQL over the Parquet spool the parsers wrote, so memory stays flat.
"""
from __future__ import annotations

import json
import os

from .store import _q

TABLES = ("linux_syslog", "linux_auth", "linux_audit_records", "linux_audit_events", "linux_hosts")
GUIDE = "LINUX_LOGS.md"
AUX_RECORDS = ("EXECVE", "PATH", "CWD", "PROCTITLE", "SOCKADDR", "EOE", "BPRM_FCAPS", "FD_PAIR", "MMAP",
               "OBJ_PID", "NETFILTER_CFG", "CAPSET", "INTEGRITY_DATA", "SECCOMP", "KERN_MODULE")
# How long before a login its SSH flow may have started (a flow's time is its start).
FLOW_LOOKBACK_MINUTES = 720
FLOW_LOOKAHEAD_MINUTES = 5
BRUTE_FORCE_FAILURES = 10


def _rows_view(con, ds) -> bool:
    """A ``hl`` view of the host events, from the run's Parquet spool or from a plain list (tests)."""
    events = ds.host_events
    path = getattr(events, "path", None)
    if path is not None:
        if not len(events) or not any(n.endswith(".parquet") for n in os.listdir(path)):
            return False
        con.execute(f"CREATE OR REPLACE TEMP VIEW hl AS SELECT ord, ts, stream, uid, src_ip, dst_ip, source, "
                    f"fields::JSON AS fields FROM read_parquet('{_q(os.path.join(path, '*.parquet'))}')")
        return True
    if not events:
        return False
    from .store import _us
    con.execute("CREATE OR REPLACE TEMP TABLE hl (ord BIGINT, ts BIGINT, stream VARCHAR, uid VARCHAR, src_ip VARCHAR, "
                "dst_ip VARCHAR, source VARCHAR, fields JSON)")
    _insert(con, "hl", [(i, _us(e.ts), e.stream, e.uid, e.src_ip, e.dst_ip, e.source, json.dumps(e.fields, default=str))
                     for i, e in enumerate(events)])
    return True


def _insert(con, table: str, rows: list) -> None:
    if rows:
        con.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(rows[0]))})", rows)


def _j(name: str, alias: str = "fields") -> str:
    return f"nullif({alias}->>'{name}', '')"


def build(ds, res: dict) -> dict | None:
    """Build the tables in the run's DuckDB store (temp tables) and return the results.json summary,
    or None when the run has no Linux host logs."""
    store = ds.flow_store()
    con = store.con
    if not _rows_view(con, ds):
        return None
    ctp_hosts = {h["host"]: h.get("hostname") or "" for h in res.get("hosts", [])}
    scan_names = {ip: (v.get("hostname") or "") for ip, v in (ds.scanned_hosts or {}).items()}
    for ip, name in ctp_hosts.items():
        if name and not scan_names.get(ip):
            scan_names[ip] = name
    con.execute("CREATE OR REPLACE TEMP TABLE ctp_host_names (host_ip VARCHAR, short VARCHAR)")
    _insert(con, "ctp_host_names", [(ip, n.lower().split(".")[0]) for ip, n in scan_names.items() if n])
    con.execute("CREATE OR REPLACE TEMP TABLE ctp_hosts (host_ip VARCHAR)")
    _insert(con, "ctp_hosts", [(ip,) for ip in ctp_hosts])

    # every syslog line
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE linux_syslog AS
        SELECT make_timestamp(ts) AS ts, coalesce(fields->>'host', '') AS host, CAST(NULL AS VARCHAR) AS host_ip,
               coalesce(fields->>'program', '') AS program, TRY_CAST({_j('pid')} AS INTEGER) AS pid,
               {_j('facility')} AS facility, {_j('severity')} AS severity, coalesce(fields->>'message', '') AS message,
               coalesce(TRY_CAST(fields->>'time_assumed' AS BOOLEAN), false) AS time_assumed,
               {_j('unit')} AS systemd_unit, source, TRY_CAST(fields->>'line' AS BIGINT) AS line, ord,
               {_ORIGIN} AS _origin
        FROM hl WHERE stream = 'syslog'""")
    # logins, sudo, su, account changes
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE linux_auth AS
        SELECT make_timestamp(ts) AS ts, coalesce(fields->>'host', '') AS host, CAST(NULL AS VARCHAR) AS host_ip,
               fields->>'event_type' AS event_type, TRY_CAST(fields->>'succeeded' AS BOOLEAN) AS succeeded,
               {_j('user')} AS "user", {_j('target_user')} AS target_user,
               nullif(src_ip, '') AS client_ip, TRY_CAST(fields->>'client_port' AS INTEGER) AS client_port,
               false AS client_is_ctp_host,
               {_j('server_ip')} AS server_ip, TRY_CAST(fields->>'server_port' AS INTEGER) AS server_port,
               {_j('auth_method')} AS auth_method, {_j('tty')} AS tty, {_j('pwd')} AS pwd,
               {_j('command')} AS command, {_j('session')} AS session, {_j('detail')} AS detail,
               coalesce(fields->>'program', '') AS program, TRY_CAST({_j('pid')} AS INTEGER) AS pid,
               CAST(NULL AS TIMESTAMP) AS flow_ts, CAST(NULL AS VARCHAR) AS flow_dst_ip,
               CAST(NULL AS INTEGER) AS flow_dst_port, CAST(NULL AS VARCHAR) AS flow_source,
               source, TRY_CAST(fields->>'line' AS BIGINT) AS line, fields->>'raw' AS raw, ord
        FROM hl WHERE stream = 'auth'""")
    # audit records; the host is the node name, else the one host the syslog files in the same folder name
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE linux_audit_records AS
        SELECT uid AS event_id, make_timestamp(ts) AS ts, coalesce(fields->>'node', '') AS host,
               CAST(NULL AS VARCHAR) AS host_ip, fields->>'record_type' AS record_type,
               TRY_CAST(fields->>'serial' AS BIGINT) AS serial,
               json_merge_patch(hl.fields, '{{"_origin": null, "raw": null, "line": null}}') AS fields, source,
               TRY_CAST(hl.fields->>'line' AS BIGINT) AS line, hl.fields->>'raw' AS raw, ord,
               {_ORIGIN} AS _origin
        FROM hl WHERE stream = 'audit'""")
    _audit_hosts_from_folder(con)
    con.execute(_EVENTS_SQL)

    _link_flows(con, store)
    _hosts(con)
    for t in ("linux_syslog", "linux_auth", "linux_audit_records", "linux_audit_events"):
        con.execute(f"UPDATE {t} SET host_ip = h.host_ip FROM linux_hosts h WHERE {t}.host = h.host AND h.host_ip IS NOT NULL")
    con.execute("UPDATE linux_auth SET client_is_ctp_host = true WHERE client_ip IN (SELECT host_ip FROM ctp_hosts)")
    return _summary(con)


# The folder a host's logs were collected into. A file from an upload bundle is known by its label
# (``hosts.tar.gz!db02/var/log/secure``): the part before /var/log/, else its folder without a
# trailing audit/. A loose file: what parsers/linux.origin worked out from its path.
_ORIGIN = """CASE WHEN contains(source, '!') THEN
                 CASE WHEN contains(source, '/var/log/') THEN regexp_extract(source, '^(.*)/var/log/', 1)
                      ELSE regexp_replace(regexp_replace(source, '[/!][^/!]*$', ''), '/audit$', '') END
             ELSE coalesce(hl.fields->>'_origin', '') END"""


def _audit_hosts_from_folder(con) -> None:
    """An audit.log written without ``name_format`` has no node name: when the syslog files beside it
    (same folder of the same upload) name exactly one host, the records are that host's."""
    con.execute("""
        CREATE OR REPLACE TEMP TABLE folder_host AS
        SELECT _origin, any_value(host) AS host FROM (
            SELECT DISTINCT _origin, host FROM linux_syslog WHERE host <> '' AND _origin <> '')
        GROUP BY _origin HAVING count(*) = 1""")
    con.execute("""
        UPDATE linux_audit_records SET host = f.host FROM folder_host f
        WHERE linux_audit_records.host = '' AND linux_audit_records._origin = f._origin""")


def _f(name: str, rtype: str | None = None) -> str:
    cond = f"nullif(fields->>'{name}', '') IS NOT NULL" + (f" AND record_type = '{rtype}'" if rtype else "")
    return f"max(fields->>'{name}') FILTER (WHERE {cond})"


_ID = "TRY_CAST(nullif(nullif({0}, '4294967295'), '-1') AS BIGINT)"
_EVENTS_SQL = f"""
    CREATE OR REPLACE TEMP TABLE linux_audit_events AS
    WITH e AS (
        SELECT event_id, host, min(ts) AS ts, any_value(host_ip) AS host_ip,
               coalesce(arg_min(record_type, ord) FILTER (WHERE record_type NOT IN {AUX_RECORDS}),
                        arg_min(record_type, ord)) AS event_type,
               string_agg(DISTINCT record_type, ' ' ORDER BY record_type) AS record_types,
               count(*) AS records,
               {_f('key')} AS "key",
               {_f('syscall_name', 'SYSCALL')} AS syscall, {_f('arch_name', 'SYSCALL')} AS arch,
               {_f('success', 'SYSCALL')} AS success, TRY_CAST({_f('exit', 'SYSCALL')} AS BIGINT) AS exit,
               {_f('auid')} AS auid, {_f('auid_text')} AS auid_name, {_f('uid')} AS uid, {_f('uid_text')} AS uid_name,
               {_f('euid')} AS euid, {_f('euid_text')} AS euid_name, {_f('ses')} AS ses,
               TRY_CAST({_f('pid')} AS INTEGER) AS pid, TRY_CAST({_f('ppid')} AS INTEGER) AS ppid,
               {_f('tty')} AS tty, {_f('comm')} AS comm, {_f('exe')} AS exe,
               {_f('argv', 'EXECVE')} AS execve, {_f('proctitle', 'PROCTITLE')} AS proctitle, {_f('cmd')} AS cmd,
               {_f('cwd', 'CWD')} AS cwd,
               list(fields->>'name' ORDER BY ord) FILTER (WHERE record_type = 'PATH' AND nullif(fields->>'name', '') IS NOT NULL) AS paths,
               {_f('op')} AS op, {_f('acct')} AS acct, {_f('addr')} AS addr, {_f('hostname')} AS client_hostname,
               {_f('terminal')} AS terminal, {_f('res')} AS res, {_f('unit')} AS unit,
               {_f('saddr_family', 'SOCKADDR')} AS socket_family, {_f('saddr_ip', 'SOCKADDR')} AS socket_ip,
               TRY_CAST({_f('saddr_port', 'SOCKADDR')} AS INTEGER) AS socket_port,
               any_value(source) AS source
        FROM linux_audit_records GROUP BY event_id, host)
    SELECT event_id, ts, host, host_ip, event_type, record_types, records, "key", syscall, arch,
           CASE WHEN lower(success) = 'yes' OR lower(res) IN ('success', '1', 'yes') THEN true
                WHEN lower(success) = 'no' OR lower(res) IN ('failed', 'fail', '0', 'no') THEN false END AS succeeded,
           exit, {_ID.format('auid')} AS auid, auid_name, {_ID.format('uid')} AS uid, uid_name,
           {_ID.format('euid')} AS euid, euid_name, {_ID.format('ses')} AS ses, pid, ppid, tty, comm, exe,
           coalesce(execve, proctitle, cmd) AS command, cwd, paths, op, acct,
           CASE WHEN regexp_full_match(coalesce(addr, ''), '[0-9a-fA-F:.]+') AND (addr LIKE '%.%' OR addr LIKE '%:%')
                THEN addr END AS client_ip,
           client_hostname, terminal, unit, socket_family, socket_ip, socket_port, source
    FROM e"""


def _link_flows(con, store) -> None:
    """The flow that carried each login: same client address and port, starting at most
    FLOW_LOOKBACK_MINUTES before the log line (and up to FLOW_LOOKAHEAD_MINUTES after, for clock skew);
    the latest such flow wins."""
    try:
        con.execute("SELECT 1 FROM flows LIMIT 0")
    except Exception:
        return
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE auth_flow AS
        SELECT a.ord, arg_max(f.ts, f.ts) AS flow_ts, arg_max(f.dst_ip, f.ts) AS dst_ip,
               arg_max(f.dst_port, f.ts) AS dst_port, arg_max(f.source, f.ts) AS src
        FROM linux_auth a JOIN flows f
          ON f.src_ip = a.client_ip AND f.src_port = a.client_port
         AND f.ts BETWEEN a.ts - INTERVAL {FLOW_LOOKBACK_MINUTES} MINUTE AND a.ts + INTERVAL {FLOW_LOOKAHEAD_MINUTES} MINUTE
        WHERE a.client_ip IS NOT NULL AND a.client_port IS NOT NULL AND a.ts IS NOT NULL
        GROUP BY a.ord""")
    con.execute("""
        UPDATE linux_auth SET flow_ts = af.flow_ts, flow_dst_ip = af.dst_ip, flow_dst_port = af.dst_port,
               flow_source = af.src
        FROM auth_flow af WHERE linux_auth.ord = af.ord""")


def _hosts(con) -> None:
    con.execute("""
        CREATE OR REPLACE TEMP TABLE linux_hosts AS
        WITH names AS (
            SELECT host FROM linux_syslog WHERE host <> '' UNION
            SELECT host FROM linux_audit_records WHERE host <> ''),
        by_scan AS (
            SELECT n.host, min(c.host_ip) AS ip, count(DISTINCT c.host_ip) AS k
            FROM names n JOIN ctp_host_names c ON c.short = lower(split_part(n.host, '.', 1)) GROUP BY n.host),
        by_sshd AS (
            SELECT host, mode(server_ip) AS ip, count(*) AS k FROM linux_auth
            WHERE server_ip IS NOT NULL AND event_type = 'connection' GROUP BY host),
        by_flow AS (
            SELECT host, mode(flow_dst_ip) AS ip, count(*) AS k FROM linux_auth
            WHERE flow_dst_ip IS NOT NULL GROUP BY host),
        syslog AS (
            SELECT host, count(*) AS n, min(ts) AS first, max(ts) AS last FROM linux_syslog GROUP BY host),
        auth AS (
            SELECT host, count(*) AS n,
                   count(*) FILTER (WHERE event_type = 'login') AS logins,
                   count(*) FILTER (WHERE event_type IN ('login_failed', 'invalid_user', 'auth_failure')) AS failed,
                   count(*) FILTER (WHERE event_type = 'sudo') AS sudo,
                   count(DISTINCT client_ip) AS clients FROM linux_auth GROUP BY host),
        audit AS (
            SELECT host, count(DISTINCT event_id) AS n, min(ts) AS first, max(ts) AS last
            FROM linux_audit_records GROUP BY host)
        SELECT n.host,
               CASE WHEN s.k = 1 THEN s.ip ELSE coalesce(d.ip, f.ip) END AS host_ip,
               CASE WHEN s.k = 1 THEN 'scanner host name'
                    WHEN d.ip IS NOT NULL THEN 'sshd connection address (lines: ' || d.k || ')'
                    WHEN f.ip IS NOT NULL THEN 'flows of its SSH logins (matched: ' || f.k || ')'
                    WHEN s.k > 1 THEN 'not linked: ' || s.k || ' scanned hosts share this name'
                    ELSE 'not linked' END AS linked_by,
               false AS is_ctp_host,
               least(sl.first, au.first) AS first_seen, greatest(sl.last, au.last) AS last_seen,
               coalesce(sl.n, 0) AS syslog_lines, coalesce(a.n, 0) AS auth_events, coalesce(au.n, 0) AS audit_events,
               coalesce(a.logins, 0) AS logins, coalesce(a.failed, 0) AS failed_logins,
               coalesce(a.sudo, 0) AS sudo_commands, coalesce(a.clients, 0) AS client_addresses
        FROM names n LEFT JOIN by_scan s USING (host) LEFT JOIN by_sshd d USING (host)
        LEFT JOIN by_flow f USING (host) LEFT JOIN syslog sl USING (host) LEFT JOIN auth a USING (host)
        LEFT JOIN audit au USING (host)""")
    con.execute("UPDATE linux_hosts SET is_ctp_host = true WHERE host_ip IN (SELECT host_ip FROM ctp_hosts)")


def _summary(con) -> dict:
    def one(sql):
        return con.execute(sql).fetchone()[0]

    counts = {t: one(f"SELECT count(*) FROM {t}") for t in TABLES}
    hosts = [{"host": h, "host_ip": ip, "linked_by": by, "logins": lg, "failed_logins": fl, "sudo_commands": sd}
             for h, ip, by, lg, fl, sd in con.execute(
                 "SELECT host, host_ip, linked_by, logins, failed_logins, sudo_commands FROM linux_hosts "
                 "ORDER BY failed_logins DESC, host").fetchall()]
    attackers = con.execute(f"""
        SELECT client_ip, count(*) FILTER (WHERE NOT succeeded) AS failures,
               count(*) FILTER (WHERE event_type = 'login' AND succeeded) AS logins,
               string_agg(DISTINCT host, ' ') AS hosts,
               string_agg(DISTINCT "user", ' ') FILTER (WHERE event_type = 'login' AND succeeded) AS users,
               min(ts)::VARCHAR AS first, max(ts)::VARCHAR AS last
        FROM linux_auth WHERE client_ip IS NOT NULL AND event_type IN
             ('login', 'login_failed', 'invalid_user', 'auth_failure', 'max_auth_exceeded', 'user_not_allowed',
              'root_login_refused')
        GROUP BY client_ip HAVING count(*) FILTER (WHERE NOT succeeded) >= {BRUTE_FORCE_FAILURES}
        ORDER BY logins DESC, failures DESC LIMIT 20""").fetchall()
    return {
        "tables": {t: counts[t] for t in TABLES},
        "files": [f"normalized/{t}.parquet" for t in TABLES] + ["normalized/linux_auth.csv", f"normalized/{GUIDE}"],
        "hosts": hosts[:200],
        "logins": one("SELECT count(*) FROM linux_auth WHERE event_type = 'login'"),
        "failed_logins": one("SELECT count(*) FROM linux_auth WHERE event_type IN ('login_failed', 'invalid_user', 'auth_failure')"),
        "logins_matched_to_flows": one("SELECT count(*) FROM linux_auth WHERE flow_dst_ip IS NOT NULL"),
        "time_assumed_lines": one("SELECT count(*) FROM linux_syslog WHERE time_assumed"),
        "password_guessing": [{"client_ip": c, "failures": f, "successful_logins": s, "hosts": h, "users": u or "",
                               "first": a, "last": b} for c, f, s, h, u, a, b in attackers],
    }


def write(ds, outdir: str) -> dict[str, str]:
    """Write the tables built by ``build`` as Parquet (and linux_auth as CSV too), plus the guide."""
    con = ds.flow_store().con
    try:
        con.execute("SELECT 1 FROM linux_hosts LIMIT 0")
    except Exception:
        return {}
    base = os.path.join(outdir, "normalized")
    os.makedirs(base, mode=0o700, exist_ok=True)
    paths = {}
    order = {"linux_syslog": "ts, ord", "linux_auth": "ts, ord", "linux_audit_records": "ts, ord",
             "linux_audit_events": "ts, event_id", "linux_hosts": "host"}
    for t in TABLES:
        cols = ", ".join(c for c in _columns(con, t) if c not in ("ord", "_origin"))
        p = os.path.join(base, t + ".parquet")
        con.execute(f"COPY (SELECT {cols} FROM {t} ORDER BY {order[t]}) TO '{_q(p)}' (FORMAT parquet, COMPRESSION zstd)")
        paths[f"normalized/{t}.parquet"] = p
    p = os.path.join(base, "linux_auth.csv")
    cols = ", ".join(c for c in _columns(con, "linux_auth") if c not in ("ord", "_origin"))
    con.execute(f"COPY (SELECT {cols} FROM linux_auth ORDER BY ts, ord) TO '{_q(p)}' (FORMAT csv, HEADER)")
    paths["normalized/linux_auth.csv"] = p
    p = os.path.join(base, GUIDE)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(guide())
    paths[f"normalized/{GUIDE}"] = p
    return paths


def _columns(con, table: str) -> list[str]:
    return [r[0] for r in con.execute(f"DESCRIBE {table}").fetchall()]


def guide() -> str:
    with open(os.path.join(os.path.dirname(__file__), "linux_logs_guide.md"), encoding="utf-8") as fh:
        return fh.read()


def markdown_section(summary: dict) -> str:
    """The technical report's section on the Linux host logs."""
    t = summary.get("tables", {})
    L = ["## Linux host logs", "",
         f"{t.get('linux_syslog', 0):,} syslog line(s), {t.get('linux_auth', 0):,} login/privilege/account event(s) and "
         f"{t.get('linux_audit_events', 0):,} audit event(s) ({t.get('linux_audit_records', 0):,} records) from "
         f"{t.get('linux_hosts', 0)} host(s). {summary.get('logins', 0):,} successful and "
         f"{summary.get('failed_logins', 0):,} failed login(s); {summary.get('logins_matched_to_flows', 0):,} "
         "login event(s) matched to the network flow that carried them.", ""]
    if summary.get("time_assumed_lines"):
        L += [f"{summary['time_assumed_lines']:,} line(s) carried no year or time zone; their times assume the file's "
              "year and UTC (set CTP_LOG_YEAR / CTP_LOG_TZ to change).", ""]
    if summary.get("hosts"):
        L += ["| Host | Address in CTP | Linked by | Logins | Failed | sudo |", "|---|---|---|---|---|---|"]
        for h in summary["hosts"][:25]:
            L.append(f"| {_cell(h['host'])} | {_cell(h['host_ip'] or '-')} | {_cell(h['linked_by'])} | {h['logins']} | "
                     f"{h['failed_logins']} | {h['sudo_commands']} |")
        L.append("")
    if summary.get("password_guessing"):
        L += [f"**Addresses with {BRUTE_FORCE_FAILURES}+ failed logins** (a successful login after many failures "
              "deserves a look first):", "",
              "| Client | Failed | Then logged in | Users | Hosts | First | Last |", "|---|---|---|---|---|---|---|"]
        for r in summary["password_guessing"]:
            L.append(f"| {_cell(r['client_ip'])} | {r['failures']} | {r['successful_logins']} | {_cell(r['users'] or '-')} | "
                     f"{_cell(r['hosts'])} | {r['first']} | {r['last']} |")
        L.append("")
    L += ["The full tables are in `normalized/` (`linux_syslog`, `linux_auth`, `linux_audit_events`, "
          "`linux_audit_records`, `linux_hosts`, as Parquet); `normalized/LINUX_LOGS.md` describes every column "
          "and shows DuckDB queries.", ""]
    return "\n".join(L)


def _cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")
