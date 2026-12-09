# Linux host logs: table guide

Cyber Terrain Prioritization (CTP) read Linux host logs in this run and wrote them here as Parquet
tables. This file says what each table and column means, so a person, or an agent using the DuckDB
CLI, can query them without guessing.

Open them with DuckDB from this `normalized/` folder:

```sh
duckdb -c "SELECT * FROM 'linux_auth.parquet' LIMIT 20"
duckdb          # then: CREATE VIEW linux_auth AS SELECT * FROM 'linux_auth.parquet'; (and so on)
```

All times (`ts`, `first_seen`, ...) are **UTC**, without a zone marker. Text is as logged; nothing
was translated. Empty values are NULL.

## Where the rows come from

| Input | Read as |
|---|---|
| `/var/log/messages`, `syslog`, `auth.log`, `secure`, `kern.log`, `cron`, ... (rotated and `.gz` too) | one `linux_syslog` row per line |
| `journalctl -o json` export | one `linux_syslog` row per entry |
| `/var/log/audit/audit.log` (RAW or ENRICHED) | one `linux_audit_records` row per record, one `linux_audit_events` row per event |
| sshd, sudo, su, PAM, useradd/userdel/usermod/groupadd, passwd, systemd-logind, login lines in any of the syslog inputs | also one `linux_auth` row each |

Traditional syslog times (`Dec  9 11:10:59`) have no year and no zone: CTP used the year of the
file's date (stepping over New Year) and UTC, and marked those rows `time_assumed = true`.
Set `CTP_LOG_YEAR` and `CTP_LOG_TZ` (an IANA name such as `Europe/Berlin`) before the run to change that.

## linux_syslog

Every syslog line or journal entry.

| Column | Meaning |
|---|---|
| ts | when the line was logged (UTC) |
| host | host name in the line (the machine that wrote it) |
| host_ip | that host's address in CTP, when it could be linked (see linux_hosts) |
| program | the tag: sshd, sudo, kernel, systemd, CRON ... |
| pid | process id from the tag, when present |
| facility, severity | syslog facility and severity, when the line or journal entry carried them |
| message | the text after the tag |
| time_assumed | true when the year and zone were assumed (traditional syslog time) |
| systemd_unit | the systemd unit (journal exports only) |
| source | input file (a file inside an upload bundle reads `bundle.tar.gz!var/log/secure`) |
| line | line number in that file |

## linux_auth

One row per login, failed login, SSH connection event, sudo command, su, session or account change.

| Column | Meaning |
|---|---|
| ts, host, host_ip | as in linux_syslog |
| event_type | see the list below |
| succeeded | true / false; NULL when the event has no outcome (a disconnect, a session closing) |
| user | the account that logged in or tried to, or that ran sudo / su |
| target_user | the account acted on: sudo's run-as user, su's target, the account added/changed/deleted, the session's user |
| client_ip, client_port | the remote address and port (SSH, PAM rhost, login FROM) |
| client_is_ctp_host | true when client_ip is one of the hosts in CTP's results (lateral movement inside the network) |
| server_ip, server_port | the local address and port sshd accepted the connection on (only from `Connection from ... on ...`, LogLevel VERBOSE) |
| auth_method | SSH method: password, publickey, keyboard-interactive/pam, ... |
| tty, pwd, command | sudo: terminal, working directory and command line |
| session | systemd-logind session number |
| detail | the rest worth keeping: denial reason, key fingerprint, disconnect reason, account change text |
| program, pid | the program that logged it |
| flow_ts, flow_dst_ip, flow_dst_port, flow_source | the network flow that carried this login, matched on the same client address AND port, started up to 12 hours before the log line (5 minutes after, for clock skew); NULL when no flow matched |
| source, line | input file and line number |
| raw | the original line (first 2,000 characters) |

event_type values:

- `login`, `login_failed`, `login_partial`, `login_postponed`: sshd `Accepted/Failed/Partial/Postponed <method> for <user> from <ip> port <n>`; console `login` lines
- `invalid_user`: sshd `Invalid user X from <ip>`; `max_auth_exceeded`, `root_login_refused`, `user_not_allowed`, `auth_timeout`, `connection_dropped` (MaxStartups / PerSourcePenalties)
- `connection`: sshd `Connection from <ip> port <n> on <server ip> port <n>`; `disconnect`: connection closed / reset / disconnected
- `auth_failure`: PAM `authentication failure; ... rhost=<ip> user=<name>` (any service: sshd, sudo, su, login ...)
- `session_opened`, `session_closed`: PAM sessions and systemd-logind sessions
- `sudo`, `sudo_denied` (detail holds the reason: `user NOT in sudoers`, `3 incorrect password attempts`, `command not allowed` ...)
- `su`, `su_failed`
- `user_added`, `user_deleted`, `user_changed`, `group_added`, `group_deleted`, `group_member_added`, `group_member_removed`, `password_changed`

The same login can appear twice (for example sshd `Failed password` and PAM `authentication failure`);
count one event_type at a time.

## linux_audit_events

One row per Linux audit event: all records with the same node, time and serial, joined.

| Column | Meaning |
|---|---|
| event_id | `node:seconds.millis:serial` as in audit.log (search it with `ausearch -a <serial>`) |
| ts, host, host_ip | event time; the `node=` name, or the one host named by the syslog files in the same folder |
| event_type | the main record type: SYSCALL, USER_LOGIN, USER_AUTH, USER_CMD, ADD_USER, USER_START, ... |
| record_types | every record type in the event |
| records | how many records |
| key | the audit rule key (`-k` in audit.rules) |
| syscall, arch | system call name (from ENRICHED logs, or the kernel's x86_64 / aarch64 tables) and architecture |
| succeeded | from the syscall `success=` or the user-space `res=` |
| exit | syscall exit code |
| auid, auid_name | login user id (who logged in originally; NULL when unset) and its name (ENRICHED logs only) |
| uid, uid_name, euid, euid_name | user id the process ran as, and its name |
| ses | login session id |
| pid, ppid, tty, comm, exe | the process |
| command | the full command line: EXECVE arguments, else PROCTITLE, else `cmd=` (sudo's USER_CMD) |
| cwd | working directory (CWD record) |
| paths | files named by the PATH records |
| op, acct, terminal, unit | user-space fields: operation, account name, terminal, systemd unit |
| client_ip, client_hostname | `addr=` and `hostname=` of user-space records (SSH logins) |
| socket_family, socket_ip, socket_port | the address of a SOCKADDR record (connect / bind / accept) |
| source | input file |

## linux_audit_records

Every audit record, with all its fields kept.

| Column | Meaning |
|---|---|
| event_id, ts, host, host_ip | as in linux_audit_events |
| record_type, serial | `type=` and the serial |
| fields | JSON object of every name=value in the record, hex text decoded; the text inside a user-space record's `msg='...'` is lifted to the top; ENRICHED names are kept as `<name>_text` (`auid_text`, `syscall_text`); EXECVE adds `argv`, SOCKADDR adds `saddr_ip` / `saddr_port`, SYSCALL adds `syscall_name` |
| source, line, raw | input file, line number, original line |

Read a field with `fields->>'name'`, for example `SELECT fields->>'exe' FROM 'linux_audit_records.parquet' WHERE record_type = 'SYSCALL'`.

## linux_hosts

Each host name seen in the Linux logs.

| Column | Meaning |
|---|---|
| host | host name as logged |
| host_ip | its address in CTP, or NULL |
| linked_by | how: the vulnerability scanner reported that host name for one address; sshd logged the address it accepted connections on; or the flows that carried its SSH logins went to that address |
| is_ctp_host | true when host_ip is one of the hosts in CTP's results |
| first_seen, last_seen | first and last log time |
| syslog_lines, auth_events, audit_events | row counts |
| logins, failed_logins, sudo_commands, client_addresses | from linux_auth |

## Example questions

```sql
-- who logged in over SSH, from where, and was the connection seen on the network?
SELECT ts, host, "user", client_ip, auth_method, flow_dst_ip IS NOT NULL AS seen_on_network
FROM 'linux_auth.parquet' WHERE event_type = 'login' ORDER BY ts;

-- password guessing that then succeeded
SELECT client_ip, count(*) FILTER (WHERE NOT succeeded) AS failures,
       count(*) FILTER (WHERE event_type = 'login') AS logins
FROM 'linux_auth.parquet' WHERE client_ip IS NOT NULL
GROUP BY client_ip HAVING failures >= 10 AND logins > 0;

-- everything a user ran with sudo
SELECT ts, host, "user", target_user, pwd, command FROM 'linux_auth.parquet' WHERE event_type = 'sudo';

-- commands run in one login session, from the audit log
SELECT ts, host, auid, uid_name, exe, command FROM 'linux_audit_events.parquet'
WHERE syscall = 'execve' AND ses = 7 ORDER BY ts;

-- accounts created
SELECT ts, host, target_user, detail FROM 'linux_auth.parquet' WHERE event_type = 'user_added';

-- syslog around an event
SELECT ts, host, program, message FROM 'linux_syslog.parquet'
WHERE ts BETWEEN TIMESTAMP '2026-12-01 10:00' AND TIMESTAMP '2026-12-01 10:15' ORDER BY ts;
```

Join to the network data written beside these tables (`flows.parquet`) on the address:
`linux_auth.client_ip = flows.src_ip` and `linux_hosts.host_ip = flows.dst_ip`.
