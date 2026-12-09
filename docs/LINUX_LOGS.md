# Linux host logs

CTP reads a Linux host's own logs and writes them as clean tables you can query with DuckDB, or
hand to an agent (Claude Code or any other) that can run the `duckdb` CLI. They sit beside the
network data of the same run, so a question can cross both: "which SSH logins came from an address
that also scanned the network?"

## What to give it

| Log | Where it usually is |
|---|---|
| syslog | `/var/log/messages` (RHEL, Rocky, Alma, SUSE), `/var/log/syslog` (Debian, Ubuntu) |
| logins, sudo, su | `/var/log/secure` (RHEL family), `/var/log/auth.log` (Debian, Ubuntu) |
| systemd journal | `journalctl -o json --since ... > host-journal.json` (on systems with no rsyslog) |
| Linux audit | `/var/log/audit/audit.log` and its rotated copies |

Rotated copies (`secure-20261201`, `auth.log.1`, `auth.log.2.gz`) are read too. The simplest way is
one tarball per host, which keeps the host's name in each file's path:

```sh
sudo tar -czf "$(hostname -s)-logs.tar.gz" /var/log/messages* /var/log/secure* /var/log/audit/
```

Drop the tarballs (and any network logs and scans) on the upload page, or run
`python -m ctp analyze host1-logs.tar.gz host2-logs.tar.gz conn.log -o out/`.

**Times.** Traditional syslog lines (`Dec  9 10:00:01`) carry no year and no time zone. CTP takes the
year from the file's date and assumes UTC; set `CTP_LOG_YEAR=2026` and `CTP_LOG_TZ=America/New_York`
(any IANA zone) before the run when that is wrong. Newer rsyslog defaults (`2026-12-09T10:00:01+00:00`),
journal exports and audit logs carry exact times.

**Audit host names.** With `name_format = hostname` in `/etc/audit/auditd.conf`, every audit record
names its host. Without it, CTP gives the records the host of the syslog files collected beside them.

## What comes out

In the run's `normalized/` folder:

| File | One row per |
|---|---|
| `linux_syslog.parquet` | syslog line or journal entry |
| `linux_auth.parquet` (+ `.csv`) | login, failed login, SSH connection event, sudo, su, session, account or group change |
| `linux_audit_events.parquet` | audit event (its records joined) |
| `linux_audit_records.parquet` | audit record, every field kept |
| `linux_hosts.parquet` | host name, with its address in CTP and how it was linked |
| `LINUX_LOGS.md` | the column guide: what every table and column means, with example queries |

The guide is written with every run, so an agent pointed at the folder finds it. Its text is
[`ctp/linux_logs_guide.md`](../ctp/linux_logs_guide.md).

## Asking questions

```sh
cd out/normalized
duckdb -c "SELECT ts, host, \"user\", client_ip, auth_method FROM 'linux_auth.parquet' WHERE event_type = 'login'"
```

With an agent: start it in `out/normalized`, tell it to read `LINUX_LOGS.md` first and to answer with
`duckdb` queries over the Parquet files. CTP itself runs no model over these tables.

## How it reads them

Detection, the message formats and the documents they follow (with versions), the year and zone
rules and how hosts and flows are linked: [METHODS.md, Linux host logs](../METHODS.md#linux-host-logs).
