# f5_admin: BIG-IP administrator activity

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

## Where the formats come from

Read 2026-12-09:

* F5, "Auditing User Access", BIG-IP system user account administration guide, 21.1.0 (applies to
  21.0.0) and 17.0.0: sign-ins and sign-outs go to /var/log/secure; object changes to
  /var/log/audit; MCP audit levels Disable / Enable / Verbose / Debug; tmsh audit on by default.
* F5 bug 744188 (the first iControl REST sign-in written to /var/log/audit and /var/log/secure,
  fixed in 15.0.0), bug 1281661 (mcpd audit records cut at 8,192 bytes, 16.1 to 17.5.1.10, no fix),
  bug 591305 ("client Unknown, user Unknown" records at install), bug 463468 (a failed tmsh command
  logged twice, 11.5.x).
* F5 Telemetry Streaming 1.41 unit test data (messageStreamTestsData.js) for the pam_audit line as
  it arrives over remote syslog, and Splunk Connect for Syslog's F5 fixtures for mcpd, tmsh,
  pam_audit and pam_bigip_authz lines.

Not read yet: restjavad-audit.log (iControl REST request audit; its layout isn't documented by
F5), and BIG-IP Next / F5OS audit logs. Lines the reader doesn't know in an F5 file are counted as
"F5 system message (not a connection)" in the inputs table.
