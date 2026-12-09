"""Linux host logs: syslog files (/var/log/messages, syslog, auth.log, secure, kern.log ...),
``journalctl -o json`` exports, and the Linux audit log (/var/log/audit/audit.log).

Two formats:

* ``linux_syslog``: one ``HostEvent`` of stream ``syslog`` per line. Lines about logins, sudo, su
  and account changes also give one ``auth`` event each, with the user, the client address and
  the outcome pulled out (``auth_event``).
* ``linux_audit``: one ``HostEvent`` of stream ``audit`` per audit record. The records of one audit
  event (same node, time and serial) are joined into one row later, in DuckDB (linuxlogs.py).

Nothing here contacts anything; only the given files are read. Written against these documents,
read 2026-12-09 (the newest of each at that date):

* RFC 5424 (The Syslog Protocol, March 2009, section 6 ABNF) and RFC 3164 (BSD syslog, its
  ``<PRI>Mmm dd hh:mm:ss HOSTNAME TAG: MSG`` layout). Files written by rsyslog carry no PRI; both
  rsyslog file templates are read: RSYSLOG_TraditionalFileFormat (``Dec  9 11:10:59``, no year, no
  zone) and RSYSLOG_FileFormat (RFC 3339 time with zone). rsyslog main at 8.2702.
* systemd.journal-fields(7) (systemd main, v263-rc2): ``__REALTIME_TIMESTAMP`` (microseconds),
  ``_HOSTNAME``, ``SYSLOG_IDENTIFIER``, ``_COMM``, ``_PID``, ``SYSLOG_PID``, ``PRIORITY``,
  ``SYSLOG_FACILITY``, ``MESSAGE``, ``_SYSTEMD_UNIT``.
* Linux audit (audit-userspace 4.2.3): auditd.conf(5) (June 2025: ``log_format`` RAW or ENRICHED;
  ENRICHED appends the resolved names after an ASCII 0x1D separator, ``AUDIT_INTERP_SEPARATOR`` in
  libaudit.h), ausearch(8) (March 2026), and linux-audit/audit-documentation "Writing Good Events"
  + field-dictionary.csv: ``type=T msg=audit(SECONDS.MILLIS:SERIAL): name=value ...``, an event is
  every record with the same node, time and serial, untrusted text is either quoted or hex encoded,
  user-space records nest their text in ``msg='...'``.
* OpenSSH portable master (OpenSSH_10.6p2, version.h 2026/10/05; release notes to 10.3): auth.c
  ``"%s %s%s%s for %s%.100s from %.200s port %d ssh2%s%s"`` (Accepted/Failed/Partial/Postponed),
  ``Invalid user``, ``maximum authentication attempts exceeded``, ``ROOT LOGIN REFUSED``, ``User X
  from Y not allowed because``; packet.c ``Connection closed by`` / ``Disconnected from`` /
  ``Received disconnect from`` / ``Connection reset by`` with the ``authenticating user`` /
  ``invalid user`` / ``user`` preamble; sshd.c ``drop connection #N from [ip]:port on [ip]:port
  reason`` and ``Timeout before authentication``; sshd-session.c ``Connection from ... on ...``.
  Since OpenSSH 9.8 these come from ``sshd-session`` (and ``sshd-auth`` since 10.0), not ``sshd``.
* sudoers(5) "EVENT LOGGING" (sudo 1.9.18, page dated Aug 31, 2026): ``user : TTY=... ; PWD=... ;
  USER=... ; GROUP=... ; TSID=... ; ENV=... COMMAND=...``; denial reasons (``user NOT in sudoers``,
  ``command not allowed``, ``N incorrect password attempts`` ...) follow the user name.
* util-linux su-common.c (``(to %s) %s on %s``, ``FAILED SU (to %s) %s on %s``, runuser too).
* shadow-utils 4.21 useradd/userdel/usermod/groupadd (``new user: name=..., UID=..., ...``,
  ``new group: name=..., GID=...``, ``add 'u' to group 'g'``, ``delete user 'u'``, ``change user ...``).
* Linux-PAM 1.7.4 pam_unix: ``session opened for user U(uid=N) by L(uid=N)``, ``session closed for
  user U``, ``authentication failure; logname= uid= euid= tty= ruser= rhost=  user=``.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone

from ..schema import HostEvent, ParseStats
from . import linux_syscalls
from ._util import clean_ip, open_text

MAX_RAW = 2000                # characters of the original line kept per row
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep",
                                       "Oct", "Nov", "Dec"), 1)}
FACILITIES = ("kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
              "authpriv", "ftp", "ntp", "security", "console", "solaris-cron", "local0", "local1",
              "local2", "local3", "local4", "local5", "local6", "local7")
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")

# Names of the files Linux distributions write (rotated copies too: auth.log.1, messages-20261201).
LINUX_LOG_NAME = re.compile(
    r"^(messages|syslog|auth\.log|secure|kern\.log|daemon\.log|user\.log|cron(\.log)?|maillog|mail\.log|"
    r"debug|boot\.log|audit\.log|sudo\.log)([.-]\d+)?(\.\d+)?(\.gz)?$", re.I)
# Programs that write to a Linux host's syslog. A file whose lines mostly come from these is read
# as a Linux log even under another name.
LINUX_PROGRAMS = {
    "kernel", "systemd", "systemd-logind", "systemd-journald", "systemd-networkd", "systemd-resolved",
    "systemd-udevd", "systemd-timesyncd", "sshd", "sshd-session", "sshd-auth", "sudo", "su", "runuser",
    "login", "cron", "crond", "anacron", "rsyslogd", "auditd", "audispd", "useradd", "userdel", "usermod",
    "groupadd", "groupdel", "groupmod", "passwd", "chpasswd", "chage", "gpasswd", "polkitd", "dbus-daemon",
    "NetworkManager", "dhclient", "chronyd", "ntpd", "named", "postfix", "dovecot", "snapd", "polkit-agent-helper-1",
    "pkexec", "unix_chkpwd", "agetty", "gdm-password", "lightdm", "xrdp", "dnf", "yum", "apt", "dpkg", "CRON",
    "systemd-sleep", "kdumpctl", "firewalld", "ufw", "auditctl", "augenrules", "nscd", "sssd", "winbindd",
}
# Marks of F5 BIG-IP management-plane lines: those files belong to the F5 reader (parsers/f5.py).
F5_MARKS = ("01070417", "01420002", "pam_audit", "pam_bigip_authz", "tmsh[", "mcpd[")

_TAG = r"(?P<prog>[^\s\[\]:]{1,64})(?:\[(?P<pid>\d+)\])?:"
TRADITIONAL = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}(?P<day>\d{1,2}) "
    r"(?P<time>\d\d:\d\d:\d\d)(?:\.\d+)? (?P<host>\S+) (?:" + _TAG + r" ?)?(?P<msg>.*)$")
ISO = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) "
    r"(?P<host>\S+) (?:" + _TAG + r" ?)?(?P<msg>.*)$")
RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<prog>\S+) (?P<pid>\S+) (?P<msgid>\S+) "
    r"(?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+)(?: (?P<msg>.*))?$")
AUDIT = re.compile(
    r"^(?:node=(?P<node>\S+) )?type=(?P<type>\S+) msg=audit\((?P<sec>\d+)\.(?P<ms>\d+):(?P<serial>\d+)\): ?(?P<body>.*)$")


def looks_like_audit(head: str) -> bool:
    lines = [ln for ln in head.split("\n")[:20] if ln.strip()]
    return bool(lines) and sum(1 for ln in lines if AUDIT.match(ln)) >= max(1, (len(lines) + 1) // 2)


def looks_like_journal(first: str) -> bool:
    s = first.lstrip()
    return s.startswith("{") and '"__REALTIME_TIMESTAMP"' in s and '"MESSAGE"' in s


def looks_like_syslog(path: str, head: str) -> bool:
    """A Linux host's syslog file: most of the first lines have a syslog header, and either the file
    has a Linux log name or most lines come from Linux programs. Lines that carry network-device
    marks (firewall key=value pairs, F5 management lines) are left to the other readers."""
    lines = [ln for ln in head.split("\n")[:40] if ln.strip()]
    if not lines:
        return False
    if any(m in head for m in F5_MARKS):
        return False
    parsed = [m for m in (_header(ln) for ln in lines) if m is not None]
    if len(parsed) < max(1, int(len(lines) * 0.8)):
        return False
    netlike = sum(1 for ln in lines if re.search(r"\b(srcip|dstip|src_ip|dst_ip|SRC|DST|srcport|dstport)=", ln))
    if netlike >= len(lines) // 2 and netlike:
        return False                     # firewall key=value logs sent over syslog: the general reader
    name = os.path.basename(path)
    if name.lower().endswith(".gz"):
        name = name[:-3]
    if LINUX_LOG_NAME.match(name):
        return True
    progs = [p.get("prog") or "" for p in parsed]
    return sum(1 for p in progs if p in LINUX_PROGRAMS or p.startswith("systemd")) >= max(1, len(progs) // 2)


def _header(line: str) -> dict | None:
    for rx in (RFC5424, ISO, TRADITIONAL):
        m = rx.match(line)
        if m:
            return m.groupdict()
    return None


# ---------------------------------------------------------------------------------------------
# syslog files

class _Clock:
    """Times for traditional syslog lines, which have no year and no zone. The year is the file's
    modification year (CTP_LOG_YEAR overrides), stepped back when the file starts later in the year
    than it was last written, and forward when the months wrap (Dec -> Jan). The zone is UTC unless
    CTP_LOG_TZ names another (an IANA name such as America/New_York)."""

    def __init__(self, path: str, stats: ParseStats):
        self.stats = stats
        year = os.environ.get("CTP_LOG_YEAR", "").strip()
        try:
            mtime = datetime.fromtimestamp(os.path.getmtime(path), tz=timezone.utc)
        except OSError:
            mtime = datetime.now(timezone.utc)
        self.year = int(year) if year.isdigit() else mtime.year
        self.year_from_env = year.isdigit()
        self.end_month = 12 if self.year_from_env else mtime.month
        self.last_month = None
        self.tz = timezone.utc
        name = os.environ.get("CTP_LOG_TZ", "").strip()
        if name:
            try:
                from zoneinfo import ZoneInfo
                self.tz = ZoneInfo(name)           # type: ignore[assignment]
            except Exception:
                stats.note(f"CTP_LOG_TZ '{name}' is not a known time zone; UTC was used")
        self.zone_name = name or "UTC"

    def at(self, mon: str, day: str, hms: str) -> datetime | None:
        month = MONTHS[mon]
        if self.last_month is None:
            if month > self.end_month:
                self.year -= 1                   # the file began last year
        elif month < self.last_month - 6:
            self.year += 1                       # Dec -> Jan
        elif month > self.last_month + 6:
            self.year -= 1                       # a stray line from the end of last year
        self.last_month = month
        try:
            h, mi, s = (int(x) for x in hms.split(":"))
            return datetime(self.year, month, int(day), h, mi, s, tzinfo=self.tz).astimezone(timezone.utc)
        except (ValueError, OverflowError):
            return None


def _iso(ts: str) -> datetime | None:
    s = ts.replace(" ", "T", 1)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    s = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s)
    m = re.match(r"^(.*T\d\d:\d\d:\d\d)\.(\d+)(.*)$", s)
    if m:                                         # Python 3.10 reads at most 6 fraction digits
        s = m.group(1) + "." + m.group(2)[:6].ljust(6, "0") + m.group(3)
    try:
        dt = datetime.fromisoformat(s)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None


def _pri(value) -> tuple[str, str]:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return "", ""
    fac, sev = divmod(n, 8)
    return (FACILITIES[fac] if fac < len(FACILITIES) else str(fac)), SEVERITIES[sev]


def parse_syslog(path: str, stats: ParseStats):
    """Every line of a syslog file or a ``journalctl -o json`` export."""
    with open_text(path) as fh:
        first = ""
        for first in fh:
            if first.strip():
                break
    if looks_like_journal(first):
        yield from _journal(path, stats)
        return
    clock = _Clock(path, stats)
    origin_ = origin(path)
    guessed = 0
    with open_text(path) as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            stats.read += 1
            h = _header(line)
            if h is None:
                stats.drop("no syslog header")
                continue
            facility, severity = _pri(h.get("pri"))
            if "mon" in h and h.get("mon"):
                ts = clock.at(h["mon"], h["day"], h["time"])
                guessed += 1
            else:
                ts = _iso(h["ts"]) if h.get("ts") and h["ts"] != "-" else None
            prog = h.get("prog") or ""
            pid = h.get("pid") or ""
            if pid == "-":
                pid = ""
            if prog == "-":
                prog = ""
            msg = (h.get("msg") or "").lstrip("\ufeff")
            yield from _line_events(ts, h["host"], prog, pid, facility, severity, msg, line, n,
                                    time_assumed=bool(h.get("mon")), extra={"_origin": origin_})
    if guessed:
        stats.note(f"{guessed} line(s) had no year or time zone (traditional syslog time): read as year "
                   f"{'from CTP_LOG_YEAR' if clock.year_from_env else 'of the file date'}, zone {clock.zone_name} "
                   "(set CTP_LOG_YEAR / CTP_LOG_TZ to change)")


def _journal(path: str, stats: ParseStats):
    with open_text(path) as fh:
        for n, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            stats.read += 1
            try:
                rec = json.loads(raw)
            except ValueError:
                stats.drop("not a JSON journal entry")
                continue
            if not isinstance(rec, dict):
                stats.drop("not a JSON journal entry")
                continue
            msg = rec.get("MESSAGE")
            if isinstance(msg, list):           # journalctl writes non-UTF-8 text as a byte array
                try:
                    msg = bytes(int(b) & 0xFF for b in msg).decode("utf-8", "replace")
                except (TypeError, ValueError):
                    msg = ""
            ts = None
            try:
                ts = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
                    microseconds=int(rec.get("__REALTIME_TIMESTAMP")))
            except (TypeError, ValueError, OverflowError):
                pass
            fac = rec.get("SYSLOG_FACILITY")
            pri = rec.get("PRIORITY")
            try:
                facility = FACILITIES[int(fac)] if fac is not None else ""
            except (ValueError, IndexError):
                facility = str(fac)
            try:
                severity = SEVERITIES[int(pri)] if pri is not None else ""
            except (ValueError, IndexError):
                severity = str(pri)
            prog = str(rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or "")
            pid = str(rec.get("SYSLOG_PID") or rec.get("_PID") or "")
            extra = {"unit": str(rec.get("_SYSTEMD_UNIT") or "")}
            yield from _line_events(ts, str(rec.get("_HOSTNAME") or ""), prog, pid, facility, severity,
                                    str(msg or ""), raw.rstrip("\n"), n, extra=extra)


def _line_events(ts, host, prog, pid, facility, severity, msg, line, n, time_assumed=False, extra=None):
    fields = {"host": host, "program": prog, "pid": pid, "facility": facility, "severity": severity,
              "message": msg[:MAX_RAW * 4], "line": n, "time_assumed": time_assumed}
    if extra:
        fields.update(extra)
    uid = f"{n}"
    yield HostEvent(ts=ts, stream="syslog", uid=uid, src_ip=None, dst_ip=None, fields=fields)
    auth = auth_event(prog, msg)
    if auth is not None:
        auth.update(host=host, program=prog, pid=pid, line=n, raw=line[:MAX_RAW])
        yield HostEvent(ts=ts, stream="auth", uid=uid, src_ip=auth.get("client_ip") or None,
                        dst_ip=auth.get("server_ip") or None, fields=auth)


# ---------------------------------------------------------------------------------------------
# login, sudo, su and account-change messages

_IP = r"(?P<ip>[0-9A-Fa-f:.]+(?:%[^\s\]]+)?)"
_PREAMBLE = r"(?:(?P<pre>authenticating user|invalid user|user) (?P<user>\S*) )?"
SSH_RULES = [
    (re.compile(r"^(?P<what>Accepted|Failed|Partial|Postponed) (?P<method>\S+) for (?P<invalid>invalid user )?"
                r"(?P<user>.*?) from " + _IP + r" port (?P<port>\d+)(?: ssh2)?(?:: (?P<detail>.*))?$"), None),
    (re.compile(r"^Invalid user (?P<user>.*?) from " + _IP + r"(?: port (?P<port>\d+))?\s*$"), "invalid_user"),
    (re.compile(r"^maximum authentication attempts exceeded for (?P<invalid>invalid user )?(?P<user>.*?) from "
                + _IP + r" port (?P<port>\d+)"), "max_auth_exceeded"),
    (re.compile(r"^error: maximum authentication attempts exceeded for (?P<invalid>invalid user )?(?P<user>.*?) from "
                + _IP + r" port (?P<port>\d+)"), "max_auth_exceeded"),
    (re.compile(r"^ROOT LOGIN REFUSED FROM " + _IP + r" port (?P<port>\d+)"), "root_login_refused"),
    (re.compile(r"^User (?P<user>\S+) from " + _IP + r" not allowed because (?P<detail>.*)$"), "user_not_allowed"),
    (re.compile(r"^(?:Connection closed by|Disconnected from|Connection reset by) " + _PREAMBLE + _IP
                + r" port (?P<port>\d+)(?P<detail>.*)$"), "disconnect"),
    (re.compile(r"^Received disconnect from " + _IP + r" port (?P<port>\d+):(?P<detail>.*)$"), "disconnect"),
    (re.compile(r"^Timeout before authentication for \[?" + _IP + r"\]?(?: port (?P<port>\d+))?"), "auth_timeout"),
    (re.compile(r"^drop connection #\d+ from \[" + _IP + r"\]:(?P<port>\d+) on \[(?P<sip>[^\]]+)\]:(?P<sport>\d+) "
                r"(?P<detail>.*)$"), "connection_dropped"),
    (re.compile(r"^Connection from " + _IP + r" port (?P<port>\d+) on (?P<sip>\S+) port (?P<sport>\d+)"),
     "connection"),
]
SSH_PROGRAMS = {"sshd", "sshd-session", "sshd-auth"}
PAM = re.compile(r"^(?:pam_unix|pam_sss|pam_faillock|pam_systemd)\((?P<svc>[^:)]+):(?P<kind>\w+)\): (?P<text>.*)$")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?P<body>.*)$")
SU_OK = re.compile(r"^(?P<failed>FAILED (?:SU|RUNUSER) )?\(to (?P<target>[^)]*)\) (?P<user>\S*) on (?P<tty>\S+)\s*$")
SU_SHADOW = re.compile(r"^(?P<what>Successful|FAILED) su for (?P<target>\S+) by (?P<user>\S+)")
ACCOUNT_RULES = [
    (re.compile(r"^new user: name=(?P<target>[^,]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+), home=(?P<home>[^,]*), "
                r"shell=(?P<shell>[^,]*)(?:, from=(?P<tty>\S+))?"), "user_added", True),
    (re.compile(r"^new group: name=(?P<group>[^,]+), GID=(?P<gid>\d+)"), "group_added", True),
    (re.compile(r"^group added to \S+: name=(?P<group>[^,]+)"), "group_added", True),
    (re.compile(r"^failed adding user '(?P<target>[^']*)'"), "user_added", False),
    (re.compile(r"^add '(?P<target>[^']*)' to (?:shadow )?group '(?P<group>[^']*)'"), "group_member_added", True),
    (re.compile(r"^delete user '(?P<target>[^']*)'"), "user_deleted", True),
    (re.compile(r"^delete '(?P<target>[^']*)' from (?:shadow )?group '(?P<group>[^']*)'"), "group_member_removed", True),
    (re.compile(r"^removed (?:shadow )?group '(?P<group>[^']*)'"), "group_deleted", True),
    (re.compile(r"^group '(?P<group>[^']*)' removed"), "group_deleted", True),
    (re.compile(r"^(?:lock|unlock) user '(?P<target>[^']*)' password"), "user_changed", True),
    (re.compile(r"^change user (?:name )?'(?P<target>[^']*)'"), "user_changed", True),
    (re.compile(r"^password (?:for '(?P<target2>[^']*)' )?changed(?: for (?P<target>\S+))?"), "password_changed", True),
]
ACCOUNT_PROGRAMS = {"useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod", "passwd", "chpasswd",
                    "gpasswd", "chage", "adduser", "deluser", "newusers"}
LOGIND = [
    (re.compile(r"^New session (?P<session>\S+) of user (?P<user>[^.\s]+)\.?"), "session_opened"),
    (re.compile(r"^Removed session (?P<session>[^.\s]+)\.?"), "session_closed"),
]
CONSOLE_LOGIN = [
    (re.compile(r"^FAILED LOGIN \(\d+\) on '(?P<tty>[^']*)'(?: FROM '(?P<from>[^']*)')? FOR '(?P<user>[^']*)', (?P<detail>.*)$"),
     "login_failed", False),
    (re.compile(r"^ROOT LOGIN\s+on '(?P<tty>[^']*)'(?: FROM '(?P<from>[^']*)')?"), "login", True),
    (re.compile(r"^LOGIN ON (?P<tty>\S+) BY (?P<user>\S+)(?: FROM (?P<from>\S+))?"), "login", True),
]


def _client(ip: str | None) -> str:
    return clean_ip(ip) or ""


def auth_event(prog: str, msg: str) -> dict | None:
    """The login / privilege / account fields of one syslog message, or None when it is not one.
    Keys: event_type, succeeded (True/False/None), user, target_user, client_ip, client_port,
    server_ip, server_port, auth_method, tty, pwd, command, session, detail."""
    base = prog.split("/")[-1]
    m = PAM.match(msg)
    if m:
        return _pam(m)
    if base in SSH_PROGRAMS:
        return _ssh(msg)
    if base in ("sudo", "sudoedit"):
        return _sudo(msg)
    if base in ("su", "runuser", "su-l"):
        return _su(msg)
    if base in ACCOUNT_PROGRAMS:
        return _account(msg)
    if base == "systemd-logind":
        for rx, kind in LOGIND:
            mm = rx.match(msg)
            if mm:
                d = mm.groupdict()
                return _ev(kind, True if kind == "session_opened" else None, user=d.get("user") or "",
                           session=d.get("session") or "", detail="systemd-logind")
        return None
    if base == "login":
        for rx, kind, ok in CONSOLE_LOGIN:
            mm = rx.match(msg)
            if mm:
                d = mm.groupdict()
                return _ev(kind, ok, user=d.get("user") or ("root" if "ROOT" in msg[:5] else ""),
                           tty=d.get("tty") or "", client_ip=_client(d.get("from")), detail=d.get("detail") or "")
    return None


def _ev(event_type: str, succeeded, **kw) -> dict:
    out = {"event_type": event_type, "succeeded": succeeded, "user": "", "target_user": "", "client_ip": "",
           "client_port": None, "server_ip": "", "server_port": None, "auth_method": "", "tty": "", "pwd": "",
           "command": "", "session": "", "detail": ""}
    out.update({k: v for k, v in kw.items() if v is not None})
    return out


def _port(value) -> int | None:
    try:
        p = int(value)
    except (TypeError, ValueError):
        return None
    return p if 0 <= p <= 65535 else None


def _ssh(msg: str) -> dict | None:
    for rx, kind in SSH_RULES:
        m = rx.match(msg)
        if not m:
            continue
        d = m.groupdict()
        ip = _client(d.get("ip"))
        if not ip:
            return None
        if kind is None:                 # Accepted / Failed / Partial / Postponed
            what = d["what"]
            kind = {"Accepted": "login", "Failed": "login_failed", "Partial": "login_partial",
                    "Postponed": "login_postponed"}[what]
            ok = True if what == "Accepted" else False if what == "Failed" else None
            detail = ("invalid user; " if d.get("invalid") else "") + (d.get("detail") or "")
            return _ev(kind, ok, user=d.get("user") or "", client_ip=ip, client_port=_port(d.get("port")),
                       auth_method=d.get("method") or "", detail=detail.strip("; "))
        ok = {"connection": None, "disconnect": None, "invalid_user": False, "max_auth_exceeded": False,
              "root_login_refused": False, "user_not_allowed": False, "auth_timeout": False,
              "connection_dropped": False}[kind]
        user = d.get("user") or ("root" if kind == "root_login_refused" else "")
        detail = (d.get("detail") or "").strip()
        if kind == "disconnect":
            verb = re.match(r"^(Connection closed|Disconnected|Connection reset|Received disconnect)", msg)
            pre = d.get("pre") or ""
            detail = " ".join(x for x in ((verb.group(1) if verb else ""), pre, detail.lstrip(":").strip()) if x)
            if pre == "invalid user":
                ok = False
        if d.get("invalid"):
            detail = ("invalid user; " + detail).strip("; ")
        return _ev(kind, ok, user=user, client_ip=ip, client_port=_port(d.get("port")),
                   server_ip=_client(d.get("sip")), server_port=_port(d.get("sport")), detail=detail)
    return None


def _pam(m) -> dict | None:
    svc, kind, text = m.group("svc"), m.group("kind"), m.group("text")
    mm = re.match(r"^session opened for user (?P<target>[^(\s]+)(?:\(uid=\d+\))?(?: by (?P<user>[^(\s]*)(?:\(uid=\d+\))?)?",
                  text)
    if mm:
        return _ev("session_opened", True, target_user=mm.group("target"), user=mm.group("user") or "",
                   detail=f"pam {svc}")
    mm = re.match(r"^session closed for user (?P<target>\S+)", text)
    if mm:
        return _ev("session_closed", None, target_user=mm.group("target"), detail=f"pam {svc}")
    if text.startswith("authentication failure;") or re.match(r"^\d+ more authentication failures?;", text):
        kv = dict(re.findall(r"(\w+)=(\S*)", text))
        return _ev("auth_failure", False, user=kv.get("user", ""), client_ip=_client(kv.get("rhost")),
                   tty=kv.get("tty", ""), detail=f"pam {svc}" + (f"; rhost={kv['rhost']}" if kv.get("rhost") and not
                                                                 _client(kv.get("rhost")) else ""))
    mm = re.match(r"^password changed for (?P<target>\S+)", text)
    if mm:
        return _ev("password_changed", True, target_user=mm.group("target"), detail=f"pam {svc}")
    if kind == "auth" and text.startswith("check pass; user unknown"):
        return _ev("auth_failure", False, detail=f"pam {svc}; user unknown")
    return None


def _sudo(msg: str) -> dict | None:
    m = SUDO.match(msg)
    if not m or ("COMMAND=" not in m.group("body") and "TTY=" not in m.group("body")):
        return None
    user, body = m.group("user"), m.group("body")
    command = ""
    if "COMMAND=" in body:
        body, command = body.split("COMMAND=", 1)
    parts = [p.strip() for p in body.split(" ; ") if p.strip()]
    reason = ""
    kv: dict[str, str] = {}
    for p in parts:
        k, sep, v = p.partition("=")
        if sep and re.fullmatch(r"[A-Z]+", k):
            kv[k] = v.strip().rstrip(";").strip()
        elif not kv:
            reason = p.rstrip(";").strip()
    env = kv.get("ENV", "")
    ok = not reason
    return _ev("sudo" if ok else "sudo_denied", ok, user=user, target_user=kv.get("USER", "root" if command else ""),
               tty=kv.get("TTY", ""), pwd=kv.get("PWD", ""), command=_sudo_text(command.strip()),
               detail="; ".join(x for x in (reason, f"GROUP={kv['GROUP']}" if kv.get("GROUP") else "",
                                            f"ENV={env}" if env else "", f"TSID={kv['TSID']}" if kv.get("TSID") else "")
                                if x))


def _sudo_text(s: str) -> str:
    """sudo writes control characters as #ooo (octal), spaces in the command path as #040."""
    return re.sub(r"#([0-3][0-7]{2})", lambda m: chr(int(m.group(1), 8)), s)


def _su(msg: str) -> dict | None:
    m = SU_OK.match(msg)
    if m:
        ok = not m.group("failed")
        return _ev("su" if ok else "su_failed", ok, user=m.group("user"), target_user=m.group("target"),
                   tty=m.group("tty"))
    m = SU_SHADOW.match(msg)
    if m:
        ok = m.group("what") == "Successful"
        return _ev("su" if ok else "su_failed", ok, user=m.group("user"), target_user=m.group("target"))
    return None


def _account(msg: str) -> dict | None:
    for rx, kind, ok in ACCOUNT_RULES:
        m = rx.match(msg.strip())
        if m:
            d = m.groupdict()
            return _ev(kind, ok, target_user=d.get("target") or d.get("target2") or "",
                       tty=d.get("tty") or "", detail=msg.strip()[:300])
    return None


# ---------------------------------------------------------------------------------------------
# audit.log

SEPARATOR = "\x1d"
# Fields the audit field dictionary marks "encoded": quoted text, or hex when the text held a
# space, a quote or a control character. (proctitle and EXECVE arguments are handled on their own.)
ENCODED = {"acct", "addr", "apparmor", "cgroup", "cmd", "comm", "cwd", "data", "device", "dir", "exe", "file", "grp",
           "invalid_context", "key", "name", "new-chardev", "new-disk", "new-fs", "new-net", "new-rng", "ocomm",
           "old-chardev", "old-disk", "old-fs", "old-net", "old-rng", "path", "vm", "watch"}
HEX = re.compile(r"^(?:[0-9A-F]{2})+$")
KV = re.compile(r"""([\w-]+)=("(?:[^"\\]|\\.)*"|'[^']*'|\S*)""")


def _value(name: str, value: str, rtype: str = "") -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    if value in ("?", "(null)", "(none)"):
        return ""
    execve_arg = rtype == "EXECVE" and name.startswith("a") and name[1:].split("[")[0].isdigit()
    if (name in ENCODED or execve_arg) and HEX.match(value):
        try:
            return bytes.fromhex(value).decode("utf-8", "replace").replace("\x00", " ").strip()
        except ValueError:
            return value
    return value


def _sockaddr(hexval: str) -> dict:
    """The address in a SOCKADDR record's ``saddr`` (raw struct sockaddr, hex)."""
    try:
        b = bytes.fromhex(hexval)
    except ValueError:
        return {}
    if len(b) < 2:
        return {}
    fam = int.from_bytes(b[:2], "little")
    if fam == 2 and len(b) >= 8:
        return {"family": "inet", "ip": ".".join(str(x) for x in b[4:8]), "port": int.from_bytes(b[2:4], "big")}
    if fam == 10 and len(b) >= 24:
        import ipaddress
        return {"family": "inet6", "ip": str(ipaddress.IPv6Address(b[8:24])), "port": int.from_bytes(b[2:4], "big")}
    if fam == 1:
        return {"family": "local", "path": b[2:].split(b"\x00", 1)[0].decode("utf-8", "replace")}
    if fam == 16:
        return {"family": "netlink"}
    return {"family": str(fam)}


def audit_record(line: str) -> tuple[datetime | None, str, dict] | None:
    """(time, event id, fields) of one audit.log line, or None when it is not an audit record.

    ``fields`` holds every name=value of the record, decoded (hex text turned back into text); the
    text inside a user-space record's ``msg='...'`` is lifted to the top level; with ENRICHED logs
    the resolved names after the 0x1D separator are kept as ``<name>_text`` (AUID -> auid_text)."""
    raw, _, enriched = line.partition(SEPARATOR)
    m = AUDIT.match(raw.rstrip())
    if not m:
        return None
    node, rtype, sec, ms, serial, body = m.group("node", "type", "sec", "ms", "serial", "body")
    try:
        ts: datetime | None = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
            seconds=int(sec), milliseconds=int(ms[:3].ljust(3, "0")))
    except OverflowError:
        ts = None
    fields: dict = {"record_type": rtype, "node": node or "", "serial": int(serial)}
    for k, v in KV.findall(body):
        if k == "msg" and v.startswith("'"):
            for k2, v2 in KV.findall(v[1:-1] if v.endswith("'") else v[1:]):
                fields.setdefault(k2, _value(k2, v2))
            continue
        if k in fields and k not in ("record_type", "node", "serial"):
            continue
        fields[k] = _value(k, v, rtype) if k != "saddr" else v
    for k, v in KV.findall(enriched):
        fields[k.lower() + "_text"] = _value(k.lower(), v)
    if rtype == "PROCTITLE" and "proctitle" in fields:
        pt = re.search(r"proctitle=(\S+)", body)
        if pt and HEX.match(pt.group(1)):
            fields["proctitle"] = bytes.fromhex(pt.group(1)).decode("utf-8", "replace").replace("\x00", " ").strip()
    if rtype == "EXECVE":
        args = []
        try:
            argc = int(fields.get("argc", "0"))
        except ValueError:
            argc = 0
        for i in range(min(argc, 4096)):
            if f"a{i}" in fields:
                args.append(fields[f"a{i}"])
            else:                                # long arguments are split: a1_len=N a1[0]=.. a1[1]=..
                parts = [fields[k] for k in sorted((k for k in fields if k.startswith(f"a{i}[")),
                                                   key=lambda k: int(k[len(f"a{i}["):-1]) if k[len(f"a{i}["):-1].isdigit() else 0)]
                args.append("".join(parts))
        fields["argv"] = " ".join(_quote(a) for a in args)
    if rtype == "SOCKADDR" and fields.get("saddr") and HEX.match(fields["saddr"]):
        for k, v in _sockaddr(fields["saddr"]).items():
            fields["saddr_" + k] = v
    if rtype == "SYSCALL" and fields.get("syscall", "").isdigit():
        fields["syscall_name"] = fields.get("syscall_text") or linux_syscalls.name(fields.get("arch", ""), fields["syscall"])
        fields["arch_name"] = fields.get("arch_text") or linux_syscalls.ARCH_NAMES.get(fields.get("arch", "").lower(), fields.get("arch", ""))
    elif rtype == "SYSCALL":
        fields["syscall_name"] = fields.get("syscall", "")
    eid = (f"{node}:" if node else "") + f"{sec}.{ms}:{serial}"
    return ts, eid, fields


def _quote(arg: str) -> str:
    return arg if arg and not re.search(r"[\s'\"\\]", arg) else "'" + arg.replace("'", "'\\''") + "'"


def origin(path: str) -> str:
    """The folder a host's logs were collected into: the part before ``/var/log/`` when the path
    has one (a tarball of /var/log), else the file's folder without a trailing ``audit``. Used only to
    give audit records without a node name the host of the syslog files beside them."""
    p = os.path.abspath(path).replace(os.sep, "/")
    if "/var/log/" in p:
        return p.rsplit("/var/log/", 1)[0]
    folder = os.path.dirname(p)
    return folder[:-6] if folder.endswith("/audit") else folder


def parse_audit(path: str, stats: ParseStats):
    origin_ = origin(path)
    with open_text(path) as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            stats.read += 1
            got = audit_record(line)
            if got is None:
                stats.drop("not an audit record")
                continue
            ts, eid, fields = got
            fields["line"] = n
            fields["raw"] = line.replace(SEPARATOR, " ")[:MAX_RAW]
            fields["_origin"] = origin_
            addr = fields.get("addr") or fields.get("saddr_ip") or ""
            yield HostEvent(ts=ts, stream="audit", uid=eid, src_ip=clean_ip(fields.get("addr")) or None,
                            dst_ip=clean_ip(fields.get("saddr_ip")) if addr else None, fields=fields)
