"""Linux host logs: syslog / journal / audit.log detection and reading, the login, sudo, su and
account-change events, audit events joined from their records, and the normalized/ tables with their
links to CTP's hosts and flows. Every log line here is made up for the test."""
import csv
import gzip
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

import duckdb

from ctp import linuxlogs, pipeline
from ctp.correlate import Config
from ctp.parsers import detect, linux
from ctp.results_schema import problems
from ctp.schema import ParseStats

SECURE = """\
Dec  9 10:00:01 web01 sshd-session[2001]: Connection from 203.0.113.50 port 51000 on 10.0.0.5 port 22 rdomain ""
Dec  9 10:00:02 web01 sshd-session[2001]: Invalid user admin from 203.0.113.50 port 51000
Dec  9 10:00:03 web01 sshd-session[2001]: Failed password for invalid user admin from 203.0.113.50 port 51000 ssh2
Dec  9 10:00:05 web01 sshd-session[2003]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.50  user=root
Dec  9 10:01:00 web01 sshd-session[2010]: Accepted password for deploy from 203.0.113.50 port 51010 ssh2
Dec  9 10:01:00 web01 sshd-session[2010]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(uid=0)
Dec  9 10:02:00 web01 sudo[2050]:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow
Dec  9 10:02:05 web01 sudo[2051]:   deploy : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash
Dec  9 10:03:00 web01 useradd[2060]: new user: name=backup2, UID=1002, GID=1002, home=/home/backup2, shell=/bin/bash, from=/dev/pts/0
Dec  9 10:03:01 web01 useradd[2060]: add 'backup2' to group 'wheel'
Dec  9 10:04:00 web01 su[2070]: (to root) deploy on pts/0
Dec  9 10:04:01 web01 su[2071]: FAILED SU (to root) deploy on pts/0
Dec  9 10:05:00 web01 sshd-session[2010]: Disconnected from user deploy 203.0.113.50 port 51010
Dec  9 10:06:00 web01 sshd-session[2080]: Accepted publickey for ops from 10.0.0.9 port 40022 ssh2: ED25519 SHA256:abcdefghijklmnop
Dec  9 10:06:30 web01 systemd-logind[700]: New session 12 of user ops.
"""
# ten more failed guesses from the same address, for the password-guessing summary
SECURE += "".join(f"Dec  9 09:5{i % 10}:0{i % 10} web01 sshd-session[19{i:02d}]: Failed password for root from "
                  f"203.0.113.50 port 50{i:03d} ssh2\n" for i in range(10))
GS = "\x1d"
AUDIT = (
    "type=SYSCALL msg=audit(1796810520.123:901): arch=c000003e syscall=59 success=yes exit=0 a0=55 a1=56 a2=57 a3=0 "
    "items=2 ppid=2010 pid=2090 auid=1001 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=7 "
    'comm="cat" exe="/usr/bin/cat" subj=unconfined key="shadow_read"'
    + GS + 'ARCH=x86_64 SYSCALL=execve AUID="deploy" UID="root" GID="root" EUID="root"\n'
    'type=EXECVE msg=audit(1796810520.123:901): argc=3 a0="cat" a1="/etc/shadow" a2=6D79206E6F7465732E747874\n'
    'type=CWD msg=audit(1796810520.123:901): cwd="/home/deploy"\n'
    'type=PATH msg=audit(1796810520.123:901): item=0 name="/usr/bin/cat" inode=1 nametype=NORMAL\n'
    'type=PATH msg=audit(1796810520.123:901): item=1 name="/etc/shadow" inode=2 nametype=NORMAL\n'
    "type=PROCTITLE msg=audit(1796810520.123:901): proctitle=636174002F6574632F736861646F77\n"
    "type=USER_LOGIN msg=audit(1796810460.000:880): pid=2010 uid=0 auid=1001 ses=7 subj=unconfined "
    "msg='op=login id=1001 exe=\"/usr/sbin/sshd\" hostname=? addr=203.0.113.50 terminal=/dev/pts/0 res=success'\n"
    "type=SYSCALL msg=audit(1796810600.500:950): arch=c000003e syscall=42 success=no exit=-111 a0=3 a1=7ffd a2=10 "
    'a3=0 items=0 ppid=1 pid=3000 auid=4294967295 uid=33 gid=33 euid=33 ses=4294967295 comm="bash" '
    'exe="/usr/bin/bash" key="egress"\n'
    "type=SOCKADDR msg=audit(1796810600.500:950): saddr=02001F90C633640A0000000000000000\n"
)
CONN = """\
#separator \\x09
#set_separator\t,
#empty_field\t(empty)
#unset_field\t-
#path\tconn
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]
1796810459.5\tC1\t203.0.113.50\t51010\t10.0.0.5\t22\ttcp\tssh\t240\t5000\t9000\tSF\tF\tT\t0\tShADadFf\t20\t6000\t20\t10000\t-
1796810759.0\tC2\t10.0.0.9\t40022\t10.0.0.5\t22\ttcp\tssh\t20\t500\t900\tSF\tT\tT\t0\tShADadFf\t10\t600\t10\t1000\t-
"""


def write(path, text, mtime=datetime(2026, 12, 9, 12, tzinfo=timezone.utc)):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "wt", encoding="utf-8") as fh:
        fh.write(text)
    os.utime(path, (mtime.timestamp(), mtime.timestamp()))
    return path


def read(path, fmt):
    from ctp.parsers import FORMATS
    stats = ParseStats(file=os.path.basename(path), fmt=fmt)
    return list(FORMATS[fmt][1](path, stats)), stats


class Detection(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_linux_files(self):
        self.assertEqual(detect(write(os.path.join(self.dir, "secure"), SECURE)), "linux_syslog")
        self.assertEqual(detect(write(os.path.join(self.dir, "auth.log.2.gz"), SECURE)), "linux_syslog")
        self.assertEqual(detect(write(os.path.join(self.dir, "audit.log"), AUDIT)), "linux_audit")
        self.assertEqual(detect(write(os.path.join(self.dir, "audit.log.1"), "node=web01 " + AUDIT.replace("\ntype=", "\nnode=web01 type="))),
                         "linux_audit")
        journal = json.dumps({"__REALTIME_TIMESTAMP": "1796810460000000", "_HOSTNAME": "web01", "MESSAGE": "x",
                              "SYSLOG_IDENTIFIER": "sshd-session"}) + "\n"
        self.assertEqual(detect(write(os.path.join(self.dir, "export.json"), journal)), "linux_syslog")
        # any name, when most lines come from Linux programs; ISO (RSYSLOG_FileFormat) and RFC 5424 headers
        iso = SECURE.replace("Dec  9 ", "2026-12-09T").replace(" web01", ".123456+01:00 web01")
        self.assertEqual(detect(write(os.path.join(self.dir, "host-a.txt"), iso)), "linux_syslog")
        rfc = "<38>1 2026-12-09T10:01:00.5Z web01 sshd-session 2010 - - Accepted password for deploy from 203.0.113.50 port 51010 ssh2\n" * 3
        self.assertEqual(detect(write(os.path.join(self.dir, "fwd.txt"), rfc)), "linux_syslog")

    def test_other_logs_stay_with_their_readers(self):
        forti = "".join(f'Dec  9 10:00:0{i} fw01 date=2026-12-09 time=10:00:0{i} devname="fw01" type="traffic" '
                        f'srcip=10.0.0.{i} srcport=5000 dstip=8.8.8.8 dstport=53 proto=17 action="accept"\n' for i in range(5))
        self.assertNotEqual(detect(write(os.path.join(self.dir, "syslog"), forti)), "linux_syslog")
        f5 = "".join(f"Dec  9 10:00:0{i} bigip1 notice mcpd[5001]: 01070417:5: AUDIT - client tmsh, user admin - "
                     f"transaction #{i} - object 0 - modify ltm pool p1\n" for i in range(5))
        self.assertNotEqual(detect(write(os.path.join(self.dir, "secure"), f5)), "linux_syslog")
        # a syslog file from programs that are not Linux ones, under a name that is not a Linux log
        other = "".join(f"Dec  9 10:00:0{i} sw1 portmon[1]: port {i} up\n" for i in range(5))
        self.assertNotEqual(detect(write(os.path.join(self.dir, "switch.txt"), other)), "linux_syslog")


class SyslogReading(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_lines_and_auth_events(self):
        recs, stats = read(write(os.path.join(self.dir, "secure"), SECURE), "linux_syslog")
        lines = [r for r in recs if r.stream == "syslog"]
        auth = [r for r in recs if r.stream == "auth"]
        self.assertEqual(len(lines), stats.read)
        self.assertEqual(len(lines), SECURE.count("\n"))
        self.assertEqual(lines[0].ts, datetime(2026, 12, 9, 10, 0, 1, tzinfo=timezone.utc))
        self.assertEqual((lines[0].fields["program"], lines[0].fields["pid"], lines[0].fields["host"]),
                         ("sshd-session", "2001", "web01"))
        self.assertTrue(lines[0].fields["time_assumed"])
        self.assertTrue(any("CTP_LOG_YEAR" in n for n in stats.notes))
        kinds = [a.fields["event_type"] for a in auth]
        for k in ("connection", "invalid_user", "login_failed", "auth_failure", "login", "session_opened", "sudo",
                  "sudo_denied", "user_added", "group_member_added", "su", "su_failed", "disconnect"):
            self.assertIn(k, kinds)

    def test_year_and_zone(self):
        text = "Dec 31 23:59:00 h1 sshd[1]: x\nJan  1 00:01:00 h1 sshd[1]: y\n"
        path = write(os.path.join(self.dir, "messages"), text, mtime=datetime(2027, 1, 1, 1, tzinfo=timezone.utc))
        recs, _ = read(path, "linux_syslog")
        self.assertEqual([r.ts.year for r in recs], [2026, 2027])
        with mock.patch.dict(os.environ, {"CTP_LOG_YEAR": "2024", "CTP_LOG_TZ": "America/New_York"}):
            recs, _ = read(path, "linux_syslog")
        self.assertEqual(recs[0].ts, datetime(2025, 1, 1, 4, 59, tzinfo=timezone.utc))   # 23:59 EST -> UTC
        self.assertEqual(recs[1].ts.year, 2025)

    def test_iso_rfc5424_and_journal(self):
        text = ("2026-12-09T10:01:00.123456789+01:00 web01 sudo[9]:   bob : TTY=pts/1 ; PWD=/tmp ; USER=root ; "
                "COMMAND=/usr/bin/id -u\n"
                "<86>1 2026-12-09T09:01:00Z web01 sshd-session 2010 - [origin ip=\"10.0.0.5\"] "
                "Accepted publickey for bob from 2001:db8::7 port 40000 ssh2\n")
        recs, _ = read(write(os.path.join(self.dir, "syslog"), text), "linux_syslog")
        self.assertEqual(recs[0].ts, datetime(2026, 12, 9, 9, 1, 0, 123456, tzinfo=timezone.utc))
        self.assertFalse(recs[0].fields["time_assumed"])
        self.assertEqual(recs[1].fields["command"], "/usr/bin/id -u")
        login = [r for r in recs if r.stream == "auth" and r.fields["event_type"] == "login"][0]
        self.assertEqual((login.fields["client_ip"], login.fields["client_port"]), ("2001:db8::7", 40000))
        line = [r for r in recs if r.stream == "syslog"][1]
        self.assertEqual((line.fields["facility"], line.fields["severity"]), ("authpriv", "info"))
        journal = "".join(json.dumps(r) + "\n" for r in [
            {"__REALTIME_TIMESTAMP": "1796810460000000", "_HOSTNAME": "web01", "SYSLOG_IDENTIFIER": "sshd-session",
             "_PID": "77", "PRIORITY": "6", "SYSLOG_FACILITY": "10", "_SYSTEMD_UNIT": "ssh.service",
             "MESSAGE": "Failed password for root from 198.51.100.9 port 6000 ssh2"},
            {"__REALTIME_TIMESTAMP": "1796810461000000", "_HOSTNAME": "web01", "_COMM": "kernel",
             "MESSAGE": [104, 105, 255]}])
        recs, _ = read(write(os.path.join(self.dir, "j.json"), journal), "linux_syslog")
        self.assertEqual(recs[0].ts, datetime(2026, 12, 9, 10, 1, tzinfo=timezone.utc))
        self.assertEqual((recs[0].fields["facility"], recs[0].fields["severity"], recs[0].fields["unit"]),
                         ("authpriv", "info", "ssh.service"))
        self.assertEqual(recs[1].fields["event_type"], "login_failed")
        self.assertTrue(recs[2].fields["message"].startswith("hi"))


class AuthEvents(unittest.TestCase):
    CASES = [
        ("sshd", "Accepted publickey for ops from 10.0.0.9 port 40022 ssh2: ED25519 SHA256:abc",
         {"event_type": "login", "succeeded": True, "user": "ops", "auth_method": "publickey",
          "client_ip": "10.0.0.9", "client_port": 40022, "detail": "ED25519 SHA256:abc"}),
        ("sshd-session", "Failed password for invalid user oracle from 203.0.113.9 port 4000 ssh2",
         {"event_type": "login_failed", "succeeded": False, "user": "oracle", "detail": "invalid user"}),
        ("sshd-auth", "Failed keyboard-interactive/pam for root from 203.0.113.9 port 4001 ssh2",
         {"event_type": "login_failed", "auth_method": "keyboard-interactive/pam", "user": "root"}),
        ("sshd", "Partial publickey for bob from 10.0.0.2 port 1 ssh2: RSA SHA256:x",
         {"event_type": "login_partial", "succeeded": None}),
        ("sshd", "Invalid user test from 203.0.113.9 port 4002", {"event_type": "invalid_user", "user": "test"}),
        ("sshd", "error: maximum authentication attempts exceeded for root from 203.0.113.9 port 4003 ssh2 [preauth]",
         {"event_type": "max_auth_exceeded", "user": "root"}),
        ("sshd", "ROOT LOGIN REFUSED FROM 203.0.113.9 port 4004", {"event_type": "root_login_refused", "user": "root"}),
        ("sshd", "User bob from 203.0.113.9 not allowed because not listed in AllowUsers",
         {"event_type": "user_not_allowed", "detail": "not listed in AllowUsers"}),
        ("sshd-session", "Connection closed by authenticating user root 203.0.113.9 port 4005 [preauth]",
         {"event_type": "disconnect", "user": "root", "client_port": 4005,
          "detail": "Connection closed authenticating user [preauth]"}),
        ("sshd", "Received disconnect from 203.0.113.9 port 4006:11: Bye Bye [preauth]",
         {"event_type": "disconnect", "detail": "Received disconnect 11: Bye Bye [preauth]"}),
        ("sshd", "drop connection #10 from [203.0.113.9]:4007 on [10.0.0.5]:22 penalty: failed authentication",
         {"event_type": "connection_dropped", "server_ip": "10.0.0.5", "server_port": 22,
          "detail": "penalty: failed authentication"}),
        ("sshd", "Timeout before authentication for 203.0.113.9 port 4008, pid = 9", {"event_type": "auth_timeout"}),
        ("sudo", "   alice : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/su",
         {"event_type": "sudo_denied", "succeeded": False, "user": "alice", "detail": "user NOT in sudoers",
          "command": "/usr/bin/su"}),
        ("sudo", "   alice : TTY=pts/2 ; PWD=/srv ; USER=www-data ; GROUP=www ; TSID=00000A ; ENV=A=1 COMMAND=/opt/my#040app/run x",
         {"event_type": "sudo", "target_user": "www-data", "pwd": "/srv", "command": "/opt/my app/run x",
          "detail": "GROUP=www; ENV=A=1; TSID=00000A"}),
        ("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)",
         {"event_type": "session_opened", "target_user": "root", "user": "alice", "detail": "pam sudo"}),
        ("su", "FAILED SU (to root) alice on pts/2", {"event_type": "su_failed", "target_user": "root"}),
        ("runuser", "(to postgres) root on none", {"event_type": "su", "user": "root", "target_user": "postgres"}),
        ("su", "Successful su for root by alice", {"event_type": "su", "user": "alice"}),
        ("userdel", "delete user 'backup2'", {"event_type": "user_deleted", "target_user": "backup2"}),
        ("usermod", "change user 'bob' shell from '/bin/sh' to '/bin/bash'", {"event_type": "user_changed"}),
        ("usermod", "add 'bob' to group 'docker'", {"event_type": "group_member_added", "target_user": "bob"}),
        ("groupadd", "new group: name=ops, GID=1500", {"event_type": "group_added"}),
        ("passwd", "pam_unix(passwd:chauthtok): password changed for bob",
         {"event_type": "password_changed", "target_user": "bob"}),
        ("systemd-logind", "Removed session 12.", {"event_type": "session_closed", "session": "12"}),
        ("login", "FAILED LOGIN (1) on '/dev/tty1' FOR 'root', Authentication failure",
         {"event_type": "login_failed", "user": "root", "tty": "/dev/tty1"}),
        ("su", "pam_unix(su-l:auth): authentication failure; logname=alice uid=1000 euid=0 tty=pts/0 ruser=alice rhost=  user=root",
         {"event_type": "auth_failure", "user": "root", "client_ip": ""}),
    ]

    def test_messages(self):
        for prog, msg, want in self.CASES:
            with self.subTest(msg=msg):
                got = linux.auth_event(prog, msg)
                self.assertIsNotNone(got)
                for k, v in want.items():
                    self.assertEqual(got[k], v, k)

    def test_not_auth(self):
        for prog, msg in (("sshd", "Server listening on 0.0.0.0 port 22."), ("kernel", "Accepted password for x"),
                          ("sudo", "unable to resolve host web01"), ("CRON", "pam_unix(cron:session): x")):
            self.assertIsNone(linux.auth_event(prog, msg), msg)


class AuditReading(unittest.TestCase):
    def test_records(self):
        rows = [linux.audit_record(ln) for ln in AUDIT.split("\n")[:-1]]
        ts, eid, f = rows[0]
        self.assertEqual(eid, "1796810520.123:901")
        self.assertEqual(ts, datetime(2026, 12, 9, 10, 2, 0, 123000, tzinfo=timezone.utc))
        self.assertEqual((f["syscall_name"], f["arch_name"], f["auid_text"], f["uid_text"]), ("execve", "x86_64", "deploy", "root"))
        self.assertEqual((f["a0"], f["comm"], f["key"]), ("55", "cat", "shadow_read"))   # syscall args stay as hex numbers
        self.assertEqual(rows[1][2]["argv"], "cat /etc/shadow 'my notes.txt'")
        self.assertEqual(rows[5][2]["proctitle"], "cat /etc/shadow")
        login = rows[6][2]
        self.assertEqual((login["op"], login["addr"], login["res"], login["hostname"], login["id"]),
                         ("login", "203.0.113.50", "success", "", "1001"))
        self.assertEqual((rows[8][2]["saddr_ip"], rows[8][2]["saddr_port"]), ("198.51.100.10", 8080))
        self.assertEqual(rows[7][2]["syscall_name"], "connect")
        _, eid, f = linux.audit_record("node=web01 " + AUDIT.split("\n")[:-1][0])
        self.assertEqual((eid, f["node"]), ("web01:1796810520.123:901", "web01"))
        self.assertIsNone(linux.audit_record("Dec  9 10:00:01 web01 sshd: x"))

    def test_sockaddr_and_syscalls(self):
        v6 = linux._sockaddr("0A000050" + "00000000" + "20010DB8000000000000000000000001" + "00000000")
        self.assertEqual((v6["family"], v6["ip"], v6["port"]), ("inet6", "2001:db8::1", 80))
        self.assertEqual(linux._sockaddr("01002F746D702F736F636B00")["path"], "/tmp/sock")
        from ctp.parsers import linux_syscalls
        self.assertEqual(linux_syscalls.name("c00000b7", "221"), "execve")
        self.assertEqual(linux_syscalls.name("c000003e", "257"), "openat")
        self.assertEqual(linux_syscalls.name("40000003", "11"), "11")       # i386: not in the tables, kept


class Tables(unittest.TestCase):
    """A run with flows + one host's /var/log, and a run of a tarball of two hosts' /var/log alone."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        inp = os.path.join(cls.dir, "in")
        write(os.path.join(inp, "web01", "var", "log", "secure"), SECURE)
        write(os.path.join(inp, "web01", "var", "log", "audit", "audit.log"), AUDIT)
        write(os.path.join(inp, "conn.log"), CONN)
        cfg = Config(internal_nets=["10.0.0.0/8"])
        files = pipeline.input_files([inp], os.path.join(cls.dir, "out"))
        cls.res, cls.paths = pipeline.run(files, os.path.join(cls.dir, "out"), cfg, article_previews=False)
        # two hosts in one tarball, audit.log without node names, no network data at all
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for host in ("web01", "db02"):
                for name, text in (("var/log/secure", SECURE.replace("web01", host)), ("var/log/audit/audit.log", AUDIT)):
                    data = text.encode()
                    info = tarfile.TarInfo(f"{host}/{name}")
                    info.size, info.mtime = len(data), int(datetime(2026, 12, 9, 12, tzinfo=timezone.utc).timestamp())
                    tar.addfile(info, io.BytesIO(data))
        tgz = os.path.join(cls.dir, "hosts.tar.gz")
        with open(tgz, "wb") as fh:
            fh.write(buf.getvalue())
        cls.only, cls.only_paths = pipeline.run([tgz], os.path.join(cls.dir, "only"), Config(internal_nets=["10.0.0.0/8"]),
                                                article_previews=False)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def q(self, sql, run="out"):
        base = os.path.join(self.dir, run, "normalized")
        con = duckdb.connect()
        for t in linuxlogs.TABLES:
            con.execute(f"CREATE VIEW {t} AS SELECT * FROM read_parquet('{os.path.join(base, t + '.parquet')}')")
        return con.execute(sql).fetchall()

    def test_files_and_results(self):
        for t in linuxlogs.TABLES:
            self.assertIn(f"normalized/{t}.parquet", self.paths)
        self.assertIn("normalized/LINUX_LOGS.md", self.paths)
        with open(self.paths["normalized/linux_auth.csv"], encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), self.res["linux_logs"]["tables"]["linux_auth"])
        self.assertNotIn("ord", rows[0])
        self.assertEqual(problems(self.res), [])
        self.assertEqual(problems(self.only), [])
        summary = self.res["linux_logs"]
        self.assertEqual(summary["tables"]["linux_audit_events"], 3)
        self.assertEqual(summary["logins"], 2)
        guess = summary["password_guessing"][0]
        self.assertEqual((guess["client_ip"], guess["successful_logins"], guess["users"]), ("203.0.113.50", 1, "deploy"))
        with open(self.paths["technical_report.md"], encoding="utf-8") as fh:
            self.assertIn("## Linux host logs", fh.read())

    def test_host_linked_and_flows_matched(self):
        self.assertEqual(self.q("SELECT host, host_ip, is_ctp_host, audit_events FROM linux_hosts"),
                         [("web01", "10.0.0.5", True, 3)])
        rows = self.q("SELECT \"user\", client_ip, flow_dst_ip, flow_dst_port, client_is_ctp_host FROM linux_auth "
                      "WHERE event_type = 'login' ORDER BY ts")
        self.assertEqual(rows, [("deploy", "203.0.113.50", "10.0.0.5", 22, False), ("ops", "10.0.0.9", "10.0.0.5", 22, True)])
        self.assertEqual(self.q("SELECT count(*) FROM linux_syslog WHERE host_ip = '10.0.0.5'")[0][0], SECURE.count("\n"))
        self.assertEqual(self.res["linux_logs"]["logins_matched_to_flows"], 3)       # the two logins and a disconnect

    def test_audit_events(self):
        rows = self.q("SELECT event_type, \"key\", syscall, succeeded, auid, auid_name, uid_name, ses, command, cwd, paths, "
                      "host FROM linux_audit_events WHERE \"key\" = 'shadow_read'")
        self.assertEqual(rows, [("SYSCALL", "shadow_read", "execve", True, 1001, "deploy", "root", 7,
                                 "cat /etc/shadow 'my notes.txt'", "/home/deploy", ["/usr/bin/cat", "/etc/shadow"], "web01")])
        rows = self.q("SELECT event_type, client_ip, op, succeeded FROM linux_audit_events WHERE event_type = 'USER_LOGIN'")
        self.assertEqual(rows, [("USER_LOGIN", "203.0.113.50", "login", True)])
        rows = self.q("SELECT syscall, succeeded, exit, auid, ses, socket_ip, socket_port FROM linux_audit_events WHERE \"key\" = 'egress'")
        self.assertEqual(rows, [("connect", False, -111, None, None, "198.51.100.10", 8080)])
        f = json.loads(self.q("SELECT fields FROM linux_audit_records WHERE record_type = 'EXECVE'")[0][0])
        self.assertNotIn("raw", f)
        self.assertNotIn("_origin", f)

    def test_tarball_of_two_hosts_alone(self):
        hosts = self.q("SELECT host, audit_events, linked_by FROM linux_hosts ORDER BY host", run="only")
        self.assertEqual([(h, n) for h, n, _ in hosts], [("db02", 3), ("web01", 3)])
        self.assertEqual(self.q("SELECT count(DISTINCT host) FROM linux_audit_events", run="only")[0][0], 2)
        sources = {r[0] for r in self.q("SELECT DISTINCT source FROM linux_syslog", run="only")}
        self.assertEqual(sources, {"hosts.tar.gz!web01/var/log/secure", "hosts.tar.gz!db02/var/log/secure"})
        self.assertEqual(self.only["linux_logs"]["logins_matched_to_flows"], 0)

    def test_guide(self):
        text = linuxlogs.guide()
        con = duckdb.connect()
        base = os.path.join(self.dir, "out", "normalized")
        for t in linuxlogs.TABLES:
            cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_parquet('{os.path.join(base, t + '.parquet')}')").fetchall()]
            section = text.split(f"## {t}\n", 1)[1].split("\n## ", 1)[0]
            for c in cols:
                self.assertIn(c, section, f"{t}.{c} is not described in the guide")


if __name__ == "__main__":
    unittest.main()
