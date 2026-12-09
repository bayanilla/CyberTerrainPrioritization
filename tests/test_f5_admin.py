"""F5 BIG-IP sign-ins, configuration changes and tmsh commands: parsers/f5_admin.py and ctp/f5admin.py.

Every line below is made up, in the shapes F5 documents ("Auditing User Access", BIG-IP 21.1.0) and
its Telemetry Streaming tests show; no real BIG-IP log is used.
"""
import json
import os
import tempfile
import shutil
import unittest

import duckdb

from ctp import f5admin, pipeline
from ctp.correlate import Config
from ctp.parsers import f5_admin
from ctp.results_schema import problems
from ctp.schema import ThreatEvent, ZeekEvent
from tests.test_fallback_layouts import Base, read

LOGIN_OUTSIDE = ('Dec  9 08:01:00 bigip1 info sshd(pam_audit)[2003]: 01070417:6: AUDIT - user admin - RAW: '
                 'sshd(pam_audit): user=admin(admin) partition=[All] level=Administrator tty=ssh host=203.0.113.9 '
                 'attempts=1 start="Wed Dec  9 08:01:00 2026".')
TMSH = ('Dec  9 08:02:00 bigip1 notice tmsh[2010]: 01420002:5: AUDIT - pid=2010 user=admin folder=/Common '
        'module=(tmos)# status=[Command OK] cmd_data=modify ltm virtual vs_web profiles replace-all-with { tcp }')
MCPD = ('Dec  9 08:02:00 bigip1 notice mcpd[6760]: 01070417:5: AUDIT - client tmsh, tmsh-pid-2010, user admin - '
        'transaction #29194914-3 - object 0 - modify { virtual_server { virtual_server_name "/Common/vs_web" '
        'virtual_server_profile "/Common/tcp" } } [Status=Command OK]')
GUI_USER = ('Dec  9 08:03:00 bigip1 notice mcpd[6760]: 01070417:5: AUDIT - client tmui, user admin - transaction '
            '#29194915-1 - object 0 - create { auth_user { auth_user_name "backup2" } } [Status=Command OK]')
REST_LIST = ('Dec  9 08:03:30 bigip1 notice icrd_child[3001]: 01420002:5: AUDIT - pid=3001 user=admin folder=/Common '
             'module=(tmos)# status=[Command OK] cmd_data=list ltm pool')
WEB_LOGIN = ('<134>Dec  9 08:04:00 bigip1 info httpd(pam_audit)[13810]: 01070417:6: AUDIT - user admin - RAW: '
             'httpd(pam_audit): user=admin(admin) partition=[All] level=Administrator tty=(unknown) host=10.1.1.5 '
             'attempts=1 start="Wed Dec  9 08:04:00 2026" end="Wed Dec  9 08:04:00 2026"')
FAILED = ('Dec  9 08:05:00 bigip1 err sshd(pam_audit)[2020]: User=jsmith tty=ssh host=10.1.1.7 failed to login '
          'after 3 attempts (start="Wed Dec  9 08:04:50 2026" end="Wed Dec  9 08:05:00 2026").')
AUTHZ = 'Dec  9 08:06:00 bigip1 notice httpd[16784]: pam_bigip_authz: authenticated user user23 with role 0 (Administrator) in partition [All]'
LOGOUT = LOGIN_OUTSIDE.replace("08:01:00 bigip1", "08:09:00 bigip1").replace(
    'start="Wed Dec  9 08:01:00 2026".', 'start="Wed Dec  9 08:01:00 2026" end="Wed Dec  9 08:09:00 2026".')
CUT = ('Dec  9 08:09:10 bigip1 notice mcpd[6760]: 01070417:5: AUDIT - client icrd_child, user admin - transaction '
       '#29194999-1 - object 0 - modify { syslog { syslog_name "/Common/syslog" syslog_remote_servers ')
SSH_FAIL = 'Dec  9 08:00:01 bigip1 notice sshd[2001]: Failed password for admin from 203.0.113.9 port 50111 ssh2'
SSH_INVALID = 'Dec  9 08:00:02 bigip1 notice sshd[2002]: Invalid user oracle from 203.0.113.9 port 50112'
BASH = ('Dec  9 08:04:30 bigip1 notice icrd_child[3002]: 01420002:5: AUDIT - pid=3002 user=admin folder=/Common '
        'module=(tmos)# status=[Command OK] cmd_data=run util bash -c "id"')


def fields(line):
    rec, ts = f5_admin.read(line)
    return rec, ts


class Lines(unittest.TestCase):
    def test_mcpd_change(self):
        rec, ts = fields(MCPD)
        self.assertEqual((rec["event_type"], rec["user"], rec["interface"], rec["action"], rec["object_type"],
                          rec["object_name"], rec["status"], rec["succeeded"], rec["changes_config"], rec["pid"],
                          rec["transaction"], rec["host"]),
                         ("config_change", "admin", "tmsh", "modify", "virtual_server", "/Common/vs_web", "Command OK",
                          True, True, 2010, "29194914-3", "bigip1"))
        self.assertEqual((ts.month, ts.day, ts.hour, ts.minute), (12, 9, 8, 2))

    def test_gui_and_rest_interfaces(self):
        self.assertEqual(fields(GUI_USER)[0]["interface"], "Configuration utility (web)")
        rec = fields(REST_LIST)[0]
        self.assertEqual((rec["event_type"], rec["interface"], rec["action"], rec["object_type"], rec["changes_config"]),
                         ("command", "iControl REST", "list", "ltm pool", False))

    def test_tmsh_command(self):
        rec = fields(TMSH)[0]
        self.assertEqual((rec["action"], rec["object_type"], rec["object_name"], rec["partition"], rec["pid"]),
                         ("modify", "ltm virtual", "vs_web", "/Common", 2010))
        self.assertIn("replace-all-with { tcp }", rec["command"])

    def test_cut_off_record_keeps_what_it_has(self):
        rec = fields(CUT)[0]
        self.assertEqual((rec["object_type"], rec["object_name"], rec["succeeded"]), ("syslog", "/Common/syslog", None))
        self.assertIn("cut off", rec["status"])

    def test_sign_ins(self):
        rec = fields(LOGIN_OUTSIDE)[0]
        self.assertEqual((rec["event_type"], rec["user"], rec["client_ip"], rec["interface"], rec["role"], rec["partition"]),
                         ("login", "admin", "203.0.113.9", "SSH", "Administrator", "All"))
        self.assertEqual(fields(LOGOUT)[0]["event_type"], "logout")
        web = fields(WEB_LOGIN)[0]
        self.assertEqual((web["event_type"], web["interface"], web["client_ip"]), ("login", "Configuration utility (web)", "10.1.1.5"))
        bad = fields(FAILED)[0]
        self.assertEqual((bad["event_type"], bad["user"], bad["client_ip"], bad["succeeded"], bad["status"]),
                         ("login_failed", "jsmith", "10.1.1.7", False, "failed after 3 attempts"))
        self.assertEqual((fields(AUTHZ)[0]["user"], fields(AUTHZ)[0]["role"]), ("user23", "Administrator"))

    def test_plain_sshd(self):
        rec = fields(SSH_FAIL)[0]
        self.assertEqual((rec["event_type"], rec["user"], rec["client_ip"], rec["client_port"]),
                         ("login_failed", "admin", "203.0.113.9", 50111))
        self.assertEqual(fields(SSH_INVALID)[0]["status"], "invalid user")

    def test_other_lines_are_not_admin_records(self):
        self.assertEqual(fields("Dec  9 08:00:00 bigip1 notice mcpd[1]: 01070638:5: Pool /Common/p member down")[0], None)


class Reader(Base):
    def test_audit_and_secure_files_go_to_f5(self):
        text = "\n".join([SSH_FAIL, SSH_INVALID, LOGIN_OUTSIDE, TMSH, MCPD, GUI_USER, REST_LIST, WEB_LOGIN, FAILED,
                          AUTHZ, LOGOUT, CUT]) + "\n"
        fmt, stats, flows, events = read(self.write("audit", text))
        self.assertEqual(fmt, "f5")
        self.assertEqual(flows, [])
        self.assertEqual(len(events), 12)
        self.assertEqual({e.stream for e in events}, {"f5_admin"})
        self.assertEqual(dict(stats.dropped), {})

    def test_secure_file_with_sshd_lines_first(self):
        # the plain sshd lines come before any F5-only mark: they are read once the file is known as F5
        text = "\n".join([SSH_FAIL, SSH_INVALID] * 5 + [LOGIN_OUTSIDE]) + "\n"
        fmt, stats, _, events = read(self.write("secure", text))
        self.assertEqual(fmt, "f5")
        self.assertEqual(len(events), 11)

    def test_traffic_and_admin_lines_together(self):
        afm = ('Dec  9 08:01:00 bigip1 info tmm[1]: "192.0.2.1","bigip1","Virtual Server","/Common/vs_web",'
               '"198.51.100.50","10.3.0.10","51515","443","/Common/external","TCP","0","/Common/r","Accept",""')
        fmt, _, flows, events = read(self.write("mixed.log", afm + "\n" + MCPD + "\n"))
        self.assertEqual((fmt, len(flows), len(events)), ("f5", 1, 1))


def _ev(line, source="audit"):
    rec, ts = f5_admin.read(line)
    return ZeekEvent(ts=ts, stream="f5_admin", uid="", src_ip=rec["client_ip"] or None, dst_ip=None, fields=rec,
                     source=source)


class Flags(unittest.TestCase):
    def setUp(self):
        self.events = [_ev(x) for x in (SSH_FAIL, SSH_INVALID, LOGIN_OUTSIDE, TMSH, MCPD, GUI_USER, REST_LIST, BASH,
                                        WEB_LOGIN, FAILED, AUTHZ, LOGOUT, CUT)]
        login_ts = self.events[2].ts
        from datetime import timedelta
        self.alert = ThreatEvent(ts=login_ts - timedelta(minutes=6), src_ip="203.0.113.9", dst_ip="10.3.0.11",
                                 dst_port=443, name="F5 ASM: Brute Force Attack")

    def rows(self, threats=(), iocs=()):
        sec = f5admin.analyze(self.events, list(threats), ["10.0.0.0/8"], list(iocs))
        return sec, {r["raw"][:60]: r for r in sec["_rows"]}

    def reasons(self, rows, line):
        return set(rows[line[:60]]["flag_reasons"].split("; ")) - {""}

    def test_without_alerts(self):
        sec, rows = self.rows()
        self.assertEqual(self.reasons(rows, LOGIN_OUTSIDE), {"outside_login"})
        # changes in the session that began with that sign-in, until the logout
        self.assertEqual(self.reasons(rows, TMSH), {"change_after_flagged_login"})
        self.assertEqual(self.reasons(rows, GUI_USER), {"change_after_flagged_login", "account_change"})
        self.assertEqual(self.reasons(rows, BASH), {"change_after_flagged_login", "shell_command"})
        self.assertEqual(self.reasons(rows, CUT), {"logging_change"})        # after the logout
        self.assertEqual(self.reasons(rows, WEB_LOGIN), set())                 # inside address, no alert
        self.assertEqual(sec["by_type"]["login_failed"], 3)
        self.assertEqual(problems({"f5_admin": f5admin.public(sec)}, required=False), [])

    def test_alerted_address(self):
        sec, rows = self.rows([self.alert])
        self.assertEqual(self.reasons(rows, SSH_FAIL), {"login_from_alerted_address"})
        login = rows[LOGIN_OUTSIDE[:60]]
        self.assertEqual((login["nearest_alert"], login["nearest_alert_minutes"], login["severity"]),
                         ("F5 ASM: Brute Force Attack", -6, "high"))
        self.assertIn("change_near_alert", self.reasons(rows, MCPD))
        self.assertEqual(sec["leads"][0]["severity"], "high")

    def test_ioc_match_on_address(self):
        _, rows = self.rows(iocs=[{"type": "ip", "value": "10.1.1.7", "id": "IOC-1"}])
        self.assertEqual(self.reasons(rows, FAILED), {"login_from_alerted_address"})

    def test_password_guessing_then_in(self):
        from datetime import timedelta
        base = self.events[0]
        burst = [ZeekEvent(ts=base.ts + timedelta(seconds=i), stream="f5_admin", uid="", src_ip="10.9.9.9", dst_ip=None,
                           fields=dict(base.fields, client_ip="10.9.9.9", raw=f"fail {i}")) for i in range(5)]
        ok = ZeekEvent(ts=base.ts + timedelta(minutes=2), stream="f5_admin", uid="", src_ip="10.9.9.9", dst_ip=None,
                       fields=dict(self.events[2].fields, client_ip="10.9.9.9", raw="in after burst"))
        sec = f5admin.analyze(burst + [ok], [], ["10.0.0.0/8"])
        by = {r["raw"]: set(r["flag_reasons"].split("; ")) for r in sec["_rows"]}
        self.assertEqual(by["fail 0"], {"password_guessing"})
        self.assertEqual(by["in after burst"], {"guessed_then_in"})

    def test_no_records(self):
        self.assertIsNone(f5admin.analyze([], [], ["10.0.0.0/8"]))
        self.assertEqual(f5admin.write_table(None, "/nonexistent"), {})


class Docs(unittest.TestCase):
    def test_docs_hold_the_guide(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "docs", "F5_ADMIN.md"), encoding="utf-8") as fh:
            self.assertIn(f5admin.GUIDE, fh.read())


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        inp = os.path.join(cls.dir, "in")
        os.makedirs(inp)
        with open(os.path.join(inp, "audit"), "w") as fh:
            fh.write("\n".join([SSH_FAIL, SSH_INVALID, LOGIN_OUTSIDE, TMSH, MCPD, GUI_USER, REST_LIST, WEB_LOGIN,
                                FAILED, AUTHZ, LOGOUT, CUT]) + "\n")
        cls.only_admin = os.path.join(inp, "audit")
        with open(os.path.join(inp, "asm.log"), "w") as fh:
            fh.write('Dec  9 07:55:00 bigip1 info tmm[1]: f5_asm=Splunk-F5-ASM,ip_client=203.0.113.9,src_port=40001,'
                     'dest_ip=10.3.0.11,dest_port=443,request_status=blocked,attack_type="Brute Force Attack",'
                     'date_time="2026-12-09 07:55:00"\n')
        cls.res, cls.paths = pipeline.run([cls.only_admin, os.path.join(inp, "asm.log")], os.path.join(cls.dir, "out"), Config(internal_nets=["10.0.0.0/8"]),
                                          article_previews=False)
        cls.only, _ = pipeline.run([cls.only_admin], os.path.join(cls.dir, "only"), Config(internal_nets=["10.0.0.0/8"]),
                                   article_previews=False)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def test_table_and_guide(self):
        out = os.path.join(self.dir, "out", "normalized")
        for name in ("f5_admin.parquet", "f5_admin.csv", "f5_admin.md"):
            self.assertTrue(os.path.exists(os.path.join(out, name)), name)
        con = duckdb.connect()
        types = dict(con.execute(f"SELECT column_name, column_type FROM (DESCRIBE SELECT * FROM "
                                 f"'{os.path.join(out, 'f5_admin.parquet')}')").fetchall())
        self.assertEqual((types["ts"], types["flagged"], types["client_port"]), ("TIMESTAMP", "BOOLEAN", "INTEGER"))
        n, flagged = con.execute(f"SELECT count(*), count(*) FILTER (WHERE flagged) FROM "
                                 f"'{os.path.join(out, 'f5_admin.parquet')}'").fetchone()
        self.assertEqual(n, 12)
        self.assertGreater(flagged, 0)
        with open(os.path.join(out, "f5_admin.md")) as fh:
            guide = fh.read()
        for col in f5admin.TABLE_COLUMNS:
            self.assertIn(f"| {col}", guide.replace("| session_start, session_end", "| session_start | session_end"))

    def test_results_and_report(self):
        sec = self.res["f5_admin"]
        self.assertEqual(sec["events"], 12)
        self.assertNotIn("_rows", sec)
        self.assertTrue(any("login_from_alerted_address" in ld["reasons"] for ld in sec["leads"]))
        with open(os.path.join(self.dir, "out", "results.json")) as fh:
            self.assertIn("f5_admin", json.load(fh))
        with open(os.path.join(self.dir, "out", "technical_report.md")) as fh:
            self.assertIn("## BIG-IP administrator activity", fh.read())
        self.assertEqual(problems(self.res), [])

    def test_admin_logs_alone_are_enough_for_a_run(self):
        self.assertEqual(self.only["f5_admin"]["events"], 12)


if __name__ == "__main__":
    unittest.main()
