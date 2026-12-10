"""Every address a Palo Alto log names is searchable, with how its sessions ended (address index)."""
import csv
import os
import shutil
import tempfile
import unittest

import duckdb

from ctp import explore
from ctp.pipeline import run
from ctp.store import address_rows, address_search

HEADER = ["Receive Time", "Serial #", "Type", "Threat/Content Type", "Source address", "Destination address",
          "NAT Source IP", "NAT Destination IP", "Rule", "Application", "Source Zone", "Destination Zone",
          "Source Port", "Destination Port", "IP Protocol", "Action", "Bytes", "Bytes Sent", "Bytes Received",
          "Start Time", "X-Forwarded-For IP", "Threat/Content Name", "Severity"]


def row(kind, sub, src, dst, nsrc, ndst, zs, zd, port, action, sent, recv, xff="", threat="", sev=""):
    return ["2026/12/09 10:00:00", "0164", kind, sub, src, dst, nsrc, ndst, "r", "ssl", zs, zd, "50000", port,
            "tcp", action, str(sent + recv), str(sent), str(recv), "2026/12/09 09:59:58", xff, threat, sev]


ROWS = [
    row("TRAFFIC", "end", "10.1.1.10", "203.0.113.1", "198.51.100.10", "0.0.0.0", "trust", "untrust", "443", "allow", 900, 5000),
    # outside to the firewall's own public address, denied: neither end is a host
    row("TRAFFIC", "drop", "203.0.113.2", "198.51.100.10", "", "", "untrust", "untrust", "22", "deny", 60, 0),
    # inbound to a published server: logged before NAT, so both ends are outside
    row("TRAFFIC", "end", "203.0.113.3", "198.51.100.11", "", "10.0.5.5", "untrust", "dmz", "443", "allow", 800, 4000),
    row("THREAT", "url", "10.1.1.11", "203.0.113.4", "", "", "trust", "untrust", "80", "alert", 0, 0, threat="x", sev="low"),
    # behind a proxy: only the X-Forwarded-For column names the client
    row("TRAFFIC", "end", "198.51.100.20", "10.0.5.6", "", "", "untrust", "dmz", "443", "allow", 500, 900,
        xff="203.0.113.6, 203.0.113.16"),
    # allowed, nothing came back
    row("TRAFFIC", "end", "10.1.1.12", "203.0.113.7", "", "", "trust", "untrust", "4444", "allow", 70, 0),
    # probe at an internal address that never answered
    row("TRAFFIC", "drop", "203.0.113.8", "10.0.5.9", "", "", "untrust", "dmz", "3389", "deny", 60, 0),
]
SYSLOG = ("<14>Dec  9 10:00:00 fw01 1,2026/12/09 10:00:00,0164,TRAFFIC,end,2561,2026/12/09 10:00:00,10.1.1.20,"
          "198.51.100.30,198.51.100.10,10.0.7.7,rule1,,,ssl,vsys1,trust,untrust,e1/2,e1/1,fwd,"
          "2026/12/09 10:00:00,1234,1,50001,443,40001,443,0x400000,tcp,allow,6000,1000,5000,12,"
          "2026/12/09 09:59:58,2,any,,1,0x0,US,US,,6,6,tcp-fin\n"
          # GlobalProtect: public address, then the tunnel address it was given (PAN-OS field layout)
          "<14>Dec  9 10:00:01 fw01 1,2026/12/09 10:00:01,0164,GLOBALPROTECT,0,2561,2026/12/09 10:00:01,vsys1,"
          "gateway-auth,login,LDAP,,bob,US,laptop,203.0.113.5,,10.9.0.5,,abc,,6.2,windows,10,1,,,,success,,0\n"
          # a System line: its address is only in free text
          "<14>Dec  9 10:00:02 fw01 1,2026/12/09 10:00:02,0164,SYSTEM,auth,2561,2026/12/09 10:00:02,,auth-fail,admin,"
          "0,0,general,medium,\"failed authentication for user 'admin'. From: 203.0.113.21.\",1234,0x0\n")
# a GlobalProtect export from the web UI, and a System log file on its own (detected as Palo Alto)
GP_CSV = ("Receive Time,Serial #,Type,Threat/Content Type,Generate Time,Virtual System,Event ID,Stage,"
          "Source User,Public IP,Public IPv6,Private IP,Private IPv6,Status\n"
          "2026/12/09 10:06:00,0164,GLOBALPROTECT,0,2026/12/09 10:06:00,vsys1,portal-auth,login,mallory,"
          "203.0.113.23,,0.0.0.0,,failure\n")
SYSTEM_ONLY = ("<14>Dec  9 11:00:00 fw01 1,2026/12/09 11:00:00,0164,SYSTEM,general,2561,2026/12/09 11:00:00,,"
               "general,,0,0,general,informational,\"User admin logged in via Web from 198.51.100.77\",1,0x0\n")
# a traffic export with a User-ID row among its TRAFFIC rows (read by the native reader)




class AddressIndexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        src = os.path.join(cls.tmp, "in")
        os.makedirs(src)
        with open(os.path.join(src, "pa_export.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(HEADER)
            w.writerows(ROWS)
        with open(os.path.join(src, "pa_syslog.log"), "w") as fh:
            fh.write(SYSLOG)
        with open(os.path.join(src, "gp_export.csv"), "w") as fh:
            fh.write(GP_CSV)
        with open(os.path.join(src, "system.log"), "w") as fh:
            fh.write(SYSTEM_ONLY)
        with open(os.path.join(src, "pa_export.csv"), "a", newline="") as fh:
            csv.writer(fh).writerow(["2026/12/09 10:07:00", "0164", "USERID", "login", "", "", "", "", "",
                                     "ip-user-mapping 203.0.113.31 to user dave"])
        cls.outs = {}
        for native in ("1", "0"):
            os.environ["CTP_NATIVE_READERS"] = native
            out = os.path.join(cls.tmp, "out" + native)
            run([os.path.join(src, n) for n in sorted(os.listdir(src))], out)
            cls.outs[native] = os.path.join(out, explore.ADDRESSES_FILE)
        os.environ.pop("CTP_NATIVE_READERS", None)
        cls.path = cls.outs["1"]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def found(self, ip):
        hits, _ = address_search(self.path, ip)
        self.assertEqual([h["ip"] for h in hits], [ip], ip)
        return hits[0]

    def test_addresses_no_host_saw_are_found(self):
        self.assertEqual(self.found("203.0.113.2")["denied"], 1)
        self.assertEqual(self.found("203.0.113.3")["answered"], 1)
        self.assertEqual(self.found("203.0.113.8")["denied"], 1)
        self.assertEqual(self.found("203.0.113.4")["alerts"], 1)
        nr = self.found("203.0.113.7")
        self.assertEqual((nr["no_reply"], nr["answered"]), (1, 0))

    def test_nat_and_xff_columns_are_read(self):
        for ip, role, peer in (("10.0.5.5", "dst", "203.0.113.3"), ("198.51.100.11", "pre_nat_dst", "203.0.113.3"),
                               ("203.0.113.6", "xff", "10.0.5.6"),
                               ("203.0.113.16", "xff", "10.0.5.6"), ("10.0.7.7", "dst", "10.1.1.20"),
                               ("198.51.100.30", "pre_nat_dst", "10.1.1.20"),
                               ("198.51.100.10", "nat_src", "203.0.113.1")):
            rows, _ = address_rows(self.path, ip)
            self.assertIn((role, peer), {(r["role"], r["peer"]) for r in rows}, ip)
        self.assertEqual(address_search(self.path, "0.0.0.0")[0], [])        # "no NAT" is not an address

    def test_other_log_types_are_indexed(self):
        roles = lambda ip: {(r["role"], r["peer"]) for r in address_rows(self.path, ip)[0]}
        self.assertIn(("gp_public", "10.9.0.5"), roles("203.0.113.5"))
        self.assertIn(("gp_private", "203.0.113.5"), roles("10.9.0.5"))
        self.assertIn(("gp_public", "GLOBALPROTECT"), roles("203.0.113.23"))    # no tunnel address given
        rows, _ = address_rows(self.path, "203.0.113.23")
        self.assertIn("portal-auth login failure, user mallory", rows[0]["example"])
        self.assertIn(("log", "SYSTEM"), roles("203.0.113.21"))
        self.assertIn(("log", "SYSTEM"), roles("198.51.100.77"))
        self.assertIn(("log", "USERID"), roles("203.0.113.31"))
        self.assertEqual(self.found("203.0.113.21")["events"], 1)

    def test_bays_real_line_lands_on_the_nat_destination(self):
        # PAN-OS 11 syslog with a host name prefix: inbound to a published server, logged before NAT
        line = ("Nov 26 17:16:52 ip-10-21-3-231.us-gov-west-1.compute.internal  1,2026/11/26 17:16:52,007955000199477,"
                "TRAFFIC,end,2818,2026/11/26 17:16:52,29.48.229.121,140.24.80.122,29.48.229.121,10.21.7.122,wgu.edu,,,"
                "ssl,vsys1,DMZ,Internal,ethernet1/1,ethernet1/2,Splunk-West,2026/11/26 17:16:52,5253072,1,48560,443,48560,"
                "443,0x40041c,tcp,allow,8989,2858,6131,30,2026/11/26 17:16:34,0,edu,,7710440205975511315,0x0,Singapore,"
                "United States,,16,14,tcp-fin,416,0,0,0,,PA-FW-AZ-a,from-policy,,,0,,0,,N/A,0,0,0,0,"
                "2e3dd3b8-0847-4b02-b70f-42c2ab8eda23,0,0" + "," * 35 + "2026-11-26T17:16:52.548+00:00,,,encrypted-tunnel,"
                "networking,browser-based,4,\"used-by-malware,able-to-transfer-file\",,ssl,no,no,0,NonProxyTraffic,,0,0,0\n")
        from ctp.parsers import detect, paloalto
        from ctp.schema import Flow, ParseStats
        path = os.path.join(self.tmp, "real.log")
        with open(path, "w") as fh:
            fh.write(line)
        self.assertEqual(detect(path), "paloalto")
        recs = list(paloalto.parse(path, ParseStats(file="real.log", fmt="paloalto")))
        flow = recs[0]
        self.assertIsInstance(flow, Flow)
        self.assertEqual((flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port, flow.proto, flow.action),
                         ("29.48.229.121", "10.21.7.122", 48560, 443, "tcp", "allow"))
        self.assertEqual((flow.bytes_out, flow.bytes_in, flow.established), (2858, 6131, True))
        self.assertEqual(flow.ts.isoformat(), "2026-11-26T17:16:34+00:00")
        self.assertEqual([(a.field, a.ip) for a in recs[1:]], [("pre_nat_dst", "140.24.80.122")])

    def test_nat_destination_is_the_host_and_shows_its_public_address(self):
        page = os.path.join(os.path.dirname(os.path.dirname(self.path)), "explorer.html")
        nodes = {n["id"]: n for n in explore.read_data(open(page).read())["nodes"]}
        self.assertEqual(nodes["10.0.5.5"].get("pub"), ["198.51.100.11"])
        self.assertEqual(nodes["10.0.7.7"].get("pub"), ["198.51.100.30"])

    def test_ranges_and_prefixes(self):
        ips = {h["ip"] for h in address_search(self.path, "203.0.113.0/24")[0]}
        self.assertTrue({"203.0.113.2", "203.0.113.3", "203.0.113.6", "203.0.113.8"} <= ips)
        self.assertIn("203.0.113.16", {h["ip"] for h in address_search(self.path, "203.0.113.")[0]})

    def test_native_reader_matches_python_parser(self):
        q = "SELECT * FROM read_parquet(?) ORDER BY ALL"
        self.assertEqual(duckdb.execute(q, [self.outs["1"]]).fetchall(), duckdb.execute(q, [self.outs["0"]]).fetchall())

    def test_small_index_is_carried_in_the_page(self):
        data = explore.read_data(open(os.path.join(os.path.dirname(os.path.dirname(self.path)), "explorer.html")).read())
        ips = {r[0] for r in data["addresses"]["rows"]}
        self.assertTrue({"203.0.113.2", "203.0.113.3", "203.0.113.6", "203.0.113.8"} <= ips)


if __name__ == "__main__":
    unittest.main()


class EventAddressTests(unittest.TestCase):
    """Addresses in the other records readers keep (Zeek logs, Linux logins, CloudTrail) are indexed."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        here = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")
        src = os.path.join(cls.tmp, "in")
        os.makedirs(src)
        for name in ("conn.log", "dns.log"):
            shutil.copy(os.path.join(here, "gootloader_seo_poisoning", name), src)
        ct = os.path.join(here, "aws_cloudtrail_only")
        shutil.copy(os.path.join(ct, os.listdir(ct)[0]), src)
        with open(os.path.join(src, "auth.log"), "w") as fh:
            fh.write("Dec  9 10:00:00 web01 sshd[123]: Failed password for root from 203.0.113.77 port 51234 ssh2\n")
        out = os.path.join(cls.tmp, "out")
        run([os.path.join(src, n) for n in sorted(os.listdir(src))], out)
        cls.path = os.path.join(out, explore.ADDRESSES_FILE)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_linux_login_address(self):
        rows, _ = address_rows(self.path, "203.0.113.77")
        self.assertEqual([(r["role"], r["peer"], r["events"], r["example"]) for r in rows], [("event_src", "auth", 1, "auth")])

    def test_zeek_and_cloudtrail_events(self):
        streams = {s for (s,) in duckdb.execute(
            "SELECT DISTINCT unnest(string_split(example, ', ')) FROM read_parquet(?) WHERE role LIKE 'event_%'",
            [self.path]).fetchall()}
        self.assertTrue({"dns", "cloudtrail", "auth"} <= streams, streams)


SRX_DNAT = ('<14>1 2026-12-09T10:00:00Z srx1 RT_FLOW - RT_FLOW_SESSION_CLOSE [junos@2636.1.1.1.2.40 '
            'reason="TCP FIN" source-address="203.0.113.50" source-port="40000" destination-address="198.51.100.60" '
            'destination-port="443" service-name="junos-https" nat-source-address="203.0.113.50" '
            'nat-source-port="40000" nat-destination-address="10.2.0.20" nat-destination-port="443" '
            'protocol-id="6" policy-name="p" source-zone-name="untrust" destination-zone-name="dmz" '
            'session-id-32="7" packets-from-client="5" bytes-from-client="500" packets-from-server="4" '
            'bytes-from-server="4000"]\n')
ASA_NAT = ("Dec  9 10:00:00 asa1 %ASA-6-302013: Built inbound TCP connection 9 for outside:203.0.113.51/40001 "
           "(203.0.113.51/40001) to dmz:10.2.0.21/443 (198.51.100.61/443)\n"
           "Dec  9 10:00:05 asa1 %ASA-6-302014: Teardown TCP connection 9 for outside:203.0.113.51/40001 to "
           "dmz:10.2.0.21/443 duration 0:00:05 bytes 4500 TCP FINs\n"
           "Dec  9 10:00:06 asa1 %ASA-6-302013: Built outbound TCP connection 10 for outside:93.184.216.34/443 "
           "(93.184.216.34/443) to inside:10.1.1.40/50000 (198.51.100.62/61000)\n")
F5_NAT = ('{"acl_rule_name": "r1", "action": "Accept", "date_time": "Dec 09 2026 10:00:00", '
          '"source_ip": "203.0.113.52", "source_port": "40002", "dest_ip": "198.51.100.63", "dest_port": "443", '
          '"translated_dest_ip": "10.2.0.22", "translated_dest_port": "8443", "ip_protocol": "TCP", '
          '"telemetryEventCategory": "AFM"}\n')


class NatReaderTests(unittest.TestCase):
    """Juniper, Cisco and F5 record sessions to the real server; the public address the client used
    (and a source NAT address) stays searchable and labels the server's bubble."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        src = os.path.join(cls.tmp, "in")
        os.makedirs(src)
        for name, body in (("srx.log", SRX_DNAT), ("asa.log", ASA_NAT), ("afm.json", F5_NAT)):
            with open(os.path.join(src, name), "w") as fh:
                fh.write(body)
        out = os.path.join(cls.tmp, "out")
        run([os.path.join(src, n) for n in sorted(os.listdir(src))], out)
        cls.path = os.path.join(out, explore.ADDRESSES_FILE)
        page = open(os.path.join(out, "explorer.html")).read()
        cls.nodes = {n["id"]: n for n in explore.read_data(page)["nodes"]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def roles(self, ip):
        con = duckdb.connect()
        return {r: (peer, answered) for r, peer, answered in con.execute(
            f"SELECT role, peer, answered FROM read_parquet('{self.path}') WHERE ip = ?", [ip]).fetchall()}

    def test_public_addresses_before_nat_are_searchable(self):
        # the peer is the client that used the public address
        self.assertEqual(self.roles("198.51.100.60"), {"pre_nat_dst": ("203.0.113.50", 1)})   # Juniper
        self.assertEqual(self.roles("198.51.100.61"), {"pre_nat_dst": ("203.0.113.51", 1)})   # Cisco
        self.assertEqual(self.roles("198.51.100.63"), {"pre_nat_dst": ("203.0.113.52", 1)})   # F5 AFM

    def test_cisco_source_nat_address_is_searchable(self):
        self.assertEqual(set(self.roles("198.51.100.62")), {"nat_src"})

    def test_real_servers_show_their_public_address(self):
        for host, pub in (("10.2.0.20", "198.51.100.60"), ("10.2.0.21", "198.51.100.61"),
                          ("10.2.0.22", "198.51.100.63")):
            self.assertEqual(self.nodes[host].get("pub"), [pub], host)
