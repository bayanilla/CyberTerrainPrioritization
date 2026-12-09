"""F5 BIG-IP AFM, ASM, LTM and Telemetry Streaming: the reader in ctp/parsers/f5.py."""
import json
import unittest

from tests.test_fallback_layouts import Base, read, threats


class F5(Base):
    def test_default_and_splunk_formats(self):
        text = ('Dec  5 12:01:00 bigip1 info tmm[1]: "192.0.2.1","bigip1","Virtual Server","/Common/vs_web",'
                '"198.51.100.50","10.3.0.10","51515","443","/Common/external","TCP","0","/Common/r","Accept",""\n'
                'Dec  5 12:01:06 bigip1 info tmm[1]: date_time="Dec 05 2025 12:01:06" context_type="Global" '
                'src_ip="203.0.113.67" dest_ip="10.3.0.11" src_port="40002" dest_port="22" ip_protocol="TCP" '
                'acl_rule_name="r9" action="Drop" drop_reason="Policy"\n')
        fmt, _, flows, _ = read(self.write("afm.log", text))
        self.assertEqual(fmt, "f5")
        self.assertEqual([(f.src_ip, f.dst_port, f.action) for f in flows],
                         [("198.51.100.50", 443, "allow"), ("203.0.113.67", 22, "deny")])
        self.assertEqual(flows[1].ts.isoformat(), "2025-12-05T12:01:06+00:00")



class F5TelemetryStreaming(Base):
    def test_ts_json_afm_asm_ltm(self):
        docs = [
            {"acl_rule_name": "r1", "action": "Drop", "date_time": "Dec 05 2025 12:30:00", "source_ip": "203.0.113.4",
             "source_port": "40000", "dest_ip": "10.3.0.10", "dest_port": "22", "ip_protocol": "TCP",
             "vlan": "/Common/external", "telemetryEventCategory": "AFM"},
            {"ip_client": "203.0.113.5", "src_port": "40001", "dest_ip": "10.3.0.11", "dest_port": "443",
             "request_status": "blocked", "attack_type": "Path Traversal", "uri": "/../etc/passwd",
             "date_time": "2025-12-05 12:30:01", "telemetryEventCategory": "ASM"},
            {"event_source": "request_logging", "event_timestamp": "2025-12-05T12:30:02.000Z",
             "client_ip": "198.51.100.7", "server_ip": "10.3.0.12", "http_uri": "/login",
             "telemetryEventCategory": "LTM"},
            {"hostname": "bigip1", "ClientIP": "198.51.100.8", "HitCount": "4", "telemetryEventCategory": "AVR"}]
        path = self.write("ts.json", "\n".join(json.dumps(d) for d in docs) + "\n")
        fmt, stats, flows, events = read(path)
        self.assertEqual(fmt, "f5")
        self.assertEqual([(f.src_ip, f.dst_ip, f.dst_port, f.action) for f in flows],
                         [("203.0.113.4", "10.3.0.10", 22, "deny"), ("203.0.113.5", "10.3.0.11", 443, "deny"),
                          ("198.51.100.7", "10.3.0.12", None, "allow")])
        self.assertEqual([e.fields for e in events], [{"url": "/../etc/passwd"}, {"url": "/login"}])
        self.assertEqual([t.name for t in threats(path)], ["F5 ASM: Path Traversal"])
        self.assertEqual(stats.dropped["F5 AVR record (statistics, not a connection)"], 1)


class F5MoreFormats(Base):
    """The formats added on 2026-12-09: ASM Splunk and CEF, DoS, Bot Defense, APM, DNS, CGNAT and tmm messages."""

    def test_asm_splunk_unquoted_and_cef(self):
        text = ('Dec  5 12:00:00 bigip1 ASM:f5_asm=Splunk-F5-ASM,geo_location="N/A",ip_client=198.51.100.23,'
                'src_port=51234,dest_ip=10.3.0.10,dest_port=443,request_status="blocked",'
                'attack_type="SQL-Injection",uri="/login.php",date_time="2025-12-05 12:00:00"\n'
                '<131>Dec  5 12:00:05 bigip1 ASM:CEF:0|F5|ASM|17.1.0|200002147|SQL-Injection|5|dvchost=bigip1 '
                'cs1=/Common/app cs1Label=policy_name act=blocked src=198.51.100.24 spt=40001 dst=10.3.0.10 dpt=80 '
                'requestMethod=GET app=HTTP cs4=SQL-Injection cs4Label=attack_type rt=Dec 05 2025 12:00:05 '
                'request=/item.php?id=1\n'
                '<134>Dec  5 12:00:06 bigip1 ASM:CEF:0|F5|ASM|17.1.0|Successful Request|Successful Request|2|'
                'act=passed src=198.51.100.25 spt=40002 dst=10.3.0.10 dpt=80 app=HTTP cs4=N/A cs4Label=attack_type '
                'rt=Dec 05 2025 12:00:06 request=/\n'
                '<134>Dec  5 12:00:07 bigip1 ASM:CEF:0|F5|ASM|17.1.0|Brute Force Attack|Transparent|8|act=Alerted '
                'cs4=Ongoing cs4Label=attack_status request=/login.php\n')
        path = self.write("asm.log", text)
        fmt, stats, flows, events = read(path)
        self.assertEqual(fmt, "f5")
        self.assertEqual([(f.src_ip, f.src_port, f.dst_port, f.action) for f in flows],
                         [("198.51.100.23", 51234, 443, "deny"), ("198.51.100.24", 40001, 80, "deny"),
                          ("198.51.100.25", 40002, 80, "allow")])
        self.assertEqual([t.name for t in threats(path)], ["F5 ASM: SQL-Injection", "F5 ASM: SQL-Injection"])
        self.assertIn({"url": "/item.php?id=1"}, [e.fields for e in events])
        self.assertEqual(stats.dropped["F5 attack summary without a source and destination address"], 1)

    def test_afm_destination_nat_uses_the_real_server(self):
        doc = {"acl_rule_name": "r1", "action": "Accept", "date_time": "Dec 05 2025 12:30:00",
               "source_ip": "203.0.113.4", "source_port": "40000", "dest_ip": "198.51.100.80", "dest_port": "443",
               "translated_dest_ip": "10.3.0.20", "translated_dest_port": "8443", "ip_protocol": "TCP",
               "telemetryEventCategory": "AFM"}
        _, _, flows, _ = read(self.write("afm.json", json.dumps(doc) + "\n"))
        self.assertEqual([(f.dst_ip, f.dst_port) for f in flows], [("10.3.0.20", 8443)])

    def test_dos_default_csv_and_key_value(self):
        text = ('Sep 11 00:05:04 bigip1 tmm[10183]: "Sep 11 2025 00:05:03","192.0.2.1","bigip1",'
                '"/Common/vs_public","176.126.83.66","198.51.100.9","48261","50804","0","/Common/external",'
                '"Sweep attack","4087591717","Attack Sampled","Drop","1","0","0000000000000000"\n'
                'action=Blocking;hostname=bigip1;bigip_mgmt_ip=192.0.2.1;context_type=Virtual Server;'
                'date_time=Sep 11 2025 00:06:00;dos_attack_event=Attack started;dos_attack_name=DOS L7 attack;'
                'source_ip=203.0.113.50;dest_ip=10.3.0.10;dest_port=443\n')
        path = self.write("dos.log", text)
        fmt, _, flows, _ = read(path)
        self.assertEqual(fmt, "f5")
        self.assertEqual([(f.src_ip, f.dst_ip, f.action) for f in flows],
                         [("176.126.83.66", "198.51.100.9", "deny"), ("203.0.113.50", "10.3.0.10", "deny")])
        self.assertEqual([t.name for t in threats(path)],
                         ["F5 DoS: Sweep attack (Attack Sampled)", "F5 DoS: DOS L7 attack (Attack started)"])

    def test_bot_defense(self):
        text = ('hostname="bigip1",client_ip="192.0.2.77",client_port="54389",client_request_uri="/a.jpg",'
                'dest_ip="10.3.0.10",dest_port="80",request_date_time="Dec 05 2025 11:32:36",'
                'bot_name="curl",class="Malicious Bot",actual_mitigation_action="Block"\n'
                'hostname="bigip1",client_ip="192.0.2.78",client_port="54390",dest_ip="10.3.0.10",'
                'dest_port="80",request_date_time="Dec 05 2025 11:32:37",bot_name="Chrome",class="Human",'
                'actual_mitigation_action="None"\n')
        path = self.write("bot.log", text)
        _, _, flows, _ = read(path)
        self.assertEqual([f.action for f in flows], ["deny", "allow"])
        self.assertEqual([t.name for t in threats(path)], ["F5 Bot Defense: Malicious Bot (curl)"])

    def test_apm_dns_cgnat_and_tmm_messages(self):
        text = ('Dec  5 12:37:05 bigip1 notice tmm[26843]: 01490500:5: /Common/vpn:Common:bab0ff52: New session '
                'from client IP 203.0.113.9 (ST=/CC=/C=) at VIP 198.51.100.10 Listener /Common/vpn_https '
                '(Reputation=Unknown)\n'
                'Dec  5 12:37:09 bigip1 notice apmd[8123]: 01490102:5: /Common/vpn:Common:bab0ff52: Access policy '
                'result: Logon_Deny\n'
                'Dec  5 12:38:00 bigip1 info tmm1[11615]: RST sent from 10.3.0.10:80 to 203.0.113.11:50811, '
                '[0x1ee0645:1729] No server selected\n'
                'Dec  5 12:38:01 bigip1 info tmm[11615]: Packet rejected remote IP 203.0.113.12 port 51000 local IP '
                '10.3.0.10 port 22 proto TCP: Port closed\n'
                'Dec  5 12:38:02 bigip1 warning tmm3[11615]: 01260013:4: SSL Handshake failed for TCP '
                '203.0.113.13:44123 -> 10.3.0.10:443\n'
                'Dec  5 12:38:03 bigip1 notice mcpd[6000]: 01070638:5: Pool /Common/p member /Common/10.3.0.20:80 '
                'monitor status down.\n')
        path = self.write("ltm", text)
        fmt, stats, flows, _ = read(path)
        self.assertEqual(fmt, "f5")
        self.assertEqual([(f.src_ip, f.dst_ip, f.dst_port, f.action) for f in flows],
                         [("203.0.113.9", "198.51.100.10", None, "allow"), ("203.0.113.11", "10.3.0.10", 80, "reject"),
                          ("203.0.113.12", "10.3.0.10", 22, "reject"), ("203.0.113.13", "10.3.0.10", 443, "allow")])
        self.assertEqual([t.name for t in threats(path)], ["F5 APM: access denied (Logon_Deny)"])
        self.assertEqual(stats.dropped["F5 system message (not a connection)"], 1)

        dns = ('2025-12-05 14:34:02 bigip1 qid 47427 from 10.2.2.62#62472: view none: query: evil.example IN A + '
               '(10.9.9.53%0)\n'
               '2025-12-05 14:34:02 bigip1 qid 47427 to 10.2.2.62#62472: [NOERROR qr,rd,ra] response: '
               'evil.example. 30 IN A 192.0.2.66;\n')
        fmt, _, flows, events = read(self.write("dns.log", dns))
        self.assertEqual(fmt, "f5")
        self.assertEqual([(f.src_ip, f.dst_ip, f.dst_port, f.proto) for f in flows], [("10.2.2.62", "10.9.9.53", 53, "udp")])
        self.assertEqual([e.fields["query"] for e in events], ["evil.example", "evil.example"])
        self.assertEqual(events[1].fields["answers"], ["192.0.2.66"])

        lsn = ('Dec  5 12:00:00 cgnat1 info tmm[1]: "LSN_ADD","100.64.1.5%0:40001","TCP","203.0.113.200%0:6001"\n'
               'Dec  5 12:05:00 cgnat1 info tmm[1]: lsn_event="LSN_DELETE",cli="100.64.1.5%0:40001",'
               'nat="203.0.113.200%0:6001",dest_ip="198.51.100.99",dest_port="443",ip_protocol="TCP",'
               'start="1764936000000",duration="300000"\n')
        fmt, _, flows, events = read(self.write("lsn.log", lsn))
        self.assertEqual(fmt, "f5")
        self.assertEqual([(f.src_ip, f.src_port, f.dst_ip, f.dst_port) for f in flows],
                         [("100.64.1.5", 40001, "198.51.100.99", 443)])
        self.assertEqual([(e.stream, e.fields["translated"]) for e in events],
                         [("f5_nat", "203.0.113.200:6001"), ("f5_nat", "203.0.113.200:6001")])


if __name__ == "__main__":
    unittest.main()
