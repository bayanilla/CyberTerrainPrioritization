"""Lines a firewall, IDS or EDR reader cannot read as traffic still put their addresses in the address index."""
import json
import os
import shutil
import tempfile
import unittest

from ctp.parsers import FORMATS, detect
from ctp.schema import AddressSeen, Flow, ParseStats

ASA = (
    "%ASA-6-302013: Built outbound TCP connection 1 for outside:93.184.216.34/443 (93.184.216.34/443) "
    "to inside:10.0.0.5/5000 (10.0.0.5/5000)\n"
    "%ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.1.1.5 : "
    "user = ***** : user IP = 198.51.100.66\n"
    "%ASA-4-722051: Group <VPN> User <alice> IP <203.0.113.44> IPv4 Address <10.50.0.9> assigned to session\n")
SRX = (
    '<14>1 2026-12-09T10:00:00Z srx1 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636.1.1.1.2.40 '
    'source-address="10.0.0.5" source-port="5000" destination-address="93.184.216.34" destination-port="443" '
    'service-name="https" nat-source-address="10.0.0.5" nat-source-port="5000" '
    'nat-destination-address="93.184.216.34" nat-destination-port="443" protocol-id="6" policy-name="p" '
    'source-zone-name="trust" destination-zone-name="untrust" session-id-32="1"]\n'
    '<14>1 2026-12-09T10:00:00Z srx1 RT_IDS - RT_SCREEN_TCP [junos@2636.1.1.1.2.40 attack-name="TCP port scan!" '
    'source-address="198.51.100.88" source-port="1" destination-address="203.0.113.10" destination-port="2" '
    'source-zone-name="untrust" interface-name="ge-0/0/0.0" action="drop"]\n')
EVE = "\n".join(json.dumps(e) for e in [
    {"timestamp": "2026-12-09T10:00:00.000000+0000", "event_type": "flow", "src_ip": "10.1.1.5", "src_port": 5000,
     "dest_ip": "93.184.216.34", "dest_port": 443, "proto": "TCP", "flow": {"state": "established"}},
    {"timestamp": "2026-12-09T10:00:01.000000+0000", "event_type": "dns", "src_ip": "10.1.1.5",
     "dest_ip": "10.0.0.53", "dns": {"rrname": "evil.example", "answers": [{"rdata": "198.51.100.99"}]}},
]) + "\n"
MDE = "\n".join(json.dumps(r) for r in [
    {"Timestamp": "2026-12-09T10:00:00Z", "DeviceId": "d1", "DeviceName": "ws04", "ActionType": "ConnectionSuccess",
     "RemoteIP": "93.184.216.34", "RemotePort": 443, "LocalIP": "10.0.1.14", "LocalPort": 50001, "Protocol": "Tcp",
     "ReportId": 1},
    {"Timestamp": "2026-12-09T10:01:00Z", "DeviceId": "d1", "DeviceName": "ws04", "ActionType": "IcmpConnectionInspected",
     "RemoteIP": "93.184.216.34", "LocalIP": "10.0.1.14", "ReportId": 2},
    {"Timestamp": "2026-12-09T10:02:00Z", "DeviceId": "d1", "DeviceName": "ws04", "ActionType": "ExploitGuardNetworkProtectionBlocked",
     "RemoteIP": "198.51.100.120", "RemotePort": 443, "LocalIP": "10.0.1.14", "LocalPort": 50002, "Protocol": "Tcp",
     "ReportId": 3},
]) + "\n"


class SkippedLineAddressTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def read(self, name, body, fmt):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        self.assertEqual(detect(path), fmt)
        recs = list(FORMATS[fmt][1](path, ParseStats(file=name, fmt=fmt)))
        seen = {}
        for r in recs:
            if isinstance(r, AddressSeen):
                self.assertEqual(r.field, "log")
                seen.setdefault(r.ip, r.log_type)
        return [r for r in recs if isinstance(r, Flow)], seen

    def test_cisco_messages_other_than_connections(self):
        flows, seen = self.read("asa.log", ASA, "cisco")
        self.assertEqual(len(flows), 1)
        self.assertEqual(seen, {"10.1.1.5": "Cisco 113005", "198.51.100.66": "Cisco 113005",
                                "203.0.113.44": "Cisco 722051", "10.50.0.9": "Cisco 722051"})

    def test_juniper_screen_and_idp_messages(self):
        flows, seen = self.read("srx.log", SRX, "juniper")
        self.assertEqual(len(flows), 1)
        self.assertEqual(seen, {"198.51.100.88": "Juniper RT_SCREEN_TCP", "203.0.113.10": "Juniper RT_SCREEN_TCP"})

    def test_suricata_event_types_other_than_alert_and_flow(self):
        flows, seen = self.read("eve.json", EVE, "suricata")
        self.assertEqual(len(flows), 1)
        self.assertEqual(seen, {"10.1.1.5": "Suricata dns", "10.0.0.53": "Suricata dns",
                                "198.51.100.99": "Suricata dns"})

    def test_mde_action_types_that_are_not_connections(self):
        flows, seen = self.read("mde.json", MDE, "mde")
        self.assertEqual(len(flows), 1)
        self.assertEqual(seen, {"10.0.1.14": "MDE ExploitGuardNetworkProtectionBlocked",
                                "198.51.100.120": "MDE ExploitGuardNetworkProtectionBlocked"})


if __name__ == "__main__":
    unittest.main()
