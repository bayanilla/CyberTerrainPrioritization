"""F5 BIG-IP logs: AFM, ASM, DoS, Bot Defense, LTM, APM, DNS and CGNAT/NAT, in the formats a BIG-IP sends.

Formats and the documents each was read from (all read 2026-12-05 or 2026-12-09):

* AFM network firewall, default storage format ("None", what a Remote Syslog publisher sends):
  quoted, comma-separated values in this order: management_ip_address, bigip_hostname,
  context_type, context_name, src_ip, dest_ip, src_port, dest_port, vlan, protocol, route_domain,
  acl_rule_name, action, drop_reason ("Remote High-Speed Logging with the Network Firewall",
  BIG-IP 15.1.0, applies to 15.1.0 - 21.1.0). When a release adds columns in front, the reader
  finds the two address columns followed by two port columns instead. AFM NAT fields
  ``translated_dest_ip``/``translated_dest_port`` ("AFM NAT Logging", 15.1.0) give the real
  server behind destination NAT.
* Splunk publisher format and ASM key-value presets: ``key="value"`` (or ``key=value``) pairs, split
  by spaces, commas or semicolons, read by name. ASM's "Splunk Key-Value Pairs" storage format
  ("Logging Application Security Events", 21.1.0; Splunk Add-on for F5 BIG-IP storage format
  reference) writes ``f5_asm=Splunk-F5-ASM,...,ip_client=..`` with unquoted addresses and ports.
* ArcSight / Common Event Format (ASM, AFM, DoS, Bot): ``CEF:0|F5|<product>|...|ext``; src, spt,
  dst, dpt, act, request and the labelled cs fields (attack_type) are read.
* Network DoS events: the "None" format is quoted CSV with the attack name, id, event (Attack
  Started / Sampled / Stopped) and action; Splunk/key-value uses dos_attack_event, dos_attack_name,
  src_ip, dest_ip ("Event messages and attack types", 16.0.0). Each becomes an alert.
* Bot Defense (key-value, ``;`` or ``,`` separated): client_ip/dest_ip with class, bot_name and the
  mitigation action; anything not human or a trusted bot becomes an alert.
* LTM request logging, APM and AVR through Telemetry Streaming (1.42.0, "Event Listener" and
  "Example Output"): one JSON object per line tagged ``telemetryEventCategory``. AVR (per-interval
  statistics) and system/iHealth records are not connections and are skipped.
* APM access logs (syslog): ``01490500:5: <profile>:<partition>:<session>: New session from client
  IP a.b.c.d (ST=/CC=/C=) at VIP e.f.g.h Listener /Common/vs`` ("APM Secure Web Gateway
  Implementations", 12.1.0). ``01490102`` "Access policy result: Logon_Deny" for a session seen
  earlier in the same file becomes an access-denied alert.
* DNS logging profile (Remote High-Speed DNS Logging): ``qid N from client#port: view none: query:
  name IN A + (listener%rd)`` and ``qid N to client#port: [NOERROR ...] response: name. 30 IN A
  addr;``. A query is a DNS connection from the client to the listener; names and answers go to
  IOC matching.
* CGNAT / LSN translation logs ("Using CGNAT Logging and Subscriber Traceability", 15.1.0):
  LSN_ADD / LSN_DELETE / LSN_INBOUND_* with the subscriber (``cli``) and translated (``nat``)
  address as ``ip%rd:port``, quoted HSL or ``lsn_event=`` Splunk form. A translation with a
  logged destination is a connection; every translation is also kept as an ``f5_nat`` event.
* LTM traffic messages in /var/log/ltm (tmm): ``RST sent from a:p to b:p, [..] reason``, ``Packet
  rejected remote IP a port p local IP b port q proto TCP: Port closed`` and ``01260013 SSL
  Handshake failed for TCP a:p -> b:p``. These follow F5 community examples, not a format
  reference, and are worth checking against a real /var/log/ltm.

A "Field-List" or "User-Defined" storage format has the columns the administrator chose and no
names; such a file goes to the general reader (parsers/generic.py).

Management-plane logs (/var/log/audit and /var/log/secure: configuration changes, tmsh commands,
administrator sign-ins) are not connections: parsers/f5_admin.py reads them into ``f5_admin``
events, and ctp/f5admin.py writes them out as the ``normalized/f5_admin`` table.

F5 logs carry byte counts only in LTM request logging and APM; elsewhere an accepted event is
recorded as an allowed session and a drop, reject or block as a denied one.
"""
from __future__ import annotations

import csv
import json
import re

from ..schema import Flow, ParseStats, ThreatEvent, ZeekEvent
from . import f5_admin
from ._util import clean_ip, clean_port, clean_proto, count, open_text
from .juniper import syslog_time, unwrap
from .layout import stamp
from .paloalto import nat_seen

DEFAULT_ORDER = ["management_ip_address", "bigip_hostname", "context_type", "context_name", "src_ip", "dest_ip",
                 "src_port", "dest_port", "vlan", "protocol", "route_domain", "acl_rule_name", "action",
                 "drop_reason"]
CONTEXTS = ("Virtual Server", "Global", "Route Domain", "Self IP", "Management Port")
_CONTEXT = re.compile(r'"(?:' + "|".join(CONTEXTS) + r')"')
# key=value pairs: a quoted value may hold anything; a bare value stops at a space, comma or semicolon
_KV = re.compile(r'([A-Za-z_][\w.]*)=("(?:[^"\\]|\\.)*"|[^\s,;"]*)')
DENY = ("drop", "reject", "deny", "block")
DOS_EVENTS = ("attack started", "attack sampled", "attack stopped", "attack ongoing")
BENIGN_BOTS = ("human", "trusted bot", "browser", "good bot")

TS_CATEGORIES = ("AFM", "ASM", "LTM", "APM")
_TS = re.compile(r'"telemetryEventCategory"\s*:\s*"(\w+)"')
_KV_MARKS = ("acl_rule_name=", "acl_policy_name=", "ip_client=", "bigip_mgmt_ip=", 'device_vendor="F5"',
             "f5_asm=", "dos_attack_event=", "dos_attack_name=", "unit_hostname=", "lsn_event=", "bot_name=",
             "bot_signature=", "actual_mitigation_action=")
# Source and destination names per module, first match wins.
SRC = ("src_ip", "source_ip", "ip_client", "client_ip", "Client_IP")
SRC_PORT = ("src_port", "source_port", "client_port")
DST = ("translated_dest_ip", "dest_ip", "dst_ip", "server_ip", "node", "vip", "Virtual_IP")
DST_PORT = ("translated_dest_port", "dest_port", "dst_port", "node_port", "server_port")
TIME = ("date_time", "event_timestamp", "f5telemetry_timestamp", "timestamp", "req_start_time", "request_date_time")

# syslog text messages
_CEF = re.compile(r"CEF:\d+\|F5\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$")
_CEF_KV = re.compile(r"(\w+)=(.*?)(?=\s+\w+=|\s*$)")   # values may hold "=" (request=/a?id=1)
_IP = r"[0-9A-Fa-f.:]+?"
_APM_NEW = re.compile(r"01490500:\d+:\s*(?P<profile>[^:\s]*):[^:\s]*:\s*(?P<sid>[0-9a-fA-F]{6,}):\s*New session from "
                      rf"client IP (?P<client>{_IP})\s.*?at VIP (?P<vip>{_IP})(?:\s|$)(?:\s*Listener\s+(?P<listener>\S+))?")
_APM_RESULT = re.compile(r"01490102:\d+:.*?(?P<sid>[0-9a-fA-F]{6,}):\s*Access policy result:\s*(?P<result>\S+)")
_DNS = re.compile(r"(?P<time>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})?[^\n]*?\bqid (?P<qid>\d+) (?P<dir>from|to) "
                  rf"(?P<client>{_IP})#(?P<port>\d+):\s*(?P<rest>.*)$")
_DNS_QUERY = re.compile(rf"query:\s*(?P<name>\S+)\s+IN\s+(?P<qtype>\S+).*?\((?P<listener>{_IP})(?:%\d+)?\)")
_DNS_ANSWER = re.compile(r"\bIN\s+(?:A|AAAA)\s+([0-9A-Fa-f.:]+?);?(?:\s|$)")
_ENDPOINT = re.compile(r"^\s*\[?([0-9A-Fa-f.:]+?)\]?(?:%\d+)?(?::(\d+))?\s*$")
_RST = re.compile(rf"RST sent from (?P<a>{_IP})(?:%\d+)?:(?P<ap>\d+) to (?P<b>{_IP})(?:%\d+)?:(?P<bp>\d+)"
                  r",?\s*(?:\[[^\]]*\]\s*)?(?P<why>.*)$")
_REJECTED = re.compile(r"Packet rejected remote IP (?P<r>\S+) port (?P<rp>\d+) local IP (?P<l>\S+) port (?P<lp>\d+) "
                       r"proto (?P<proto>\w+)")
_SSL_FAIL = re.compile(rf"SSL Handshake failed for (?P<proto>TCP|UDP) (?P<a>{_IP})(?:%\d+)?:(?P<ap>\d+) -> "
                       rf"(?P<b>{_IP})(?:%\d+)?:(?P<bp>\d+)")
_TEXT_MARKS = re.compile(r"\b(?:01490500|01490102|01260013):\d+:|RST sent from \S+:\d+ to |Packet rejected remote IP |"
                         r"\bqid \d+ (?:from|to) \S+#\d+:")
_LINE_MARKS = re.compile(r"\bLSN_(?:INBOUND_)?(?:ADD|DELETE)\b|CEF:\d+\|F5\|")
_QUOTED = re.compile(r'"([^"]*)"')


def looks_like(head: str) -> bool:
    lines = [ln for ln in head.splitlines() if ln.strip()][:50]
    if not lines:
        return False
    if f5_admin.STRONG.search(head):
        return True                 # a BIG-IP /var/log/audit or /var/log/secure, whatever else is in it
    kv = sum(1 for ln in lines if any(k in ln for k in _KV_MARKS))
    csvish = sum(1 for ln in lines if (_CONTEXT.search(ln) and ln.count('","') >= 8) or _dos_cells(ln))
    ts = sum(1 for ln in lines if (m := _TS.search(ln)) and m.group(1) in TS_CATEGORIES + ("AVR", "syslog"))
    marked = sum(1 for ln in lines if _LINE_MARKS.search(ln))
    text = sum(1 for ln in lines if _TEXT_MARKS.search(ln) or f5_admin.wants(ln))
    if text and text >= max(1, len(lines) * 0.2):
        return True                 # /var/log/ltm and /var/log/apm carry many other messages between these
    return max(kv + marked, csvish, ts) >= max(1, len(lines) * 0.5)


def _first(rec: dict, names) -> str:
    return next((str(rec[n]).strip() for n in names if str(rec.get(n, "")).strip()), "")


def _kv(line: str) -> dict:
    if line.count(";") >= 3 and not re.search(r'="[^"]*;', line):
        # Bot Defense and Application DoS key-value: "action=Blocking;context_type=Virtual Server;..."
        pairs = (part.split("=", 1) for part in line[max(0, line.find("=") - 40):].split(";") if "=" in part)
        rec = {k.strip().rsplit(" ", 1)[-1].rsplit(":", 1)[-1]: v.strip().strip('"') for k, v in pairs}
        if rec:
            return rec
    return {k: v[1:-1] if len(v) > 1 and v[0] == '"' == v[-1] else v for k, v in _KV.findall(line)}


def _dos_cells(line: str) -> list[str] | None:
    """The cells of a DoS event in the default ("None") format, or None."""
    low = line.lower()
    if '"' not in line and "“" not in line or not any(e in low for e in DOS_EVENTS) or "dos_attack_event=" in low:
        return None
    cells = _QUOTED.findall(line.replace("“", '"').replace("”", '"'))
    return cells if any(c.lower() in DOS_EVENTS for c in cells) else None


def _csv(line: str) -> dict | None:
    start = line.find('"')
    if start < 0:
        return None
    cells = next(csv.reader([line[start:].strip()]), [])
    if len(cells) >= len(DEFAULT_ORDER) and clean_ip(cells[4]) and clean_ip(cells[5]):
        return dict(zip(DEFAULT_ORDER, cells))
    for i in range(len(cells) - 3):          # columns added in front: find src, dst, sport, dport
        if clean_ip(cells[i]) and clean_ip(cells[i + 1]) and cells[i + 2].isdigit() and cells[i + 3].isdigit():
            rec = dict(zip(DEFAULT_ORDER[4:], cells[i:]))
            rec["action"] = next((c for c in cells[i + 4:] if c.lower().startswith(("accept", "allow") + DENY)), "")
            return rec
    return None


def _record(line: str) -> dict | None:
    text = line.strip()
    if text.startswith("{"):
        try:
            rec = json.loads(text)
        except ValueError:
            return None
        return rec if isinstance(rec, dict) else None
    if any(k in line for k in _KV_MARKS) or re.search(r'\b(?:client_ip|dest_ip|src_ip)="?\d', line):
        return _kv(line)
    return _csv(line)


def _kind(rec: dict) -> str:
    cat = str(rec.get("telemetryEventCategory", "")).upper()
    if cat:
        return cat
    if "dos_attack_event" in rec or "dos_attack_name" in rec:
        return "DOS"
    if "bot_name" in rec or "bot_signature" in rec or "bot_signature_category" in rec:
        return "BOT"
    if "lsn_event" in rec:
        return "LSN"
    if "acl_rule_name" in rec or "acl_policy_name" in rec or "management_ip_address" in rec:
        return "AFM"
    if "ip_client" in rec or "violations" in rec or "f5_asm" in rec or "attack_type" in rec:
        return "ASM"
    return "OTHER"


def _endpoint(value: str) -> tuple[str | None, int | None]:
    """``ip%rd:port``, ``ip:port``, ``[v6]:port`` or a bare address -> (ip, port)."""
    value = (value or "").strip().strip('"')
    if "%" not in value and value.count(":") != 1:
        ip = clean_ip(value)
        if ip:
            return ip, None
    m = _ENDPOINT.match(value)
    if m:
        return clean_ip(m.group(1)), clean_port(m.group(2))
    return None, None


def _marks(rec: dict) -> dict:
    marks = {}
    host = _first(rec, ("http_host", "host", "dhost"))
    uri = _first(rec, ("http_url", "http_uri", "uri", "client_request_uri", "request"))
    if uri.upper() in ("N/A", "-"):
        uri = ""
    if host.upper() in ("N/A", "-"):
        host = ""
    if uri:
        marks["url"] = (host + uri) if host and uri.startswith("/") else uri
    if host and not clean_ip(host.rsplit(":", 1)[0]) and not clean_ip(host):
        marks["domain"] = host.split(":")[0]
    return marks


def _structured(rec: dict, line: str, kind: str, stats: ParseStats):
    """Flows, events and alerts from one record read by name (JSON, key-value or CSV)."""
    if kind == "LSN":
        yield from _lsn(rec, line, stats)
        return
    src, dst = clean_ip(_first(rec, SRC)), clean_ip(_first(rec, DST))
    if not src or not dst:
        stats.drop(f"F5 {kind} event without a source and destination address" if kind in ("DOS", "BOT", "ASM")
                   else "missing or invalid IP")
        return
    when = _first(rec, TIME)
    ts = (stamp(when) if when else None) or syslog_time(line)
    if ts is None:
        stats.note("some events had no time (kept, untimed)")
    sport, dport = clean_port(_first(rec, SRC_PORT)), clean_port(_first(rec, DST_PORT))
    verdict = (_first(rec, ("action", "request_status", "actual_mitigation_action")) or "").lower()
    deny = verdict.startswith(DENY) or verdict in ("blocked", "blocking")
    proto = clean_proto(_first(rec, ("ip_protocol", "protocol")))
    if kind in ("ASM", "LTM", "APM", "BOT") and proto not in ("tcp", "udp"):
        proto = "tcp"                   # web and access events ride on TCP
    flow = Flow(ts=ts, src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport, proto=proto,
                action="deny" if deny else "allow", established=not deny,
                bytes_out=count(_first(rec, ("bytes_in", "Bytes_In"))),       # F5 "in" = from the client
                bytes_in=count(_first(rec, ("bytes_out", "Bytes_Out"))),
                app=_first(rec, ("context_name", "virtual_name", "virtual_server", "virtual_server_name",
                                  "policy_name", "Access_Profile")),
                src_zone=_first(rec, ("vlan",)).lower())
    yield flow
    # the address the client used when the session went to a translated or pool address (AFM NAT,
    # virtual server), and the source after source NAT, stay searchable
    yield from nat_seen(flow, [("pre_nat_dst", rec.get(k)) for k in DST[1:]]
                        + [("nat_src", rec.get("translated_src_ip"))])
    marks = _marks(rec)
    if marks:
        yield ZeekEvent(ts=ts, stream="mapped", uid="", src_ip=src, dst_ip=dst, fields=marks)
    name = ""
    if kind == "ASM":
        attack = _first(rec, ("attack_type", "violations", "sig_names"))
        name = f"F5 ASM: {attack}" if attack and attack.upper() != "N/A" else ""
    elif kind == "DOS":
        event = _first(rec, ("dos_attack_event",))
        name = f"F5 DoS: {_first(rec, ('dos_attack_name',)) or 'attack'}" + (f" ({event})" if event else "")
    elif kind == "BOT":
        cls = _first(rec, ("class", "bot_class"))
        if cls and cls.lower() not in BENIGN_BOTS:
            bot = _first(rec, ("bot_name", "bot_signature"))
            name = f"F5 Bot Defense: {cls}" + (f" ({bot})" if bot else "")
    if name:
        yield ThreatEvent(ts=ts, src_ip=src, dst_ip=dst, dst_port=dport, name=name,
                          severity=_first(rec, ("severity",)), action="block" if deny else "alert")


def _cef(m: re.Match, line: str, stats: ParseStats):
    product, _version, _sig, title, severity, ext = m.groups()
    rec = {k: v.strip() for k, v in _CEF_KV.findall(ext)}
    for key in [k for k in rec if k.endswith("Label")]:   # cs4=SQL-Injection cs4Label=attack_type
        name = rec[key]
        if name and key[:-5] in rec:
            rec.setdefault(name, rec[key[:-5]])
    src, dst = clean_ip(rec.get("src")), clean_ip(rec.get("dst"))
    if not src or not dst:
        stats.drop("F5 attack summary without a source and destination address" if rec.get("attack_status")
                   or "attack" in title.lower() else "missing or invalid IP")
        return
    ts = stamp(rec.get("rt")) or syslog_time(line)
    act = (rec.get("act") or "").lower()
    deny = act.startswith(DENY) or act in ("blocked", "blocking")
    dport = clean_port(rec.get("dpt"))
    proto = clean_proto(rec.get("proto") or ("tcp" if rec.get("requestMethod") or rec.get("app") == "HTTP" else ""))
    yield Flow(ts=ts, src_ip=src, dst_ip=dst, src_port=clean_port(rec.get("spt")), dst_port=dport, proto=proto,
               action="deny" if deny else "allow", established=not deny,
               app=rec.get("http_class_name") or rec.get("policy_name") or "")
    marks = _marks({"request": rec.get("request", ""), "dhost": rec.get("dhost", "")})
    if marks:
        yield ZeekEvent(ts=ts, stream="mapped", uid="", src_ip=src, dst_ip=dst, fields=marks)
    low, attack = product.lower(), rec.get("attack_type", "")
    if attack.upper() == "N/A":
        attack = ""
    if "dos" in low or "dos" in title.lower():
        name = f"F5 DoS: {title}"
    elif "bot" in low:
        name = f"F5 Bot Defense: {title}"
    elif "application security" in low or low == "asm":
        if not attack and title.lower().startswith("successful request"):
            return                      # a request ASM let through without a violation
        name = f"F5 ASM: {attack or title}"
    else:                               # AFM network events are connections, not alerts
        return
    yield ThreatEvent(ts=ts, src_ip=src, dst_ip=dst, dst_port=dport, name=name, severity=severity,
                      action="block" if deny else "alert")


def _dos_csv(cells: list[str], line: str, stats: ParseStats):
    ips = {i for i, c in enumerate(cells) if clean_ip(c)}
    pair = next((i for i in sorted(ips) if i + 1 in ips and i + 3 < len(cells) and cells[i + 2].isdigit()
                 and cells[i + 3].isdigit()), None)
    if pair is None:
        stats.drop("missing or invalid IP")
        return
    src, dst = clean_ip(cells[pair]), clean_ip(cells[pair + 1])
    assert src and dst
    ev = next(i for i, c in enumerate(cells) if c.lower() in DOS_EVENTS)
    action = cells[ev + 1] if ev + 1 < len(cells) else ""
    attack = cells[ev - 2] if ev >= 2 else "attack"
    ts = stamp(cells[0]) or syslog_time(line)
    deny = action.lower().startswith(DENY)
    dport = clean_port(cells[pair + 3])
    yield Flow(ts=ts, src_ip=src, dst_ip=dst, src_port=clean_port(cells[pair + 2]), dst_port=dport,
               proto="other", action="deny" if deny else "allow", established=not deny,
               app=cells[pair - 1] if pair and cells[pair - 1].startswith("/") else "")
    yield ThreatEvent(ts=ts, src_ip=src, dst_ip=dst, dst_port=dport, name=f"F5 DoS: {attack} ({cells[ev]})",
                      action="block" if deny else "alert")


def _lsn(rec: dict, line: str, stats: ParseStats):
    """A CGNAT translation: the subscriber, its public address and, when logged, where it went."""
    event = (rec.get("lsn_event") or "").upper()
    cli, cport = _endpoint(rec.get("cli", ""))
    nat, nport = _endpoint(rec.get("nat", ""))
    if not cli or not nat:
        stats.drop("missing or invalid IP")
        return
    inbound = "INBOUND" in event
    ts = stamp(rec.get("start") or rec.get("timestamp") or "") or syslog_time(line)
    dst, dport = _endpoint(rec.get("dest_ip") or rec.get("dst") or "")
    dport = clean_port(rec.get("dest_port")) or dport
    proto = clean_proto(rec.get("ip_protocol") or rec.get("protocol"))
    if inbound:                         # an internet host reaching a subscriber through its public address
        yield Flow(ts=ts, src_ip=cli, dst_ip=nat, src_port=cport, dst_port=nport, proto=proto, app="CGNAT inbound")
    elif dst:
        yield Flow(ts=ts, src_ip=cli, dst_ip=dst, src_port=cport, dst_port=dport, proto=proto, app="CGNAT")
    yield ZeekEvent(ts=ts, stream="f5_nat", uid="", src_ip=cli, dst_ip=nat,
                    fields={"event": event, "client": f"{cli}:{cport or ''}", "translated": f"{nat}:{nport or ''}",
                            "duration_ms": rec.get("duration", "")})


def _lsn_line(line: str) -> dict | None:
    if "lsn_event=" in line:
        return _kv(line)
    cells = _QUOTED.findall(line)
    i = next((n for n, c in enumerate(cells) if c.upper().startswith("LSN_")), None)
    if i is None:
        return None
    rest = cells[i + 1:]
    rec = {"lsn_event": cells[i]}
    addrs = [c for c in rest if _endpoint(c)[0]]
    if len(addrs) >= 2:
        rec["cli"], rec["nat"] = addrs[0], addrs[1]
    if len(addrs) >= 3:
        rec["dst"] = addrs[2]
    proto = next((c for c in rest if c.lower() in ("tcp", "udp", "icmp")), "")
    if proto:
        rec["ip_protocol"] = proto
    numbers = [c for c in rest if c.isdigit()]
    if numbers:
        rec["start"] = numbers[0]
        if len(numbers) > 1:
            rec["duration"] = numbers[1]
    return rec


class _Text:
    """Messages from /var/log/ltm, /var/log/apm and DNS logging, read with their own patterns."""

    def __init__(self, stats: ParseStats):
        self.stats = stats
        self.sessions: dict[str, tuple[str, str]] = {}   # APM session id -> (client, VIP)

    def read(self, line: str):
        ts = syslog_time(line)
        if m := _APM_NEW.search(line):
            client, vip = clean_ip(m["client"]), clean_ip(m["vip"])
            if not client or not vip:
                self.stats.drop("missing or invalid IP")
                return
            self.sessions[m["sid"].lower()] = (client, vip)
            yield Flow(ts=ts, src_ip=client, dst_ip=vip, dst_port=None, proto="tcp",
                       app=m["listener"] or m["profile"])
        elif m := _APM_RESULT.search(line):
            session = self.sessions.get(m["sid"].lower())
            result = m["result"].strip(".")
            if not session:
                self.stats.drop("F5 APM result for a session not seen in this file")
            elif "deny" in result.lower() or "fail" in result.lower():
                yield ThreatEvent(ts=ts, src_ip=session[0], dst_ip=session[1], dst_port=None,
                                  name=f"F5 APM: access denied ({result})", action="block")
            else:
                self.stats.drop("F5 APM result (no new connection)")
        elif m := _DNS.search(line):
            yield from self._dns(m, ts)
        elif m := _RST.search(line):
            a, b = clean_ip(m["a"]), clean_ip(m["b"])
            if not a or not b:
                self.stats.drop("missing or invalid IP")
                return
            # the BIG-IP reset a connection from b to a (a virtual server, self IP or pool member)
            yield Flow(ts=ts, src_ip=b, dst_ip=a, src_port=clean_port(m["bp"]), dst_port=clean_port(m["ap"]),
                       proto="tcp", action="reject", established=False, app=m["why"].strip()[:80])
        elif m := _REJECTED.search(line):
            r, loc = clean_ip(m["r"]), clean_ip(m["l"])
            if not r or not loc:
                self.stats.drop("missing or invalid IP")
                return
            yield Flow(ts=ts, src_ip=r, dst_ip=loc, src_port=clean_port(m["rp"]), dst_port=clean_port(m["lp"]),
                       proto=clean_proto(m["proto"]), action="reject", established=False, app="port closed")
        elif m := _SSL_FAIL.search(line):
            a, b = clean_ip(m["a"]), clean_ip(m["b"])
            if not a or not b:
                self.stats.drop("missing or invalid IP")
                return
            yield Flow(ts=ts, src_ip=a, dst_ip=b, src_port=clean_port(m["ap"]), dst_port=clean_port(m["bp"]),
                       proto=clean_proto(m["proto"]), established=False, app="SSL handshake failed")
        else:
            self.stats.drop("F5 system message (not a connection)")

    def _dns(self, m: re.Match, ts):
        ts = (stamp(m["time"]) if m["time"] else None) or ts
        client, rest = clean_ip(m["client"]), m["rest"]
        if not client:
            self.stats.drop("missing or invalid IP")
            return
        if m["dir"] == "from" and (q := _DNS_QUERY.search(rest)):
            listener = clean_ip(q["listener"])
            name = q["name"].rstrip(".")
            if listener:
                yield Flow(ts=ts, src_ip=client, dst_ip=listener, src_port=clean_port(m["port"]), dst_port=53,
                           proto="udp", app="DNS")
            if name and name.lower() != "null":
                yield ZeekEvent(ts=ts, stream="mapped", uid="", src_ip=client, dst_ip=listener,
                                fields={"query": name, "qtype": q["qtype"]})
        elif m["dir"] == "to" and "response:" in rest:
            words = rest.split("response:", 1)[1].split()
            name = words[0].rstrip(".;") if words else ""
            if name:
                answers = [a for a in (clean_ip(x) for x in _DNS_ANSWER.findall(rest)) if a]
                yield ZeekEvent(ts=ts, stream="mapped", uid="", src_ip=client, dst_ip=None,
                                fields={"query": name, "answers": answers})
            else:
                self.stats.drop("F5 DNS response without a name")
        else:
            self.stats.drop("F5 DNS log line not understood")


def _admin(line: str, stats: ParseStats):
    fields, ts = f5_admin.read(line)
    if fields is None:
        stats.drop("F5 system message (not a connection)")
        return
    if ts is None:
        stats.note("some events had no time (kept, untimed)")
    stats.note("BIG-IP sign-ins, configuration changes and tmsh commands are kept as administrator activity "
               "(normalized/f5_admin.parquet), not as connections")
    yield ZeekEvent(ts=ts, stream=f5_admin.STREAM, uid=fields.get("transaction") or "",
                    src_ip=clean_ip(fields.get("client_ip")) or None, dst_ip=None, fields=fields)


def parse(path: str, stats: ParseStats):
    text = _Text(stats)
    with open_text(path) as fh:
        # a /var/log/secure from a BIG-IP: its plain sshd lines are read too, from the first line on
        admin_file = any(f5_admin.wants(ln) for ln in fh.read(65536).splitlines())
    with open_text(path) as fh:
        for line in fh:
            if not line.strip():
                continue
            stats.read += 1
            if '"telemetryEventCategory"' not in line:
                line = unwrap(line)
            json_doc = line.lstrip().startswith("{")
            if not json_doc and (m := _CEF.search(line)):
                yield from _cef(m, line, stats)
                continue
            if not json_doc and "LSN_" in line and (lsn := _lsn_line(line)):
                yield from _lsn(lsn, line, stats)
                continue
            if not json_doc and (cells := _dos_cells(line)):
                yield from _dos_csv(cells, line, stats)
                continue
            if not json_doc and (f5_admin.wants(line) or (admin_file and f5_admin.SSHD.search(line))):
                yield from _admin(line, stats)
                continue
            if not json_doc and _TEXT_MARKS.search(line):
                yield from text.read(line)
                continue
            rec = _record(line)
            if not rec:
                stats.drop("F5 system message (not a connection)" if syslog_time(line) else "not an F5 event")
                continue
            kind = _kind(rec)
            if kind not in TS_CATEGORIES + ("OTHER", "DOS", "BOT", "LSN"):
                stats.drop(f"F5 {kind} record (statistics, not a connection)")
                continue
            yield from _structured(rec, line, kind, stats)
    if stats.read:
        stats.note("F5 logs carry byte counts only in LTM request logs and APM: elsewhere allowed events count "
                   "as sessions that went through, dropped, rejected or blocked ones as denied")
