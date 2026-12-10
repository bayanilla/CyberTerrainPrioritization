"""Palo Alto Networks TRAFFIC log parser.

Handles both the CSV exported from the web UI / Panorama (with a header row)
and raw syslog lines in the PAN-OS default CSV order (no header).
"""
from __future__ import annotations

import csv

from ..schema import AddressSeen, Flow, ParseStats, ThreatEvent
from ._util import clean_ip, clean_port, clean_proto, count, norm_header, open_text, parse_ts

# Offsets relative to the "Type" column (which holds TRAFFIC) in syslog CSV.
SYSLOG_OFFSETS = {
    "ts": 3, "src_ip": 4, "dst_ip": 5, "app": 11, "src_zone": 13, "dst_zone": 14,
    "src_port": 21, "dst_port": 22, "proto": 26, "action": 27, "bytes": 28,
    "bytes_sent": 29, "bytes_received": 30, "start": 32,
    # PAN-OS syslog Traffic format: NAT Source IP and NAT Destination IP follow the session's
    # addresses; XFF Address is field 75 (Type is field 3) in current PAN-OS. Older formats end
    # before it, and a value that is not an address is skipped, so a shorter line loses nothing.
    "nat_src": 6, "nat_dst": 7, "nat_dport": 24, "xff": 72,
}
HEADER_ALIASES = {
    "ts": ["start_time", "generate_time", "receive_time", "time_logged"],
    "src_ip": ["source_address", "source_ip", "src_ip"],
    "dst_ip": ["destination_address", "destination_ip", "dst_ip"],
    "src_port": ["source_port", "src_port"],
    "dst_port": ["destination_port", "dst_port"],
    "proto": ["ip_protocol", "protocol"],
    "action": ["action"],
    "app": ["application"],
    "src_zone": ["source_zone", "from_zone"],
    "dst_zone": ["destination_zone", "to_zone"],
    "bytes_sent": ["bytes_sent"],
    "bytes_received": ["bytes_received"],
    "type": ["type"],
    "threat": ["threat/content_name", "threat_name", "threat_id", "name"],
    "severity": ["severity"],
    "nat_src": ["nat_source_ip", "nat_source_address", "nat_src_ip", "natsrc"],
    "nat_dst": ["nat_destination_ip", "nat_destination_address", "nat_dst_ip", "natdst"],
    "nat_dport": ["nat_destination_port", "nat_dst_port", "natdport"],
    "xff": ["xff_address", "x-forwarded-for_ip", "x-forwarded-for", "xff_ip", "xff"],
}
# Columns that hold an address of the session besides its source and destination (AddressSeen)
ALT_FIELDS = ("nat_src", "nat_dst", "xff")
# THREAT logs share the TRAFFIC layout up to Action, then carry these (offsets from Type); their
# XFF field sits elsewhere, so only a CSV export's named column gives a THREAT row's XFF
THREAT_OFFSETS = {"threat": 29, "severity": 31, "xff": None}
DENY_ACTIONS = ("deny", "drop", "reset", "block")
# Every PAN-OS log type (the Type field). TRAFFIC rows are sessions and THREAT rows IPS alerts; the
# others are not sessions, but their addresses go to the address index (log_addresses).
LOG_TYPES = ("TRAFFIC", "THREAT", "SYSTEM", "CONFIG", "GLOBALPROTECT", "HIPMATCH", "USERID", "DECRYPTION",
             "AUTHENTICATION", "IPTAG", "TUNNEL", "GTP", "SCTP", "CORRELATION", "SAAS", "AUDIT")
# GlobalProtect syslog fields, offsets from Type (PAN-OS "GlobalProtect Log Fields": Type is field
# 3, Generated Time 6, Event ID 8, Stage 9, Source User 12, Public IP 15, Public IPv6 16, Private IP
# 17, Private IPv6 18, Status 28), and the same fields by a CSV export's column names
GP_OFFSETS = {"ts": 3, "event": 5, "stage": 6, "user": 9, "public": 12, "public6": 13, "private": 14,
              "private6": 15, "status": 25}
GP_HEADERS = {"ts": ["generate_time", "generated_time", "receive_time"], "event": ["event_id", "eventid"],
              "stage": ["stage"], "user": ["source_user", "user"], "public": ["public_ip", "public_ipv4"],
              "public6": ["public_ipv6"], "private": ["private_ip", "private_ipv4"], "private6": ["private_ipv6"],
              "status": ["status"]}
LINE_KEPT = 500             # characters of a log line kept with its addresses


def nat_target(get, dst: str) -> tuple[str, str | None]:
    """(the session's real destination, the logged one when they differ). PAN-OS logs a session's
    addresses before NAT, so inbound traffic to a published server names the firewall's public
    address; the NAT Destination IP is the server it reached, which is the host that matters."""
    nat = clean_ip(get("nat_dst"))
    if nat is None or nat in ("0.0.0.0", "::") or nat == dst:
        return dst, None
    return nat, dst


def _nat_port(get, port):
    nat = clean_port(get("nat_dport"))
    return nat if nat else port              # 0 or empty: the port was not translated


def _flow(get, stats: ParseStats) -> Flow | None:
    src, dst = clean_ip(get("src_ip")), clean_ip(get("dst_ip"))
    if not src or not dst:
        stats.drop("missing or invalid IP")
        return None
    dst, pre = nat_target(get, dst)
    action_raw = (get("action") or "").strip().lower()
    action = "deny" if action_raw.startswith(DENY_ACTIONS) else "allow"
    b_out, b_in = count(get("bytes_sent")), count(get("bytes_received"))
    ts = parse_ts(get("ts"))
    if ts is None:
        stats.note("some rows had no parseable timestamp (kept, untimed)")
    return Flow(
        ts=ts, src_ip=src, dst_ip=dst,
        src_port=clean_port(get("src_port")),
        dst_port=_nat_port(get, clean_port(get("dst_port"))) if pre else clean_port(get("dst_port")),
        proto=clean_proto(get("proto")), action=action,
        established=action == "allow" and (b_in > 0 or get("bytes_received") is None),
        bytes_out=b_out, bytes_in=b_in, app=(get("app") or "").strip(),
        src_zone=(get("src_zone") or "").strip().lower(),
        dst_zone=(get("dst_zone") or "").strip().lower(),
    )


def alt_addresses(get, flow: Flow):
    """AddressSeen for each NAT / X-Forwarded-For address of a session that is not already its
    source or destination (PAN-OS writes 0.0.0.0 when no NAT was done). When the destination was
    taken from the NAT Destination IP, the logged (pre-NAT) destination comes first."""
    seen = {flow.src_ip, flow.dst_ip}
    pre = nat_target(get, clean_ip(get("dst_ip")) or "")[1]
    if pre:
        seen.add(pre)
        yield AddressSeen(ts=flow.ts, ip=pre, field="pre_nat_dst", src_ip=flow.src_ip, dst_ip=flow.dst_ip,
                          dst_port=flow.dst_port, proto=flow.proto, action=flow.action,
                          established=flow.established)
    for key in ALT_FIELDS:
        raw = get(key)
        if not raw:
            continue
        for part in str(raw).split(","):             # an XFF header can carry a chain of addresses
            ip = clean_ip(part)
            if ip is None or ip in seen or ip in ("0.0.0.0", "::"):
                continue
            seen.add(ip)
            yield AddressSeen(ts=flow.ts, ip=ip, field=key, src_ip=flow.src_ip, dst_ip=flow.dst_ip,
                              dst_port=flow.dst_port, proto=flow.proto, action=flow.action,
                              established=flow.established)


def nat_seen(flow: Flow, pairs):
    """AddressSeen for each (field, address) a reader kept beside a session: the public address a
    client used before destination NAT (pre_nat_dst), the source after source NAT (nat_src), ...
    Addresses that are the session's own ends, empty, 0.0.0.0 or :: are left out."""
    seen = {flow.src_ip, flow.dst_ip}
    for field, raw in pairs or ():
        ip = clean_ip(str(raw).rsplit("/", 1)[0]) if raw else None
        if ip is None or ip in seen or ip in ("0.0.0.0", "::"):
            continue
        seen.add(ip)
        yield AddressSeen(ts=flow.ts, ip=ip, field=field, src_ip=flow.src_ip, dst_ip=flow.dst_ip,
                          dst_port=flow.dst_port, proto=flow.proto, action=flow.action,
                          established=flow.established)


def _line_ips(text: str) -> list[str]:
    """Every IPv4 / IPv6 address written in a line, in order, once each (the IOC sweep's patterns)."""
    from ..ioc_archive import _IPV4, _IPV6, _ipv4, _ipv6
    raw = text.encode("utf-8", "replace")
    found = [a for a in map(_ipv4, _IPV4.findall(raw)) if a] if b"." in raw else []
    found += [a for a in map(_ipv6, _IPV6.findall(raw)) if a] if b":" in raw else []
    return list(dict.fromkeys(a for a in found if a not in ("0.0.0.0", "::")))


def log_addresses(kind: str, line: str, gp=None):
    """AddressSeen for the addresses in a log line that is not a session. A GlobalProtect line's
    public and private addresses are read from their fields (``gp(key)``), each with the other as
    its peer; any other line, and any address a GlobalProtect line has elsewhere, by pattern."""
    line = line.strip()
    kept = line[:LINE_KEPT]
    ts = None
    done = set()
    if gp is not None:
        ts = parse_ts(gp("ts"))
        what = " ".join(v.strip() for v in (gp("event"), gp("stage"), gp("status")) if v and v.strip())
        user = (gp("user") or "").strip()
        kept = (f"GlobalProtect {what}" + (f", user {user}" if user else "") + " | " + line)[:LINE_KEPT]
        public = [ip for ip in (clean_ip(gp("public")), clean_ip(gp("public6"))) if ip and ip not in ("0.0.0.0", "::")]
        private = [ip for ip in (clean_ip(gp("private")), clean_ip(gp("private6"))) if ip and ip not in ("0.0.0.0", "::")]
        for field, ips, peers in (("gp_public", public, private), ("gp_private", private, public)):
            for ip in ips:
                if ip in done:
                    continue
                done.add(ip)
                yield AddressSeen(ts=ts, ip=ip, field=field, src_ip=peers[0] if peers else "", dst_ip="",
                                  dst_port=None, proto="", log_type=kind, line=kept)
    for ip in _line_ips(line):
        if ip not in done:
            yield AddressSeen(ts=ts, ip=ip, field="log", src_ip="", dst_ip="", dst_port=None, proto="",
                              log_type=kind or "unrecognized", line=kept)


def _threat(get, stats: ParseStats) -> ThreatEvent | None:
    src, dst = clean_ip(get("src_ip")), clean_ip(get("dst_ip"))
    if not src or not dst:
        stats.drop("missing or invalid IP")
        return None
    dst, pre = nat_target(get, dst)
    port = clean_port(get("dst_port"))
    return ThreatEvent(ts=parse_ts(get("ts")), src_ip=src, dst_ip=dst, dst_port=_nat_port(get, port) if pre else port,
                       name=(get("threat") or "unnamed threat").strip(), severity=(get("severity") or "").strip().lower(),
                       action=(get("action") or "alert").strip().lower())


def is_header(low: str) -> bool:
    """A CSV export's header row (lower case): a traffic or threat export names its addresses, any
    other PAN-OS export (GlobalProtect, System, ...) starts with Receive Time and has a Type column."""
    cells = [c.strip().strip('"') for c in low.split(",")]
    return ("source address" in low or "destination port" in low
            or ("receive time" in cells and "type" in cells))


def parse(path: str, stats: ParseStats):
    stats.note("firewall timestamps are assumed to be UTC")
    # yields Flow records plus ThreatEvent records from THREAT rows; .gz exports are read directly
    with open_text(path, newline="") as fh:
        first = fh.readline()
        fh.seek(0)
        low = first.lower()
        if is_header(low):
            reader = csv.reader(fh)
            header = [norm_header(h) for h in next(reader)]
            idx = {}
            for key, aliases in HEADER_ALIASES.items():
                for a in aliases:
                    if a in header:
                        idx[key] = header.index(a)
                        break
            # every time column the export has, in preference order: THREAT rows leave Start Time
            # empty, so each row falls back to the next column that has a value (e.g. Receive Time)
            ts_cols = [header.index(a) for a in HEADER_ALIASES["ts"] if a in header]
            gp_idx = {k: next((header.index(a) for a in al if a in header), None) for k, al in GP_HEADERS.items()}

            def get(k):
                if k == "ts":
                    return next((row[i] for i in ts_cols if i < len(row) and row[i].strip()), None)
                return row[idx[k]] if k in idx and idx[k] < len(row) else None
            for row in reader:
                if not any(c.strip() for c in row):
                    continue
                stats.read += 1
                kind = (get("type") or "TRAFFIC").strip().upper()
                if kind == "THREAT":
                    t = _threat(get, stats)
                    if t:
                        yield t
                    continue
                if kind != "TRAFFIC":
                    stats.drop(f"{kind} log: addresses indexed, not read as traffic")
                    gp = (lambda k: row[gp_idx[k]] if gp_idx[k] is not None and gp_idx[k] < len(row) else None) \
                        if kind == "GLOBALPROTECT" else None
                    yield from log_addresses(kind, ",".join(row).rstrip(","), gp)
                    continue
                flow = _flow(get, stats)
                if flow:
                    yield flow
                    yield from alt_addresses(get, flow)
        else:
            for line in fh:
                if not line.strip():
                    continue
                stats.read += 1
                row = next(csv.reader([line.strip()]))
                base = next((i for i, c in enumerate(row) if c.strip() in LOG_TYPES), None)
                if base is None:
                    stats.drop("unrecognized line (addresses indexed)")
                    yield from log_addresses("", line)
                    continue
                kind = row[base].strip()
                if kind not in ("TRAFFIC", "THREAT"):
                    stats.drop(f"{kind} log: addresses indexed, not read as traffic")
                    gp = (lambda k, row=row, base=base: row[base + GP_OFFSETS[k]] if base + GP_OFFSETS[k] < len(row) else None) \
                        if kind == "GLOBALPROTECT" else None
                    yield from log_addresses(kind, line, gp)
                    continue

                def get(k, row=row, base=base, kind=kind):
                    if k == "ts":
                        i = base + SYSLOG_OFFSETS["start"]
                        v = row[i] if kind == "TRAFFIC" and i < len(row) else None
                        return v or row[base + SYSLOG_OFFSETS["ts"]]
                    off = THREAT_OFFSETS[k] if kind == "THREAT" and k in THREAT_OFFSETS else SYSLOG_OFFSETS.get(k)
                    i = base + off if off is not None else None
                    return row[i] if i is not None and i < len(row) else None
                if kind == "THREAT":
                    t = _threat(get, stats)
                    if t:
                        yield t
                    continue
                flow = _flow(get, stats)
                if flow:
                    yield flow
                    yield from alt_addresses(get, flow)
