"""Format detection and dispatch."""
from __future__ import annotations

import gzip
import os
import re

from . import cisco, cloudtrail, f5, filebeat, generic, juniper, linux, mde, nessus, paloalto, suricata, vpcflow, zeek

FORMATS = {
    "zeek": ("flows", zeek.parse),
    "filebeat_zeek": ("flows", filebeat.parse),
    "paloalto": ("flows", paloalto.parse),
    "aws_vpcflow": ("flows", vpcflow.parse),
    "aws_cloudtrail": ("cloud", cloudtrail.parse),
    "mde": ("flows", mde.parse),
    "juniper": ("flows", juniper.parse),
    "f5": ("flows", f5.parse),
    "cisco": ("flows", cisco.parse),
    "suricata": ("flows", suricata.parse),
    "linux_syslog": ("host", linux.parse_syslog),
    "linux_audit": ("host", linux.parse_audit),
    "generic": ("flows", generic.parse),
    "nessus": ("findings", nessus.parse_xml),
    "nessus_csv": ("findings", nessus.parse_csv),
}


# a PAN-OS syslog line: ...,<receive time>,<serial>,<TYPE>,  e.g. 1,2026/12/09 10:00:01,0164,GLOBALPROTECT,
_PAN_LINE = re.compile(r",\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2},[^,]*,(?:%s)," % "|".join(paloalto.LOG_TYPES))


def detect(path: str) -> str:
    """Guess a file's format from its first few KB."""
    if vpcflow.is_parquet(path):
        # the only Parquet input read today is AWS VPC Flow Logs; anything else falls through as before
        return "aws_vpcflow" if vpcflow.parquet_is_vpc(path) else "generic"
    opener = gzip.open if path.lower().endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8-sig", errors="replace") as fh:
        head = fh.read(16384)
    first = next((l for l in head.splitlines() if l.strip()), "")
    low = first.lower()
    if "NessusClientData" in head:
        return "nessus"
    if linux.looks_like_audit(head):
        return "linux_audit"
    if linux.looks_like_journal(first):
        return "linux_syslog"
    if cloudtrail.looks_like(head, first):
        return "aws_cloudtrail"
    if mde.looks_like(head, first):
        return "mde"
    if filebeat.looks_like(head, first):
        return "filebeat_zeek"
    if vpcflow.looks_like(head, first):
        return "aws_vpcflow"
    if head.startswith("#separator") or "\n#fields" in head or first.startswith("#fields"):
        return "zeek"
    if first.lstrip().startswith("[") and '"_path"' in head[:4096]:
        return "zeek"                 # Zui/Brim JSON export: one array of records tagged by _path
    if first.lstrip().startswith("{") and '"event_type"' in first and '"_path"' not in first:
        return "suricata"
    if first.lstrip().startswith("{") and ('"id.orig_h"' in first or '"id_orig_h"' in first or '"note"' in first):
        return "zeek"
    if first.lstrip().startswith("{") and (
        ('"ts"' in first and '"uid"' in first)
        or ((os.path.basename(path).lower().endswith((".log", ".log.gz"))
             or '"_path"' in first) and ('"ts"' in first or '"uid"' in first))
    ):
        return "zeek"
    if "plugin id" in low and ("host" in low or "ip address" in low):
        return "nessus_csv"
    if first.lstrip()[:1] in ("{", "[") and ('"_source"' in head[:4096] or '"source.ip"' in head or any(
            '"@timestamp"' in ln and '"source"' in ln and '"destination"' in ln for ln in head.splitlines()[:50])):
        return "generic"              # Elasticsearch / Filebeat documents already parsed into ECS fields
    if juniper.looks_like(head):
        return "juniper"
    if cisco.looks_like(head):
        return "cisco"
    if f5.looks_like(head):
        return "f5"
    if ",TRAFFIC," in head or ",THREAT," in head or ("source address" in low and "destination address" in low):
        return "paloalto"
    if _PAN_LINE.search(head) or (paloalto.is_header(low) and any(
            f",{t.lower()}," in head.lower() for t in paloalto.LOG_TYPES)):
        return "paloalto"             # a PAN-OS log of another type (GlobalProtect, System, ...)
    if linux.looks_like_syslog(path, head):
        return "linux_syslog"
    return "generic"
