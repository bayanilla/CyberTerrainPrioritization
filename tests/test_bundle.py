"""ZIP and TAR bundles (ctp/bundle.py): their files are read as if loose, through the usual
detection and readers, by the CLI and the upload page alike. Every fixture is generated here."""
import csv
import glob
import hashlib
import io
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import threading
import unittest
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from unittest import mock

from ctp import bundle
from ctp.cli import main as cli_main
from ctp.correlate import Config
from ctp.errors import UserError
from ctp.pipeline import run

HEADER = ("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n"
          "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\t"
          "orig_bytes\tresp_bytes\tconn_state\thistory\n#types\ttime\tstring\taddr\tport\taddr\tport\t"
          "enum\tstring\tinterval\tcount\tcount\tstring\tstring\n")


def conn_log(rows: int = 40, net: int = 10, start: float = 1791763279.0) -> bytes:
    """A small Zeek conn log: internal clients reaching a few servers (and one outside address)."""
    lines = []
    for i in range(rows):
        src = f"10.{net}.3.{10 + i % 20}"
        dst, port, svc = [(f"10.{net}.2.26", 445, "smb"), (f"10.{net}.0.53", 53, "dns"),
                          ("203.0.113.66", 443, "ssl")][i % 3]
        proto = "udp" if port == 53 else "tcp"
        lines.append(f"{start + i * 37.5:.6f}\tC{net:02d}{i:06d}\t{src}\t{50000 + i}\t{dst}\t{port}\t{proto}\t{svc}\t"
                     f"{1.5 + i % 7:.3f}\t{600 + i}\t{2000 + 3 * i}\tSF\tShADadFf\n")
    return (HEADER + "".join(lines) + "#close\t2026-10-12-00-00-00\n").encode()


def zip_bytes(members: list[tuple], compression=zipfile.ZIP_DEFLATED) -> bytes:
    """members: (name, data) or (ZipInfo, data)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in members:
            zf.writestr(name, data)
    return buf.getvalue()


def tar_bytes(members: list[tuple], mode: str = "w") -> bytes:
    """members: (name, data) for a regular file, or (TarInfo, None) for anything else."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in members:
            if isinstance(name, tarfile.TarInfo):
                tf.addfile(name, io.BytesIO(data) if data is not None else None)
                continue
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 1791763279
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def sha(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def flows(outdir: str) -> list[dict]:
    with open(os.path.join(outdir, "normalized", "flows.csv"), newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def without_source(rows: list[dict]) -> list[tuple]:
    return sorted(tuple(sorted((k, v) for k, v in r.items() if k != "source")) for r in rows)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.work = os.path.join(self.tmp, "work")

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def analyze(self, paths, name="out", **kw):
        out = os.path.join(self.tmp, name)
        res, _ = run(list(paths), out, Config(), article_previews=False, workdir=self.work, **kw)
        return res, out

    def assert_no_temp_left(self):
        self.assertEqual(glob.glob(os.path.join(self.work, "ctp-bundle-*")), [])

    def entries(self, res) -> dict:
        return {e["source"]: e for a in res["bundles"]["archives"] for e in a["entries"]}


class SameEvidenceTests(Base):
    """Acceptance 1: a loose conn log, a ZIP of it and a ZIP inside a ZIP give the same rows."""

    def test_cli_loose_zip_nested_zip_and_tar_give_the_same_rows(self):
        log = conn_log()
        loose = self.write("loose/conn.log", log)
        inner = zip_bytes([("logs/conn.log", log)])
        bundles = {
            "zip": (self.write("one.zip", inner), "one.zip!logs/conn.log"),
            "nested zip": (self.write("outer.zip", zip_bytes([("site/inner.zip", inner)])),
                           "outer.zip!site/inner.zip!logs/conn.log"),
            "tar.gz": (self.write("logs.tar.gz", tar_bytes([("logs/conn.log", log)], "w:gz")), "logs.tar.gz!logs/conn.log"),
            "tar.xz with a zip": (self.write("mixed.tar.xz", tar_bytes([("a/inner.zip", inner)], "w:xz")),
                                  "mixed.tar.xz!a/inner.zip!logs/conn.log"),
            "zip with a tgz": (self.write("mixed.zip", zip_bytes([("b/logs.tgz", tar_bytes([("conn.log", log)], "w:gz"))])),
                               "mixed.zip!b/logs.tgz!conn.log"),
        }
        before = {k: sha(p) for k, (p, _) in bundles.items()}

        def cli(path, out):
            with mock.patch.dict(os.environ, {"CTP_WORKDIR": self.work, "CTP_OFFLINE": "1"}), \
                 mock.patch("sys.stdout", new_callable=io.StringIO) as printed, mock.patch("sys.stderr", new_callable=io.StringIO):
                code = cli_main(["analyze", path, "--out", out, "--no-article-preview"])
            self.assertEqual(code, 0)
            with open(os.path.join(out, "results.json"), encoding="utf-8") as fh:
                return json.load(fh), printed.getvalue()

        base, _ = cli(loose, os.path.join(self.tmp, "out-loose"))
        base_rows = flows(os.path.join(self.tmp, "out-loose"))
        self.assertEqual(len(base_rows), 40)
        self.assertEqual({r["source"] for r in base_rows}, {"conn.log"})
        for kind, (path, label) in bundles.items():
            with self.subTest(kind):
                out = os.path.join(self.tmp, f"out-{kind.replace(' ', '-')}")
                res, printed = cli(path, out)
                rows = flows(out)
                self.assertEqual(without_source(rows), without_source(base_rows))
                self.assertEqual({r["source"] for r in rows}, {label})            # the archive path is kept
                self.assertEqual([(i["file"], i["format"], i["read"], i["kept"]) for i in res["inputs"]],
                                 [(label, "zeek", base["inputs"][0]["read"], base["inputs"][0]["kept"])])
                self.assertEqual(res["summary"]["flows"], base["summary"]["flows"])
                self.assertEqual(res["hosts"], base["hosts"])
                self.assertIn(label, printed)
                self.assertNotIn(self.work, json.dumps(res))                       # no temporary paths leak
                self.assertNotIn("ctp-bundle-", json.dumps(res))
        self.assertEqual({k: sha(p) for k, (p, _) in bundles.items()}, before)  # archives untouched
        self.assert_no_temp_left()

    def test_running_the_same_bundle_twice_gives_the_same_rows(self):
        path = self.write("outer.zip", zip_bytes([("site/inner.zip", zip_bytes([("logs/conn.log", conn_log())]))]))
        first, out = self.analyze([path])
        rows1 = flows(out)
        second, out = self.analyze([path])                       # same output folder
        rows2 = flows(out)
        self.assertEqual(rows1, rows2)
        self.assertEqual(len(rows2), 40)
        self.assertEqual(first["inputs"], second["inputs"])
        self.assertEqual(first["bundles"], second["bundles"])
        self.assert_no_temp_left()

    def test_same_basename_in_different_folders_stays_apart(self):
        a, b = conn_log(10, net=10), conn_log(15, net=20)
        path = self.write("two.zip", zip_bytes([("siteB/conn.log", b), ("siteA/conn.log", a)]))
        res, out = self.analyze([path])
        self.assertEqual([(i["file"], i["kept"]) for i in res["inputs"]],
                         [("two.zip!siteA/conn.log", 10), ("two.zip!siteB/conn.log", 15)])   # name order
        by_source: dict = {}
        for r in flows(out):
            by_source.setdefault(r["source"], set()).add(r["src_ip"].split(".")[1])
        self.assertEqual(by_source, {"two.zip!siteA/conn.log": {"10"}, "two.zip!siteB/conn.log": {"20"}})

    def test_loose_files_and_office_documents_are_not_unpacked(self):
        log = self.write("conn.log", conn_log())
        xlsx = self.write("notes.xlsx", zip_bytes([("[Content_Types].xml", b"<Types/>"), ("xl/workbook.xml", b"<w/>")]))
        gz = self.write("plain.log.gz", __import__("gzip").compress(conn_log(5, net=30)))
        self.assertEqual(bundle.is_bundle(xlsx), "")
        self.assertEqual(bundle.is_bundle(gz), "")
        self.assertEqual(bundle.is_bundle(log), "")
        with bundle.expand([log, xlsx, gz], self.work) as found:
            self.assertEqual(found.files, [log, xlsx, gz])
            self.assertEqual(found.archives, [])
            self.assertIsNone(found.tmp)


class SafetyTests(Base):
    """Acceptance 3: limits, damaged and refused entries are reported and safe siblings still read."""

    def good(self):
        return conn_log(12)

    def test_zip_refused_entries_are_reported_and_siblings_read(self):
        link = zipfile.ZipInfo("links/passwd")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        fifo = zipfile.ZipInfo("dev/pipe")
        fifo.create_system = 3
        fifo.external_attr = (stat.S_IFIFO | 0o644) << 16
        raw = zip_bytes([("ok/conn.log", self.good()), ("../escape.log", b"x"), ("/abs/path.log", b"x"),
                         ("C:/win/path.log", b"x"), (link, b"/etc/passwd"), (fifo, b""),
                         ("dup/conn.log", b"first"), ("bad/broken.zip", b"PK\x03\x04 not really a zip"),
                         ("unknown/notes.txt", b"nothing to read here\n")])
        import warnings
        buf = io.BytesIO(raw)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")                     # zipfile warns about the duplicate name
            with zipfile.ZipFile(buf, "a") as zf:
                zf.writestr("dup/conn.log", b"second")
        raw = buf.getvalue()
        # flag one member as password-protected (general purpose bit 0) in both headers
        enc = zip_bytes([("secret/conn.log", self.good())], zipfile.ZIP_STORED)
        path = self.write("mixed.zip", zip_bytes([("refused.zip", raw), ("secret.zip", _encrypt_flag(enc))]))
        before = sha(path)
        res, out = self.analyze([path])
        got = self.entries(res)
        self.assertEqual(got["mixed.zip!refused.zip!ok/conn.log"]["status"], "read")
        reasons = {k: v.get("reason", "") for k, v in got.items() if v["status"] == "skipped"}
        self.assertIn("unsafe name", reasons["mixed.zip!refused.zip!../escape.log"])
        self.assertIn("unsafe name", reasons["mixed.zip!refused.zip!/abs/path.log"])
        self.assertIn("unsafe name", reasons["mixed.zip!refused.zip!C:/win/path.log"])
        self.assertIn("symbolic link", reasons["mixed.zip!refused.zip!links/passwd"])
        self.assertIn("not a regular file", reasons["mixed.zip!refused.zip!dev/pipe"])
        self.assertIn("appears 2 times", reasons["mixed.zip!refused.zip!dup/conn.log"])
        self.assertIn("damaged", reasons["mixed.zip!refused.zip!bad/broken.zip"])
        self.assertIn("password-protected", reasons["mixed.zip!secret.zip!secret/conn.log"])
        self.assertEqual([i["file"] for i in res["inputs"]],
                         ["mixed.zip!refused.zip!ok/conn.log", "mixed.zip!refused.zip!unknown/notes.txt"])
        self.assertEqual({r["source"] for r in flows(out)}, {"mixed.zip!refused.zip!ok/conn.log"})
        with open(os.path.join(out, "technical_report.md"), encoding="utf-8") as fh:
            report = fh.read()
        self.assertIn("### ZIP and TAR bundles", report)
        self.assertIn("| mixed.zip!refused.zip!bad/broken.zip | damaged", report)
        self.assertIn("mixed.zip!secret.zip!secret/conn.log", report)
        self.assertEqual(sha(path), before)
        self.assert_no_temp_left()

    def test_tar_refused_entries_are_reported_and_siblings_read(self):
        sym = tarfile.TarInfo("links/shadow")
        sym.type, sym.linkname = tarfile.SYMTYPE, "/etc/shadow"
        hard = tarfile.TarInfo("links/hard")
        hard.type, hard.linkname = tarfile.LNKTYPE, "ok/conn.log"
        dev = tarfile.TarInfo("dev/null")
        dev.type = tarfile.CHRTYPE
        fifo = tarfile.TarInfo("dev/fifo")
        fifo.type = tarfile.FIFOTYPE
        raw = tar_bytes([("ok/conn.log", self.good()), ("../../escape.log", b"x"), ("/abs.log", b"x"),
                         (sym, None), (hard, None), (dev, None), (fifo, None),
                         ("dup/conn.log", self.good()), ("dup/conn.log", b"second copy"),
                         ("bad/broken.tar.gz", b"\x1f\x8b\x08\x00 truncated")], "w:bz2")
        truncated = tar_bytes([("t/first.log", self.good()), ("t/second.log", b"y" * 5000)])[:1200]
        path = self.write("mixed.tar.bz2", tar_bytes([("refused.tar.bz2", raw), ("cut.tar", truncated)]))
        res, out = self.analyze([path])
        got = self.entries(res)
        reasons = {k: v.get("reason", "") for k, v in got.items() if v["status"] == "skipped"}
        self.assertEqual(got["mixed.tar.bz2!refused.tar.bz2!ok/conn.log"]["status"], "read")
        self.assertIn("unsafe name", reasons["mixed.tar.bz2!refused.tar.bz2!../../escape.log"])
        self.assertIn("unsafe name", reasons["mixed.tar.bz2!refused.tar.bz2!/abs.log"])
        self.assertIn("symbolic link", reasons["mixed.tar.bz2!refused.tar.bz2!links/shadow"])
        self.assertIn("hard link", reasons["mixed.tar.bz2!refused.tar.bz2!links/hard"])
        self.assertIn("device or pipe", reasons["mixed.tar.bz2!refused.tar.bz2!dev/null"])
        self.assertIn("device or pipe", reasons["mixed.tar.bz2!refused.tar.bz2!dev/fifo"])
        self.assertIn("more than once", reasons["mixed.tar.bz2!refused.tar.bz2!dup/conn.log"])
        self.assertIn("damaged compressed file", reasons["mixed.tar.bz2!refused.tar.bz2!bad/broken.tar.gz"])
        self.assertIn("damaged", reasons["mixed.tar.bz2!cut.tar"])
        self.assertNotIn("mixed.tar.bz2!refused.tar.bz2!dup/conn.log", [i["file"] for i in res["inputs"]])
        self.assertEqual({r["source"] for r in flows(out)}, {"mixed.tar.bz2!refused.tar.bz2!ok/conn.log"})
        self.assert_no_temp_left()

    def test_depth_limit(self):
        data = zip_bytes([("conn.log", self.good())])
        for i in range(4):                                     # five levels of ZIP in all
            data = zip_bytes([(f"level{i}.zip", data)])
        deep = self.write("deep.zip", data)
        sibling = self.write("shallow.zip", zip_bytes([("conn.log", self.good())]))
        res, out = self.analyze([deep, sibling])
        got = self.entries(res)
        reason = got["deep.zip!level3.zip!level2.zip!level1.zip!level0.zip"]["reason"]
        self.assertIn("nested deeper than 4 levels", reason)
        self.assertEqual([i["file"] for i in res["inputs"]], ["shallow.zip!conn.log"])
        with mock.patch.dict(os.environ, {"CTP_ARCHIVE_MAX_DEPTH": "5"}):
            res, _ = self.analyze([deep], name="out5")
        self.assertEqual([i["file"] for i in res["inputs"]],
                         ["deep.zip!level3.zip!level2.zip!level1.zip!level0.zip!conn.log"])
        self.assert_no_temp_left()

    def test_member_limit_counts_containers_and_leaves(self):
        inner = zip_bytes([(f"logs/{n}.log", conn_log(3, net=n)) for n in range(1, 5)])
        path = self.write("many.zip", zip_bytes([("a/conn.log", self.good()), ("b/inner.zip", inner)]))
        # many.zip (1) + a/conn.log (2) + b/inner.zip (3) + logs/1.log (4) + logs/2.log (5): the rest refused
        with mock.patch.dict(os.environ, {"CTP_ARCHIVE_MAX_MEMBERS": "5"}):
            res, _ = self.analyze([path])
        self.assertEqual([i["file"] for i in res["inputs"]],
                         ["many.zip!a/conn.log", "many.zip!b/inner.zip!logs/1.log", "many.zip!b/inner.zip!logs/2.log"])
        skipped = [e for e in res["bundles"]["archives"][0]["entries"] if e["status"] == "skipped"]
        self.assertEqual(len(skipped), 1)
        self.assertIn("entry limit reached (5 entries", skipped[0]["reason"])
        self.assert_no_temp_left()

    def test_expanded_byte_limit_counts_real_bytes_not_declared_sizes(self):
        bomb = b"\n" * (3 << 20)                              # 3 MB of newlines: a few KB compressed
        small = self.good()
        path = self.write("bomb.zip", zip_bytes([("a/conn.log", small), ("b/bomb.log", bomb), ("c/bomb.tgz",
                                                  tar_bytes([("x.log", bomb)], "w:gz"))]))
        self.assertLess(os.path.getsize(path), 200_000)
        limit = len(small) + (1 << 20)                       # the small log fits, a bomb does not
        with mock.patch.dict(os.environ, {"CTP_ARCHIVE_MAX_BYTES": str(limit)}):
            res, out = self.analyze([path])
        got = self.entries(res)
        self.assertIn("expanded-size limit reached", got["bomb.zip!b/bomb.log"]["reason"])
        self.assertEqual([i["file"] for i in res["inputs"]], ["bomb.zip!a/conn.log"])
        self.assertEqual(len(flows(out)), 12)
        # a lying header (declared size smaller than the data) is caught by counting what is written
        lie = bytearray(zip_bytes([("conn.log", small)], zipfile.ZIP_STORED))
        run_ = bundle._Run(self.tmp, bundle.Limits(bytes=100))
        with self.assertRaises(bundle.LimitReached):
            run_.copy(io.BytesIO(bytes(lie)), os.path.join(self.tmp, "copy"))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "copy")))   # the part written is removed
        self.assert_no_temp_left()

    def test_nothing_usable_is_an_actionable_error(self):
        path = self.write("empty.zip", zip_bytes([("../evil.log", b"x"), ("enc.zip", _encrypt_flag(
            zip_bytes([("conn.log", self.good())], zipfile.ZIP_STORED)))]))
        broken = self.write("broken.zip", b"PK\x03\x04garbage")
        before = sha(path)
        with self.assertRaises(UserError) as ctx:
            self.analyze([path, broken])
        msg = str(ctx.exception)
        self.assertIn("Nothing could be read from the 2 ZIP/TAR bundle(s)", msg)
        self.assertIn("empty.zip!../evil.log (unsafe name", msg)
        self.assertIn("empty.zip!enc.zip!conn.log (password-protected", msg)
        self.assertIn("broken.zip (damaged", msg)
        self.assertEqual(sha(path), before)
        self.assert_no_temp_left()

    def test_temporary_files_are_removed_when_the_run_fails(self):
        path = self.write("one.zip", zip_bytes([("conn.log", self.good())]))
        seen = []

        def boom(paths, *a, **k):
            seen.extend(paths)
            self.assertTrue(all(os.path.exists(p) for p in paths))
            raise RuntimeError("reader crashed")
        with mock.patch("ctp.pipeline.load", boom), self.assertRaises(RuntimeError):
            self.analyze([path])
        self.assertTrue(seen and all(os.path.basename(os.path.dirname(os.path.dirname(p))).startswith("ctp-bundle-")
                                     for p in seen))
        self.assertFalse(any(os.path.exists(p) for p in seen))
        self.assert_no_temp_left()

    def test_storage_paths_are_generated_not_taken_from_the_archive(self):
        path = self.write("odd.zip", zip_bytes([("a/../../x.log", b"x"), ("deep/dir/we ird;name.log", b"y"),
                                                 ("deep/other/we ird;name.log", b"z")]))
        with bundle.expand([path], self.work) as found:
            tmp = found.tmp
            self.assertEqual(stat.S_IMODE(os.stat(tmp).st_mode), 0o700)
            for p in found.files:
                self.assertEqual(os.path.commonpath([tmp, p]), tmp)
                self.assertRegex(os.path.relpath(p, tmp), r"^\d{6}/[A-Za-z0-9._-]+$")
            self.assertEqual(sorted(found.labels.values()),
                             ["odd.zip!deep/dir/we ird;name.log", "odd.zip!deep/other/we ird;name.log"])
        self.assertFalse(os.path.exists(tmp))


class IocTests(Base):
    """Acceptance 4 (part): the IOC text check reads bundle files once, by their archive path."""

    def test_ioc_hits_in_a_bundle_are_counted_once_with_the_archive_path(self):
        log = conn_log()
        iocs = self.write("ioc_list.txt", b"203.0.113.66\n")
        path = self.write("one.zip", zip_bytes([("logs/conn.log", log)]))
        loose = self.write("loose/conn.log", log)
        cfg = Config(ioc_lists=[iocs])
        res_b, _ = run([path, iocs], os.path.join(self.tmp, "b"), cfg, article_previews=False, workdir=self.work)
        res_l, _ = run([loose, iocs], os.path.join(self.tmp, "l"), Config(ioc_lists=[iocs]),
                       article_previews=False, workdir=self.work)
        sweep_b = res_b["ioc_archive"]["text_sweep"]
        sweep_l = res_l["ioc_archive"]["text_sweep"]
        self.assertEqual([e["file"] for e in sweep_b], ["one.zip!logs/conn.log"])    # not one.zip as well
        self.assertEqual([e["file"] for e in sweep_l], ["conn.log"])
        self.assertTrue(sweep_b[0].get("hits"))
        self.assertEqual([e.get("hits") for e in sweep_b], [e.get("hits") for e in sweep_l])
        as_bundle = json.dumps(res_b["ioc_matches"], sort_keys=True)
        self.assertEqual(res_b["ioc_matches"][0]["observed"], {"line(s) in one.zip!logs/conn.log": 13, "network session": 13})
        self.assertEqual(as_bundle.replace("one.zip!logs/conn.log", "conn.log"),
                         json.dumps(res_l["ioc_matches"], sort_keys=True))     # same hits, counted once
        self.assertEqual(len(res_b["ioc_matches"]), len(res_l["ioc_matches"]))
        self.assert_no_temp_left()


class WebUploadTests(Base):
    """Acceptance 2: the upload page reads the same evidence from a bundle; a case keeps its upload."""

    def setUp(self):
        super().setUp()
        from ctp.web import make_handler
        self.data = os.path.join(self.tmp, "data")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.data, Config()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_port}"
        with urllib.request.urlopen(self.base + "/analyze") as resp:
            self.csrf = re.search(r'name="csrf" value="([^"]+)"', resp.read().decode())[1]

    def upload(self, fields, files):
        from tests.test_upload_options import multipart_body
        body, ctype = multipart_body({"csrf": self.csrf, **fields}, files)
        req = urllib.request.Request(self.base + "/analyze", data=body, headers={"Content-Type": ctype})
        with urllib.request.urlopen(req) as resp:
            return resp.url, resp.read().decode()

    def test_upload_of_a_nested_bundle(self):
        a, b = conn_log(10, net=10), conn_log(15, net=20)
        inner = zip_bytes([("siteA/conn.log", a), ("siteB/conn.log", b)])
        url, _ = self.upload({"report_name": "bundle"}, [("telemetry", "evidence.zip",
                                                           zip_bytes([("2026/inner.zip", inner)]))])
        self.assertRegex(url, r"/runs/bundle_[\d_-]+/$")
        with urllib.request.urlopen(url + "results.json") as resp:
            res = json.load(resp)
        self.assertEqual([(i["file"], i["kept"]) for i in res["inputs"]],
                         [("00_evidence.zip!2026/inner.zip!siteA/conn.log", 10),
                          ("00_evidence.zip!2026/inner.zip!siteB/conn.log", 15)])
        run_dir = os.path.join(self.data, url.rstrip("/").rsplit("/", 1)[1])
        rows = flows(os.path.join(run_dir, "out"))
        self.assertEqual(len(rows), 25)
        self.assertEqual({r["source"] for r in rows}, {i["file"] for i in res["inputs"]})
        self.assertEqual(glob.glob(os.path.join(run_dir, "ctp-bundle-*")), [])
        with urllib.request.urlopen(url + "technical_report.html") as resp:
            self.assertIn("ZIP and TAR bundles", resp.read().decode())

    def test_failed_case_analysis_keeps_the_uploaded_bundle(self):
        from ctp.web import jobs
        data = zip_bytes([("../evil.log", b"x")])
        body_files = [("telemetry", "evidence.zip", data)]
        from tests.test_upload_options import multipart_body
        body, ctype = multipart_body({"csrf": self.csrf, "case": "new", "report_name": "Broken bundle"}, body_files)
        req = urllib.request.Request(self.base + "/analyze", data=body, headers={"Content-Type": ctype})
        with urllib.request.urlopen(req) as resp:
            resp.read()
        self.assertTrue(jobs.wait_idle(120))
        saved = glob.glob(os.path.join(self.data, "*", "in", "00_evidence.zip"))
        self.assertEqual(len(saved), 1)
        with open(saved[0], "rb") as fh:
            self.assertEqual(fh.read(), data)
        run_dir = os.path.dirname(os.path.dirname(saved[0]))
        self.assertEqual(sorted(os.listdir(run_dir)), ["in"])          # output and work files removed
        case_files = glob.glob(os.path.join(self.data, "cases", "*", "case.json"))
        self.assertEqual(len(case_files), 1)
        with open(case_files[0], encoding="utf-8") as fh:
            case = json.load(fh)
        self.assertEqual(case["job"]["state"], "failed")
        self.assertIn("evidence.zip!../evil.log (unsafe name", case["job"]["error"])


def _encrypt_flag(raw: bytes) -> bytes:
    """Set the "encrypted" bit on every entry of a ZIP (local and central headers)."""
    data = bytearray(raw)
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = 0
        while (i := data.find(sig, start)) >= 0:
            data[i + off] |= 0x01
            start = i + 4
    return bytes(data)


if __name__ == "__main__":
    unittest.main()
