"""ZIP and TAR bundles of logs, opened before format detection so their files are read as if loose.

``pipeline.run`` (used by the CLI and the web page alike) hands every input file to ``expand``.
A file that is a ZIP or a TAR archive (by its first bytes, not its name; a TAR may be compressed
with gzip, bzip2, xz, or Zstandard where Python has it) is unpacked into a private temporary
folder, one generated file per member, and those files go through the usual format detection and
readers. Archives inside archives are opened the same way, ZIP and TAR inside each other.

- Every file read from a bundle keeps a source label of its archive path, ``outer.zip!site/inner.tar.gz!logs/conn.log``.
  The label is the input's name in the reports and the ``source`` of every normalized record.
- Files are stored as ``<temp>/<number>/<cleaned basename>``. A name from the archive never
  chooses where a file is written, so two ``conn.log`` files in different folders stay apart.
- Limits apply across the whole run: nesting depth, entries (archives inside count, as do
  folders) and bytes actually written (declared sizes are not trusted). ``CTP_ARCHIVE_MAX_DEPTH``,
  ``CTP_ARCHIVE_MAX_MEMBERS`` and ``CTP_ARCHIVE_MAX_BYTES`` change them.
- Skipped, with the archive path and the reason: unsafe names (absolute, drive letter, ``..``,
  control characters), symbolic and hard links, devices and other non-regular entries,
  password-protected members, damaged archives or members, members over a limit, and entry names
  that appear more than once in one archive (no copy is picked silently). Safe siblings still
  read. TAR members also go through Python's ``tarfile.data_filter`` where it exists.
- Nothing from a bundle is run. The original archive is only read. ``Bundle.close`` deletes the
  temporary folder, after a failure too.

Office documents (.xlsx, .docx, OpenDocument) are ZIP files too, but are left whole: they are not
bundles of logs. A plain .gz/.bz2/.xz file that is not a TAR is left as it is for the readers.

Read 2026-12-09 for this: the Python ``zipfile`` docs (3.15: decompression pitfalls, extract()'s
name rules, "open() can take a ZipInfo for duplicate names", NotImplementedError for unknown
compression) and ``tarfile`` docs (3.15: extraction filters, data_filter added in 3.12 and
backported, so checked with hasattr; streaming mode ``r|*``; extractfile returns None for
non-regular members; "the pre-defined filters do not prevent denial-of-service attacks").
"""
from __future__ import annotations

import bz2
import gzip
import lzma
import os
import re
import shutil
import stat
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field

try:                               # Python 3.14+
    from compression import zstd as _zstd      # type: ignore[import-not-found]
except ImportError:                # pragma: no cover - depends on the Python version
    _zstd = None

SEP = "!"                          # between an archive and a path inside it, in source labels
CHUNK = 1 << 20
DEFAULT_DEPTH = 4                  # archives inside archives, the outermost counted as 1
DEFAULT_MEMBERS = 10_000           # entries read across all bundles in one run
DEFAULT_BYTES = 16 << 30           # bytes written across all bundles in one run

DETECT_HEAD = 16384                # what parsers.detect reads from a file
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")
_GZIP, _BZIP2, _XZ, _ZSTD = b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd"
_UNSAFE = re.compile(r"[\x00-\x1f\x7f]")


class LimitReached(Exception):
    """A run-wide limit was reached while reading a member."""


@dataclass
class Limits:
    depth: int = DEFAULT_DEPTH
    members: int = DEFAULT_MEMBERS
    bytes: int = DEFAULT_BYTES

    @classmethod
    def from_env(cls) -> "Limits":
        def num(key, default):
            raw = os.environ.get(key, "").strip()
            return int(raw) if raw.isdigit() and int(raw) > 0 else default
        return cls(num("CTP_ARCHIVE_MAX_DEPTH", DEFAULT_DEPTH), num("CTP_ARCHIVE_MAX_MEMBERS", DEFAULT_MEMBERS),
                   num("CTP_ARCHIVE_MAX_BYTES", DEFAULT_BYTES))


@dataclass
class Entry:
    """One thing found in a bundle: a file handed to the readers, or something skipped."""
    source: str                     # outer.zip!site/inner.zip!logs/conn.log
    status: str                     # "read" or "skipped"
    reason: str = ""
    path: str = ""                  # the generated file, while it exists (never shown)
    container: bool = False         # an archive whose contents are listed as their own entries

    def public(self) -> dict:
        out = {"source": self.source, "status": self.status}
        if self.reason:
            out["reason"] = self.reason
        if self.container:
            out["archive"] = True
        return out


@dataclass
class Bundle:
    """What ``expand`` made of the input files: ``files`` to read (loose ones unchanged, bundle
    members as generated files), ``labels`` (generated file -> source label), and per-archive
    ``archives`` reports. Call ``close`` (or use it as a context manager) to delete the files."""
    files: list[str] = field(default_factory=list)
    labels: dict[str, str] = field(default_factory=dict)
    archives: list[dict] = field(default_factory=list)
    limits: Limits = field(default_factory=Limits)
    tmp: str | None = None

    def close(self) -> None:
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
            self.tmp = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def usable(self) -> bool:
        return any(e["status"] == "read" and not e.get("archive") for a in self.archives for e in a["entries"])

    def summary(self) -> dict:
        return {"limits": {"depth": self.limits.depth, "members": self.limits.members, "bytes": self.limits.bytes},
                "archives": self.archives}


class _Run:
    def __init__(self, tmp: str, limits: Limits):
        self.tmp, self.limits = tmp, limits
        self.members = 0
        self.written = 0
        self.serial = 0

    def count_member(self) -> None:
        self.members += 1
        if self.members > self.limits.members:
            raise LimitReached(f"entry limit reached ({self.limits.members:,} entries in all bundles; "
                               "CTP_ARCHIVE_MAX_MEMBERS)")

    def new_path(self, name: str) -> str:
        self.serial += 1
        folder = os.path.join(self.tmp, f"{self.serial:06d}")
        os.mkdir(folder, 0o700)
        return os.path.join(folder, _clean_basename(name))

    def copy(self, src, dest: str) -> None:
        """Copy a member stream to ``dest``, counting the bytes actually written against the limit."""
        try:
            with open(dest, "xb") as out:
                while True:
                    chunk = src.read(CHUNK)
                    if not chunk:
                        break
                    self.written += len(chunk)
                    if self.written > self.limits.bytes:
                        raise LimitReached(f"expanded-size limit reached ({_size(self.limits.bytes)} unpacked in "
                                           "all bundles; CTP_ARCHIVE_MAX_BYTES)")
                    out.write(chunk)
        except BaseException:
            _remove(dest)
            raise


def is_bundle(path: str) -> str:
    """"zip" or "tar" when the file is a bundle of files to open, else ""."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(512)
    except OSError:
        return ""
    if head[:4] in _ZIP_MAGIC:
        try:
            with zipfile.ZipFile(path) as zf:
                names = set(zf.namelist())
        except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, ValueError):
            return "zip"                     # damaged: reported as such, not handed to a reader
        return "" if "[Content_Types].xml" in names or "mimetype" in names else "zip"
    return "tar" if _is_tar_head(_tar_head(path, head) or b"") else ""


def _damaged_compression(path: str) -> bool:
    """A gzip/bzip2/xz/zstd file whose start (what format detection reads) can't be decompressed."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError:
        return True
    return _tar_head(path, head, DETECT_HEAD) is None


def _tar_head(path: str, head: bytes, size: int = 512) -> bytes | None:
    """The first ``size`` bytes of the file, decompressed when it is compressed; None when the
    compressed data is damaged (or ends) before that."""
    opener = None
    if head.startswith(_GZIP):
        opener = gzip.open
    elif head.startswith(_BZIP2):
        opener = bz2.open
    elif head.startswith(_XZ):
        opener = lzma.open
    elif head.startswith(_ZSTD) and _zstd is not None:
        opener = _zstd.open
    if opener is None:
        return head
    try:
        with opener(path, "rb") as fh:
            return fh.read(size)
    except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error):
        return None
    except Exception:                       # zstd's own error class; a damaged file is not a tar
        return None


def _is_tar_head(block: bytes) -> bool:
    if len(block) < 512:
        return False
    if block[257:262] == b"ustar":
        return True
    try:                                    # an old (v7) header: check its checksum
        stored = int(block[148:156].split(b"\0", 1)[0].strip() or b"-1", 8)
    except ValueError:
        return False
    if stored < 0 or not block[0]:
        return False
    return stored == sum(block[:148]) + 8 * 32 + sum(block[156:512])


def expand(paths: list[str], tmp_base: str | None = None, limits: Limits | None = None,
           keep=frozenset()) -> Bundle:
    """Open every bundle among ``paths`` (not those in ``keep``, e.g. chosen IOC lists). Loose
    files pass through in order; each bundle is replaced, in place, by its files in name order."""
    limits = limits or Limits.from_env()
    bundle = Bundle(limits=limits)
    run: _Run | None = None
    try:
        for path in paths:
            kind = "" if path in keep or not os.path.isfile(path) else is_bundle(path)
            if not kind:
                bundle.files.append(path)
                continue
            if run is None:
                if tmp_base:
                    os.makedirs(tmp_base, exist_ok=True)
                bundle.tmp = tempfile.mkdtemp(prefix="ctp-bundle-", dir=tmp_base)   # mode 0700
                run = _Run(bundle.tmp, limits)
            label = os.path.basename(path)
            entries: list[Entry] = []
            try:
                run.count_member()
                _open(run, kind, path, label, 1, entries)
            except LimitReached as exc:
                entries.append(Entry(label, "skipped", str(exc)))
            leaves = sorted((e for e in entries if e.status == "read" and not e.container),
                            key=lambda e: _order(e.source))
            for e in leaves:
                bundle.files.append(e.path)
                bundle.labels[e.path] = e.source
            bundle.archives.append({"file": label, "kind": kind, "files_read": len(leaves),
                                    "skipped": sum(1 for e in entries if e.status == "skipped"),
                                    "entries": [e.public() for e in sorted(entries, key=lambda e: _order(e.source))]})
    except BaseException:
        bundle.close()
        raise
    return bundle


def _order(label: str):
    return [[int(p) if p.isdigit() else p for p in re.split(r"(\d+)", part)] for part in re.split(r"[!/]", label)]


def _open(run: _Run, kind: str, path: str, label: str, depth: int, entries: list[Entry]) -> None:
    if kind == "zip":
        _zip(run, path, label, depth, entries)
    else:
        _tar(run, path, label, depth, entries)


def _member(run: _Run, label: str, depth: int, entries: list[Entry], dest: str) -> None:
    """A member copied to ``dest``: an archive is opened in turn (and then deleted), else kept."""
    kind = is_bundle(dest)
    if not kind:
        if _damaged_compression(dest):
            _remove(dest)
            entries.append(Entry(label, "skipped", "damaged compressed file (it ends or breaks early)"))
            return
        entries.append(Entry(label, "read", path=dest))
        return
    try:
        if depth + 1 > run.limits.depth:
            entries.append(Entry(label, "skipped", f"archive nested deeper than {run.limits.depth} levels "
                                                   "(CTP_ARCHIVE_MAX_DEPTH)", container=True))
            return
        entries.append(Entry(label, "read", container=True))
        _open(run, kind, dest, label, depth + 1, entries)
    finally:
        if kind:
            _remove(dest)


def _zip(run: _Run, path: str, label: str, depth: int, entries: list[Entry]) -> None:
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, ValueError) as exc:
        _mark(entries, label, f"damaged or not a readable ZIP archive ({_why(exc)})")
        return
    with zf:
        infos = zf.infolist()
        names: dict[str, int] = {}
        for info in infos:
            n = _normal(info.filename)
            if n is not None:
                names[n] = names.get(n, 0) + 1
        order = sorted(range(len(infos)), key=lambda i: (_order(infos[i].filename), i))
        for i in order:
            info = infos[i]
            run.count_member()
            if info.is_dir():
                continue
            name = _normal(info.filename)
            inner = f"{label}{SEP}{name if name is not None else info.filename}"
            if name is None:
                entries.append(Entry(inner, "skipped", "unsafe name in the archive (absolute path, drive, '..' or control characters)"))
                continue
            if names[name] > 1:
                entries.append(Entry(inner, "skipped", f"the name appears {names[name]} times in this archive; "
                                                       "no copy was used, so none is picked silently"))
                continue
            mode = info.external_attr >> 16
            if stat.S_IFMT(mode) and not stat.S_ISREG(mode):
                what = "symbolic link" if stat.S_ISLNK(mode) else "not a regular file"
                entries.append(Entry(inner, "skipped", f"{what}: not followed"))
                continue
            if info.flag_bits & 0x1:
                entries.append(Entry(inner, "skipped", "password-protected (encrypted): left closed"))
                continue
            dest = run.new_path(name)
            try:
                with zf.open(info) as src:
                    run.copy(src, dest)
            except LimitReached as exc:
                entries.append(Entry(inner, "skipped", str(exc)))
                continue
            except NotImplementedError:
                entries.append(Entry(inner, "skipped", "compressed with a method this Python can't read: unpack it first"))
                continue
            except (zipfile.BadZipFile, OSError, EOFError, ValueError, RuntimeError, zlib.error, lzma.LZMAError) as exc:
                entries.append(Entry(inner, "skipped", f"damaged member ({_why(exc)})"))
                continue
            _member(run, inner, depth, entries, dest)


def _tar(run: _Run, path: str, label: str, depth: int, entries: list[Entry]) -> None:
    seen: dict[str, int] = {}
    data_filter = getattr(tarfile, "data_filter", None)
    check_dir = os.path.join(run.tmp, "tar-check")       # data_filter only checks names; nothing is written here
    try:
        with tarfile.open(path, mode="r|*") as tf:
            for ti in tf:
                run.count_member()
                if ti.isdir():
                    continue
                name = _normal(ti.name)
                inner = f"{label}{SEP}{name if name is not None else ti.name}"
                if name is None:
                    entries.append(Entry(inner, "skipped", "unsafe name in the archive (absolute path, drive, '..' or control characters)"))
                    continue
                seen[name] = seen.get(name, 0) + 1
                if seen[name] > 1:
                    _duplicate(entries, inner, seen[name])
                    continue
                if ti.issym() or ti.islnk():
                    entries.append(Entry(inner, "skipped", f"{'symbolic' if ti.issym() else 'hard'} link: not followed"))
                    continue
                if not ti.isreg():
                    what = "device or pipe" if ti.isdev() else "not a regular file"
                    entries.append(Entry(inner, "skipped", f"{what}: not read"))
                    continue
                if data_filter is not None:
                    try:
                        data_filter(ti, check_dir)
                    except tarfile.FilterError as exc:
                        entries.append(Entry(inner, "skipped", f"refused by tarfile's data filter ({_why(exc)})"))
                        continue
                src = tf.extractfile(ti)
                if src is None:
                    entries.append(Entry(inner, "skipped", "not a regular file: not read"))
                    continue
                dest = run.new_path(name)
                try:
                    with src:
                        run.copy(src, dest)
                except LimitReached as exc:
                    entries.append(Entry(inner, "skipped", str(exc)))
                    if "expanded-size" in str(exc):
                        return
                    continue
                _member(run, inner, depth, entries, dest)
    except LimitReached:
        raise
    except (tarfile.TarError, OSError, EOFError, ValueError, zlib.error, lzma.LZMAError) as exc:
        read = any(e.source.startswith(label + SEP) for e in entries)
        _mark(entries, label, f"damaged TAR archive ({_why(exc)})" + ("; files before the damage were read" if read else ""))
    except Exception as exc:               # zstd's own error class
        _mark(entries, label, f"damaged TAR archive ({_why(exc)})")


def _duplicate(entries: list[Entry], inner: str, copies: int) -> None:
    """A TAR is read as a stream, so a repeated name is found after the first copy was read: that
    copy (and anything opened from it) is dropped, and both are reported."""
    reason = "the name appears more than once in this archive; no copy was used, so none is picked silently"
    for i, e in enumerate(entries):
        if e.source == inner or e.source.startswith(inner + SEP):
            if e.status == "read" and e.path:
                _remove(e.path)
            entries[i] = Entry(e.source, "skipped", reason, container=e.container)
    entries.append(Entry(inner, "skipped", reason))


def _mark(entries: list[Entry], label: str, reason: str) -> None:
    for i, e in enumerate(entries):
        if e.source == label and e.container:
            entries[i] = Entry(label, "skipped", reason, container=True)
            return
    entries.append(Entry(label, "skipped", reason, container=True))


def _normal(name: str) -> str | None:
    """The member name as a clean relative path, or None when it is unsafe."""
    if not name or _UNSAFE.search(name):
        return None
    name = name.replace("\\", "/")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def _clean_basename(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return re.sub(r"[^A-Za-z0-9._-]", "_", base)[:120].lstrip(".") or "member"


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _size(n: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:,} {unit}" if unit == "bytes" else f"{n:.1f} {unit}".replace(".0 ", " ")
        n /= 1024
    return str(n)


def _why(exc: BaseException) -> str:
    return str(exc) or type(exc).__name__
