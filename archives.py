"""Read collector archives in place; publish only flat, canonical CE JSON members."""

import codecs
import hashlib
import io
import lzma
import zlib
import json
import re
import shutil
import stat
import zipfile
from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import SpooledTemporaryFile

import ijson
import pyzipper
from compat import header, normalized_row, remember
from masking import Mask, Problem, need
from wire import COLLECTIONS
from rust_profile import Publications, COLLECTION_NAMES

PART_BYTES = 16 * 1024**2
MAX_ENTRIES = 32768
MAX_DEPTH = 96


class Unique(dict):
    def __setitem__(self, k, v):
        need(k not in self, "Duplicate field in JSON.")
        super().__setitem__(k, v)


class UTF8(io.RawIOBase):
    def __init__(self, source, encoding):
        self.text = io.TextIOWrapper(source, encoding=encoding)
        self.pending = b""

    def readable(self):
        return True

    def readinto(self, dest):
        if not self.pending:
            self.pending = self.text.read(max(4096, len(dest) // 4)).encode("utf-8")
        n = min(len(dest), len(self.pending))
        dest[:n] = self.pending[:n]
        self.pending = self.pending[n:]
        return n


@contextmanager
def jsonstream(member):
    with member.open() as raw:
        reader = io.BufferedReader(raw)
        lead = reader.peek(4)[:4]
        if lead.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
            stream = io.BufferedReader(UTF8(reader, "utf-32"))
        elif lead.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            stream = io.BufferedReader(UTF8(reader, "utf-16"))
        else:
            if lead.startswith(codecs.BOM_UTF8):
                reader.read(3)
            stream = reader
        with stream:
            yield stream


def build(events, first):
    event, value = first
    if event not in ("start_map", "start_array"):
        need(event in ("null", "boolean", "number", "string"), "Malformed JSON value.")
        return value
    obj = ijson.ObjectBuilder(map_type=Unique)
    depth = 1
    obj.event(event, value)
    while depth:
        event, value = next(events)
        depth += int(event in ("start_map", "start_array")) - int(
            event in ("end_map", "end_array")
        )
        need(depth <= MAX_DEPTH, "JSON nesting exceeds 96 levels.")
        obj.event(event, value)
    return obj.value


@dataclass
class Member:
    archive: object
    entry: object
    number: int
    meta: dict = None
    count: int = 0

    def open(self):
        return self.archive.open(self.entry)

    @property
    def where(self):
        return f"member {self.number} ({ascii(self.entry.filename)[:120]})"


def scan(member, callback):
    """Call back once per record, including when metadata follows the data array."""
    meta, datakey, n = None, None, 0
    try:
        with jsonstream(member) as stream:
            events = iter(ijson.basic_parse(stream, use_float=True))
            need(next(events)[0] == "start_map", "Expected a collector JSON document.")
            while True:
                event, key = next(events)
                if event == "end_map":
                    break
                need(event == "map_key", "Invalid JSON envelope.")
                field = key.lower()
                first = next(events)
                if field == "meta":
                    need(
                        meta is None and first[0] == "start_map",
                        "Invalid or duplicate meta object.",
                    )
                    meta = build(events, first)
                else:
                    need(
                        datakey is None and first[0] == "start_array",
                        "Expected one collection array and one meta object.",
                    )
                    datakey = field
                    first = next(events)
                    while first[0] != "end_array":
                        record = build(events, first)
                        try:
                            callback(record)
                        except (
                            Problem,
                            TypeError,
                            AttributeError,
                            KeyError,
                            ValueError,
                        ) as exc:
                            reason = (
                                str(exc)
                                if isinstance(exc, Problem)
                                else "Malformed value for this collector field."
                            )
                            raise Problem(f"record {n+1}: {reason}") from None
                        n += 1
                        first = next(events)
            need(next(events, None) is None, "Unexpected data after JSON object.")
        need(
            meta is not None and datakey is not None,
            "Missing collection array or meta object.",
        )
        return datakey, meta, n
    except Problem as exc:
        raise Problem(f"{member.where}: {exc}") from None
    except (
        UnicodeError,
        ijson.JSONError,
        OverflowError,
        StopIteration,
        RecursionError,
    ):
        raise Problem(
            f"{member.where}, near record {n+1}: invalid encoding, number or truncated JSON. Re-export the member."
        ) from None
    except (
        zipfile.BadZipFile,
        pyzipper.BadZipFile,
        RuntimeError,
        zlib.error,
        lzma.LZMAError,
    ) as exc:
        if isinstance(exc, NotImplementedError):
            raise Problem(
                f"{member.where}: unsupported ZIP compression or encryption. Repackage with Deflate."
            ) from None
        raise Problem(
            f"{member.where}: ZIP integrity or password check failed. Check the original ZIP and its password."
        ) from None


def entries(stack, source, password, limit, notes):
    out = []
    total, seen = 0, 0
    secret = None

    def visit(file, depth):
        nonlocal total, seen, secret
        archive = stack.enter_context(pyzipper.AESZipFile(file))
        for info in archive.infolist():
            seen += 1
            need(seen <= MAX_ENTRIES, "Archive exceeds the entry limit.")
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/").lower()
            basename = name.rsplit("/", 1)[-1]
            if (
                "__macosx/" in name
                or basename.startswith("._")
                or basename in (".ds_store", "thumbs.db")
                or basename.endswith((".csv", ".log", ".txt", ".bin", ".bak", ".cache"))
            ):
                notes["Non-graph sidecars skipped"] += 1
                continue
            need(
                not stat.S_ISLNK(info.external_attr >> 16),
                "ZIP contains a symbolic link; repackage regular JSON files.",
            )
            total += info.file_size
            need(
                total <= limit,
                "Uncompressed size budget exceeded. Raise --max-gib for a trusted large archive.",
            )
            if info.flag_bits & 1:
                if secret is None:
                    secret = password()
                    need(secret, "The source ZIP needs its collection password.")
                archive.setpassword(secret)
            if name.endswith(".zip"):
                need(
                    depth < 3,
                    "Archive nesting exceeds three wrappers. Repackage the collector ZIPs.",
                )
                tmp = stack.enter_context(
                    SpooledTemporaryFile(max_size=4 * 1024**2, mode="w+b")
                )
                with archive.open(info) as inp:
                    shutil.copyfileobj(inp, tmp)
                tmp.seek(0)
                notes["Nested ZIPs opened"] += 1
                visit(tmp, depth + 1)
            else:
                need(
                    name.endswith(".json"),
                    f"Unrecognized archive member {ascii(basename)[:100]}. Supply a ZIP of collector JSON.",
                )
                out.append(Member(archive, info, len(out) + 1))

    visit(source, 0)
    need(out, "No collector JSON files found. Check the selected archive.")
    return out


def metadata(doc, key, count, notices, omitted):
    m = {k.lower(): v for k, v in doc.items()}
    need(len(m) == len(doc), "Duplicate metadata field with inconsistent casing.")
    typ = m.get("type")
    need(
        isinstance(typ, str) and typ.lower() in COLLECTIONS,
        f"Unsupported native AD collection type {ascii(typ)[:80]}. Use a supported AD graph collection.",
    )
    typ = typ.lower()
    need(key in ("data", typ), "Collection array disagrees with meta.type.")
    version = m.get("version")
    if version is None:
        need(
            key == typ,
            "Missing schema version in data/meta document. Recover meta.version from the collector.",
        )
        version = 2
    need(
        type(version) is int and version in (1, 2, 3, 4, 5, 6),
        f"Unsupported input schema version {ascii(version)[:40]}. A version-specific adapter is required.",
    )
    methods = m.get("methods", 0)
    need(
        type(methods) is int and 0 <= methods < 2**63,
        "meta.methods must be a nonnegative integer bitmask.",
    )
    if type(m.get("count")) is not int or m["count"] != count:
        notices["Metadata counts repaired"] += 1
    if "methods" not in m:
        notices["Missing collection-method masks defaulted to zero"] += 1
    result = dict(type=typ, version=version, methods=methods)
    if "collectorversion" in m:
        cv = m["collectorversion"]
        if isinstance(cv, str) and re.fullmatch(
            r"v?\d{1,4}(?:\.\d{1,5}){1,4}(?:\+[0-9a-f]{7,64})?", cv, re.I
        ):
            result["collectorversion"] = cv
        else:
            omitted["meta.collectorversion"] += 1
    omitted.update(
        "meta." + k
        for k in m
        if k not in {"methods", "type", "version", "count", "collectorversion"}
    )
    return result


def pack(row):
    return json.dumps(
        row, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


class Parts:
    """Keep JSONs small enough to ingest individually, including for large collections."""

    def __init__(self, archive):
        self.archive = archive
        self.manifest = {}
        self.buffer = bytearray()
        self.count = 0

    def add(self, data, meta):
        value = pack(data)
        if self.count and len(self.buffer) + len(value) + 1 > PART_BYTES:
            self.flush(meta)
        if self.count:
            self.buffer.extend(b",")
        self.buffer.extend(value)
        self.count += 1

    def flush(self, meta):
        canonical = dict(
            meta,
            type=COLLECTION_NAMES.get(meta["type"], meta["type"]),
            version=6,
            count=self.count,
        )
        name = f"{len(self.manifest)+1:05d}_{canonical['type']}.json"
        content = b'{"data":[' + self.buffer + b'],"meta":' + pack(canonical) + b"}"
        self.archive.writestr(name, content)
        self.manifest[name] = (canonical, hashlib.sha256(content).digest())
        self.buffer.clear()
        self.count = 0


def verify_output(path, manifest):
    with zipfile.ZipFile(path) as out:
        need(
            out.namelist() == list(manifest),
            "Output ZIP directory differs from the planned collection.",
        )
        for name, (expected, signature) in manifest.items():
            raw = out.read(name)
            need(
                hashlib.sha256(raw).digest() == signature,
                "Output ZIP failed its content/CRC check.",
            )
            parsed = json.loads(raw)
            need(
                parsed["meta"] == expected and len(parsed["data"]) == expected["count"],
                "Output record count mismatch.",
            )


def index_collections(members, mask, publications=None):
    counts = Counter()
    versions = Counter()
    for m in members:
        heads = []

        def index(row):
            heads.append(header(row))
            if publications is not None:
                publications.index(row)

        key, raw, m.count = scan(m, index)
        try:
            m.meta = metadata(raw, key, m.count, mask.notices, mask.omitted)
            typ = m.meta["type"]
            if typ != "sessions":
                for i, h in enumerate(heads, 1):
                    try:
                        remember(mask, h, COLLECTIONS[typ], m.meta["version"])
                    except Problem as exc:
                        raise Problem(f"record {i}: {exc}") from None
        except Problem as exc:
            raise Problem(f"{m.where}: {exc}") from None
        versions[m.meta["version"]] += 1
        counts[typ] += m.count
    if publications is not None:
        publications.finish(mask)
    return counts, versions


def process(source, output, password, limit, strict, log):
    mask = Mask()
    mask.publications = Publications()
    with ExitStack() as stack:
        members = entries(stack, source, password, limit, mask.notices)
        counts, versions = index_collections(members, mask, mask.publications)
        need(
            sum(counts.values()),
            "All collections are empty. There are no graph records to import.",
        )
        log(
            "INFO",
            f"{len(members)} JSON members, {sum(counts.values()):,} records; source schema "
            + ", ".join("v" + str(v) for v in sorted(versions)),
        )
        writer = None
        if output:
            writer = Parts(
                stack.enter_context(
                    zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED, compresslevel=5)
                )
            )
        for m in members:
            typ, version = m.meta["type"], m.meta["version"]
            kind = COLLECTIONS[typ]

            def handle(row):
                canon = normalized_row(mask, row, typ, version)
                masked = mask.visit(kind, canon, kind, typ)
                if kind != "Session":
                    oid = canon["ObjectIdentifier"]
                    mask.rows.append(
                        dict(
                            type=kind.lower(),
                            test_id=masked["ObjectIdentifier"],
                            test_name=masked["Properties"].get("name"),
                            deleted=bool(canon.get("IsDeleted")),
                            original_id=None if oid.startswith("name/") else oid,
                            original_name=canon["Properties"].get("name"),
                        )
                    )
                if writer:
                    writer.add(masked, m.meta)

            _, _, converted = scan(m, handle)
            need(converted == m.count, "Source record count changed between passes.")
            if writer:
                writer.flush(m.meta)
            log("OK", f"{typ:<16} {converted:>8,} records   v{version} → v6")
        if strict and (
            mask.omitted or mask.notices["Legacy session weights lack a CE field"]
        ):
            fields = ", ".join(ascii(k)[:70] for k in list(sorted(mask.omitted))[:8])
            raise Problem(
                "Strict mode: fields have no supported CE representation. "
                + (f"Fields: {fields}. " if fields else "")
                + "Inspect without --strict to see the summary."
            )
    if output:
        verify_output(output, writer.manifest)
    return mask, counts
