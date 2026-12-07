"""BHMask · Offline Active Directory test datasets for BloodHound CE."""

import argparse
from collections import defaultdict
import getpass
import lzma
import zlib
import json
import os
from pathlib import Path
import sys
import warnings
import zipfile
from tempfile import TemporaryDirectory

try:
    import pyzipper
    from cryptography.exceptions import InvalidTag
    from archives import process
    from compare import compare
    from live import CE
    from masking import Problem, need
    from vault import decrypt, digest, digest_stream, encrypt
except ModuleNotFoundError as e:
    sys.exit(
        f"BHMask needs {e.name}. Install dependencies with: python -m pip install -r requirements.txt"
    )

VERSION = "2.4.0"
COLORS = {"OK": "32", "INFO": "36", "WARN": "33", "ERROR": "31"}
COLOR_MODE = "auto"


def log(level, message):
    enabled = COLOR_MODE == "always" or (
        COLOR_MODE == "auto"
        and sys.stderr.isatty()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM") != "dumb"
    )
    label = f"[{level}]"
    if enabled:
        label = f"\033[1;{COLORS[level]}m{label}\033[0m"
    # Never allow terminal escapes or control characters in archive-derived diagnostics.
    safe = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(message))
    encoding = getattr(sys.stderr, "encoding", None) or "utf-8"
    print(
        label,
        safe.encode(encoding, "backslashreplace").decode(encoding),
        file=sys.stderr,
        flush=True,
    )


def secret(path, prompt):
    if path:
        raw = path.read_bytes()
        need(len(raw) <= 16384, "Secret file is too large. Supply a single UTF-8 line.")
        try:
            value = raw.decode("utf-8-sig").rstrip("\r\n")
        except UnicodeError:
            raise Problem("Secret file must use UTF-8 encoding.") from None
        need(
            value and "\n" not in value and "\r" not in value,
            "Secret file must contain one nonempty line.",
        )
        return value
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except (EOFError, getpass.GetPassWarning):
            raise Problem(
                "A private password prompt is unavailable. Use the corresponding password-file option."
            ) from None


def summary(mask):
    for text, count in sorted(mask.notices.items()):
        log("WARN", f"{text}: {count:,}")
    if mask.omitted:
        names = ", ".join(ascii(k)[:64] for k in sorted(mask.omitted)[:8])
        log(
            "WARN",
            f"Omitted {sum(mask.omitted.values()):,} unsupported property/metadata values ({names}). Use --strict to require coverage.",
        )


def run_archive(args):
    need(args.zip.is_file(), "Source ZIP not found. Check the input path.")
    need(0 < args.max_gib <= 1024, "--max-gib must be between 1 and 1024.")

    def run(output):
        mask, _ = process(
            args.zip,
            output,
            lambda: secret(args.zip_password_file, "Source ZIP password: ").encode(),
            args.max_gib * 1024**3,
            args.strict,
            log,
        )
        summary(mask)
        return mask

    if args.command == "inspect":
        run(None)
        log("OK", "Local compatibility checks passed.")
        return 0
    out = args.out
    need(not os.path.lexists(out), "Output exists. Choose a new --out directory.")
    need(out.parent.is_dir(), "The parent of --out must be an existing directory.")
    with TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp) / "output"
        stage.mkdir(mode=0o700)
        archive = stage / "test.zip"
        mask = run(archive)
        pw = secret(args.passphrase_file, "New private mapping passphrase: ")
        need(len(pw) >= 12, "Choose a mapping passphrase of at least 12 characters.")
        if not args.passphrase_file:
            need(
                pw == secret(None, "Repeat mapping passphrase: "),
                "Passphrases differ. Repeat the command; no output was published.",
            )
        data = {
            "sha256": digest(archive),
            "objects": mask.rows,
            "references": mask.references,
            "omitted_fields": dict(mask.omitted),
        }
        private = stage / "private.bhmap"
        with private.open("xb") as f:
            if os.name == "posix":
                os.fchmod(f.fileno(), 0o600)
            f.write(encrypt(data, pw))
        need(
            not os.path.lexists(out),
            "Output appeared during conversion. Choose a new directory.",
        )
        stage.rename(out)
    log("OK", f"Verified test archive: {out/'test.zip'}")
    log("INFO", f"Private reverse mapping: {out/'private.bhmap'}")
    return 0


def load_map(args):
    data = decrypt(args.map, secret(args.passphrase_file, "Mapping passphrase: "))
    need(
        isinstance(data, dict)
        and isinstance(data.get("objects"), list)
        and isinstance(data.get("references"), dict)
        and isinstance(data.get("sha256"), str),
        "Unrecognized private mapping format.",
    )
    return data


def compare_archives(args):
    need(args.zip.is_file(), "Original ZIP not found. Check the first path.")
    need(args.masked.is_file(), "Masked ZIP not found. Check the second path.")
    need(args.map.is_file(), "Mapping file not found. Select this run's private.bhmap.")
    need(0 < args.max_gib <= 1024, "--max-gib must be between 1 and 1024.")
    data = load_map(args)
    with args.masked.open("rb") as masked:
        need(
            digest_stream(masked) == data["sha256"],
            "Masked ZIP and map do not match. Use the exact test.zip and private.bhmap from the same run.",
        )
        masked.seek(0)
        return compare(
            args.zip,
            masked,
            data["references"],
            lambda: secret(args.zip_password_file, "Source ZIP password: ").encode(),
            args.max_gib * 1024**3,
            log,
        )


def resolve(args):
    data = load_map(args)
    if args.zip:
        need(
            digest(args.zip) == data["sha256"],
            "ZIP and map do not match. Select private.bhmap from this run.",
        )
    wanted = {x.casefold() for x in args.values}
    by_alias = defaultdict(list)
    for record in data["objects"]:
        keys = {v.casefold() for v in (record["test_id"], record["test_name"]) if v}
        for k in wanted.intersection(keys):
            by_alias[k].append(record)
    for alias, original in data["references"].items():
        k = alias.casefold()
        if k in wanted and k not in by_alias:
            if original.startswith("name/"):
                _, typ, name = original.split("/", 2)
                by_alias[k].append(
                    dict(
                        type=typ.lower(),
                        test_id=alias,
                        original_id=None,
                        original_name=name,
                    )
                )
            else:
                by_alias[k].append(dict(test_id=alias, original_id=original))
    for term in args.values:
        print(
            json.dumps(
                {"query": term, "matches": by_alias.get(term.casefold(), [])},
                ensure_ascii=True,
            )
        )
    missing = len(wanted - by_alias.keys())
    if missing:
        log(
            "WARN",
            f"{missing} unmatched lookup(s). Use an exact test name or object ID from the same run.",
        )
    return int(bool(missing))


def live_import(args):
    data = load_map(args)
    need(args.timeout > 0, "--timeout must be positive.")
    ce = CE(args.url)
    with args.zip.open("rb") as f:
        need(
            digest_stream(f) == data["sha256"],
            "ZIP and map do not match. Select the generated test.zip.",
        )
        f.seek(0)
        log(
            "INFO",
            f"Importing the verified test.zip into {args.url}. This adds data to that graph.",
        )
        ce.login(args.user, secret(args.ce_password_file, "CE password: "))
        job, tasks = ce.upload(f, args.timeout, log)
    ids = [r["test_id"].upper() for r in data["objects"] if not r.get("deleted")]
    n = ce.verify_nodes(ids)
    log(
        "OK",
        f"CE job {job}: {tasks} error-free file task(s); {n:,} distinct active object IDs verified in the graph.",
    )
    return 0


def parser():
    p = argparse.ArgumentParser(prog="bhmask", description=__doc__)
    p.add_argument("--version", action="version", version=f"BHMask {VERSION}")

    def color(q, default):
        q.add_argument(
            "--color",
            choices=("auto", "always", "never"),
            default=default,
            help="Status colors on stderr (default: auto)",
        )

    color(p, "auto")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser(
        "sanitize", help="Create a CE test ZIP and its encrypted reverse map"
    )
    i = sub.add_parser(
        "inspect", help="Check input compatibility without writing files"
    )
    c = sub.add_parser(
        "compare",
        help="Compare objects, direct group memberships and containment in two ZIPs offline",
    )
    r = sub.add_parser(
        "resolve", help="Look up original identities by exact test name or ID"
    )
    w = sub.add_parser("web", help="Run the local BHMask web application")
    w.add_argument("--port", type=int, default=8765, help="Local HTTP port (default 8765, 0 chooses a free port)")
    w.add_argument("--no-browser", action="store_true", help="Start the app without opening a browser")
    v = sub.add_parser(
        "verify-import",
        help="Import test.zip into the selected CE test graph and verify job + nodes",
    )
    for cmd in (s, i, c, r, v, w):
        color(cmd, argparse.SUPPRESS)
    for cmd in (s, i):
        cmd.add_argument(
            "--strict",
            action="store_true",
            help="Fail on omitted fields or unrepresentable session weights",
        )
    for cmd in (s, i, c):
        cmd.add_argument("zip", type=Path, help="Original collector ZIP")
        cmd.add_argument(
            "--max-gib",
            type=int,
            default=8,
            help="Uncompressed ZIP processing budget (default: 8 GiB)",
        )
        cmd.add_argument(
            "--zip-password-file",
            type=Path,
            help="Password for encrypted input, one UTF-8 line",
        )
    s.add_argument("--out", type=Path, required=True, help="New output directory")
    for cmd in (s, c, r, v):
        cmd.add_argument(
            "--passphrase-file",
            type=Path,
            help="Private mapping passphrase, one UTF-8 line",
        )
    r.add_argument("map", type=Path)
    r.add_argument("values", nargs="+", help="One or more exact test IDs or names")
    r.add_argument("--zip", type=Path, help="Verify ZIP/map pairing before lookup")
    c.add_argument("masked", type=Path, help="Exact test.zip BHMask produced")
    v.add_argument("zip", type=Path)
    for cmd in (c, v):
        cmd.add_argument(
            "--map", type=Path, required=True, help="Matching private.bhmap"
        )
    v.add_argument("--url", required=True, help="CE test server origin")
    v.add_argument("--user", required=True, help="CE account for this test server")
    v.add_argument(
        "--ce-password-file", type=Path, help="Optional CE login password file"
    )
    v.add_argument(
        "--timeout", type=int, default=600, help="Seconds to wait for the import job"
    )
    return p


def main():
    global COLOR_MODE
    args = parser().parse_args()
    COLOR_MODE = args.color
    if args.command == "web":
        from webapp import serve

        return serve(args, log)
    if args.command == "resolve":
        return resolve(args)
    if args.command == "compare":
        return compare_archives(args)
    if args.command == "verify-import":
        return live_import(args)
    return run_archive(args)


def entrypoint():
    try:
        return main()
    except KeyboardInterrupt:
        log(
            "WARN",
            "Cancelled. For an already-started CE upload, check its job ID in File Ingest.",
        )
        return 130
    except InvalidTag:
        log(
            "ERROR",
            "Mapping could not be unlocked. Check the passphrase and the integrity of private.bhmap.",
        )
        return 3
    except Problem as exc:
        log("ERROR", str(exc))
        return 2
    except (
        zipfile.BadZipFile,
        pyzipper.BadZipFile,
        RuntimeError,
        zlib.error,
        lzma.LZMAError,
    ):
        log(
            "ERROR",
            "Cannot open the collection ZIP. Check its password, compression and integrity.",
        )
        return 2
    except OSError as exc:
        log(
            "ERROR",
            f"File operation failed: {exc.strerror or type(exc).__name__}. Check paths, permissions and available space.",
        )
        return 4
    except (ValueError, OverflowError, RecursionError):
        log(
            "ERROR",
            "Malformed input or mapping. Run inspect on the source to locate the incompatible member.",
        )
        return 2


if __name__ == "__main__":
    sys.exit(entrypoint())
