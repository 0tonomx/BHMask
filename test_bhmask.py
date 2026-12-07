import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import bhmask as bh

DOMAIN = "PRIVATE.EXAMPLE"
SID = "S-1-5-21-111-222-333"
USER = SID + "-1003"
GROUP = SID + "-512"


def fixture(path, extra=None):
    user = {
        "ObjectIdentifier": USER,
        "Properties": {
            "name": "ALICE@" + DOMAIN,
            "domain": DOMAIN,
            "distinguishedname": "CN=Alice,DC=private,DC=example",
            "domainsid": SID,
            "enabled": True,
            "description": "Sensitive note",
            "serviceprincipalnames": ["HTTP/server.private.example"],
        },
        "PrimaryGroupSID": SID + "-513",
    }
    group = {
        "ObjectIdentifier": GROUP,
        "Properties": {"name": "ADMINS@" + DOMAIN, "domain": DOMAIN},
        "Members": [{"ObjectIdentifier": USER, "ObjectType": "User"}],
        "Aces": [
            {
                "PrincipalSID": USER,
                "PrincipalType": "User",
                "RightName": "GenericAll",
                "IsInherited": False,
            }
        ],
    }
    user.update(extra or {})
    with ZipFile(path, "w") as archive:
        for kind, row in (("users", user), ("groups", group)):
            archive.writestr(
                "private-site-" + kind + ".json",
                json.dumps(
                    {
                        "data": [row],
                        "meta": {"type": kind, "version": 5, "methods": 1, "count": 1},
                    }
                ),
            )


class CliTests(unittest.TestCase):
    def cli(self, *args):
        buf = io.StringIO()
        with patch("sys.argv", ["bhmask", *map(str, args)]), patch(
            "getpass.getpass", return_value="sample-local-password"
        ), contextlib.redirect_stdout(buf):
            code = bh.main()
        return code, buf.getvalue()

    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            src, out = folder / "real.zip", folder / "output"
            fixture(src)
            self.cli("sanitize", src, "--out", out, "--strict")
            z, m = out / "test.zip", out / "private.bhmap"
            with ZipFile(z) as archive:
                files = archive.namelist()
                raw = b"".join(archive.read(f) for f in files).lower()
                for secret in [
                    b"private",
                    b"alice",
                    b"admins",
                    b"sensitive note",
                    SID.lower().encode(),
                ]:
                    self.assertNotIn(secret, raw)
                user, group = [json.loads(archive.read(f))["data"][0] for f in files]
            oid = user["ObjectIdentifier"]
            self.assertEqual(group["Aces"][0]["PrincipalSID"], oid)
            self.assertEqual(group["Aces"][0]["RightName"], "GenericAll")
            self.assertEqual(group["Members"][0]["ObjectIdentifier"], oid)
            self.assertEqual(
                group["ObjectIdentifier"], user["Properties"]["domainsid"] + "-512"
            )
            for query in (oid, user["Properties"]["name"].lower()):
                code, line = self.cli("resolve", m, query, "--zip", z)
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(line)["matches"][0]["original_id"], USER)
            self.assertEqual(self.cli("resolve", m, "missing")[0], 1)
            with self.assertRaisesRegex(ValueError, "do not match"):
                self.cli("resolve", m, oid, "--zip", src)
            with self.assertRaises(bh.InvalidTag):
                bh.decrypt(m, "wrong passphrase")
            with self.assertRaises(ValueError):
                self.cli("sanitize", src, "--out", out)

    def test_fail_closed(self):
        with tempfile.TemporaryDirectory() as work:
            src, out = Path(work) / "real.zip", Path(work) / "output"
            fixture(src, {"UnsupportedRelationships": []})
            with self.assertRaisesRegex(ValueError, "unsupported field"):
                self.cli("sanitize", src, "--out", out)
            self.assertFalse(out.exists())

    def test_compare_existing_pair_and_detect_rewired_memberships(self):
        second_user = SID + "-1900"
        second_group = SID + "-513"
        computer = SID + "-2200"
        external = "S-1-5-21-555-666-777-1800"

        def node(oid, **fields):
            return dict(ObjectIdentifier=oid, Properties={}, **fields)

        def ref(oid, kind):
            return dict(ObjectIdentifier=oid, ObjectType=kind)

        users = [node(USER, PrimaryGroupSID=second_group), node(second_user)]
        groups = [
            node(GROUP, Members=[ref(USER, "User"), ref(USER, "User")]),
            node(second_group, Members=[ref(GROUP, "Group"), ref(external, "User")]),
        ]
        computers = [node(computer, PrimaryGroupSID=second_group)]

        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            source, out = p / "source.zip", p / "run"

            def write_source():
                with ZipFile(source, "w") as archive:
                    for kind, records in (
                        ("users", users),
                        ("groups", groups),
                        ("computers", computers),
                    ):
                        archive.writestr(
                            kind + ".json", CompatibilityTests.doc(kind, records)
                        )

            write_source()
            self.cli("sanitize", source, "--out", out)
            masked, mapping = out / "test.zip", out / "private.bhmap"

            def compare_run():
                with contextlib.redirect_stderr(io.StringIO()) as messages:
                    code, _ = self.cli("compare", source, masked, "--map", mapping)
                return code, messages.getvalue()

            code, msg = compare_run()
            self.assertEqual(code, 0)
            self.assertIn(
                "Direct MemberOf pairs: original=5 masked=5 missing=0 extra=0", msg
            )
            self.assertIn(
                "original=5 masked=5 missing=0 extra=0", msg.split("Direct MemberOf")[0]
            )

            groups[0]["Members"] = [ref(second_user, "User")]
            users[1]["PrimaryGroupSID"] = users[0].pop("PrimaryGroupSID")
            write_source()
            code, msg = compare_run()
            self.assertEqual(code, 1)
            self.assertIn(
                "Direct MemberOf pairs: original=5 masked=5 missing=2 extra=2", msg
            )
            self.assertIn("Missing from masked ZIP (test IDs)", msg)
            self.assertNotIn(SID, msg)

            computers.clear()
            groups[0]["IsDeleted"] = True
            write_source()
            code, msg = compare_run()
            self.assertEqual(code, 1)
            self.assertIn(
                "Objects by type, ID and deletion flag: original=4 masked=5 missing=1 extra=2",
                msg,
            )
            self.assertIn(
                "Direct MemberOf pairs: original=4 masked=5 missing=2 extra=3", msg
            )
            with self.assertRaisesRegex(ValueError, "ZIP and map do not match"):
                self.cli("compare", source, source, "--map", mapping)


class CompatibilityTests(unittest.TestCase):
    def convert(self, folder, archive, strict=True, password=None):
        from archives import process

        return process(
            archive,
            folder / "test.zip",
            lambda: password,
            1024**3,
            strict,
            lambda *_: None,
        )

    @staticmethod
    def doc(kind, nodes, version=6):
        return json.dumps(
            {
                "data": nodes,
                "meta": {
                    "type": kind,
                    "version": version,
                    "count": len(nodes),
                    "methods": 0,
                },
            }
        )

    def test_v5_container_references_and_containment_comparison(self):
        from compare import compare

        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            source = p / "source.zip"
            external = "S-1-5-21-551-552-553-1400"
            parent = "46A21CA4-53B9-4FA5-A10F-622E3B18D7E1"
            container = {
                "ObjectIdentifier": parent,
                "Properties": {},
                "ChildObjects": [
                    {
                        "ObjectIdentifier": USER,
                        "ObjectType": " foreignsecurityprincipal ",
                    },
                    {"ObjectIdentifier": external, "ObjectType": "trustaccount"},
                    {"ObjectIdentifier": GROUP, "ObjectType": 0},
                    {"ObjectIdentifier": "DN=CN=Alice,DC=private,DC=example"},
                ],
                "Aces": [
                    {
                        "PrincipalType": "Wellknown",
                        "PrincipalSID": external,
                        "RightName": "Owns",
                        "IsInherited": False,
                    }
                ],
            }
            user = {
                "ObjectIdentifier": USER,
                "Properties": {"distinguishedname": "CN=Alice,DC=private,DC=example"},
                "ContainedBy": {"ObjectIdentifier": "{" + parent.lower() + "}"},
            }
            group = {
                "ObjectIdentifier": GROUP,
                "Properties": {},
                "Members": [{"MemberId": USER, "MemberType": "User "}],
            }

            def write_source():
                with ZipFile(source, "w") as archive:
                    for kind, records in (
                        ("containers", [container]),
                        ("groups", [group]),
                        ("users", [user]),
                    ):
                        archive.writestr(kind + ".json", self.doc(kind, records, 5))

            write_source()
            mask, _ = self.convert(p, source)
            with ZipFile(p / "test.zip") as archive:
                data = archive.read("00001_containers.json")
                row = json.loads(data)["data"][0]
            self.assertEqual(
                [
                    (mask.references[c["ObjectIdentifier"]], c["ObjectType"])
                    for c in row["ChildObjects"]
                ],
                [(USER, "User"), (external, "Base"), (GROUP, "Group"), (USER, "User")],
            )
            self.assertEqual(row["Aces"][0]["PrincipalType"], "Base")
            self.assertEqual(mask.references[row["Aces"][0]["PrincipalSID"]], external)
            self.assertNotIn(external.encode(), data)
            self.assertNotIn(b"trustaccount", data)
            self.assertFalse(mask.omitted)
            messages = []

            def check():
                return compare(
                    source,
                    p / "test.zip",
                    mask.references,
                    lambda: None,
                    1024**3,
                    lambda level, message: messages.append(message),
                )

            self.assertEqual(check(), 0)
            self.assertIn(
                "Direct Contains pairs: original=3 masked=3 missing=0 extra=0", messages
            )
            container["ChildObjects"][1]["ObjectIdentifier"] = SID + "-1666"
            self.assertEqual(len(container["ChildObjects"]), 4)
            write_source()
            self.assertEqual(check(), 1)
            self.assertIn(
                "Direct Contains pairs: original=3 masked=3 missing=1 extra=1", messages
            )

    def test_v5_reference_diagnostics_on_record_28(self):
        for bad, detail in [
            ({"ObjectType": "User"}, "ObjectIdentifier is missing"),
            ({"ObjectIdentifier": USER, "ObjectType": 2}, "ObjectType is numeric (2)"),
            (
                {"ObjectIdentifier": USER, "ObjectType": False},
                "ObjectType has invalid JSON type boolean",
            ),
            (
                {"ObjectIdentifier": USER, "ObjectType": "AZUser"},
                "ObjectType ('azuser') is outside",
            ),
        ]:
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as work:
                p = Path(work)
                containers = [
                    dict(ObjectIdentifier=f"c-{i}", Properties={}) for i in range(28)
                ]
                containers[-1]["ChildObjects"] = [
                    {"ObjectIdentifier": GROUP, "ObjectType": "Group"},
                    bad,
                ]
                with ZipFile(p / "source.zip", "w") as archive:
                    archive.writestr("gpos.json", self.doc("gpos", [], 5))
                    archive.writestr(
                        "containers.json", self.doc("containers", containers, 5)
                    )
                args = [
                    "bhmask",
                    "sanitize",
                    str(p / "source.zip"),
                    "--out",
                    str(p / "run"),
                    "--strict",
                ]
                with patch("sys.argv", args), contextlib.redirect_stderr(
                    io.StringIO()
                ) as err:
                    self.assertEqual(bh.entrypoint(), 2)
                self.assertIn(
                    "member 2 ('containers.json'): record 28: Container.ChildObjects[1]."
                    + detail,
                    err.getvalue(),
                )
                self.assertNotIn(USER, err.getvalue())
                self.assertFalse((p / "run").exists())

    def test_ambiguous_collected_kind_cannot_be_inferred(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            with ZipFile(p / "source.zip", "w") as archive:
                for kind in ("groups", "users"):
                    archive.writestr(
                        kind + ".json",
                        self.doc(kind, [dict(ObjectIdentifier=USER, Properties={})], 5),
                    )
                row = dict(
                    ObjectIdentifier="container",
                    Properties={},
                    ChildObjects=[
                        {
                            "ObjectIdentifier": USER,
                            "ObjectType": "foreignsecurityprincipal",
                        }
                    ],
                )
                archive.writestr("containers.json", self.doc("containers", [row], 5))
            with self.assertRaisesRegex(
                ValueError, r"ChildObjects\[0\]\.ObjectType cannot be inferred"
            ):
                self.convert(p, p / "source.zip")

    def test_rusthound_acl_precedence(self):
        for flags, expected in [
            ({"ACLProtected": True}, True),
            ({"aclprotected": False}, False),
            ({"ACLProtected": False, "IsACLProtected": True}, True),
            ({"aclprotected": True, "IsACLProtected": False}, False),
        ]:
            with self.subTest(flags=flags), tempfile.TemporaryDirectory() as work:
                p = Path(work)
                row = dict(
                    ObjectIdentifier=USER, Properties={"name": "OU@" + DOMAIN}, **flags
                )
                with ZipFile(p / "source.zip", "w") as z:
                    z.writestr("opaque.JSON", self.doc("ous", [row], 5))
                self.convert(p, p / "source.zip")
                with ZipFile(p / "test.zip") as z:
                    pub = json.loads(z.read(z.namelist()[0]))["data"][0]
                self.assertIs(pub["IsACLProtected"], expected)
                self.assertIs(pub["Properties"]["isaclprotected"], expected)
                self.assertNotIn("ACLProtected", pub)

    def test_malformed_acl_and_unknown_field_block_publication(self):
        from archives import process

        for field in ({"aclprotected": "true"}, {"NewRelationships": []}):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as work:
                p = Path(work)
                with ZipFile(p / "src.zip", "w") as z:
                    z.writestr(
                        "ous.json",
                        self.doc(
                            "ous", [dict(ObjectIdentifier=USER, Properties={}, **field)]
                        ),
                    )
                with patch(
                    "sys.argv",
                    [
                        "bhmask",
                        "sanitize",
                        str(p / "src.zip"),
                        "--out",
                        str(p / "new"),
                        "--strict",
                    ],
                ), contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(bh.entrypoint(), 2)
                self.assertFalse((p / "new").exists())
                self.assertIn("record 1", err.getvalue())

    def test_encrypted_nested_bom_sidecar(self):
        import pyzipper

        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            inner = io.BytesIO()
            with pyzipper.AESZipFile(
                inner,
                "w",
                compression=pyzipper.ZIP_DEFLATED,
                encryption=pyzipper.WZ_AES,
            ) as z:
                z.setpassword(b"source secret")
                node = dict(
                    ObjectIdentifier=USER, Properties={"name": "ALICE@" + DOMAIN}
                )
                z.writestr(
                    "split/part.JSON", self.doc("users", [node]).encode("utf-16")
                )
            with ZipFile(p / "batch.zip", "w") as z:
                z.writestr("nested.zip", inner.getvalue())
                z.writestr("computerstatus.csv", "sensitive")
            mask, counts = self.convert(p, p / "batch.zip", password=b"source secret")
            self.assertEqual(counts, {"users": 1})
            self.assertEqual(mask.notices["Non-graph sidecars skipped"], 1)
            with ZipFile(p / "test.zip") as z:
                self.assertEqual(z.namelist(), ["00001_users.json"])

    def test_trusts_local_groups_and_masked_ids(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            csid = SID + "-2001"
            comp = dict(
                ObjectIdentifier=csid,
                Properties={"name": "WS." + DOMAIN},
                LocalAdmins={
                    "Results": [{"MemberId": USER, "MemberType": "User"}],
                    "Collected": True,
                },
                Sessions=[{"UserId": USER, "ComputerId": csid}],
            )
            domain = dict(
                ObjectIdentifier=SID,
                Properties={"name": DOMAIN},
                Trusts=[
                    {
                        "TargetDomainName": "OTHER.EXAMPLE",
                        "TargetDomainSid": "S-1-5-21-555-666-777",
                        "TrustDirection": 3,
                        "TrustType": 2,
                        "IsTransitive": True,
                    }
                ],
            )
            with ZipFile(p / "src.zip", "w") as z:
                z.writestr("part1.json", self.doc("computers", [comp], 4))
                z.writestr("part2.json", self.doc("domains", [domain], 5))
            self.convert(p, p / "src.zip")
            with ZipFile(p / "test.zip") as z:
                c, d = (json.loads(z.read(n))["data"][0] for n in z.namelist())
            g = c["LocalGroups"][0]
            self.assertEqual(g["ObjectIdentifier"], c["ObjectIdentifier"] + "-544")
            self.assertEqual(
                g["Results"][0]["ObjectIdentifier"],
                c["Sessions"]["Results"][0]["UserSID"],
            )
            self.assertEqual(d["Trusts"][0]["TrustDirection"], "Bidirectional")
            self.assertEqual(d["Trusts"][0]["TrustType"], "Forest")

    def test_reject_duplicate_and_unrecognized_version(self):
        for content in [
            '{"data":[],"data":[],"meta":{}}',
            self.doc("ous", [dict(ObjectIdentifier=USER, Properties={})], 99),
        ]:
            with self.subTest(content=content), tempfile.TemporaryDirectory() as work:
                p = Path(work)
                with ZipFile(p / "src.zip", "w") as z:
                    z.writestr("invalid.json", content)
                with self.assertRaises(ValueError):
                    self.convert(p, p / "src.zip")

    def test_color_control(self):
        msg = io.StringIO()
        with patch.object(bh, "COLOR_MODE", "always"), contextlib.redirect_stderr(msg):
            bh.log("ERROR", "first\x1bsecond")
        self.assertIn("\x1b[1;31m", msg.getvalue())
        self.assertNotIn("first\x1b", msg.getvalue())
        with patch.object(bh, "COLOR_MODE", "never"), contextlib.redirect_stderr(
            io.StringIO()
        ) as clean:
            bh.log("OK", "done")
        self.assertEqual(clean.getvalue(), "[OK] done\n")


if __name__ == "__main__":
    unittest.main()
