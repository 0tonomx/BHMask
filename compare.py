"""Compare collector objects, direct group memberships and containment relationships."""

from contextlib import ExitStack
from dataclasses import dataclass, field
from heapq import nsmallest

from archives import entries, index_collections, scan
from compat import (
    CHILDREN,
    empty_optional_reference,
    endpoint,
    header,
    lower,
    named,
    source_id,
)
from masking import Mask, id_key, need
from wire import COLLECTIONS

CONTAINMENT_FIELDS = {"childobjects": None, **CHILDREN}


@dataclass
class Inventory:
    objects: set = field(default_factory=set)
    memberships: set = field(default_factory=set)
    containment: set = field(default_factory=set)


def original_key(value):
    need(isinstance(value, str) and value.strip(), "Missing or invalid object ID.")
    return id_key(value)


def primary_group(fields, index):
    sid = fields.get("primarygroupsid")
    if fields.get("primarygroup"):
        legacy = named(index, fields["primarygroup"], "Group")
        need(
            not sid or original_key(sid) == original_key(legacy),
            "PrimaryGroup and PrimaryGroupSID disagree. The membership is ambiguous.",
        )
        return legacy
    return sid


def record_containment(result, fields, kind, oid, index, translate):
    parent = fields.get("containedby")
    if parent is not None and not empty_optional_reference(parent):
        ref = endpoint(index, parent, path=f"{kind}.ContainedBy")
        result.add((translate(ref["ObjectIdentifier"]), oid))
    if kind in {"Container", "OU", "Domain", "Site"}:
        for field, hint in CONTAINMENT_FIELDS.items():
            children = fields.get(field)
            if children is None:
                continue
            need(isinstance(children, list), f"{kind}.{field} must be an array.")
            for i, child in enumerate(children):
                ref = endpoint(index, child, hint, f"{kind}.{field}[{i}]")
                result.add((oid, translate(ref["ObjectIdentifier"])))


def inventory(archive, password, limit, translate):
    index = Mask()
    result = Inventory()
    with ExitStack() as stack:
        members = entries(stack, archive, password, limit, index.notices)
        index_collections(members, index)
        for member in members:
            kind = COLLECTIONS[member.meta["type"]]
            if kind == "Session":
                continue
            version = member.meta["version"]

            def read(row):
                fields = lower(row)
                oid = translate(source_id(header(row), kind, version))
                deleted = fields.get("isdeleted")
                need(
                    deleted is None or type(deleted) is bool, "Invalid IsDeleted flag."
                )
                result.objects.add((kind, oid, bool(deleted)))
                record_containment(
                    result.containment, fields, kind, oid, index, translate
                )
                if kind == "Group" and fields.get("members") is not None:
                    refs = fields["members"]
                    need(isinstance(refs, list), "Group Members must be an array.")
                    for i, ref in enumerate(refs):
                        member_id = endpoint(index, ref, path=f"Group.Members[{i}]")[
                            "ObjectIdentifier"
                        ]
                        result.memberships.add((translate(member_id), oid))
                if kind in {"User", "Computer"}:
                    group = primary_group(fields, index)
                    if group is not None and group != "":
                        result.memberships.add((oid, translate(group)))

            _, _, count = scan(member, read)
            need(count == member.count, "Record count changed during comparison.")
    return result


def compare(original, masked, references, password, limit, log):
    """Translate the existing masked ZIP back to the original ID space, in memory."""
    by_test = {}
    by_original = {}
    for alias, source in references.items():
        alias_key = original_key(alias)
        source_key = original_key(source)
        need(
            by_test.setdefault(alias_key, source_key) == source_key
            and id_key(by_original.setdefault(source_key, alias)) == alias_key,
            "The mapping has conflicting object IDs. An exact comparison is unavailable.",
        )

    def unmask(value):
        key = original_key(value)
        need(
            key in by_test,
            "Masked object ID absent from this map. Comparison incomplete.",
        )
        return by_test[key]

    log("INFO", "Reading original objects, group memberships and containment.")
    expected = inventory(original, password, limit, original_key)
    log("INFO", "Reading masked objects, group memberships and containment.")
    actual = inventory(masked, lambda: None, limit, unmask)
    need(
        expected.objects or actual.objects,
        "Neither archive has object records to compare.",
    )

    def alias_for(key):
        return by_original.get(key, "(original ID absent from this map)")

    def describe_object(item):
        kind, key, deleted = item
        return f"{kind} {alias_for(key)}" + (" (deleted)" if deleted else "")

    def describe_pair(item):
        source, target = item
        return f"{alias_for(source)} -> {alias_for(target)}"

    differences = False
    checks = [
        (
            "Objects by type, ID and deletion flag",
            expected.objects,
            actual.objects,
            describe_object,
        ),
        (
            "Direct MemberOf pairs",
            expected.memberships,
            actual.memberships,
            describe_pair,
        ),
        (
            "Direct Contains pairs",
            expected.containment,
            actual.containment,
            describe_pair,
        ),
    ]
    for label, before, after, describe in checks:
        missing, extra = before - after, after - before
        mismatch = bool(missing or extra)
        differences |= mismatch
        log(
            "WARN" if mismatch else "OK",
            f"{label}: original={len(before):,} masked={len(after):,} "
            f"missing={len(missing):,} extra={len(extra):,}",
        )
        for side, items in (
            ("Missing from masked ZIP", missing),
            ("Extra in masked ZIP", extra),
        ):
            for item in nsmallest(3, items):
                log("WARN", f"{side} (test IDs): {describe(item)}")
    if not expected.memberships and not actual.memberships:
        log("INFO", "Neither archive contains explicit or primary-group memberships.")
    return int(differences)
