"""Translate collected AD records into native CE v6 shapes before masking."""

import re
from masking import GUID, PUBLIC_SID, SID, Problem, id_key, need
import rust_profile
from wire import CANONICAL, COLLECTIONS, ENUM_LOOKUP, SCHEMAS

LOCAL = {
    "localadmins": (544, "Administrators"),
    "remotedesktopusers": (555, "Remote Desktop Users"),
    "dcomusers": (562, "Distributed COM Users"),
    "psremoteusers": (580, "Remote Management Users"),
}
CHILDREN = {
    "users": "User",
    "computers": "Computer",
    "childous": "OU",
    "childcontainers": "Container",
}
# CE reserves these kinds for relationships and graph metadata.
NON_PRINCIPALS = ENUM_LOOKUP["right"].keys() | {
    "canapplygpo",
    "containsidentity",
    "gpoappliesto",
    "propagatesacesto",
    "migrationdata",
    "zone",
    "memberofzone",
    "meta",
    "metadetail",
    "metaincludes",
}
OLD_RIGHT = {
    ("owner", ""): "Owns",
    ("extendedright", "all"): "AllExtendedRights",
    ("extendedright", "user-force-change-password"): "ForceChangePassword",
    ("extendedright", "getchanges"): "GetChanges",
    ("extendedright", "getchangesall"): "GetChangesAll",
    ("writeproperty", "addmember"): "AddMember",
    ("self", "self-membership"): "AddSelf",
    ("extendedright", "forcechangepassword"): "ForceChangePassword",
    ("writeproperty", "write-spn"): "WriteSPN",
}


def lower(d):
    need(isinstance(d, dict), "Expected a JSON object.")
    fields = {k.lower(): v for k, v in d.items()}
    need(len(fields) == len(d), "Duplicate field names differing only in case.")
    return fields


def header(row):
    d = lower(row)
    p = lower(rust_profile.properties(d.get("properties", {})))
    return (
        d.get("objectidentifier"),
        p.get("objectid") or p.get("objectsid") or p.get("objectguid"),
        p.get("name") or d.get("name"),
        p.get("domain"),
        p.get("domainsid"),
        p.get("distinguishedname"),
    )


def source_id(h, kind, version):
    oid, propid, name, domain, _, _ = h
    if version <= 3:
        oid = oid or propid
        if not oid and name:
            oid = f"name/{kind}/{name}"
        if oid and version <= 2 and PUBLIC_SID.fullmatch(oid) and domain:
            oid = domain + "-" + oid
    need(
        isinstance(oid, str) and oid.strip(),
        "Missing ObjectIdentifier or usable legacy identity.",
    )
    return oid


def remember(mask, h, kind, version):
    for value in h:
        need(
            value is None or isinstance(value, str),
            "An ID, domain, name or DN has a non-string value.",
        )
    oid = source_id(h, kind, version)
    key = id_key(oid)
    if mask.node_kinds.setdefault(key, kind) != kind:
        # A partial or combined collection can contain incompatible records for one ID.
        mask.node_kinds[key] = None
    _, _, name, domain, dsid, dn = h
    if name:
        mask.names[(kind.lower(), name.casefold())].add(oid)
    if dn:
        mask.names[("dn", dn.casefold())].add(oid)
    if domain:
        if not dsid and SID.fullmatch(oid):
            dsid = SID.fullmatch(oid)[1]
        indexed = mask.domains.setdefault(domain.casefold(), set())
        if dsid:
            indexed.add(dsid.upper())


def named(mask, value, kind):
    need(
        isinstance(value, str) and value.strip(),
        "Missing name or ID on a legacy reference.",
    )
    if (
        SID.fullmatch(value)
        or GUID.fullmatch(value.strip("{}"))
        or re.search(r"(?:^|-)S-1-\d+-", value, re.I)
    ):
        return value
    hits = mask.names.get((kind.lower(), value.casefold()), set())
    if not hits and kind.lower() in {"unknown", "base"}:
        hits = {
            oid
            for (k, name), oids in mask.names.items()
            if k != "dn" and name == value.casefold()
            for oid in oids
        }
    need(
        len(hits) <= 1,
        "Ambiguous legacy name. Include the matching domain-qualified object records.",
    )
    if hits:
        return next(iter(hits))
    if kind == "Domain":
        hits = mask.domains.get(value.casefold(), set())
        need(
            len(hits) <= 1,
            "Ambiguous domain name. Separate exports from different directories.",
        )
        if hits:
            return next(iter(hits))
    need(
        "@" in value or "." in value,
        "Unqualified legacy reference could not be resolved. Include its object collection.",
    )
    mask.notices["Name-only external references"] += 1
    return f"name/{kind}/{value}"


def take(d, key, fallback=None):
    if key in d:
        return d.pop(key)
    return fallback


def reference(mask, oid, name, declared, hint, path, id_field, type_field):
    """Keep the original endpoint identity while choosing its CE node type."""
    location = f"{path}.{type_field}"
    if (
        declared is not None
        and not isinstance(declared, str)
        and type(declared) is not int
    ):
        shape = {
            dict: "object",
            list: "array",
            bool: "boolean",
            float: "noninteger number",
        }
        raise Problem(
            f"{location} has invalid JSON type {shape.get(type(declared), 'value')}. "
            "Expected a type name or an integer tied to a collected object."
        )
    token = declared.strip().lower() if isinstance(declared, str) else ""
    if token.startswith("az") or token in NON_PRINCIPALS:
        label = ascii(token) if re.fullmatch(r"[a-z0-9_]{1,48}", token) else "value"
        raise Problem(f"{location} ({label}) is outside the native AD node types.")
    typ = ENUM_LOOKUP["kind"].get(token)
    if oid is None or oid == "":
        need(
            isinstance(name, str) and name.strip(),
            f"{path}.{id_field} is missing or empty. The relationship has no identifiable "
            "endpoint. Include its ID or a resolvable legacy name.",
        )
        try:
            oid = named(mask, name, typ or hint or "Base")
        except Problem as exc:
            raise Problem(f"{path}.{id_field}: {exc}") from None
        need(
            typ
            or hint
            or id_key(oid) in mask.node_kinds
            or not oid.startswith("name/"),
            f"{path}.{id_field} has only an unresolved name and no recognized type. "
            "Include the matching object record or its ID.",
        )
    need(
        isinstance(oid, str) and oid.strip(),
        f"{path}.{id_field} must be a nonempty string.",
    )
    if oid.upper().startswith("DN="):
        matches = mask.names.get(("dn", oid[3:].casefold()), set())
        need(len(matches) <= 1, f"{path}.{id_field} matches multiple objects by DN.")
        if matches:
            oid = next(iter(matches))
    if typ:
        return oid, typ
    key = id_key(oid)
    if key in mask.node_kinds:
        typ = mask.node_kinds[key]
        need(
            typ is not None,
            f"{location} cannot be inferred. Multiple collected object types share "
            "the referenced ID. Supply its type or separate the conflicting collections.",
        )
        mask.notices["Reference types resolved from collected objects"] += 1
        return oid, typ
    if hint:
        return oid, hint
    if type(declared) is int or re.fullmatch(r"[+-]?[0-9]+", token):
        raise Problem(
            f"{location} is numeric ({str(declared)[:32]}). This ID has no collected "
            "object type. Collector enum numbers vary. Include the endpoint's "
            "object collection or export named types."
        )
    # Native CE's TypedPrincipal.Kind and ACE.Kind use AD Base for unknown text.
    # The ID stays intact, including when the referenced object was never collected.
    mask.notices["Untyped or nonstandard external references retained as CE Base"] += 1
    return oid, "Base"


def endpoint(mask, obj, kind=None, path="Reference"):
    if isinstance(obj, str):
        explicit_id = (
            id_key(obj) in mask.node_kinds
            or SID.fullmatch(obj)
            or GUID.fullmatch(obj.strip("{}"))
            or re.search(r"(?:^|-)S-1-\d+-", obj, re.I)
            or obj.upper().startswith("DN=")
        )
        obj = {
            "ObjectIdentifier" if explicit_id else "MemberName": obj,
            "ObjectType": kind,
        }
    need(isinstance(obj, dict), f"{path} must contain a reference object.")
    d = lower(obj)
    typ = take(d, "objecttype")
    if typ is None or typ == "":
        typ = take(d, "membertype")
    oid = take(d, "objectidentifier") or take(d, "memberid") or take(d, "objectid")
    name = take(d, "membername")
    need(not d, f"{path} has an unexpected or duplicate reference field.")
    oid, typ = reference(
        mask, oid, name, typ, kind, path, "ObjectIdentifier", "ObjectType"
    )
    return dict(ObjectIdentifier=oid, ObjectType=typ)


def empty_optional_reference(obj):
    if not isinstance(obj, dict):
        return False
    fields = lower(obj)
    return fields.keys() <= {"objectidentifier", "objecttype"} and fields.get(
        "objectidentifier"
    ) in (None, "")


def trust(mask, obj, version):
    d = lower(obj)
    legacy_named = "targetname" in d
    if legacy_named:
        d["targetdomainname"] = d.pop("targetname")
    if not d.get("targetdomainsid") and d.get("targetdomainname"):
        d["targetdomainsid"] = named(mask, d["targetdomainname"], "Domain")
    direction = d.get("trustdirection")
    if isinstance(direction, str) and direction.lower() == "disable":
        d["trustdirection"] = "Disabled"
    if type(direction) is int:
        if legacy_named:
            direction += 1
        need(direction in range(4), "Invalid numeric trust direction.")
        d["trustdirection"] = ("Disabled", "Inbound", "Outbound", "Bidirectional")[
            direction
        ]
    t = d.get("trusttype")
    if type(t) is int:
        # Legacy BloodHound.py v4/v5 serializes this table. SharpHound CE uses named values.
        need(
            version <= 5 and t in range(5),
            "Ambiguous numeric trust type for this version.",
        )
        d["trusttype"] = ("ParentChild", "CrossLink", "Forest", "External", "Unknown")[
            t
        ]
    if isinstance(d.get("trustattributes"), str) and re.fullmatch(
        r"-?\d+", d["trustattributes"]
    ):
        d["trustattributes"] = int(d["trustattributes"])
    return d


def normalize(mask, rule, obj, version, path):
    if obj is None:
        return None
    if rule.startswith("["):
        need(isinstance(obj, list), f"{path} expects an array.")
        return [
            normalize(mask, rule[1:-1], v, version, f"{path}[{i}]")
            for i, v in enumerate(obj)
        ]
    if rule == "principal":
        return endpoint(mask, obj, path=path)
    if rule not in SCHEMAS:
        return obj
    d = lower(obj)
    if rule in ("Session", "session"):
        for prefix, kind in (("user", "User"), ("computer", "Computer")):
            key = prefix + "sid"
            if key not in d:
                ref = take(d, prefix + "id") or take(d, prefix + "name")
                if ref:
                    d[key] = named(mask, ref, kind)
        if "weight" in d:
            d.pop("weight")
            mask.notices["Legacy session weights lack a CE field"] += 1
    if rule == "trust":
        d = trust(mask, d, version)
    if rule == "localgroup" and "localname" in d and "localnames" not in d:
        d["localnames"] = d.pop("localname")
    if rule == "ace":
        d["principalsid"], d["principaltype"] = reference(
            mask,
            d.get("principalsid"),
            d.pop("principalname", None),
            d.get("principaltype"),
            None,
            path,
            "PrincipalSID",
            "PrincipalType",
        )
        acetype = d.pop("acetype", "") or ""
        right = d.get("rightname")
        need(
            isinstance(right, str) and isinstance(acetype, str),
            "ACL right must be a named value.",
        )
        converted = OLD_RIGHT.get((right.lower(), acetype.lower()))
        if converted:
            d["rightname"] = converted
        elif acetype:
            raise Problem(
                "Unsupported legacy ACL subtype. Cannot translate it without changing the relationship."
            )
    if rule == "spn" and "computersid" not in d and "computerid" in d:
        d["computersid"] = d.pop("computerid")
    fields = SCHEMAS[rule]
    result = {}
    for key, value in d.items():
        field = CANONICAL[rule].get(key)
        need(
            field,
            f"{rule} has unsupported field {ascii(key)[:90]}. A collector profile update is needed.",
        )
        if field in {
            "GroupLink",
            "ContainedBy",
            "ServerIs",
            "Template",
        } and empty_optional_reference(value):
            value = None
        result[field] = normalize(
            mask, fields[field], value, version, f"{path}.{field}"
        )
    return result


def normalized_row(mask, row, collection, version):
    kind = COLLECTIONS[collection]
    if collection in rust_profile.COLLECTION_NAMES:
        row = rust_profile.adapt(row, collection, mask.publications)
    if kind == "Session":
        return normalize(mask, "Session", row, version, kind)
    h = header(row)
    oid = source_id(h, kind, version)
    d = lower(row)
    props = lower(d.get("properties", {}))
    need("properties" in d or version <= 2, "Node has no Properties object.")
    if "name" in d:
        props.setdefault("name", d.pop("name"))
    if "aclprotected" in d:
        old_flag = d.pop("aclprotected")
        need(type(old_flag) is bool, "ACLProtected must be true or false.")
        # RustHound's OU template initializes ACLProtected to false, while its ACL
        # parser writes IsACLProtected. The computed field wins if both occur.
        d.setdefault("isaclprotected", old_flag)
        mask.notices["Legacy ACL protection fields normalized"] += 1
    if "aclprotected" in props:
        legacy = props.pop("aclprotected")
        need(type(legacy) is bool, "Properties.ACLProtected must be true or false.")
        props.setdefault("isaclprotected", legacy)
    if "isaclprotected" in d:
        props.setdefault("isaclprotected", d["isaclprotected"])
    if "objectid" in props:
        props["objectid"] = oid
    d["objectidentifier"] = oid
    d["properties"] = props
    if "primarygroup" in d:
        group = d.pop("primarygroup")
        d["primarygroupsid"] = named(mask, group, "Group") if group else None
    if kind in {"User", "Computer"}:
        if "isdc" not in d and kind == "Computer" and "isdc" in props:
            d["isdc"] = props["isdc"]
        for field in ("domainsid", "unconstraineddelegation"):
            if field in props and field not in d:
                d[field] = props[field]
        if "allowedtodelegate" in d and isinstance(d["allowedtodelegate"], list):
            d["allowedtodelegate"] = [
                (
                    endpoint(mask, ref, "Computer", f"{kind}.AllowedToDelegate[{i}]")
                    if isinstance(ref, str)
                    else ref
                )
                for i, ref in enumerate(d["allowedtodelegate"])
            ]
    if kind == "Computer":
        for key, (rid, local_label) in LOCAL.items():
            if key not in d:
                continue
            group = d.pop(key)
            if group is None:
                continue
            group = (
                {"results": group, "collected": True}
                if isinstance(group, list)
                else lower(group)
            )
            group.update(
                objectidentifier=oid + "-" + str(rid),
                name=local_label + "@" + (h[2] or oid),
            )
            d.setdefault("localgroups", []).append(group)
            mask.notices["Legacy local groups converted"] += 1
        for key in ("sessions", "registrysessions", "privilegedsessions"):
            if isinstance(d.get(key), list):
                d[key] = dict(Collected=True, Results=d[key])
    if kind in {"Domain", "OU", "Container"}:
        for key, childkind in CHILDREN.items():
            if key in d:
                vals = d.pop(key)
                need(isinstance(vals, list), "Invalid legacy child list.")
                d.setdefault("childobjects", []).extend(
                    endpoint(mask, v, childkind, f"{kind}.{key}[{i}]")
                    for i, v in enumerate(vals)
                )
    return normalize(mask, kind, d, version, kind)
