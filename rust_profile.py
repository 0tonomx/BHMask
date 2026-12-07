"""RustHound's legacy AD CS extension used different type names and link direction."""

from collections import defaultdict
from masking import need

COLLECTION_NAMES = {"cas": "enterprisecas", "templates": "certtemplates"}
FIELDS = {
    "ca name": "caname",
    "dns name": "dnshostname",
    "certificate subject": "legacy_certsubject",
    "certificate serial number": "legacy_certserial",
    "certificate validity start": "legacy_validfrom",
    "certificate validity end": "legacy_validto",
    "web enrollment": "legacy_webenrollment",
    "user specified san": "legacy_san",
    "request disposition": "legacy_disposition",
    "template name": "legacy_templatename",
    "display name": "displayname",
    "certificate authorities": "legacy_ca_names",
    "enabled": "enabled",
    "client authentication": "authenticationenabled",
    "enrollment agent": "legacy_enrollmentagent",
    "any purpose": "legacy_anypurpose",
    "enrollee supplies subject": "enrolleesuppliessubject",
    "certificate name flag": "certificatenameflag",
    "enrollment flag": "enrollmentflag",
    "private key flag": "privatekeyflag",
    "extended key usage": "ekus",
    "requires manager approval": "requiresmanagerapproval",
    "requires key archival": "legacy_keyarchival",
    "authorized signatures required": "authorizedsignatures",
    "validity period": "validityperiod",
    "renewal period": "renewalperiod",
}
EKU = {
    "client authentication": "1.3.6.1.5.5.7.3.2",
    "server authentication": "1.3.6.1.5.5.7.3.1",
    "smart card logon": "1.3.6.1.4.1.311.20.2.2",
    "certificate request agent": "1.3.6.1.4.1.311.20.2.1",
    "any purpose": "2.5.29.37.0",
    "pkinit client authentication": "1.3.6.1.5.2.3.4",
    "secure email": "1.3.6.1.5.5.7.3.4",
    "code signing": "1.3.6.1.5.5.7.3.3",
}


def properties(raw):
    need(isinstance(raw, dict), "Properties must be an object.")
    if "Any Purpose" in raw and "Any purpose" in raw:
        # Legacy RustHound emits both the template default and the computed spelling.
        raw = raw.copy()
        del raw["Any Purpose"]
    return raw


class Publications:
    def __init__(self):
        self.by_ca = defaultdict(set)
        self.ca_ids = set()
        self.pending = []

    def index(self, row):
        if not isinstance(row, dict):
            return
        d = {k.lower(): v for k, v in row.items()}
        p = d.get("properties")
        if not isinstance(p, dict):
            return
        props = {k.lower(): v for k, v in p.items()}
        oid = d.get("objectidentifier")
        if "ca name" in props and isinstance(oid, str):
            self.ca_ids.add(oid.casefold())
        if "cas_ids" in d or "certificate authorities" in props:
            ids = d.get("cas_ids") or []
            names = props.get("certificate authorities") or []
            need(
                isinstance(ids, list)
                and isinstance(names, list)
                and all(isinstance(s, str) and s for s in ids + names),
                "Invalid legacy template publication references.",
            )
            self.pending.append((oid, ids, names, props.get("domain")))

    def finish(self, mask):
        for template, ids, names, domain in self.pending:
            targets = {v.casefold() for v in ids}
            if not targets:
                for name in names:
                    qualified = name if "@" in name else f"{name}@{domain}"
                    found = mask.names.get(
                        ("enterpriseca", qualified.casefold()), set()
                    )
                    need(
                        len(found) == 1,
                        "Legacy certificate template references an ambiguous or absent CA. Include its cas.json.",
                    )
                    targets.add(next(iter(found)).casefold())
            need(
                targets <= self.ca_ids,
                "Legacy certificate template references a missing CA. Include the matching cas.json.",
            )
            for ca in targets:
                self.by_ca[ca].add(template)


def adapt(row, kind, publications):
    raw = properties(row.get("Properties", row.get("properties", {})))
    props = {FIELDS.get(k.lower(), k.lower()): v for k, v in raw.items()}
    for key in ("enrollmentflag", "certificatenameflag", "privatekeyflag"):
        value = props.get(key)
        if isinstance(value, list):
            need(
                all(isinstance(x, str) for x in value),
                "Certificate flag list must contain strings.",
            )
            props[key] = ", ".join(value)
    if isinstance(props.get("ekus"), list):
        props["ekus"] = [EKU.get(s.lower(), s) for s in props["ekus"]]
        props.setdefault("effectiveekus", list(props["ekus"]))
    san = props.get("legacy_san")
    if san in ("Enabled", "Disabled"):
        props["isuserspecifiessanenabled"] = san == "Enabled"
    d = {k.lower(): v for k, v in row.items()}
    d["properties"] = props
    d.pop("cas_ids", None)
    if kind == "cas":
        entries = d.setdefault("enabledcerttemplates", [])
        for oid in sorted(publications.by_ca[d["objectidentifier"].casefold()]):
            entries.append({"ObjectIdentifier": oid, "ObjectType": "CertTemplate"})
    return d
