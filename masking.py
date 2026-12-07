"""One private identity namespace per archive, plus type-aware AD property handling."""

import hashlib
import hmac
import ipaddress
import re
import secrets
import uuid
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import urlsplit

from vocabulary import FLAGS, PROPERTIES
from wire import CANONICAL, ENUM_LOOKUP, REQUIRED, SCHEMAS


class Problem(ValueError):
    """An actionable error suitable for the terminal. Never include a raw record."""


def need(ok, message):
    if not ok:
        raise Problem(message)


SID = re.compile(r"(S-1-5-21-[0-9]+-[0-9]+-[0-9]+)((?:-[0-9]+)*)", re.I)
GUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", re.I)
PUBLIC_SID = re.compile(
    r"S-1-(?:[0123]-[0-4]|5-(?:[1-9]|1[0-9]|20|32|33|80-0|113|114|32-[0-9]{3})|15-2-[12]|16-(?:0|4096|8192|8448|12288|16384))",
    re.I,
)
STANDARD_DN = set(
    "Configuration|System|Builtin|Users|Computers|Domain Controllers|AdminSDHolder|Policies|Services|Public Key Services|Certificate Templates|Enrollment Services|Certification Authorities|AIA|NTAuthCertificates|OID|Sites|Subnets|Servers|NTDS Settings|ForeignSecurityPrincipals|Schema|MicrosoftDNS|DomainDnsZones|ForestDnsZones".upper().split(
        "|"
    )
)
PUBLIC_OIDS = set(
    """2.5.29.37.0 2.5.29.17 2.5.29.19 2.5.29.15 2.5.29.37 2.5.29.32
1.3.6.1.5.2.3.4 1.3.6.1.5.2.3.5 1.3.6.1.4.1.311.20.2.2 1.3.6.1.4.1.311.20.2.1
1.3.6.1.4.1.311.25.2 1.3.6.1.4.1.311.25.2.1 1.3.6.1.4.1.311.10.3.4 1.3.6.1.4.1.311.21.5
1.3.6.1.4.1.311.21.6 1.3.6.1.4.1.311.10.3.1 1.3.6.1.4.1.311.10.3.12 2.5.29.32.0""".split()
)
PUBLIC_OIDS.update(f"1.3.6.1.5.5.7.3.{i}" for i in range(1, 37))
SERVICES = set(
    "host http https ldap ldaps cifs restrictedkrbhost mssqlsvc termsrv wsman gc dns rpc exchangeab dfsr wins svrsvc imap smtp pop3 kerberos kadmin".split()
)
PRIVATE_FIELDS = set(
    "userpassword unicodepwd unicodepassword unixpassword sfupassword adminpassword description title email homedirectory scriptpath logonscript usercertificate certificates".split()
)
FINGERPRINTS = set(
    "certname certthumbprint certthumbprints certchain crosscertificatepair".split()
)
OID_FIELDS = set(
    "oid issuancepolicies applicationpolicies certificateapplicationpolicy effectiveekus ekus disabledextensions".split()
)
ID_PROPS = set(
    "objectid objectsid objectguid domainsid primarygroupsid sidhistory forestrootidentifier oidgrouplink".split()
)
SCHEMA_GUIDS = set(
    "00000000-0000-0000-0000-000000000000 bf967aba-0de6-11d0-a285-00aa003049e2 bf967a86-0de6-11d0-a285-00aa003049e2 bf967a9c-0de6-11d0-a285-00aa003049e2 bf967aa5-0de6-11d0-a285-00aa003049e2 19195a5b-6da0-11d0-afd3-00c04fd930c9".split()
)


def split_escaped(value, sep):
    parts, start, escaped, quoted = [], 0, False, False
    for i, char in enumerate(value):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == sep and not quoted:
            parts.append(value[start:i].strip())
            start = i + 1
    need(
        not escaped and not quoted, "Malformed quoting or escape in distinguished name."
    )
    parts.append(value[start:].strip())
    return parts


def id_key(value):
    inner = value.strip("{}")
    return (inner if GUID.fullmatch(inner) else value).casefold()


class Mask:
    def __init__(self):
        self.secret = secrets.token_bytes(32)
        self.rids = {}
        self.references = {}
        self.rows = []
        self.names = defaultdict(set)
        self.node_kinds = {}
        self.domains = {}
        self.notices = Counter()
        self.omitted = Counter()
        self.edge_roles = Counter()

    def token(self, role, value, length=16):
        data = (role + "\0" + value.casefold()).encode("utf-8")
        return hmac.digest(self.secret, data, hashlib.sha256).hex()[:length].upper()

    def alias(self, role, value):
        return role.upper() + "-" + self.token(role, value, 14)

    def realm(self, value):
        # A child domain and its parent share the same synthetic DNS suffix.
        labels = value.rstrip(".").split(".")
        return (
            ".".join(
                "D" + self.token("dns-label", ".".join(labels[i:]), 8)
                for i in range(len(labels))
            )
            + ".TEST"
        )

    def ident(self, value):
        if not value:
            return value
        result = self._ident(value)
        prior = self.references.setdefault(result, value)
        need(
            id_key(prior) == id_key(value),
            "Two distinct object IDs produced one test ID. Retry with a new run.",
        )
        return result

    def _ident(self, value):
        match = SID.fullmatch(value)
        if match:
            domain, suffix = match.groups()
            raw = self.token("domain-sid", domain, 24)
            result = "S-1-5-21-" + "-".join(
                str(int(raw[i : i + 8], 16)) for i in (0, 8, 16)
            )
            if suffix:
                parts = suffix[1:].split("-")
                rid = int(parts[0])
                if rid >= 1000:
                    key = (domain.casefold(), rid)
                    rid = self.rids.setdefault(key, 100000 + len(self.rids))
                result += "-" + str(rid)
                # CE derives machine-local group IDs as computer object ID + local RID.
                if len(parts) > 1:
                    result += "-" + "-".join(parts[1:])
            return result
        if PUBLIC_SID.fullmatch(value):
            return value.upper()
        if value.upper().startswith("DN="):
            return "DN=" + self.dn(value[3:])
        scoped = re.fullmatch(r"(.+?)-(S-1-[\d-]+)", value, re.I)
        if scoped:
            scope = scoped[1]
            prefix = (
                self.ident(scope)
                if SID.fullmatch(scope) or GUID.fullmatch(scope)
                else self.realm(scope)
            )
            return prefix + "-" + self.ident(scoped[2])
        inner = value.strip("{}")
        if GUID.fullmatch(inner):
            return str(uuid.UUID(self.token("guid", inner, 32))).upper()
        return str(uuid.UUID(self.token("object-id", value, 32))).upper()

    def host(self, value):
        value = value.rstrip(".")
        if value.casefold() in self.domains:
            return self.realm(value)
        try:
            ipaddress.ip_address(value.strip("[]"))
        except ValueError:
            short, dot, domain = value.partition(".")
            return self.alias("pc", short) + ("." + self.realm(domain) if dot else "")
        return self.ip(value.strip("[]"))

    def ip(self, value):
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return self.alias("address", value)
        raw = int(self.token("ip", value, 30), 16)
        if addr.version == 4:
            return str(ipaddress.IPv4Address((10 << 24) | (raw & 0xFFFFFF)))
        return str(ipaddress.IPv6Address((0xFD << 120) | raw))

    def name(self, value, kind):
        if kind == "Domain":
            return self.realm(value)
        if kind == "Computer":
            return self.host(value)
        head, sep, domain = value.rpartition("@")
        return self.alias(kind, head if sep else value) + (
            "@" + self.realm(domain) if sep else ""
        )

    def dn(self, value):
        rdns = split_escaped(value, ",")
        suffix = []
        while rdns and rdns[-1].upper().startswith("DC="):
            suffix.insert(0, rdns.pop()[3:])
        result = []
        for rdn in rdns:
            avas = []
            for part in split_escaped(rdn, "+"):
                attr, sep, val = part.partition("=")
                attr = attr.upper()
                need(
                    sep
                    and re.fullmatch(
                        r"(?:CN|OU|DC|O|C|L|ST|UID|SN|STREET|SERIALNUMBER|[0-9]+(?:\.[0-9]+)+)",
                        attr,
                    ),
                    "Unsupported RDN in distinguishedname. Supply a valid LDAP distinguished name.",
                )
                if val.upper() in STANDARD_DN:
                    masked = val.upper()
                elif GUID.fullmatch(val.strip("{}")):
                    masked = self.ident(val.strip("{}"))
                    if val.startswith("{"):
                        masked = "{" + masked + "}"
                else:
                    masked = self.alias("rdn", val)
                avas.append(attr + "=" + masked)
            result.append("+".join(avas))
        if suffix:
            result.extend(
                "DC=" + part for part in self.realm(".".join(suffix)).split(".")
            )
        return ",".join(result)

    def spn(self, value):
        service, sep, target = value.partition("/")
        if not sep or not target:
            return self.alias("spn", value)
        endpoint, slash, tail = target.partition("/")
        host, colon, port = endpoint.partition(":")
        service = service if service.lower() in SERVICES else self.alias("svc", service)
        result = service + "/" + self.host(host)
        if colon:
            result += ":" + (
                port
                if re.fullmatch(r"[0-9]{1,5}", port)
                else self.alias("instance", port)
            )
        if slash:
            result += "/" + (
                self.realm(tail)
                if tail.casefold() in self.domains
                else self.alias("instance", tail)
            )
        return result

    def url(self, value):
        u = urlsplit(value)
        need(
            u.scheme.lower() in ("http", "https") and u.hostname,
            "Invalid CA endpoint URL.",
        )
        host = self.host(u.hostname)
        if ":" in host:
            host = "[" + host + "]"
        path = "/".join(
            (
                part
                if part.lower()
                in ("", "certsrv", "certfnsh.asp", "ces", "service.svc", "cep")
                else self.alias("path", part)
            )
            for part in u.path.split("/")
        )
        return u.scheme + "://" + host + (":" + str(u.port) if u.port else "") + path

    def oid(self, value):
        if value in PUBLIC_OIDS:
            return value
        return "2.25." + str(int(self.token("oid", value, 32), 16))

    def prop(self, k, v, kind):
        if v is None or v == "":
            return v
        if isinstance(v, list):
            need(
                not any(isinstance(x, (list, dict)) for x in v),
                "Nested arrays or objects aren't graph properties.",
            )
            return [self.prop(k, item, kind) for item in v]
        need(
            not isinstance(v, dict),
            "A graph property contains an unsupported JSON object.",
        )
        if k in PRIVATE_FIELDS:
            return self.alias("text", str(v))
        if type(v) in (bool, int, float):
            return v
        need(isinstance(v, str), "Unsupported graph property value.")
        if k in ID_PROPS:
            return self.ident(v)
        if k in ("domain", "forest", "forestname"):
            return self.realm(v)
        if k in ("distinguishedname", "dn") or (
            k == "siteobject" and v.upper().startswith(("CN=", "OU="))
        ):
            return self.dn(v)
        if k == "name":
            return self.name(v, kind)
        if k == "samaccountname":
            if kind == "Computer":
                return self.alias("pc", v.rstrip("$")) + (
                    "$" if v.endswith("$") else ""
                )
            return self.alias(kind, v)
        if k == "userprincipalname":
            return self.name(v, "User")
        if k in ("dnshostname", "clientallowedntlmservers"):
            return self.host(v)
        if k in (
            "serviceprincipalnames",
            "allowedtodelegate",
            "msds-allowedtodelegateto",
        ):
            return self.spn(v)
        if k in FINGERPRINTS:
            return self.token("cert-fingerprint", v, 64 if len(v) == 64 else 40)
        if k in OID_FIELDS:
            return self.oid(v)
        if k in ("inheritancehash", "inheritancehashes"):
            return self.token("inheritance", v, 40)
        if k in {
            "legacy_webenrollment",
            "legacy_san",
            "legacy_disposition",
        } and v.lower() in {
            "enabled",
            "disabled",
            "unknown",
            "issue",
            "pending",
            "deny",
        }:
            return v
        if k in {"legacy_validfrom", "legacy_validto"} and re.fullmatch(
            r"[0-9+T: .Z-]{10,40}", v
        ):
            return v
        if k == "legacy_ca_names":
            return self.alias("EnterpriseCA", v)
        if k == "caname":
            return self.alias("EnterpriseCA", v)
        if k == "gpcpath":
            match = re.fullmatch(
                r"\\\\([^\\]+)\\SYSVOL\\([^\\]+)\\POLICIES\\\{([0-9A-Fa-f-]{36})\}\\?",
                v,
                re.I,
            )
            if match:
                return (
                    "\\\\"
                    + self.realm(match[1])
                    + "\\SYSVOL\\"
                    + self.realm(match[2])
                    + "\\POLICIES\\{"
                    + self.ident(match[3])
                    + "}"
                )
        if k in (
            "flags",
            "enrollmentflag",
            "certificatenameflag",
            "privatekeyflag",
            "supportedencryptiontypes",
        ):
            if all(word.strip() in FLAGS for word in v.split(",")) or re.fullmatch(
                r"-?[0-9]{1,10}", v
            ):
                return v
        if k in ("validityperiod", "renewalperiod") and re.fullmatch(
            r"[0-9]+ (?:second|minute|hour|day|week|month|year)s?", v, re.I
        ):
            return v
        if k == "functionallevel" and re.fullmatch(
            r"(?:Windows(?: Server)? )?(?:2000|2003|2008|2012|2016|2019|2022|2025)(?: R2)?|Unknown",
            v,
            re.I,
        ):
            return v
        if k == "operatingsystem" and re.fullmatch(
            r"Windows(?: (?:Server|[0-9]{1,4}|R2|Standard|Enterprise|Professional|Pro|Home|Education|Datacenter|Azure|Edition|Evaluation|Core|NT|Workstation|XP|Vista))+",
            v,
            re.I,
        ):
            return v
        if k == "operatingsystemversion" and re.fullmatch(r"[\d. ()-]{1,40}", v):
            return v
        if k == "gpostatus" and v.casefold() in {
            "allsettingsenabled",
            "allsettingsdisabled",
            "usersettingsdisabled",
            "computersettingsdisabled",
        }:
            return v
        return self.alias("text", v)

    def properties(self, props, kind):
        need(isinstance(props, dict), "Properties must be a JSON object.")
        result = {}
        for k, v in props.items():
            field = k.lower()
            if field not in PROPERTIES:
                self.omitted[k] += 1
                continue
            need(field not in result, "Duplicate property with inconsistent casing.")
            result[field] = self.prop(field, v, kind)
        return result

    def leaf(self, rule, value, kind, field):
        if rule == "properties":
            return self.properties(value, kind)
        if rule in ("int", "uint"):
            need(
                type(value) is int
                and -(2**63) <= value < 2**63
                and (rule != "uint" or value >= 0),
                f"{field} must be a whole number in range.",
            )
            return value
        if rule == "bool":
            need(type(value) is bool, f"{field} must be true or false.")
            return value
        if rule in ENUM_LOOKUP:
            if rule in ("endpointtype", "scanstage") and type(value) is int:
                return value
            need(
                isinstance(value, str) and value.lower() in ENUM_LOOKUP[rule],
                f"Unrecognized {field} enum; update the compatibility profile.",
            )
            return ENUM_LOOKUP[rule][value.lower()]
        if rule == "eventid" and type(value) is int:
            return value
        need(isinstance(value, str), f"{field} must be a string.")
        if rule == "id!":
            need(value.strip(), f"{field} contains an empty reference.")
        if value == "":
            return value
        if rule in ("id", "id!"):
            self.edge_roles[field] += 1
            return self.ident(value)
        if rule == "schema_guid":
            need(
                value.lower() in SCHEMA_GUIDS,
                "Unknown directory schema GUID; add the schema definition before sharing.",
            )
            return value.lower()
        if rule == "domain":
            return self.realm(value)
        if rule == "localname":
            name, sep, host = value.partition("@")
            return self.alias("local", name) + ("@" + self.host(host) if sep else "")
        if rule == "hash":
            return self.token("inheritance", value, 40)
        if rule == "url":
            return self.url(value)
        if rule == "oid":
            return self.oid(value)
        if rule == "host":
            return self.host(value)
        if rule == "ip":
            return self.ip(value)
        if rule == "porttext" and re.fullmatch(r"[0-9]{1,5}", value):
            return value
        if rule == "package" and value.lower() in (
            "ntlm",
            "ntlm v1",
            "ntlm v2",
            "negotiate",
            "kerberos",
            "microsoft_authentication_package_v1_0",
        ):
            return value
        if rule == "date":
            return datetime.fromisoformat(value.replace("Z", "+00:00")).isoformat()
        return self.alias("text", value)

    def visit(self, rule, value, kind, path):
        if value is None:
            need(rule not in ("id!", "properties"), f"{path} is required.")
            return None
        if rule.startswith("["):
            need(isinstance(value, list), f"{path} must be an array.")
            result = []
            for n, item in enumerate(value):
                need(item is not None, f"{path}[{n}] contains a null entry.")
                result.append(self.visit(rule[1:-1], item, kind, f"{path}[{n}]"))
            return result
        if rule not in SCHEMAS:
            return self.leaf(rule, value, kind, path.rsplit(".", 1)[-1])
        need(isinstance(value, dict), f"{path} must be an object.")
        result = {}
        for key, item in value.items():
            field = CANONICAL[rule].get(key.lower())
            need(
                field is not None,
                f"{path} has unsupported field {ascii(key)[:90]}. Check collector compatibility.",
            )
            need(field not in result, f"{path} has duplicate field {field}.")
            result[field] = self.visit(
                SCHEMAS[rule][field], item, kind, f"{path}.{field}"
            )
        for field in REQUIRED.get(rule, ()):
            need(result.get(field) is not None, f"{path}.{field} is required.")
        return result
