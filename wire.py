"""CE AD collector wire types. A list uses [element]; a structure uses its field names."""

from vocabulary import KINDS, PRIVILEGES, RIGHTS

COLLECTIONS = dict(
    cas="EnterpriseCA",
    templates="CertTemplate",
    users="User",
    groups="Group",
    computers="Computer",
    domains="Domain",
    ous="OU",
    gpos="GPO",
    containers="Container",
    sessions="Session",
    aiacas="AIACA",
    rootcas="RootCA",
    enterprisecas="EnterpriseCA",
    ntauthstores="NTAuthStore",
    certtemplates="CertTemplate",
    issuancepolicies="IssuancePolicy",
    sites="Site",
    siteservers="SiteServer",
    sitesubnets="SiteSubnet",
)

# Rules are also used when re-reading an output ZIP. They distinguish an array of
# object IDs from a JSON object with the name of an array field.
BASE = dict(
    ObjectIdentifier="id!",
    Properties="properties",
    Aces="[ace]",
    IsDeleted="bool",
    IsACLProtected="bool",
    ContainedBy="principal",
)
CHILDREN = dict(ChildObjects="[principal]", InheritanceHashes="[hash]")
LINKS = dict(Links="[link]")
CONTAINER = BASE | CHILDREN
POLICY = CONTAINER | LINKS | dict(GPOChanges="changes")
ACCOUNT = BASE | dict(
    PrimaryGroupSID="id",
    AllowedToDelegate="[principal]",
    HasSIDHistory="[principal]",
    DomainSID="id",
    UnconstrainedDelegation="bool",
)
API = dict(Collected="bool", FailureReason="text")
ENUM = {
    "kind": KINDS,
    "right": RIGHTS,
    "privilege": PRIVILEGES,
    "trustdirection": ("Disabled", "Inbound", "Outbound", "Bidirectional"),
    "trusttype": (
        "TreeRoot",
        "ParentChild",
        "CrossLink",
        "External",
        "Forest",
        "Kerberos",
        "Unknown",
        "Realm",
        "Shortcut",
    ),
    "service": ("MSSQLSvc", "SQLAdmin"),
    "access": (
        "AccessAllowed",
        "AccessDenied",
        "AccessAllowedCallback",
        "AccessDeniedCallback",
        "Allow",
        "Deny",
    ),
    "endpointtype": (
        "WebEnrollmentApplication",
        "EnrollmentWebService",
        "NDES",
        "RPC",
        "DCOM",
    ),
    "scanstage": (
        "Vulnerable_NtlmHttpEndpoint",
        "Vulnerable_KerberosHttpEndpoint",
        "Vulnerable_NtlmHttpsNoChannelBinding",
        "NotVulnerable_PortInaccessible",
        "NotVulnerable_NoNtlmChallenge",
        "NotVulnerable_PathNotFound",
        "NotVulnerable_PathForbidden",
        "NotVulnerable_EpaMisconfigured",
        "NotVulnerable_ServerError",
        "NotVulnerable_NtlmChannelBindingRequired",
        "Error",
    ),
}
SCHEMAS = {
    "principal": dict(ObjectIdentifier="id!", ObjectType="kind"),
    "ace": dict(
        PrincipalSID="id!",
        PrincipalType="kind",
        RightName="right",
        IsInherited="bool",
        InheritanceHash="hash",
        InheritedObjectType="schema_guid",
        IsPermissionForOwnerRightsSid="bool",
        IsInheritedPermissionForOwnerRightsSid="bool",
    ),
    "link": dict(GUID="id!", IsEnforced="bool"),
    "session": dict(ComputerSID="id!", UserSID="id!", LogonType="int"),
    "sessions": API | dict(Results="[session]"),
    "named": dict(ObjectIdentifier="id!", PrincipalName="localname"),
    "localgroup": API
    | dict(
        ObjectIdentifier="id!",
        Name="localname",
        Results="[principal]",
        LocalNames="[named]",
    ),
    "ura": API
    | dict(Privilege="privilege", LocalNames="[named]", Results="[principal]"),
    "changes": {
        k: "[principal]"
        for k in (
            "LocalAdmins",
            "RemoteDesktopUsers",
            "DcomUsers",
            "PSRemoteUsers",
            "AffectedComputers",
        )
    },
    "trust": dict(
        TargetDomainSid="id",
        TargetDomainName="domain",
        IsTransitive="bool",
        TrustDirection="trustdirection",
        TrustType="trusttype",
        SidFilteringEnabled="bool",
        TGTDelegationEnabled="bool",
        TrustAttributes="int",
    ),
    "boolvalue": API | dict(Value="bool"),
    "intvalue": API | dict(Value="int"),
    "strvalue": API | dict(Value="text"),
    "boolresult": API | dict(Result="bool"),
    "careg": dict(
        CASecurity="casec",
        EnrollmentAgentRestrictions="restrictions",
        IsUserSpecifiesSanEnabled="boolvalue",
        RoleSeparationEnabled="boolvalue",
        RPCEncryptionEnforced="boolvalue",
        DisabledExtensions="exts",
    ),
    "casec": API | dict(Data="[ace]"),
    "exts": API | dict(Data="[oid]"),
    "restrictions": API | dict(Restrictions="[restriction]"),
    "restriction": dict(
        AccessType="access",
        Agent="principal",
        Template="principal",
        Targets="[principal]",
        AllTemplates="bool",
    ),
    "dc": dict(
        CertificateMappingMethods="intvalue",
        StrongCertificateBindingEnforcement="intvalue",
        VulnerableNetlogonSecurityDescriptor="strvalue",
    ),
    "httpresult": API | dict(Result="endpoint"),
    "endpoint": dict(
        Url="url",
        Type="endpointtype",
        Status="scanstage",
        ADCSWebEnrollmentHTTP="bool",
        ADCSWebEnrollmentHTTPS="bool",
        ADCSWebEnrollmentEPA="bool",
    ),
    "smb": API | dict(Result="signing"),
    "signing": dict(SigningEnabled="bool"),
    "ntlm": API | dict(Result="ntlmreg"),
    "ntlmreg": {
        k: "uint"
        for k in (
            "RestrictSendingNtlmTraffic",
            "RequireSecuritySignature",
            "EnableSecuritySignature",
            "RestrictReceivingNTLMTraffic",
            "NtlmMinServerSec",
            "NtlmMinClientSec",
            "LmCompatibilityLevel",
            "UseMachineId",
        )
    }
    | dict(ClientAllowedNTLMServers="[host]"),
    "ntlmsessions": API | dict(Result="ntlmresult"),
    "ntlmresult": dict(Sessions="[ntlmevent]", CollectionDurationMs="int"),
    "ntlmevent": dict(
        TimeCreatedUtc="date",
        Id="eventid",
        AccountSid="id",
        AccountName="text",
        AccountDomain="domain",
        SourceHost="host",
        SourceIp="ip",
        SourcePort="porttext",
        PackageName="package",
    ),
    "status": dict(Connectable="bool", Error="text"),
    "spn": dict(ComputerSID="id!", Port="int", Service="service"),
    "ldap": dict(
        HasLdap="bool",
        HasLdaps="bool",
        IsSigningRequired="boolresult",
        IsChannelBindingDisabled="boolresult",
    ),
    "azureinfo": API | dict(Result="azurereg"),
    "azurereg": dict(VmId="id"),
    "Group": BASE | dict(Members="[principal]", HasSIDHistory="[principal]"),
    "Computer": ACCOUNT
    | dict(
        AllowedToAct="[principal]",
        DumpSMSAPassword="[principal]",
        Sessions="sessions",
        PrivilegedSessions="sessions",
        RegistrySessions="sessions",
        LocalGroups="[localgroup]",
        UserRights="[ura]",
        DCRegistryData="dc",
        Status="status",
        IsDC="bool",
        SmbInfo="smb",
        IsWebClientRunning="boolresult",
        NTLMRegistryData="ntlm",
        NtlmSessions="ntlmsessions",
        LdapServices="ldap",
        AzureRegistryData="azureinfo",
        SPNTargets="[spn]",
    ),
    "User": ACCOUNT | dict(SPNTargets="[spn]"),
    "Domain": POLICY | dict(Trusts="[trust]", ForestRootIdentifier="id"),
    "GPO": BASE,
    "OU": POLICY,
    "Container": CONTAINER,
    "AIACA": BASE,
    "RootCA": BASE | dict(DomainSID="id"),
    "NTAuthStore": BASE | dict(DomainSID="id"),
    "CertTemplate": BASE,
    "EnterpriseCA": BASE
    | dict(
        DomainSID="id",
        CARegistryData="careg",
        EnabledCertTemplates="[principal]",
        HostingComputer="id",
        HttpEnrollmentEndpoints="[httpresult]",
    ),
    "IssuancePolicy": BASE | dict(GroupLink="principal"),
    "Site": CONTAINER | LINKS,
    "SiteServer": BASE | dict(ServerIs="principal"),
    "SiteSubnet": BASE,
}
SCHEMAS["Session"] = SCHEMAS["session"]
REQUIRED = {
    "ace": ("PrincipalSID", "RightName", "PrincipalType"),
    "principal": ("ObjectIdentifier", "ObjectType"),
    "link": ("GUID",),
    "session": ("ComputerSID", "UserSID"),
    "Session": ("ComputerSID", "UserSID"),
    "localgroup": ("ObjectIdentifier",),
    "named": ("ObjectIdentifier",),
    "spn": ("ComputerSID",),
}
for node in set(COLLECTIONS.values()) - {"Session"}:
    REQUIRED[node] = ("ObjectIdentifier", "Properties")
CANONICAL = {name: {k.lower(): k for k in fields} for name, fields in SCHEMAS.items()}
ENUM_LOOKUP = {k: {x.lower(): x for x in values} for k, values in ENUM.items()}
