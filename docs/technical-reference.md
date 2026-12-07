# BHMask 2.4

Create pseudonymous test copies of Active Directory collection archives for BloodHound Community Edition. BHMask reads the collection type and schema version from each JSON document. The ZIP name, collector branding, and member order can vary.

## Quick start

Extract this package into a new directory. Use Python 3.10 or later. For Linux or macOS with a virtual environment:

~~~sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python bhmask.py sanitize original.zip --out masked-run --strict
~~~

On Windows, use the Python executable in the virtual environment's Scripts directory. With existing dependencies installed, the usual entry point remains:

~~~sh
python3 bhmask.py sanitize original.zip --out masked-run --strict
~~~

Choose a passphrase when prompted. The command creates both files together in a fresh output directory. Original archive members, paths, comments, and sidecars are excluded from the generated archive. Test aliases change on each run.

| File | How to use it |
| --- | --- |
| test.zip | Import into the CE test graph. Each member contains a standard v6 data array and metadata. |
| private.bhmap | Keep locally. The map contains the original identities, the digest of the exact test ZIP, and any omitted field names. It is encrypted with AES-256-GCM and a scrypt-derived key. |

## Look up a finding

Run the local application from the extracted package.

~~~sh
python3 bhmask.py web
~~~

BHMask starts at http://127.0.0.1:8765 and opens your browser. Keep the terminal open while using the app. Press Ctrl+C to stop the server. With WSL, open that address in your Windows browser if a browser does not open automatically.

Use a different port or start without opening a browser with these options.

~~~sh
python3 bhmask.py web --port 8766 --no-browser
~~~

1. Choose your existing `private.bhmap` and the same run's `test.zip`. The app checks the ZIP fingerprint. A map-only session is labeled **ZIP unchecked**.
2. Enter the existing mapping passphrase and select **Unlock map**.
3. Paste or open the AI finding as text, Markdown or JSON. The app translates the report and shows the original names and object IDs in the table.
4. Explore the **Relationship graph**. Switch between original and masked names, search names or IDs, drag to pan, scroll to zoom, and select a node to inspect both identities. Arrow keys also select nodes. **Export PNG** saves the current graph view with its selected name mode.

**Try example** loads a synthetic membership report. **Copy AI prompt** gives you instructions for obtaining full masked IDs and explicit source, target and relationship labels from the AI.

The graph connects explicit labeled arrows such as `USER-… -[MemberOf]-> GROUP-…` and `GROUP-… <-[MemberOf]- USER-…`. The ellipses in these examples represent full aliases that must be supplied. Indented arrows like `└─ MemberOf →` are also supported. JSON relationships use this structure, with full IDs from the masked dataset.

~~~json
{
  "edges": [
    {"source": "FULL_MASKED_USER_ID", "target": "FULL_MASKED_GROUP_ID", "type": "MemberOf"}
  ]
}
~~~

The graph displays up to 150 identities from a finding. Larger findings can be split into sections. Names mentioned without explicit relationships appear as disconnected nodes. The graph reflects the supplied report, and relationship validity requires independent graph evidence.

In prose the resolver substitutes the original name where available. In valid JSON it translates masked IDs to original IDs and masked names to original names, preserving numeric values and array order. A conflict between translated JSON keys is flagged. Ambiguous, truncated and unmatched references remain visible for review. A historical mapping with only an original name retains JSON IDs and marks them for review.

Files and passphrases are processed in the browser. The loopback server serves the bundled app. **Copy**, **Save** and **Export PNG** produce output containing the identities currently displayed. **Lock & clear** and page reload clear the active map, report and graph. The report limit is four million characters.

The package includes the HTML fallback for opening directly. The app source is in `web/`; rebuild the bundled page after modifying it with `python3 web/build.py`. All fonts, the user-supplied helmet artwork and processing code are packaged for offline use. The artwork retains the artist's visible credit. Third-party font and cryptography notices are in `web/LICENSES.txt`.

### Command line

Copy the object IDs or exact displayed names from the test graph. Use the same run's mapping.

~~~sh
python3 bhmask.py resolve masked-run/private.bhmap 'FIRST_TEST_ID' 'SECOND_TEST_ID' --zip masked-run/test.zip
~~~

Each output line is JSON containing the query and all matching original records. Exact matching is case-insensitive. A nonzero exit code indicates an unmatched query or an error. For external references without collected nodes, use their test IDs. A historical export containing only a name can yield an original name without an original ID. The resolver also opens original BHMask v1 maps.

## Compare the original with an existing test ZIP

Run this locally with the original collection, the exact test ZIP you imported, and its existing mapping passphrase. It also works with output from BHMask 2.0.

~~~sh
python3 bhmask.py compare original.zip masked-run/test.zip --map masked-run/private.bhmap
~~~

The command verifies the fingerprint of the masked ZIP against the map. It then reads both archives and compares the following records using the original object IDs.

* Each collected object's type, ID and deletion flag.
* Each distinct, directed member-to-group pair declared by a group's `Members` list or a user or computer's primary-group field. This includes nested groups and members referenced outside the collection. Repeated evidence for one pair counts once.
* Each distinct, directed parent-to-child `Contains` pair recorded in `ChildObjects`, `ContainedBy` or the supported legacy child lists. A link declared by both the parent and the child counts once.

Each line gives the original, masked, missing and extra counts. Exit 0 means all three sets match, exit 1 means a difference was found, and a higher code means the check could not finish. Differences include up to three examples per side using test IDs where the map has a match. Equal totals can hide a member moved from one group to another, which this check detects.

The comparison reads local files. Live graph contents, other relationship types, properties and analysis-generated findings require separate checks. To inspect the two imported copies of a specific group, copy its masked Object ID from BloodHound, use `resolve` above to find the original ID, and paste both IDs into this Cypher query.

~~~cypher
MATCH p = (m)-[:MemberOf]->(g:Group)
WHERE g.objectid IN ['ORIGINAL_GROUP_ID', 'MASKED_GROUP_ID']
RETURN p
~~~

If you imported into separate graphs, use the corresponding ID in each graph. An unrestricted query with `LIMIT 25` can display different members in each view.

## Check compatibility and imports

~~~sh
python3 bhmask.py inspect original.zip --strict
python3 bhmask.py verify-import masked-run/test.zip --map masked-run/private.bhmap --url http://127.0.0.1:8080 --user admin
~~~

**inspect** reads and checks the collection locally without creating a ZIP or requesting a mapping passphrase. **sanitize** performs the same record conversions, reopens the completed ZIP, verifies member contents, CRCs and record counts, then publishes the outputs. Unsupported fields in graph structures stop conversion with member and record context. By default, unknown optional properties and metadata are omitted and counted. **--strict** stops publication if any such fields or historical session weights would be lost. Correctable metadata counts and recognized legacy field names are normalized in either mode.

**verify-import writes to the CE instance in --url.** Use a disposable or dedicated test graph. It verifies the ZIP fingerprint against the private map before sending the ZIP, polls the actual import job, checks the completed file tasks, and queries the graph for the active object IDs in the map. The map and its password stay on your machine. CE login uses a password, with HTTPS required outside loopback. A printed job ID lets you inspect a partial import, rejection, or timeout in File Ingest. An import can leave data on the selected server even when verification fails.

Live verification establishes that the files were accepted and the expected nodes can be queried on that instance. Check the findings you rely on when their conditions depend on names, descriptions, custom attributes, or exact string values.

## Collector coverage

| Input | Handling |
| --- | --- |
| SharpHound / CE native AD | Users, groups, computers, sessions, domains, OUs, GPOs, containers, enterprise CAs, root CAs, AIA CAs, NTAuth stores, certificate templates, issuance policies, sites, site servers and site subnets. |
| BloodHound.py legacy and CE | Recognizes named arrays and data/meta envelopes. Converts legacy member IDs, named references, ACL pairs, trust enums, session fields, and per-computer local group results into CE records. |
| NetExec / NXC | Handles timestamped and split Python collector output, including AD and CertiHound AD CS files combined in one ZIP. |
| RustHound legacy and CE-style output | Handles the legacy ACLProtected OU alias and legacy cas/templates publication links. When both OU flags appear, the collector's computed IsACLProtected value takes precedence over its template default. |
| Archive packaging | Stored or compressed ZIPs, split member files, nested directories, up to three nested ZIP wrappers, ZipCrypto and WinZip AES, UTF-8 and BOM-marked UTF-16/32. Known sidecars are skipped and counted. |

BHMask accepts recognized historical AD layouts through v6 and emits CE v6. Unknown future versions, arbitrary ZIPs, standalone deletion feeds, AzureHound, OpenGraph and unsupported fork-specific structures produce an error. Older CE servers can differ in the types or API endpoints they support.

### Container and principal reference types

A v5 container can refer to an object using a label such as `foreignsecurityprincipal` or `trustaccount`. BHMask checks the referenced ID against the object collections in the entire ZIP. A unique matching record supplies its node type. When a text label is unrecognized and the referenced ID is external, BHMask retains the relationship using CE's generic AD node type `Base`. The usual private map still resolves its masked ID. The command reports how many references it converted by each method.

The same lookup handles missing types and applies to group members and ACL principals. Integer type codes need a matching collected record or a typed legacy field because collector versions assign the numbers differently. Ambiguous IDs, unusable endpoints and malformed type values stop conversion with the member, one-based record number and zero-based field path, such as `Container.ChildObjects[2].ObjectType`. These checks apply with `--strict`.

Historical fields without a native CE equivalent can be represented as masked legacy properties. A partial input graph can have external references. Standard directory roles, security flags, graph topology and retained timestamps can remain recognizable, so the output is appropriate for internal testing. Keep both files and the mapping passphrase when you need to resolve future findings.

## Terminal and automation

Use **--color auto**, **--color always**, or **--color never**. Auto enables colors on interactive terminals and respects NO_COLOR. Diagnostics go to stderr, while resolver JSON goes to stdout. **--passphrase-file**, **--zip-password-file**, and **--ce-password-file** accept one UTF-8 line for unattended use. Restrict access to these files.

Input size defaults to 8 GiB uncompressed with a 32,768-entry limit. Use **--max-gib** to change the size limit. BHMask processes JSON records incrementally, keeps the identity index and private map in memory, and splits large output collections into roughly 16 MiB JSON members. Allow extra memory for large directories and exceptionally large individual group records.

## Verification used for this release

We imported a synthetic seven-file v5 collection and its strict-mode masked copy into BloodHound CE 9.10.1. The test covered 3,213 objects, including 116 GPOs and a container with mixed reference types at record 28. We queried all 3,213 masked IDs and checked the four containment links on that container in both imports. All four links had the expected endpoints.

BloodHound CE 9.10.1 with the PostgreSQL graph driver accepted the masked SpecterOps AD/AD CS fixture. Its 13 members contained 355 object records and 325 distinct IDs. We queried those IDs in the graph and compared endpoint/direction/type triples for relationships with two mapped endpoints in the original and masked graphs. The fixture had 3,477 matching triples.

Live tests also used synthetic records written by the BloodHound.py serializers in versions 0.7.0, 1.0.5, 1.3.0, 1.9.0, and bloodhound-ce 1.9.1. The NetExec-layout test combined actual Python-writer output with CertiHound 0.3.2 exporter output. The RustHound regression used upstream legacy record templates, including an OU with conflicting flags and a published certificate template. We queried the masked OU's ACL-protection value and checked membership, ACL, session, or template-publication edges as applicable.

Run the included local regression tests with:

~~~sh
python3 -m unittest -v
~~~

The standalone resolver also includes regression tests you can run with Node.js 18 or later.

~~~sh
node --test test_resolver.cjs
~~~

Reference formats and fixture sources are maintained by [SpecterOps](https://bloodhound.specterops.io/integrations/bloodhound-api/json-formats), [BloodHound.py](https://github.com/dirkjanm/BloodHound.py), [NetExec](https://github.com/Pennyw0rth/NetExec), [RustHound](https://github.com/NH-RED-TEAM/RustHound) and [RustHound-CE](https://github.com/g0h4n/RustHound-CE).
