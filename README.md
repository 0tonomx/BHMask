<div align="center">

<img src="web/helmet-logo.png" alt="BHMask helmet logo" width="180">

# BHMask

### Mask BloodHound identities before AI and autonomous analysis

**Built by OtonomX · Python 3.10+ · Local processing · BloodHound CE**

Prepare a pseudonymous BloodHound dataset locally before submitting it to AI or an autonomous analyzer. Resolve the resulting findings back to real identities on your own machine.

[Quick start](#quick-start) · [Web app](#local-web-app) · [Compatibility](#compatibility) · [Verification](#verify-your-dataset) · [Technical reference](docs/technical-reference.md)

</div>

![BHMask workspace showing a synthetic membership path, original identities and report translation](docs/bhmask-workspace.png)

## Why we built it

Sending a real BloodHound collection to an AI service or autonomous analyzer can expose your organization's usernames, domain names, hostnames and directory identifiers alongside the graph it needs to analyze.

At OtonomX, we built BHMask to reduce that identity exposure before the data enters an analysis system. BHMask transforms supported collections locally into a pseudonymous ZIP, keeps supported references consistent, and creates an encrypted private reverse map.

Your approved analyzer receives the masked dataset. Your team retains the map and passphrase. When the analyzer returns a finding, BHMask restores the original names and object IDs locally so you can investigate it in the real environment.

The chosen analyzer must support the resulting collection directly or through a BloodHound CE workflow. The masked graph retains information about the environment, so its remaining sensitivity still needs assessment. See [Privacy and interpretation](#privacy-and-interpretation).

## What you get

| Capability | What it does |
| --- | --- |
| Consistent identity masking | Replaces supported names and identifiers while keeping references consistent within a run. |
| Collector compatibility | Recognizes supported SharpHound, BloodHound.py, NetExec and RustHound AD layouts and emits CE v6 records. |
| Encrypted reverse mapping | Stores original identities in a private map protected with AES-256-GCM and a scrypt-derived key. |
| Strict conversion | Stops publication when supported strict-mode checks detect information that would be omitted. |
| Dataset comparison | Compares objects, direct group memberships and containment after resolving masked IDs. |
| Local web application | Translates text, Markdown and JSON reports using your existing ZIP and map. |
| Interactive relationship graph | Switches masked and original names, exposes original object IDs, and supports search, pan, zoom and PNG export. |
| Optional CE import verification | Checks an actual import job and queries the expected active object IDs on a selected CE instance. |

## Quick start

Download and extract the repository, or clone it and open its root directory. Python 3.10 or later is required. The web app runs in a current desktop browser. Its fonts and processing code are bundled.

### 1. Install

Linux, macOS or WSL

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

The remaining commands assume the environment is activated. On Windows, you can replace `python` with `.\.venv\Scripts\python.exe`.

### 2. Create a masked dataset

```bash
python bhmask.py sanitize original.zip --out masked-run --strict
```

Enter and confirm a private mapping passphrase. BHMask creates a fresh output directory with two files.

| Output | Purpose |
| --- | --- |
| `masked-run/test.zip` | The masked collection to import into your BloodHound CE test graph. |
| `masked-run/private.bhmap` | The encrypted map used to recover original identities from masked references. |

Keep the map, its passphrase and the corresponding ZIP together for future lookups. Each sanitization run generates a new identity namespace. Use a new output directory for another run.

### 3. Check preservation

```bash
python bhmask.py compare original.zip masked-run/test.zip --map masked-run/private.bhmap
```

Review the missing and extra counts for objects, direct `MemberOf` pairs and direct `Contains` pairs. This comparison checks the sets of relationships, including endpoints and direction.

### 4. Open the app

```bash
python bhmask.py web
```

The app starts at **http://127.0.0.1:8765** and opens your browser. Keep the terminal running. Press **Ctrl+C** to stop the server. With WSL, open the address in your Windows browser if needed.

Click **Try example** to explore the interface with a synthetic dataset.

## From local masking to AI analysis and back

1. Create and verify a masked dataset locally.
2. Submit the masked dataset to your approved AI or autonomous analyzer through its supported ingestion workflow. Keep the private map and passphrase local.
3. Ask the AI or autonomous analyzer to preserve full masked object IDs, relationship labels and direction in its findings.
4. Open BHMask, select the matching private map and masked ZIP, and unlock the map.
5. Paste or open the resulting report. Inspect the translated names, original object IDs and relationship graph.
6. Validate the finding against the original graph and use the recovered identities in your investigation.

The app's **Copy AI prompt** button provides reporting instructions. BHMask prepares the collection and translates returned references. You choose and operate the AI service or autonomous analysis system. Reports from human analysts can also be resolved.

### A graph-friendly report format

Use complete masked object IDs from the dataset in `source` and `target`. The strings below are placeholders.

```json
{
  "edges": [
    {
      "source": "FULL_MASKED_USER_OBJECT_ID",
      "target": "FULL_MASKED_GROUP_OBJECT_ID",
      "type": "MemberOf"
    }
  ]
}
```

The graph also recognizes explicit labeled arrows such as `A -[MemberOf]-> B` and `B <-[MemberOf]- A`, where `A` and `B` are complete masked names or IDs. References without an explicit relationship appear as disconnected nodes.

## Local web app

The workspace combines a report editor, a translated report, a reference table and an interactive graph.

- **Original / masked names** switches the graph's labels.
- **Identity inspector** shows the selected node's names and original object ID.
- **Search** highlights matching names and IDs.
- **Pan, zoom and fit** help navigate a finding. Arrow keys select nodes.
- **Copy / Save** exports the translated report. **Export PNG** saves the current graph view.
- **Needs review only** filters unresolved and ambiguous references.
- **Lock & clear** clears the active map, report and graph.

Selecting the matching ZIP verifies its fingerprint against the private map. A session opened with only the map is labeled **ZIP unchecked**.

In prose, the resolver uses the original name when available. In valid JSON, masked IDs become original IDs and masked names become original names. Numeric values and array order are preserved. Ambiguous or truncated references remain flagged, and a collision between translated JSON keys stops that translation.

The report limit is four million characters. The graph displays up to 150 identities per finding. Split larger findings into sections.

To choose another local port or start without opening a browser, use

```bash
python bhmask.py web --port 8766 --no-browser
```

## Command-line reference

| Command | Purpose |
| --- | --- |
| `inspect` | Check collection compatibility locally. |
| `sanitize` | Create the masked ZIP and encrypted map. |
| `compare` | Compare objects, membership and containment in the original and masked ZIPs. |
| `resolve` | Look up original identities using exact masked names or IDs. |
| `web` | Start the local application. |
| `verify-import` | Import into a selected CE instance and verify the import job and expected nodes. |

Check a collection before creating outputs

```bash
python bhmask.py inspect original.zip --strict
```

Resolve references directly

```bash
python bhmask.py resolve masked-run/private.bhmap 'FULL_MASKED_OBJECT_ID' --zip masked-run/test.zip
```

The resolver prints one JSON result per query. Multiple queries can be supplied in the same command.

Inspect all options

```bash
python bhmask.py --help
python bhmask.py sanitize --help
python bhmask.py web --help
```

Automation supports `--passphrase-file`, `--zip-password-file` and, for CE verification, `--ce-password-file`. These files contain one UTF-8 line. Colored terminal output can be selected with `--color auto`, `--color always` or `--color never`.

## Compatibility

BHMask identifies formats from collection contents and schema metadata. Collector branding and ZIP filenames can vary.

| Collection family | Supported handling |
| --- | --- |
| SharpHound / CE AD | Recognized AD and AD CS collections, including users, groups, computers, domains, OUs, GPOs, containers, certificate services and supported site objects. |
| BloodHound.py | Recognized legacy and CE envelopes, named references, memberships, ACLs, trusts, sessions and local-group results. |
| NetExec / NXC | Supported Python collector output, split files and combined AD / CertiHound AD CS collections. |
| RustHound | Recognized legacy and CE-style AD layouts, including supported OU aliases and certificate publication references. |
| ZIP packaging | Supported compressed archives, nested directories, up to three nested ZIP wrappers, ZipCrypto and WinZip AES, and supported Unicode encodings. |

Recognized historical AD layouts through v6 are converted into **CE v6** records. Unknown future schemas, unsupported fork-specific structures, AzureHound, OpenGraph and standalone deletion feeds produce errors. Compatibility depends on both the collection schema and the destination CE version.

The default input budget is 8 GiB uncompressed with a 32,768-entry limit. `--max-gib` adjusts the uncompressed size budget. Large directories require memory for their identity index and reverse map.

The detailed collector conversions, principal-type handling and release validation history are documented in the [technical reference](docs/technical-reference.md).

## Verify your dataset

### Strict conversion

Unsupported structural fields stop conversion with member and record context. Normal mode can omit unknown optional properties and metadata, reporting those omissions. `--strict` stops publication when those fields or historical session weights would be lost. Recognized legacy fields and correctable metadata are normalized in either mode.

### Archive comparison

`compare` checks three sets after mapping masked IDs back to their originals.

- Collected objects by type, ID and deletion flag.
- Direct member-to-group relationships, including nested groups and primary-group evidence.
- Direct parent-to-child containment relationships.

Exit code `0` means these sets match, `1` means a difference was found, and a higher code indicates the comparison could not finish. Other relationships, properties and analysis-generated findings require separate checks.

### Optional live import verification

**This command writes to the CE instance supplied in `--url`.** Use a dedicated test instance.

```bash
python bhmask.py verify-import masked-run/test.zip --map masked-run/private.bhmap --url http://127.0.0.1:8080 --user admin
```

BHMask checks the ZIP fingerprint, submits the ZIP, polls the import job and queries expected active object IDs. An interrupted or failed verification can leave imported data on the selected instance. The printed job ID helps you inspect the result in CE.

## Privacy and interpretation

BHMask produces **reversible pseudonymous data**. The private map links aliases to real identities. Graph topology, standard directory roles, security flags and retained timestamps can still reveal characteristics of an environment. Choose where to share a masked dataset according to its remaining sensitivity.

The mapping uses AES-256-GCM with a scrypt-derived key. The local web app reads selected files and handles decryption in the browser. The server binds to loopback and serves the bundled interface. Exported translated reports and original-name graph images contain real identities.

Masking can affect analyses that depend on exact names, descriptions, custom attributes or other transformed strings. Check the findings your workflow relies on. The resolver graph visualizes relationships explicitly supplied in a report, and those relationships still require validation against graph evidence.

## Development and contributions

Run the Python regression suite from the repository root

```bash
python -m unittest -v
```

Run the resolver and graph parser tests with Node.js 18 or later

```bash
node --test test_resolver.cjs
```

Rebuild the bundled interface after editing files in `web/`

```bash
python web/build.py
```

The rebuild uses Python's standard library. The package also includes the generated HTML fallback.

Contributions are welcome around collector compatibility, relationship preservation, reference resolution and the local interface. For a reproducible issue, include the BHMask version, collector version, schema version, command and error message. Use a minimal synthetic fixture when demonstrating a collection issue.

Third-party notices are included in [web/LICENSES.txt](web/LICENSES.txt). The supplied helmet artwork retains its visible artist credit.

---

**Built by OtonomX to reduce directory identity exposure in AI and autonomous analysis workflows.**
